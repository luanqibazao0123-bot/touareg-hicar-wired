package vwhicar;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import org.osgi.framework.BundleContext;

/**
 * Steering-wheel OK double-tap controller for two-state instrument cluster toggle (Java 1.4 / -jcl:foun11).
 *
 * Key event source (verified live on VW Touareg CR7 MH2p P2878):
 *   Steering-wheel OK and Up/Down keys do NOT arrive on DSIKeyPanel ATTR_KEY2. They arrive on
 *   BAP NavigationService (de.vw.mib.bap.mqbab2.common.api.APIFactory.navigationService):
 *     - activateAutozoom()      : OK tap (act = +1)
 *     - deactivateAutozoom()    : OK tap (act = -1) or trailing event after Up/Down zoom key
 *     - incrementZoomIndex()    : Up/Down key (cancels trailing deactivateAutozoom)
 *     - decrementZoomIndex()    : Up/Down key (cancels trailing deactivateAutozoom)
 *
 * Strictly transparent observer chain:
 *   Wraps APIFactory.navigationService (whether stock or a78c7 vwcn.NavZoom Proxy) and ALWAYS
 *   forwards every call, argument, return value, and exception unmodified to the delegate.
 *
 * Strictly gated two-state toggle (NO menu, NO up/down selection, NO third mode):
 *   - Toggles ONLY between "stock" (native cluster map) and "hicar" (Huawei HiCar cluster SHM V2).
 *   - Responds ONLY when Huawei HiCar is connected, OEM CarPlay mode is NOT active, peer ICCOA
 *     is NOT active, offroad popup is NOT shown, and Display 4 (if observed) is on the map layer (33).
 *   - When CarPlay is active, NEVER executes and NEVER intercepts keys (preserves stock / a78c7 behavior).
 *   - Persists switch requests via /tmp/hicar_cluster_mode (root touareg_hicard mirrors to
 *     /mnt/persist_new/vw_hicar/cluster_mode.state within 200ms and restores across reboots).
 */
final class ClusterSwitchController implements Runnable, InvocationHandler {
    static final String API_FACTORY_CLASS = "de.vw.mib.bap.mqbab2.common.api.APIFactory";
    static final String NAV_IFACE_CLASS = "de.vw.mib.bap.mqbab2.common.api.navigation.NavigationService";
    static final String NAV_ZOOM_MARKER = "vwcn.NavZoom";

    static final String MODE_STOCK = "stock";
    static final String MODE_HICAR = "hicar";

    static final int CLUSTER_MAP_DISPLAYABLE = 33;
    static final int CLUSTER_CUSTOM_SKIN_DISPLAYABLE = 58;

    static final long DEACT_DELAY_MS = 200L;
    static final long DOUBLE_TAP_MIN_MS = 100L;
    static final long DOUBLE_TAP_MAX_MS = 2000L;
    static final long RETRY_MIN_MS = 500L;
    static final long RETRY_MAX_MS = 700L;
    static final long MAP_COOLDOWN_MS = 2500L;
    static final long STALE_FLAG_MS = 6000L;

    static final long DEFAULT_WAIT_NAVZOOM_MS = 35000L;
    static final long DEFAULT_FORCE_WRAP_MS = 55000L;
    static final long DEFAULT_POLL_MS = 100L;
    static final long DEFAULT_HOOK_CHECK_MS = 5000L;

    private final BundleContext ctx;
    private final HmiViewProbe hmiProbe;
    private final CarlifeNativeHost nativeHost;
    private final String tmpDir;

    private final File modeTmpFile;
    private final File modePersistFile;
    private final File noClusterFile;
    private final File disableClusterFile;
    private final File confAppFile;
    private final File confPersistFile;
    private final File confTmpFile;
    private final File clStatusFile;
    private final File iccoaActiveFile;
    private final File clusterCpStateFile;
    private final File hicarVideoActiveFile;
    private final File projOwnerFile;
    private final File offroadShownFile;
    private final File vwcnRebindFile;
    private final File vwcnUserNativeFile;
    private final File clusterSourceStateFile;

    private final long waitNavZoomMs;
    private final long forceWrapMs;
    private final long pollMs;
    private final long hookCheckMs;

    private volatile boolean stopFlag = false;
    private Thread worker = null;
    private long startWallMs = 0L;

    // NavigationService proxy chain state
    private String apiFactoryClassName = API_FACTORY_CLASS;
    private String navIfaceClassName = NAV_IFACE_CLASS;
    private Field fNav = null;
    private Object delegate = null;
    private Object navZoomInnerDelegate = null;
    private Object installedProxy = null;
    private volatile String navProxyStatus = "pending";
    private volatile String navZoomBypassStatus = "n/a";
    private volatile String delegateClassName = "none";

    // Two-tap gesture state (guarded by this)
    private long pendingDeactAt = 0L;
    private long lastOkTapAt = 0L;
    private int lastOkAct = 0;
    private int okTapCount = 0;
    private long cooldownUntil = 0L;

    // Mode & telemetry state
    private int switchSeq = 0;
    private volatile String lastKnownMode = null;
    private volatile String lastSwitchReason = "none";
    private volatile String lastIgnoreReason = "none";
    private volatile long lastSwitchMs = 0L;
    private volatile long okTapSeenCount = 0L;
    private volatile long doubleTapCount = 0L;
    private volatile long switchSuccessCount = 0L;
    private volatile long ignoredTapCount = 0L;
    private volatile long carplayBlockedCount = 0L;
    private volatile long deactFilteredCount = 0L;
    private volatile long retryFilteredCount = 0L;
    private volatile long navZoomBypassCount = 0L;

    ClusterSwitchController(BundleContext ctx, HmiViewProbe hmiProbe,
                            CarlifeNativeHost nativeHost, String tmpDir) {
        this(ctx, hmiProbe, nativeHost, tmpDir,
            "/mnt/persist_new/vw_hicar",
            "/mnt/app/eso/bin/apps/touareg_hicar",
            DEFAULT_WAIT_NAVZOOM_MS, DEFAULT_FORCE_WRAP_MS,
            DEFAULT_POLL_MS, DEFAULT_HOOK_CHECK_MS);
    }

    ClusterSwitchController(BundleContext ctx, HmiViewProbe hmiProbe,
                            CarlifeNativeHost nativeHost,
                            String tmpDir, String persistDir, String appDir,
                            long waitNavZoomMs, long forceWrapMs,
                            long pollMs, long hookCheckMs) {
        this.ctx = ctx;
        this.hmiProbe = hmiProbe;
        this.nativeHost = nativeHost;
        this.tmpDir = (tmpDir != null && tmpDir.length() > 0) ? tmpDir : "/tmp";
        String pDir = (persistDir != null && persistDir.length() > 0)
            ? persistDir : "/mnt/persist_new/vw_hicar";
        String aDir = (appDir != null && appDir.length() > 0)
            ? appDir : "/mnt/app/eso/bin/apps/touareg_hicar";

        this.modeTmpFile = new File(this.tmpDir, "hicar_cluster_mode");
        this.modePersistFile = new File(pDir, "cluster_mode.state");
        this.noClusterFile = new File(this.tmpDir, "hicar_no_cluster");
        this.disableClusterFile = new File(aDir, "disable_cluster_map");
        this.confAppFile = new File(aDir, "cluster_map.conf");
        this.confPersistFile = new File(pDir, "cluster_map.conf");
        this.confTmpFile = new File(this.tmpDir, "hicar_cluster_map.conf");
        this.clStatusFile = new File(this.tmpDir, "cl_status");
        this.iccoaActiveFile = new File(this.tmpDir, "iccoa_video_active");
        this.clusterCpStateFile = new File(this.tmpDir, "cluster_cp.state");
        this.hicarVideoActiveFile = new File(this.tmpDir, "hicar_video_active");
        this.projOwnerFile = new File(this.tmpDir, "proj_owner.state");
        this.offroadShownFile = new File(this.tmpDir, "v23_offroad_shown");
        this.vwcnRebindFile = new File(this.tmpDir, "vwcn_rebind");
        this.vwcnUserNativeFile = new File(this.tmpDir, "vwcn_user_native");
        this.clusterSourceStateFile = new File(this.tmpDir, "cluster_source.state");

        this.waitNavZoomMs = waitNavZoomMs;
        this.forceWrapMs = forceWrapMs;
        this.pollMs = (pollMs > 0L) ? pollMs : DEFAULT_POLL_MS;
        this.hookCheckMs = (hookCheckMs > 0L) ? hookCheckMs : DEFAULT_HOOK_CHECK_MS;
    }

    /** Test-only hook to wrap a mock APIFactory/NavigationService pair. */
    void setHookClassesForTest(String apiFactoryCls, String navIfaceCls) {
        if (apiFactoryCls != null && apiFactoryCls.length() > 0) {
            this.apiFactoryClassName = apiFactoryCls;
        }
        if (navIfaceCls != null && navIfaceCls.length() > 0) {
            this.navIfaceClassName = navIfaceCls;
        }
    }

    /** Test-only hook to attach a direct delegate without touching static APIFactory. */
    Object wrapDelegateForTest(Object target, Class navIface) {
        this.delegate = target;
        this.navZoomInnerDelegate = resolveNavZoomInnerDelegate(target);
        this.delegateClassName = (target != null) ? target.getClass().getName() : "none";
        this.navZoomBypassStatus = (this.navZoomInnerDelegate != null) ? "ready"
            : (isNavZoomProxy(target) ? "field_missing" : "n/a");
        Object p = Proxy.newProxyInstance(
            navIface.getClassLoader(),
            new Class[] { navIface },
            this
        );
        this.installedProxy = p;
        this.navProxyStatus = "wrapped_test";
        return p;
    }

    /** Test-only hook to simulate a wrapped vwcn.NavZoom Proxy with an inner stock delegate. */
    Object wrapNavZoomProxyForTest(Object navZoomProxy, Object innerStockDelegate, Class navIface) {
        this.delegate = navZoomProxy;
        this.navZoomInnerDelegate = innerStockDelegate;
        this.delegateClassName = NAV_ZOOM_MARKER + "(Proxy)";
        this.navZoomBypassStatus = (innerStockDelegate != null) ? "ready" : "field_missing";
        Object p = Proxy.newProxyInstance(
            navIface.getClassLoader(),
            new Class[] { navIface },
            this
        );
        this.installedProxy = p;
        this.navProxyStatus = "wrapped_over_navzoom_test";
        return p;
    }

    synchronized void start() {
        if (worker != null) return;
        stopFlag = false;
        startWallMs = System.currentTimeMillis();
        syncInitialModeFromFiles();
        worker = new Thread(this, "vwhicar-clswitch");
        worker.setDaemon(true);
        worker.start();
        ProbeLog.log("[CL_SW] controller started (mode=" + getCurrentMode()
            + " navSource=BAP.NavigationService)");
    }

    synchronized void stop() {
        stopFlag = true;
        restoreNavProxy();
        if (worker != null) {
            try { worker.interrupt(); } catch (Throwable ignored) {}
            worker = null;
        }
        navProxyStatus = "stopped";
    }

    public void run() {
        long lastHookTry = 0L;
        while (!stopFlag) {
            try {
                long now = System.currentTimeMillis();
                step(now);
                if (lastHookTry == 0L || (now - lastHookTry) >= hookCheckMs) {
                    lastHookTry = now;
                    ensureNavProxyInstalled(now);
                }
                Thread.sleep(pollMs);
            } catch (InterruptedException ie) {
                if (stopFlag) break;
            } catch (Throwable t) {
                ProbeLog.log("[CL_SW] loop err: " + HmiReflect.describeErr(t));
                try { Thread.sleep(1000L); } catch (InterruptedException ignored) {}
            }
        }
    }

    private void syncInitialModeFromFiles() {
        String m = readModeFromFile(modeTmpFile);
        if (m == null) {
            m = readModeFromFile(modePersistFile);
        }
        if (m == null) {
            m = readDefaultModeFromConf() ? MODE_HICAR : MODE_STOCK;
        }
        lastKnownMode = m;
        int s = readSeqFromFile(modeTmpFile);
        if (s <= 0) s = readSeqFromFile(modePersistFile);
        if (s > switchSeq) switchSeq = s;
    }

    synchronized void ensureNavProxyInstalled(long nowMs) {
        if (stopFlag) return;
        long elapsed = (startWallMs > 0L && nowMs >= startWallMs) ? (nowMs - startWallMs) : forceWrapMs;
        if (elapsed < waitNavZoomMs) {
            return;
        }
        try {
            ClassLoader cl = resolveClassLoader();
            Class apiCls = loadClass(cl, apiFactoryClassName);
            Class navIface = loadClass(cl, navIfaceClassName);
            if (apiCls == null || navIface == null) {
                navProxyStatus = "api_unavailable";
                return;
            }
            if (fNav == null) {
                fNav = apiCls.getDeclaredField("navigationService");
                fNav.setAccessible(true);
            }
            Object cur = fNav.get(null);
            if (cur == null) {
                navProxyStatus = "nav_null_waiting";
                return;
            }
            // Already installed on the outermost layer
            if (cur == installedProxy) {
                return;
            }
            if (Proxy.isProxyClass(cur.getClass())) {
                Object h = Proxy.getInvocationHandler(cur);
                if (h == this) {
                    installedProxy = cur;
                    return;
                }
            }
            boolean isNavZoom = isNavZoomProxy(cur);
            if (!isNavZoom && elapsed < forceWrapMs) {
                navProxyStatus = "waiting_navzoom";
                return;
            }
            if (!navIface.isInstance(cur)) {
                navProxyStatus = "type_mismatch:" + cur.getClass().getName();
                return;
            }
            ClassLoader pcl = navIface.getClassLoader();
            if (pcl == null) pcl = getClass().getClassLoader();
            Object proxy = Proxy.newProxyInstance(pcl, new Class[] { navIface }, this);
            Object oldDelegate = delegate;
            delegate = cur;
            navZoomInnerDelegate = isNavZoom ? resolveNavZoomInnerDelegate(cur) : null;
            navZoomBypassStatus = isNavZoom
                ? ((navZoomInnerDelegate != null) ? "ready" : "field_missing")
                : "n/a";
            delegateClassName = isNavZoom ? (NAV_ZOOM_MARKER + "(Proxy)") : cur.getClass().getName();
            installedProxy = proxy;
            fNav.set(null, proxy);
            navProxyStatus = isNavZoom ? "wrapped_over_navzoom" : "wrapped_direct";
            ProbeLog.log("[CL_SW] installed NavigationService observer over "
                + delegateClassName + " navZoomBypass=" + navZoomBypassStatus
                + (oldDelegate != null ? " (re-chained)" : ""));
        } catch (Throwable t) {
            navProxyStatus = "hook_err:" + HmiReflect.describeErr(t);
            ProbeLog.log("[CL_SW] ensureNavProxyInstalled err: " + HmiReflect.describeErr(t));
        }
    }

    private synchronized void restoreNavProxy() {
        try {
            if (fNav != null && installedProxy != null && delegate != null) {
                if (fNav.get(null) == installedProxy) {
                    fNav.set(null, delegate);
                    ProbeLog.log("[CL_SW] restored original NavigationService delegate");
                }
            }
        } catch (Throwable ignored) {}
        installedProxy = null;
        delegate = null;
        navZoomInnerDelegate = null;
    }

    private static Object resolveNavZoomInnerDelegate(Object obj) {
        if (!isNavZoomProxy(obj)) return null;
        try {
            Object handler = Proxy.getInvocationHandler(obj);
            if (handler == null) return null;
            Field fd = handler.getClass().getDeclaredField("delegate");
            fd.setAccessible(true);
            return fd.get(handler);
        } catch (Throwable t) {
            ProbeLog.log("[CL_SW] resolveNavZoomInnerDelegate err: " + HmiReflect.describeErr(t));
            return null;
        }
    }

    /**
     * When Huawei HiCar owns the OK double-tap (connected, CarPlay NOT active, ICCOA NOT active,
     * offroad popup NOT shown, hard kill-switch NOT set), bypass vwcn.NavZoom's own double-tap
     * state machine (which otherwise hijacks v23_idle custom skins because Rebind.streamHold != null)
     * and forward straight to NavZoom.delegate (OEM NavigationService) so BAP Status ACK is preserved.
     * In CarPlay / idle-no-HiCar / ICCOA / offroad modes, always call vwcn.NavZoom unmodified!
     */
    private boolean shouldBypassNavZoom(long nowMs, String methodName) {
        if (navZoomInnerDelegate == null) return false;
        if (!"activateAutozoom".equals(methodName) && !"deactivateAutozoom".equals(methodName)) {
            return false;
        }
        return evaluateTriggerGate(nowMs, false) == null;
    }

    private ClassLoader resolveClassLoader() {
        if (hmiProbe != null) {
            try {
                ClassLoader cl = hmiProbe.getHmiClassLoader();
                if (cl != null) return cl;
            } catch (Throwable ignored) {}
        }
        return getClass().getClassLoader();
    }

    private static Class loadClass(ClassLoader cl, String name) {
        if (cl != null) {
            try { return cl.loadClass(name); } catch (Throwable ignored) {}
        }
        try { return Class.forName(name); } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isNavZoomProxy(Object obj) {
        if (obj == null || !Proxy.isProxyClass(obj.getClass())) return false;
        try {
            Object h = Proxy.getInvocationHandler(obj);
            return h != null && h.getClass().getName().indexOf(NAV_ZOOM_MARKER) >= 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** InvocationHandler: 100% pass-through observer; NEVER alters args, return values, or errors. */
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String name = method.getName();
        if ("equals".equals(name)) {
            return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
        }
        if ("hashCode".equals(name)) {
            return new Integer(System.identityHashCode(proxy));
        }
        if ("toString".equals(name)) {
            return "vwhicar.ClusterSwitchController[" + delegate + "]";
        }

        Object outerTarget = delegate;
        long now = System.currentTimeMillis();
        boolean bypassed = shouldBypassNavZoom(now, name);
        Object target = bypassed ? navZoomInnerDelegate : outerTarget;
        if (bypassed) {
            navZoomBypassCount++;
        }
        Object result = null;
        Throwable thrown = null;
        if (target != null) {
            try {
                result = method.invoke(target, args);
            } catch (java.lang.reflect.InvocationTargetException ite) {
                thrown = ite.getTargetException();
            } catch (Throwable t) {
                thrown = t;
            }
        }

        try {
            onNavMethodObserved(name, now);
        } catch (Throwable t) {
            ProbeLog.log("[CL_SW] observe err (" + name + "): " + HmiReflect.describeErr(t));
        }

        if (thrown != null) {
            throw thrown;
        }
        return result;
    }

    /** Pure gesture observation entry point (also directly callable by unit tests). */
    void onNavMethodObserved(String methodName, long nowMs) {
        if ("activateAutozoom".equals(methodName)) {
            String targetMode = null;
            synchronized (this) {
                pendingDeactAt = 0L;
                targetMode = recordOkTapLocked(nowMs, 1);
            }
            if (targetMode != null) {
                applyModeSwitch(targetMode, "ok_double_tap", nowMs);
            }
        } else if ("deactivateAutozoom".equals(methodName)) {
            synchronized (this) {
                pendingDeactAt = nowMs;
            }
        } else if ("incrementZoomIndex".equals(methodName) || "decrementZoomIndex".equals(methodName)) {
            synchronized (this) {
                if (pendingDeactAt > 0L) {
                    deactFilteredCount++;
                    pendingDeactAt = 0L;
                }
            }
        }
    }

    /** Periodic 100ms timer settlement for pending deactivateAutozoom events. */
    void step(long nowMs) {
        String targetMode = null;
        synchronized (this) {
            if (pendingDeactAt > 0L && (nowMs - pendingDeactAt) >= DEACT_DELAY_MS) {
                long tapTs = pendingDeactAt;
                pendingDeactAt = 0L;
                targetMode = recordOkTapLocked(tapTs, -1);
            }
        }
        if (targetMode != null) {
            applyModeSwitch(targetMode, "ok_double_tap", nowMs);
        }
    }

    private void resetOkStateLocked() {
        okTapCount = 0;
        lastOkTapAt = 0L;
        lastOkAct = 0;
    }

    private String recordOkTapLocked(long ts, int act) {
        okTapSeenCount++;
        String block = evaluateTriggerGate(ts, true);
        if (block != null) {
            resetOkStateLocked();
            ignoredTapCount++;
            lastIgnoreReason = block;
            if (block.startsWith("carplay_")) {
                carplayBlockedCount++;
            }
            ProbeLog.log("[CL_SW] ignored OK tap act=" + act + " reason=" + block
                + " d4=" + getDisplay4Summary());
            return null;
        }
        if (ts < cooldownUntil) {
            ignoredTapCount++;
            lastIgnoreReason = "cooldown";
            ProbeLog.log("[CL_SW] ignored OK tap act=" + act + " reason=cooldown");
            return null;
        }
        long dt = ts - lastOkTapAt;
        if (lastOkTapAt > 0L && act == lastOkAct && dt >= RETRY_MIN_MS && dt <= RETRY_MAX_MS) {
            retryFilteredCount++;
            ProbeLog.log("[CL_SW] ignored 600ms BAP retry dt=" + dt + "ms act=" + act);
            return null;
        }
        if (okTapCount == 1 && lastOkTapAt > 0L && dt >= DOUBLE_TAP_MIN_MS && dt <= DOUBLE_TAP_MAX_MS) {
            resetOkStateLocked();
            cooldownUntil = ts + MAP_COOLDOWN_MS;
            doubleTapCount++;
            String cur = getCurrentMode();
            boolean srcActive = isClusterSourceHiCarActive(ts);
            String next;
            if (MODE_HICAR.equals(cur) && srcActive) {
                next = MODE_STOCK;
            } else if (MODE_HICAR.equals(cur) && !srcActive) {
                // Saved mode is already "hicar" (e.g. conf enabled=1 or custom skin v23_idle occupies
                // the cluster), so the stream is NOT actually live on Display 4 -> re-assert "hicar"
                // instead of flipping backwards to "stock"!
                next = MODE_HICAR;
            } else {
                next = MODE_HICAR;
            }
            ProbeLog.log("[CL_SW] OK double-tap detected dt=" + dt + "ms act=" + act
                + " d4=" + getDisplay4Summary() + " srcAct=" + srcActive
                + " userNat=" + vwcnUserNativeFile.exists()
                + " bypassNZ=" + navZoomBypassCount
                + " -> toggle " + cur + " => " + next);
            return next;
        }
        okTapCount = 1;
        lastOkTapAt = ts;
        lastOkAct = act;
        ProbeLog.log("[CL_SW] OK tap #1 act=" + act + " cur=" + getCurrentMode()
            + " d4=" + getDisplay4Summary());
        return null;
    }

    /**
     * Strict gate check. Returns null when allowed, or a short non-empty reason string when blocked.
     *   checkDisplay4Map=true enforces Display 4 containing layer 33 whenever Display 4 has been observed.
     */
    String evaluateTriggerGate(long nowMs, boolean checkDisplay4Map) {
        if (noClusterFile.exists() || disableClusterFile.exists()) {
            return "disabled_flag";
        }
        if (offroadShownFile.exists()) {
            return "offroad_shown";
        }
        // Highest priority: NEVER respond or steal keys in OEM CarPlay mode!
        if (isCarPlayModeActive(nowMs)) {
            return "carplay_active:" + getCarPlaySourceDetail(nowMs);
        }
        // Peer ICCOA exclusion
        if (isIccoaActive(nowMs)) {
            return "iccoa_active";
        }
        // Must have active Huawei HiCar connection
        if (!isHiCarConnected(nowMs)) {
            return "hicar_not_connected";
        }
        // If Display 4 layer list has been observed, allow stock map (33) OR custom skin/projection (58)
        if (checkDisplay4Map && hmiProbe != null && hmiProbe.hasSeenDisplay4()) {
            int[] d4 = hmiProbe.getDisplay4Ids();
            if (!containsInt(d4, CLUSTER_MAP_DISPLAYABLE)
                && !containsInt(d4, CLUSTER_CUSTOM_SKIN_DISPLAYABLE)) {
                return "display4_not_map:" + formatIntArray(d4);
            }
        }
        return null;
    }

    private boolean isClusterSourceHiCarActive(long nowMs) {
        if (!isFreshFile(clusterSourceStateFile, nowMs, STALE_FLAG_MS)) {
            return false;
        }
        String txt = readSmallText(clusterSourceStateFile, 512);
        if (txt == null) return false;
        return txt.indexOf("source=hicar") >= 0 && txt.indexOf("active=1") >= 0;
    }

    boolean isCarPlayModeActive(long nowMs) {
        if (nativeHost != null && nativeHost.isRealDeviceBusy()) {
            return true;
        }
        if (nativeHost != null && nativeHost.isClStatusCarPlayActive(nowMs)) {
            return true;
        }
        if (checkClStatusRx1(clStatusFile, nowMs)) {
            return true;
        }
        if (checkClusterCpSessionActive(clusterCpStateFile, nowMs)) {
            return true;
        }
        return false;
    }

    private String getCarPlaySourceDetail(long nowMs) {
        if (nativeHost != null && nativeHost.isRealDeviceBusy()) {
            String src = nativeHost.getRealBusySource();
            return (src != null && src.length() > 0) ? src : "nativeHost";
        }
        if (checkClStatusRx1(clStatusFile, nowMs)) {
            return "cl_status_rx1";
        }
        if (checkClusterCpSessionActive(clusterCpStateFile, nowMs)) {
            return "cluster_cp_state";
        }
        return "carplay";
    }

    boolean isIccoaActive(long nowMs) {
        if (nativeHost != null && nativeHost.isIccoaPeerActive()) {
            return true;
        }
        return checkIccoaFlagFresh(iccoaActiveFile, nowMs);
    }

    boolean isHiCarConnected(long nowMs) {
        if (hmiProbe != null && hmiProbe.isVirtualHiCarActive()) {
            return true;
        }
        if (isFreshFile(hicarVideoActiveFile, nowMs, STALE_FLAG_MS)) {
            return true;
        }
        if (isFreshFile(projOwnerFile, nowMs, STALE_FLAG_MS)) {
            String txt = readSmallText(projOwnerFile, 512);
            if (txt != null && txt.indexOf("source=hicar") >= 0) {
                return true;
            }
        }
        return false;
    }

    String getCurrentMode() {
        String m = readModeFromFile(modeTmpFile);
        if (m == null) {
            m = readModeFromFile(modePersistFile);
        }
        if (m != null) {
            lastKnownMode = m;
            return m;
        }
        if (lastKnownMode != null) {
            return lastKnownMode;
        }
        return readDefaultModeFromConf() ? MODE_HICAR : MODE_STOCK;
    }

    /** Loopback HTTP /cluster/mode handler. Returns HTTP status code (200 / 400 / 409 / 500). */
    int handleHttpSetMode(String setVal, long nowMs, StringBuffer outJson) {
        String v = (setVal != null) ? setVal.trim().toLowerCase() : "";
        if (v.length() == 0 || "get".equals(v) || "status".equals(v)) {
            outJson.append(formatStatusJson(nowMs));
            return 200;
        }
        String target = null;
        if ("stock".equals(v) || "native".equals(v) || "0".equals(v)) {
            target = MODE_STOCK;
        } else if ("hicar".equals(v) || "1".equals(v)) {
            target = MODE_HICAR;
        } else if ("toggle".equals(v)) {
            target = MODE_HICAR.equals(getCurrentMode()) ? MODE_STOCK : MODE_HICAR;
        } else {
            outJson.append("{\"ok\":false,\"error\":\"invalid_mode\",\"allowed\":\"stock,hicar,toggle\"}");
            return 400;
        }

        // Switching back to stock map is always safe; switching to hicar / toggling obeys CarPlay/HiCar gates
        if (MODE_HICAR.equals(target) || "toggle".equals(v)) {
            String block = evaluateTriggerGate(nowMs, false);
            if (block != null) {
                lastIgnoreReason = block;
                outJson.append("{\"ok\":false,\"error\":\"blocked\",\"reason\":\"");
                appendJsonEscaped(outJson, block);
                outJson.append("\",\"mode\":\"");
                appendJsonEscaped(outJson, getCurrentMode());
                outJson.append("\"}");
                return 409;
            }
        }

        boolean ok = applyModeSwitch(target, "http_" + v, nowMs);
        outJson.append("{\"ok\":");
        outJson.append(ok ? "true" : "false");
        outJson.append(",\"mode\":\"");
        appendJsonEscaped(outJson, getCurrentMode());
        outJson.append("\",\"seq\":");
        outJson.append(switchSeq);
        outJson.append(",\"reason\":\"");
        appendJsonEscaped(outJson, lastSwitchReason);
        outJson.append("\"}");
        return ok ? 200 : 500;
    }

    synchronized boolean applyModeSwitch(String targetMode, String reason, long nowMs) {
        if (!MODE_STOCK.equals(targetMode) && !MODE_HICAR.equals(targetMode)) {
            return false;
        }
        int nextSeq = ++switchSeq;
        String safeReason = (reason != null && reason.length() > 0) ? reason : "switch";
        String payload = "mode=" + targetMode + "\n"
            + "seq=" + nextSeq + "\n"
            + "updated_ms=" + nowMs + "\n"
            + "src=" + safeReason + "\n";

        boolean tmpOk = writeFlatFile(modeTmpFile, payload);
        // Best-effort direct persist write (on live unit /mnt/persist_new/vw_hicar is 700 root:root,
        // so root touareg_hicard mirrors /tmp/hicar_cluster_mode -> cluster_mode.state within 200ms).
        boolean persistOk = false;
        try {
            File pDir = modePersistFile.getParentFile();
            if (pDir != null && pDir.isDirectory() && pDir.canWrite()) {
                persistOk = writeFlatFile(modePersistFile, payload);
            }
        } catch (Throwable ignored) {}

        if (tmpOk || persistOk) {
            lastKnownMode = targetMode;
            lastSwitchReason = safeReason;
            lastSwitchMs = nowMs;
            switchSuccessCount++;
            // When returning to stock map, hint VWClusterNav immediately instead of waiting 3s clusterd timeout;
            // when entering HiCar projection, clear any stale /tmp/vwcn_user_native left by v23_idle custom skin.
            if (MODE_STOCK.equals(targetMode)) {
                writeStockRebindHint(nowMs, nextSeq);
            } else if (MODE_HICAR.equals(targetMode) && vwcnUserNativeFile.exists()) {
                try {
                    boolean del = vwcnUserNativeFile.delete();
                    ProbeLog.log("[CL_SW] cleared stale vwcn_user_native for hicar switch: " + del);
                } catch (Throwable ignored) {}
            }
            ProbeLog.log("[CL_SW] SWITCHED -> mode=" + targetMode + " seq=" + nextSeq
                + " reason=" + safeReason + " tmp=" + tmpOk + " persist=" + persistOk);
            return true;
        }
        ProbeLog.log("[CL_SW] SWITCH FAILED -> mode=" + targetMode + " reason=" + safeReason);
        return false;
    }

    private void writeStockRebindHint(long nowMs, int seq) {
        String cmd = "33;vis1;rate10;st;#hicar-" + nowMs + "-" + seq + "\n";
        if (writeFlatFile(vwcnRebindFile, cmd)) {
            ProbeLog.log("[CL_SW] wrote immediate stock map rebind hint -> " + vwcnRebindFile.getPath());
        }
    }

    String formatStatusJson(long nowMs) {
        StringBuffer sb = new StringBuffer(512);
        String block = evaluateTriggerGate(nowMs, false);
        sb.append("{\"mode\":\"");
        appendJsonEscaped(sb, getCurrentMode());
        sb.append("\",\"navProxyStatus\":\"");
        appendJsonEscaped(sb, navProxyStatus);
        sb.append("\",\"delegate\":\"");
        appendJsonEscaped(sb, delegateClassName);
        sb.append("\",\"hicarConnected\":");
        sb.append(isHiCarConnected(nowMs) ? "true" : "false");
        sb.append(",\"carplayActive\":");
        sb.append(isCarPlayModeActive(nowMs) ? "true" : "false");
        sb.append(",\"iccoaActive\":");
        sb.append(isIccoaActive(nowMs) ? "true" : "false");
        sb.append(",\"offroadShown\":");
        sb.append(offroadShownFile.exists() ? "true" : "false");
        sb.append(",\"vwcnUserNative\":");
        sb.append(vwcnUserNativeFile.exists() ? "true" : "false");
        sb.append(",\"clusterSourceHiCarActive\":");
        sb.append(isClusterSourceHiCarActive(nowMs) ? "true" : "false");
        sb.append(",\"navZoomBypassStatus\":\"");
        appendJsonEscaped(sb, navZoomBypassStatus);
        sb.append("\",\"navZoomBypasses\":");
        sb.append(navZoomBypassCount);
        sb.append(",\"hardDisabled\":");
        sb.append((noClusterFile.exists() || disableClusterFile.exists()) ? "true" : "false");
        sb.append(",\"clusterMapConfEnabled\":");
        sb.append(readDefaultModeFromConf() ? "true" : "false");
        sb.append(",\"display4Observed\":");
        sb.append((hmiProbe != null && hmiProbe.hasSeenDisplay4()) ? "true" : "false");
        sb.append(",\"display4Ids\":\"");
        appendJsonEscaped(sb, getDisplay4Summary());
        sb.append("\",\"gate\":\"");
        appendJsonEscaped(sb, (block == null) ? "allow" : block);
        sb.append("\",\"keySource\":\"BAP.NavigationService\"");
        sb.append(",\"modeTmpPath\":\"");
        appendJsonEscaped(sb, modeTmpFile.getPath());
        sb.append("\",\"modePersistPath\":\"");
        appendJsonEscaped(sb, modePersistFile.getPath());
        sb.append("\",\"seq\":");
        sb.append(switchSeq);
        sb.append(",\"okTapSeen\":");
        sb.append(okTapSeenCount);
        sb.append(",\"doubleTaps\":");
        sb.append(doubleTapCount);
        sb.append(",\"switches\":");
        sb.append(switchSuccessCount);
        sb.append(",\"ignoredTaps\":");
        sb.append(ignoredTapCount);
        sb.append(",\"carplayBlocked\":");
        sb.append(carplayBlockedCount);
        sb.append(",\"deactFiltered\":");
        sb.append(deactFilteredCount);
        sb.append(",\"retryFiltered\":");
        sb.append(retryFilteredCount);
        sb.append(",\"lastSwitchReason\":\"");
        appendJsonEscaped(sb, lastSwitchReason);
        sb.append("\",\"lastIgnoreReason\":\"");
        appendJsonEscaped(sb, lastIgnoreReason);
        sb.append("\",\"lastSwitchMs\":");
        sb.append(lastSwitchMs);
        sb.append('}');
        return sb.toString();
    }

    private String getDisplay4Summary() {
        if (hmiProbe == null || !hmiProbe.hasSeenDisplay4()) return "unknown";
        return formatIntArray(hmiProbe.getDisplay4Ids());
    }

    private static boolean containsInt(int[] arr, int target) {
        if (arr == null) return false;
        for (int i = 0; i < arr.length; i++) {
            if (arr[i] == target) return true;
        }
        return false;
    }

    private static String formatIntArray(int[] arr) {
        if (arr == null) return "null";
        StringBuffer sb = new StringBuffer(24);
        sb.append('[');
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(arr[i]);
        }
        sb.append(']');
        return sb.toString();
    }

    private boolean readDefaultModeFromConf() {
        boolean enabled = false;
        enabled = readConfEnabled(confAppFile, enabled);
        enabled = readConfEnabled(confPersistFile, enabled);
        enabled = readConfEnabled(confTmpFile, enabled);
        return enabled;
    }

    private static boolean readConfEnabled(File f, boolean curVal) {
        String txt = readSmallText(f, 2048);
        if (txt == null) return curVal;
        int pos = 0;
        int len = txt.length();
        while (pos < len) {
            int eol = txt.indexOf('\n', pos);
            String line = (eol >= 0) ? txt.substring(pos, eol) : txt.substring(pos);
            pos = (eol >= 0) ? (eol + 1) : len;
            line = line.trim();
            if (line.length() == 0 || line.startsWith("#") || line.startsWith(";")) continue;
            if (line.startsWith("enabled")) {
                int eq = line.indexOf('=');
                if (eq > 0 && "enabled".equals(line.substring(0, eq).trim())) {
                    String v = line.substring(eq + 1).trim();
                    if (v.startsWith("1") || v.startsWith("t") || v.startsWith("T")
                        || v.startsWith("y") || v.startsWith("Y")) {
                        return true;
                    }
                    if (v.startsWith("0") || v.startsWith("f") || v.startsWith("F")
                        || v.startsWith("n") || v.startsWith("N")) {
                        return false;
                    }
                }
            }
        }
        return curVal;
    }

    static String readModeFromFile(File f) {
        String txt = readSmallText(f, 512);
        if (txt == null) return null;
        int pos = 0;
        int len = txt.length();
        while (pos < len) {
            int eol = txt.indexOf('\n', pos);
            String line = (eol >= 0) ? txt.substring(pos, eol) : txt.substring(pos);
            pos = (eol >= 0) ? (eol + 1) : len;
            line = line.trim();
            if (line.length() == 0 || line.startsWith("#") || line.startsWith(";")) continue;
            if (line.startsWith("mode=")) {
                String v = line.substring(5).trim().toLowerCase();
                if (v.startsWith(MODE_STOCK) || v.startsWith("native") || "0".equals(v)) {
                    return MODE_STOCK;
                }
                if (v.startsWith(MODE_HICAR) || "1".equals(v)) {
                    return MODE_HICAR;
                }
            }
        }
        return null;
    }

    private static int readSeqFromFile(File f) {
        String txt = readSmallText(f, 512);
        if (txt == null) return 0;
        int idx = txt.indexOf("seq=");
        if (idx < 0) return 0;
        int start = idx + 4;
        int end = start;
        while (end < txt.length() && Character.isDigit(txt.charAt(end))) {
            end++;
        }
        if (end == start) return 0;
        try {
            return Integer.parseInt(txt.substring(start, end));
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static boolean checkClStatusRx1(File f, long nowMs) {
        if (!isFreshFile(f, nowMs, STALE_FLAG_MS)) return false;
        String txt = readSmallText(f, 1024);
        if (txt == null) return false;
        int from = 0;
        while (true) {
            int idx = txt.indexOf("rx=1", from);
            if (idx < 0) return false;
            boolean leftOk = (idx == 0) || isSpace(txt.charAt(idx - 1));
            int right = idx + 4;
            boolean rightOk = (right >= txt.length()) || isSpace(txt.charAt(right));
            if (leftOk && rightOk) return true;
            from = idx + 4;
        }
    }

    private static boolean checkIccoaFlagFresh(File f, long nowMs) {
        if (!isFreshFile(f, nowMs, STALE_FLAG_MS)) return false;
        String txt = readSmallText(f, 64);
        if (txt == null) return true;
        String t = txt.trim();
        if (t.length() == 0) return true;
        return !("0".equals(t));
    }

    private static boolean checkClusterCpSessionActive(File f, long nowMs) {
        if (!isFreshFile(f, nowMs, STALE_FLAG_MS)) return false;
        String txt = readSmallText(f, 2048);
        if (txt == null) return false;
        if (txt.indexOf("session_active:b:true") < 0) return false;
        if (txt.indexOf("source_name:s:HiCar") >= 0) return false;
        return true;
    }

    private static boolean isFreshFile(File f, long nowMs, long maxAgeMs) {
        if (f == null || !f.exists()) return false;
        long mtime = f.lastModified();
        if (mtime <= 0L) return true;
        long age = nowMs - mtime;
        return age <= maxAgeMs && age >= -maxAgeMs;
    }

    private static boolean isSpace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static String readSmallText(File f, int maxBytes) {
        if (f == null || !f.exists()) return null;
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[maxBytes];
            int total = 0;
            while (total < buf.length) {
                int n = in.read(buf, total, buf.length - total);
                if (n <= 0) break;
                total += n;
            }
            if (total <= 0) return "";
            return new String(buf, 0, total, "ISO-8859-1");
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
        }
    }

    private static boolean writeFlatFile(File f, String content) {
        if (f == null || content == null) return false;
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(f, false);
            out.write(content.getBytes("ISO-8859-1"));
            out.flush();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (out != null) try { out.close(); } catch (Throwable ignored) {}
        }
    }

    private static void appendJsonEscaped(StringBuffer sb, String s) {
        if (s == null) return;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || c == '"') {
                sb.append('\\').append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c < 0x20) {
                sb.append(' ');
            } else {
                sb.append(c);
            }
        }
    }
}
