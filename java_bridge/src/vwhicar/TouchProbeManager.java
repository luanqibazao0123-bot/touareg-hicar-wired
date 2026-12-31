package vwhicar;

import java.io.File;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Iterator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

/**
 * VW MH2p P2878 TouchInputDeviceListener bridge for Huawei HiCar (Java 1.4 / -jcl:foun11).
 *
 * Zero-stat 50Hz dual-finger touch forwarding -> UDP 127.0.0.1:50432, [16, 59] Native59 host,
 * BigTile <-> Fullscreen sync, bottom climate/seat bar & reverse/popup zero-disturbance yield,
 * steering wheel key bridge telemetry, clean TouchInputDeviceListener proxy chaining when coexisting
 * with VWICCOABridge, and HicarSupervisor status export.
 */
final class TouchProbeManager implements Runnable, HmiViewProbe.EventCallback {
    static final String INPUT_MANAGER_SVC = "de.vw.mib.input.InputManager";
    static final String TOUCH_LISTENER_IFACE = "de.vw.mib.input.devices.TouchInputDeviceListener";

    private final BundleContext ctx;
    private final TouchZoneFilter filter;
    private final UdpTouchForwarder udp;
    private final HmiViewProbe hmiProbe;
    private final CarlifeNativeHost nativeHost;
    private final SteeringKeyBridge keyBridge;
    private final HicarSupervisor hicarSup;
    private final File flagBigTileInteractive;
    private final File flagBigTilePassthrough;
    private final long bootDelayMs;
    private final long pollIntervalMs;

    private volatile boolean stopFlag = false;
    private Thread worker = null;

    private Object inputManager = null;
    private Object touchDevice = null;
    private Object origHandler = null;
    private Object proxyHandler = null;
    private Method mAddLsn = null;
    private Method mRemoveLsn = null;
    private Method mSetRawGestures = null;

    private volatile boolean hooked = false;
    private boolean raw2Applied = false;
    private int lastLoggedMode = -1;
    private long lastStateWriteMs = 0L;
    private String scaleInfo = "unknown";
    private String lastStage = "init";

    private int lastSentViewState = -1;
    private int lastSentViewX = -1;
    private int lastSentViewY = -1;
    private int lastSentViewW = -1;
    private int lastSentViewH = -1;
    private volatile boolean lastViewOccluded = false;
    private boolean lastNative59Active = false;
    private boolean lastRealCarplayBusy = false;
    private boolean lastIccoaPeerBusy = false;
    private volatile boolean bigTileInteractiveCached = true;
    private boolean lastBigTileInteractive = true;
    private boolean lastInterceptFlagPresent = false;
    private String lastBlockReason = "none";

    TouchProbeManager(BundleContext ctx, TouchZoneFilter filter, UdpTouchForwarder udp,
                      HmiViewProbe hmiProbe, CarlifeNativeHost nativeHost,
                      SteeringKeyBridge keyBridge, HicarSupervisor hicarSup,
                      String tmpDir, long bootDelayMs, long pollIntervalMs) {
        this.ctx = ctx;
        this.filter = filter;
        this.udp = udp;
        this.hmiProbe = hmiProbe;
        this.nativeHost = nativeHost;
        this.keyBridge = keyBridge;
        this.hicarSup = hicarSup;
        this.flagBigTileInteractive = new File(tmpDir, "hicar_bigtile_interactive");
        this.flagBigTilePassthrough = new File(tmpDir, "hicar_bigtile_passthrough");
        this.bootDelayMs = bootDelayMs;
        this.pollIntervalMs = pollIntervalMs;
        if (this.hmiProbe != null) {
            this.hmiProbe.setCallback(this);
        }
    }

    void start() {
        if (worker != null) return;
        stopFlag = false;
        worker = new Thread(this, "vwhicar-touch-bridge");
        worker.setDaemon(true);
        worker.start();
    }

    void stop() {
        stopFlag = true;
        if (nativeHost != null) {
            try { nativeHost.stop(); } catch (Throwable ignored) {}
        }
        if (udp != null) {
            udp.send(UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL, 0, 0, 0, 0, 0);
        }
        restoreRaw2IfNeeded();
        restoreOriginalListener();
        writeStateSnapshot("stopped");
        if (udp != null) {
            udp.close();
        }
        if (worker != null) {
            try { worker.interrupt(); } catch (Throwable ignored) {}
            worker = null;
        }
    }

    boolean isHooked() {
        return hooked;
    }

    Object getChainedOriginalHandler() {
        return origHandler;
    }

    boolean isViewOccluded() {
        return lastViewOccluded;
    }

    boolean isTouchSuspended() {
        return filter.isOverlaySuspended();
    }

    public void onPowerStateChanged(boolean powerOff, int reason, int rawState, String detail) {
        if (powerOff) {
            filter.setPowerOffState(true);
            restoreRaw2IfNeeded();
            if (udp != null) {
                udp.sendPowerOff(reason, rawState);
            }
            if (nativeHost != null) {
                try { nativeHost.poll(System.currentTimeMillis(), true); } catch (Throwable ignored) {}
            }
            ProbeLog.log("[POWER] POWER_OFF -> sent UDP -102 (reason=" + reason
                + " raw=" + rawState + " " + detail + ") & disarmed to OBS");
            writeStateSnapshot("power_off");
        } else {
            filter.setPowerOffState(false);
            if (udp != null) {
                udp.sendPowerOn(reason, rawState);
            }
            ProbeLog.log("[POWER] POWER_ON -> sent UDP -104 (reason=" + reason
                + " raw=" + rawState + " " + detail + ")");
            writeStateSnapshot("running");
        }
    }

    public void onBacklightOffChanged(boolean backlightOff, String detail) {
        if (backlightOff) {
            boolean wasSusp = filter.isOverlaySuspended();
            syncViewRectAndOcclusion(false);
            restoreRaw2IfNeeded();
            if (udp != null) {
                if (wasSusp) {
                    udp.send(UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL, 0, 0, 0, 0, 0);
                }
                udp.send(UdpTouchForwarder.TYPE_CTRL_DOCK_HIDE, UdpTouchForwarder.POWER_REASON_DISPLAY, 0, 0, 0, 0);
            }
            ProbeLog.log("[POWER] BACKLIGHT_OFF -> sent UDP -100 DOCK_HIDE (" + detail + ")");
            writeStateSnapshot("backlight_off");
        } else {
            lastSentViewState = -1;
            if (udp != null) {
                udp.sendPowerOn(UdpTouchForwarder.POWER_REASON_DISPLAY, 1);
            }
            syncViewRectAndOcclusion(true);
            ProbeLog.log("[POWER] BACKLIGHT_ON -> sent UDP -104 POWER_ON (" + detail + ")");
            writeStateSnapshot("running");
        }
    }

    public void onDisplay59Changed(boolean visible59, int viewState, int x, int y, int w, int h) {
        if (nativeHost != null) {
            nativeHost.onDisplay59VisibleChanged(visible59);
        }
        syncViewRectAndOcclusion(true);
    }

    public void onOverlayOcclusionChanged(boolean fullOccluded, String fullReason,
                                          boolean pushupActive, String pushupReason) {
        syncViewRectAndOcclusion(true);
    }

    public void onStageViewChanged(String prevView, String newView) {
        if (nativeHost != null) {
            nativeHost.onStageViewChanged(newView);
        }
        boolean n59 = (nativeHost != null && nativeHost.isActive());
        if (!n59 && filter.isDockAutoHideEnabled()
                && filter.evaluateMode(System.currentTimeMillis()) == TouchZoneFilter.MODE_INTERCEPT
                && prevView != null && !isHomeScreenView(prevView) && isHomeScreenView(newView)) {
            filter.forceDisarmToObserve();
            ProbeLog.log("[STAGE_HOME] ScreenAreaStage switched " + prevView + " -> " + newView
                + " -> sent UDP DOCK_HIDE (-100)");
            if (udp != null) {
                udp.send(UdpTouchForwarder.TYPE_CTRL_DOCK_HIDE, 0, 0, 0, 0, 0);
            }
        }
    }

    public void onHomeButtonRectDiscovered(int x, int y, int w, int h) {
        filter.setHomeButtonRect(true, x, y, w, h);
    }

    private static boolean isHomeScreenView(String vn) {
        if (vn == null || vn.length() == 0) return false;
        return vn.indexOf("H_69BD") >= 0
            || vn.indexOf("HomeScreen") >= 0
            || vn.indexOf("Homescreen") >= 0
            || vn.indexOf("HMI_HOMESCREEN") >= 0
            || vn.indexOf("Hsm") == 0
            || vn.indexOf("MainDesktop") >= 0;
    }

    private synchronized void syncViewRectAndOcclusion(boolean emitUdp) {
        boolean n59 = (nativeHost != null && nativeHost.isActive());
        boolean iccoaPeer = (nativeHost != null && nativeHost.isIccoaPeerActive());
        filter.setNative59Active(n59);

        boolean blPaused = (hmiProbe != null && hmiProbe.isBacklightOffPaused());
        boolean fullOcc = (hmiProbe != null && hmiProbe.isOverlayOccluded());
        String fullReason = (hmiProbe != null) ? hmiProbe.getOverlayReason() : "none";
        boolean floatAct = (hmiProbe != null && hmiProbe.isFloatingOverlayActive());
        String floatReason = (hmiProbe != null) ? hmiProbe.getFloatingOverlayReason() : "none";
        boolean pushupAct = (hmiProbe != null && hmiProbe.isClimatePushupActive());
        String pushupReason = (hmiProbe != null) ? hmiProbe.getClimatePushupReason() : "none";

        boolean viewOccluded = fullOcc || blPaused || iccoaPeer;
        boolean touchSuspended = fullOcc || blPaused || iccoaPeer;
        String effReason = iccoaPeer ? "iccoa_peer_active"
            : (blPaused ? "backlight_off" : (fullOcc ? fullReason : "none"));
        int effViewState = UdpTouchForwarder.VIEW_STATE_FULLSCREEN;

        if (iccoaPeer) {
            if (filter.isDynamicRectActive()) {
                filter.setDynamicRect(false, 0, 0, 0, 0);
            }
            effViewState = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
        } else if (n59 && hmiProbe != null) {
            boolean vis59 = hmiProbe.hasSeenShowDisplayables()
                ? hmiProbe.isDisplay59Visible()
                : (hmiProbe.isDisplay59Visible() || nativeHost.isDisplay59Confirmed());
            int vs59 = hmiProbe.getViewState59();
            if (vis59 && vs59 == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) {
                vs59 = UdpTouchForwarder.VIEW_STATE_FULLSCREEN;
            }
            if (!vis59) {
                viewOccluded = true;
                touchSuspended = true;
                if (!blPaused && !fullOcc) {
                    effReason = "display59_hidden";
                }
                effViewState = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
            } else {
                filter.setDynamicRect(true, hmiProbe.getCrop59X(), hmiProbe.getCrop59Y(),
                    hmiProbe.getCrop59W(), hmiProbe.getCrop59H());
                effViewState = vs59;
                if (floatAct) {
                    touchSuspended = true;
                    if (!blPaused && !fullOcc) effReason = floatReason;
                }
                if (pushupAct) {
                    touchSuspended = true;
                    if (!blPaused && !fullOcc && !floatAct) effReason = pushupReason;
                }
                if (vs59 == UdpTouchForwarder.VIEW_STATE_BIGTILE && !bigTileInteractiveCached) {
                    touchSuspended = true;
                    if (!blPaused && !fullOcc && !floatAct && !pushupAct) effReason = "bigtile_passthrough";
                }
            }
        } else {
            if (filter.isDynamicRectActive()) {
                filter.setDynamicRect(false, 0, 0, 0, 0);
            }
            if (floatAct) {
                viewOccluded = true;
                touchSuspended = true;
                if (!blPaused && !fullOcc) effReason = floatReason;
            }
            if (pushupAct) {
                viewOccluded = true;
                touchSuspended = true;
                if (!blPaused && !fullOcc && !floatAct) effReason = pushupReason;
            }
        }

        lastViewOccluded = viewOccluded;
        if (viewOccluded) {
            effViewState = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
        }

        boolean suspChanged = filter.setOverlaySuspended(touchSuspended, effReason);
        if (suspChanged && touchSuspended && udp != null) {
            udp.send(UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL, 0, 0, 0, 0, 0);
        }

        if (emitUdp && udp != null) {
            int zx = (effViewState == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) ? 0 : filter.getZoneX();
            int zy = (effViewState == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) ? 0 : filter.getZoneY();
            int zw = (effViewState == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) ? 0 : filter.getZoneW();
            int zh = (effViewState == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) ? 0 : filter.getZoneH();

            if (effViewState != lastSentViewState || zx != lastSentViewX || zy != lastSentViewY
                    || zw != lastSentViewW || zh != lastSentViewH) {
                lastSentViewState = effViewState;
                lastSentViewX = zx;
                lastSentViewY = zy;
                lastSentViewW = zw;
                lastSentViewH = zh;
                udp.sendViewRect(effViewState, zx, zy, zw, zh);
            }
        }
    }

    private boolean computeBigTileInteractive() {
        // Issue #3/#1: On P2878, HiCar can land in Cm_429C BigTile (423,173,1276x570, viewState=2).
        // Default to interactive touch inside the [16,59] crop rect so tapping HiCar works immediately
        // (outside rect, top bar, y>=830 climate bar, popups/reverse still pass through untouched).
        // Opt out back to passthrough via /tmp/hicar_bigtile_passthrough.
        if (flagBigTilePassthrough.exists()) {
            return false;
        }
        return true;
    }

    public void run() {
        filter.refreshFlags();
        bigTileInteractiveCached = computeBigTileInteractive();
        lastBigTileInteractive = bigTileInteractiveCached;
        ProbeLog.log("VWHicarBridge v2.0.0 started (Java=" + System.getProperty("java.version")
            + " VM=" + System.getProperty("java.vm.name")
            + " defaultZone=(" + filter.getZoneX() + "," + filter.getZoneY() + ","
            + filter.getZoneW() + "x" + filter.getZoneH() + "))");
        writeStateSnapshot("booting");

        if (bootDelayMs > 0L) {
            try { Thread.sleep(bootDelayMs); } catch (InterruptedException e) { return; }
        }

        int attempt = 0;
        while (!stopFlag && !hooked) {
            attempt++;
            try {
                if (tryInstallHook(attempt)) {
                    writeStateSnapshot("hooked");
                    break;
                }
            } catch (Throwable t) {
                if (attempt <= 3 || (attempt % 5) == 0) {
                    ProbeLog.log("TouchProbeManager hook attempt#" + attempt
                        + " err [" + lastStage + "]: " + HmiReflect.describeErr(t));
                }
            }
            if (attempt >= 30) {
                ProbeLog.log("TouchProbeManager gave up hooking after 30 attempts (lastStage=" + lastStage + ")");
                writeStateSnapshot("hook_failed:" + lastStage);
                return;
            }
            try { Thread.sleep(2000L); } catch (InterruptedException e) { return; }
        }

        while (!stopFlag) {
            try {
                pollRuntimeSwitches(System.currentTimeMillis());
            } catch (Throwable ignored) {}
            try { Thread.sleep(pollIntervalMs); } catch (InterruptedException e) { break; }
        }
    }

    boolean tryInstallHook(int attempt) throws Exception {
        lastStage = "getServiceReference";
        if (ctx == null) return false;
        ServiceReference sr = ctx.getServiceReference(INPUT_MANAGER_SVC);
        if (sr == null) return false;

        lastStage = "getService";
        Object im = ctx.getService(sr);
        if (im == null) return false;

        lastStage = "readFields";
        Object dev = HmiReflect.readField(im, "touchInputDevice");
        Object hdl = HmiReflect.readField(im, "touchInputDeviceHandler");
        if (dev == null || hdl == null) return false;

        lastStage = "resolveTouchListenerIface";
        Class iface = resolveTouchListenerInterface(hdl);
        if (iface == null) {
            iface = Class.forName(TOUCH_LISTENER_IFACE);
        }

        return installOnDevice(im, dev, hdl, iface);
    }

    /**
     * Coexistence-safe target selector: if another bridge (e.g. VWICCOABridge) has already swapped
     * the OEM handler out of dev.listeners for its own TouchInputDeviceListener proxy, chain onto
     * that active listener instead of adding a parallel duplicate listener (prevents double-tap!).
     */
    private static Object resolveActiveListenerTarget(Object dev, Object defaultHdl, Class listenerIface) {
        if (dev == null) return defaultHdl;
        Object curObj = HmiReflect.readField(dev, "listeners");
        if (curObj == null) return defaultHdl;

        Object chained = null;
        if (curObj instanceof Collection) {
            Collection col = (Collection) curObj;
            if (col.contains(defaultHdl)) {
                return defaultHdl;
            }
            Iterator it = col.iterator();
            while (it.hasNext()) {
                Object elem = it.next();
                if (elem != null && (listenerIface == null || listenerIface.isInstance(elem))) {
                    chained = elem;
                    break;
                }
            }
        } else if (curObj.getClass().isArray()) {
            int n = Array.getLength(curObj);
            for (int i = 0; i < n; i++) {
                if (Array.get(curObj, i) == defaultHdl) {
                    return defaultHdl;
                }
            }
            for (int i = 0; i < n; i++) {
                Object elem = Array.get(curObj, i);
                if (elem != null && (listenerIface == null || listenerIface.isInstance(elem))) {
                    chained = elem;
                    break;
                }
            }
        }
        if (chained != null && chained != defaultHdl) {
            ProbeLog.log("[COEXIST] TouchInputDeviceListener already hooked -> chaining onto " + chained);
            return chained;
        }
        return defaultHdl;
    }

    synchronized boolean installOnDevice(Object im, Object dev, Object hdl, Class listenerIface) throws Exception {
        if (hooked) return true;
        filter.refreshFlags();
        bigTileInteractiveCached = computeBigTileInteractive();
        lastBigTileInteractive = bigTileInteractiveCached;

        lastStage = "resolveDeviceMethods";
        Method addM = HmiReflect.findMethodByNameAndArity(dev.getClass(), "addInputDeviceListener", 1);
        Method remM = HmiReflect.findMethodByNameAndArity(dev.getClass(), "removeInputDeviceListener", 1);
        if (addM == null || remM == null) {
            throw new NoSuchMethodException("add/removeInputDeviceListener missing on " + dev.getClass().getName());
        }
        Method rawM = HmiReflect.findMethodByNameAndArity(dev.getClass(), "setRawGesturesActive", 1);

        Object sx = HmiReflect.readField(dev, "scaleX");
        Object sy = HmiReflect.readField(dev, "scaleY");
        scaleInfo = "scaleX=" + sx + ",scaleY=" + sy;

        Object targetHdl = resolveActiveListenerTarget(dev, hdl, listenerIface);

        lastStage = "createProxy";
        ClassLoader cl = listenerIface.getClassLoader();
        if (cl == null) cl = targetHdl.getClass().getClassLoader();
        if (cl == null) cl = Thread.currentThread().getContextClassLoader();
        if (cl == null) cl = ClassLoader.getSystemClassLoader();

        Object proxy = Proxy.newProxyInstance(
            cl,
            new Class[] { listenerIface },
            new TouchListenerProxy(targetHdl)
        );

        lastStage = "swapListener";
        int beforeCnt = getListenersSize(HmiReflect.readField(dev, "listeners"));

        remM.invoke(dev, new Object[] { targetHdl });
        try {
            addM.invoke(dev, new Object[] { proxy });
        } catch (Throwable t) {
            try { addM.invoke(dev, new Object[] { targetHdl }); } catch (Throwable ignored) {}
            if (t instanceof Exception) throw (Exception) t;
            throw new RuntimeException(t.toString());
        }

        lastStage = "verifyListeners";
        Object afterObj = HmiReflect.readField(dev, "listeners");
        int afterCnt = getListenersSize(afterObj);
        boolean ok = true;
        if (afterObj instanceof Collection) {
            Collection c = (Collection) afterObj;
            if (!c.contains(proxy)) ok = false;
        } else if (afterObj != null && afterObj.getClass().isArray()) {
            int n = Array.getLength(afterObj);
            ok = false;
            for (int i = 0; i < n; i++) {
                if (Array.get(afterObj, i) == proxy) {
                    ok = true;
                    break;
                }
            }
        }

        if (!ok) {
            try { remM.invoke(dev, new Object[] { proxy }); } catch (Throwable ignored) {}
            try { addM.invoke(dev, new Object[] { targetHdl }); } catch (Throwable ignored) {}
            throw new IllegalStateException("listeners verification failed after swap");
        }

        this.inputManager = im;
        this.touchDevice = dev;
        this.origHandler = targetHdl;
        this.proxyHandler = proxy;
        this.mAddLsn = addM;
        this.mRemoveLsn = remM;
        this.mSetRawGestures = rawM;
        this.hooked = true;

        ProbeLog.log("HOOKED TouchInputDeviceListener OK! im=" + im.getClass().getName()
            + " dev=" + dev.getClass().getName()
            + " orig=" + targetHdl.getClass().getName()
            + " " + scaleInfo
            + " setRawAvail=" + (rawM != null)
            + " listeners=" + beforeCnt + "->" + afterCnt);
        return true;
    }

    synchronized void restoreOriginalListener() {
        if (!hooked) return;
        hooked = false;
        try {
            if (touchDevice != null && mRemoveLsn != null && proxyHandler != null) {
                mRemoveLsn.invoke(touchDevice, new Object[] { proxyHandler });
            }
            if (touchDevice != null && mAddLsn != null && origHandler != null) {
                mAddLsn.invoke(touchDevice, new Object[] { origHandler });
            }
            ProbeLog.log("RESTORED original TouchInputDeviceListener OK");
        } catch (Throwable t) {
            ProbeLog.log("RESTORE original listener err: " + HmiReflect.describeErr(t));
        }
        filter.resetState();
    }

    void pollRuntimeSwitches(long nowMs) {
        filter.refreshFlags();
        filter.reloadRectIfChanged();
        boolean btInterNow = computeBigTileInteractive();
        bigTileInteractiveCached = btInterNow;
        if (udp != null) {
            udp.reloadPortIfChanged();
        }
        if (hmiProbe != null) {
            hmiProbe.pollState(nowMs);
        }
        if (nativeHost != null) {
            boolean pwrOff = (hmiProbe != null && hmiProbe.isPowerOff());
            nativeHost.poll(nowMs, pwrOff);
            boolean n59Now = nativeHost.isActive();
            boolean cpBusyNow = nativeHost.isRealDeviceBusy();
            boolean iccoaBusyNow = nativeHost.isIccoaPeerActive();
            if (n59Now != lastNative59Active || btInterNow != lastBigTileInteractive
                    || cpBusyNow != lastRealCarplayBusy || iccoaBusyNow != lastIccoaPeerBusy) {
                if (btInterNow != lastBigTileInteractive) {
                    ProbeLog.log("[BIGTILE] interactive=" + btInterNow
                        + " (optout=hicar_bigtile_passthrough legacyFlag=" + flagBigTileInteractive.exists() + ")");
                }
                lastNative59Active = n59Now;
                lastBigTileInteractive = btInterNow;
                lastRealCarplayBusy = cpBusyNow;
                lastIccoaPeerBusy = iccoaBusyNow;
                syncViewRectAndOcclusion(true);
                writeStateSnapshot("running");
            }
        }

        boolean intFlagNow = filter.isInterceptFlagPresent();
        if (intFlagNow && !lastInterceptFlagPresent) {
            lastSentViewState = -1;
            syncViewRectAndOcclusion(true);
        }
        lastInterceptFlagPresent = intFlagNow;

        int mode = filter.evaluateMode(nowMs);
        if (mode != lastLoggedMode) {
            int prevMode = lastLoggedMode;
            lastLoggedMode = mode;
            ProbeLog.log("MODE switched -> " + TouchZoneFilter.modeName(mode)
                + " zone=(" + filter.getZoneX() + "," + filter.getZoneY() + ","
                + filter.getZoneW() + "x" + filter.getZoneH() + ")"
                + " native59=" + ((nativeHost != null) ? nativeHost.getStateSummary() : "none")
                + " overlay=" + filter.getOverlayReason());
            if (mode != TouchZoneFilter.MODE_INTERCEPT) {
                filter.resetState();
                if (prevMode == TouchZoneFilter.MODE_INTERCEPT && udp != null
                        && !filter.isOverlaySuspended() && !filter.isPowerOffActive()) {
                    udp.send(UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL, 0, 0, 0, 0, 0);
                }
            }
            writeStateSnapshot("running");
        }

        if (intFlagNow && mode != TouchZoneFilter.MODE_INTERCEPT) {
            String br = filter.describeBlockReason(nowMs);
            if (!br.equals(lastBlockReason)) {
                lastBlockReason = br;
                ProbeLog.log("[MODE_BLOCK] flagIntercept=true but mode=" + TouchZoneFilter.modeName(mode)
                    + " blockedBy=" + br);
                writeStateSnapshot("running");
            }
        } else {
            lastBlockReason = "none";
        }

        boolean wantRaw2 = filter.isRaw2Wanted(nowMs);
        if (wantRaw2 != raw2Applied) {
            applyRaw2Setting(wantRaw2);
            writeStateSnapshot("running");
        }

        if ((nowMs - lastStateWriteMs) >= 2000L || nowMs < lastStateWriteMs) {
            writeStateSnapshot("running");
        }
    }

    private synchronized void applyRaw2Setting(boolean enable) {
        if (touchDevice == null || mSetRawGestures == null) {
            raw2Applied = false;
            return;
        }
        try {
            mSetRawGestures.invoke(touchDevice, new Object[] { enable ? Boolean.TRUE : Boolean.FALSE });
            raw2Applied = enable;
            ProbeLog.log("RAW2 setRawGesturesActive(" + enable + ") OK");
        } catch (Throwable t) {
            ProbeLog.log("RAW2 setRawGesturesActive(" + enable + ") err: " + HmiReflect.describeErr(t));
        }
    }

    private void restoreRaw2IfNeeded() {
        if (raw2Applied) {
            applyRaw2Setting(false);
        }
    }

    private void writeStateSnapshot(String stage) {
        long now = System.currentTimeMillis();
        lastStateWriteMs = now;
        int mode = filter.evaluateMode(now);
        StringBuffer sb = new StringBuffer(1536);
        sb.append("version=2.0.0\n");
        sb.append("bundle=VWHicarBridge\n");
        sb.append("stage=").append(stage).append('\n');
        sb.append("hooked=").append(hooked).append('\n');
        sb.append("mode=").append(TouchZoneFilter.modeName(mode)).append('\n');
        sb.append("block_reason=").append(filter.describeBlockReason(now)).append('\n');
        sb.append("emergency_stopped=").append(filter.isEmergencyStopped()).append('\n');
        sb.append("intercept_rem_sec=").append(filter.getInterceptRemainingSec(now)).append('\n');
        sb.append("raw2_active=").append(raw2Applied).append('\n');
        sb.append("dock_autohide=").append(filter.isDockAutoHideEnabled()).append('\n');
        sb.append("quiet_log=").append(filter.isQuietLogging()).append('\n');
        sb.append("video_hb_fresh=").append(filter.isVideoHeartbeatFresh(now)).append('\n');
        sb.append("zone=").append(filter.getZoneX()).append(',').append(filter.getZoneY())
          .append(',').append(filter.getZoneW()).append('x').append(filter.getZoneH()).append('\n');
        sb.append("view_rect=").append(filter.getZoneX()).append(',').append(filter.getZoneY())
          .append(',').append(filter.getZoneW()).append('x').append(filter.getZoneH()).append('\n');
        sb.append("view_state=").append((lastSentViewState >= 0) ? lastSentViewState : 1).append('\n');
        sb.append("view_occluded=").append(lastViewOccluded).append('\n');
        sb.append("dynamic_rect=").append(filter.isDynamicRectActive()).append('\n');
        sb.append("touch_suspended=").append(filter.isOverlaySuspended()).append('\n');
        sb.append("overlay_reason=").append(filter.getOverlayReason()).append('\n');
        sb.append("power_state=").append(filter.isPowerOffActive() ? "OFF" : "ON").append('\n');
        if (hmiProbe != null) {
            sb.append("power_detail=").append(hmiProbe.getPowerStateDetail()).append('\n');
            sb.append("clamp15=").append(hmiProbe.isClamp15Active()).append('\n');
            sb.append("clampS=").append(hmiProbe.isClampSActive()).append('\n');
            sb.append("backlight=").append(hmiProbe.isBacklightOn()).append('\n');
            sb.append("backlight_paused=").append(hmiProbe.isBacklightOffPaused()).append('\n');
            sb.append("pm_state=").append(hmiProbe.getRawPmState()).append('\n');
            sb.append("hmi_state=").append(hmiProbe.getRawHmiState()).append('\n');
            sb.append("bigtile_passthrough=").append(!bigTileInteractiveCached).append('\n');
            sb.append("pushup_active=").append(hmiProbe.isClimatePushupActive()).append('\n');
            sb.append("pushup_reason=").append(hmiProbe.getClimatePushupReason()).append('\n');
            sb.append("carlife_swap=").append(hmiProbe.getCarlifeSwapDiag()).append('\n');
            sb.append("mirrorlink_hide=").append(hmiProbe.getMirrorLinkHideStatus()).append('\n');
        }
        if (nativeHost != null) {
            sb.append("native59=").append(nativeHost.getStateSummary()).append('\n');
            sb.append("native59_active=").append(nativeHost.isActive()).append('\n');
            sb.append("native59_confirmed=").append(nativeHost.isDisplay59Confirmed()).append('\n');
            if (hmiProbe != null) {
                sb.append("crop_fix_enabled=").append(hmiProbe.isCropFixEnabled()).append('\n');
                sb.append("dm_front_enabled=").append(hmiProbe.isDmFrontEnabled()).append('\n');
                sb.append("dm_front_active=").append(hmiProbe.isDmFrontActive()).append('\n');
                sb.append("centered_crop_promoted=").append(hmiProbe.isCenteredCropPromoted()).append('\n');
                sb.append("unit_centered_carlife_box=").append(hmiProbe.isUnitCenteredCarlifeBox()).append('\n');
            }
            sb.append("real_carplay_busy=").append(nativeHost.isRealDeviceBusy()).append('\n');
            sb.append("real_carplay_src=").append(nativeHost.getRealBusySource()).append('\n');
            sb.append("iccoa_peer_busy=").append(nativeHost.isIccoaPeerActive()).append('\n');
            sb.append("spi_conn_state=").append(nativeHost.getSpiConnState()).append('\n');
            sb.append("carlife_btn_fwd=").append(nativeHost.getButtonEventsForwarded()).append('\n');
        }
        if (keyBridge != null) {
            sb.append("key_bridge=").append(keyBridge.getStatus()).append('\n');
            sb.append("key_seen=").append(keyBridge.getEventsSeen()).append('\n');
            sb.append("key_fwd=").append(keyBridge.getEventsForwarded()).append('\n');
            sb.append("voice_short=").append(keyBridge.getVoiceShortTriggers()).append('\n');
            sb.append("voice_long_ign=").append(keyBridge.getVoiceLongIgnored()).append('\n');
        }
        if (hicarSup != null) {
            sb.append("hicar_sup=").append(hicarSup.getStatus()).append('\n');
            sb.append("hicar_sup_launches=").append(hicarSup.getTotalLaunches()).append('\n');
            sb.append("hicar_sup_crashes=").append(hicarSup.getConsecutiveCrashes()).append('\n');
        }
        sb.append("scale=").append(scaleInfo).append('\n');
        sb.append("events_total=").append(filter.getTotalEvents()).append('\n');
        sb.append("events_swallowed=").append(filter.getSwallowedEvents()).append('\n');
        sb.append("events_passed=").append(filter.getPassedEvents()).append('\n');
        sb.append("events_two_finger=").append(filter.getTwoFingerEvents()).append('\n');
        sb.append("bottom_bar_passed=").append(filter.getBottomBarPassCount()).append('\n');
        sb.append("dock_hides=").append(filter.getDockHideCount()).append('\n');
        sb.append("home_hides=").append(filter.getHomeHideCount()).append('\n');
        sb.append("panic_disarms=").append(filter.getPanicDisarmCount()).append('\n');
        sb.append("coord_bounds=").append(filter.formatBoundsSummary()).append('\n');
        if (udp != null) {
            sb.append("udp_port=").append(udp.getTargetPort()).append('\n');
            sb.append("udp_sent=").append(udp.getSentCount()).append('\n');
            sb.append("udp_key_sent=").append(udp.getKeySentCount()).append('\n');
            sb.append("udp_err=").append(udp.getErrCount()).append('\n');
        }
        if (hmiProbe != null) {
            sb.append("hmi_probe=").append(hmiProbe.getSummary()).append('\n');
            sb.append("current_view=").append(hmiProbe.getCurrentView()).append('\n');
        }
        ProbeLog.writeState(sb.toString());
    }

    private final class TouchListenerProxy implements InvocationHandler {
        private final Object orig;

        TouchListenerProxy(Object orig) {
            this.orig = orig;
        }

        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if ("equals".equals(name)) {
                return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            }
            if ("hashCode".equals(name)) {
                return new Integer(System.identityHashCode(proxy));
            }
            if ("toString".equals(name)) {
                return "vwhicar.TouchListenerProxy(" + orig + ")";
            }

            if ("updateTouchInput".equals(name) && args != null && (args.length == 9 || args.length == 7)) {
                int type = HmiReflect.toInt(args[0], 0);
                int g1   = HmiReflect.toInt(args[1], 0);
                int x    = HmiReflect.toInt(args[2], 0);
                int y    = HmiReflect.toInt(args[3], 0);
                int sw   = (args.length == 9) ? HmiReflect.toInt(args[4], 1920) : 1920;
                int sh   = (args.length == 9) ? HmiReflect.toInt(args[5], 1020) : 1020;
                int p1   = (args.length == 9) ? HmiReflect.toInt(args[6], 0) : HmiReflect.toInt(args[4], 0);
                int p2   = (args.length == 9) ? HmiReflect.toInt(args[7], 0) : HmiReflect.toInt(args[5], 0);
                int t    = (args.length == 9) ? HmiReflect.toInt(args[8], 0) : HmiReflect.toInt(args[6], 0);

                long now = System.currentTimeMillis();
                TouchZoneFilter.Decision dec = filter.decide(type, g1, x, y, now);

                if (dec.autoDisarmedNow) {
                    ProbeLog.log("AUTO_DISARM: /tmp/hicar_probe_intercept exceeded 300s -> OBSERVE");
                    if (udp != null) {
                        udp.send(UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL, 0, 0, 0, 0, 0);
                    }
                }
                if (dec.panicDisarmedNow) {
                    ProbeLog.log("PANIC_DISARM: 5 top-bar taps -> OBSERVE & UDP DOCK_HIDE (-100)");
                    if (udp != null) {
                        udp.send(UdpTouchForwarder.TYPE_CTRL_DOCK_HIDE, 0, x, y, 0, 0);
                    }
                }
                if (dec.dockHideTriggered) {
                    ProbeLog.log((dec.homeHideTriggered ? "HOME_AUTO_HIDE" : "DOCK_AUTO_HIDE")
                        + " xy=(" + x + "," + y + ") -> UDP DOCK_HIDE (-100)");
                    if (udp != null) {
                        udp.send(UdpTouchForwarder.TYPE_CTRL_DOCK_HIDE, 0, x, y, 0, 0);
                    }
                }

                if (dec.swallow && udp != null) {
                    udp.send(type, g1, dec.relX, dec.relY, p1, p2);
                }

                if (!dec.quietLogging) {
                    StringBuffer sb = new StringBuffer(144);
                    sb.append('[').append(TouchZoneFilter.modeName(dec.mode)).append('|')
                      .append(dec.swallow ? "SWALLOW" : "PASS").append("] ");
                    sb.append("type=").append(type).append('(').append(TouchZoneFilter.gestureName(type)).append(')');
                    sb.append(" g1=").append(g1);
                    sb.append(" xy=(").append(x).append(',').append(y).append(")/(").append(sw).append('x').append(sh).append(')');
                    sb.append(" rel=(").append(dec.relX).append(',').append(dec.relY).append(')');
                    sb.append(" p1=").append(p1).append(" p2=").append(p2).append(" t=").append(t);
                    sb.append(" inZone=").append(dec.inZone);
                    sb.append(" st=").append(TouchZoneFilter.stateName(dec.prevState))
                      .append("->").append(TouchZoneFilter.stateName(dec.nextState));
                    ProbeLog.log(sb.toString());
                }

                if (dec.swallow) {
                    return null;
                }
            }

            try {
                method.setAccessible(true);
                return method.invoke(orig, args);
            } catch (InvocationTargetException ite) {
                throw ite.getTargetException();
            }
        }
    }

    private static int getListenersSize(Object obj) {
        if (obj == null) return -1;
        if (obj instanceof Collection) {
            return ((Collection) obj).size();
        }
        if (obj.getClass().isArray()) {
            return Array.getLength(obj);
        }
        try {
            Method m = obj.getClass().getMethod("size", new Class[0]);
            Object r = m.invoke(obj, new Object[0]);
            return HmiReflect.toInt(r, -1);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static Class resolveTouchListenerInterface(Object hdl) {
        Class c = hdl.getClass();
        while (c != null && c != Object.class) {
            Class[] ifaces = c.getInterfaces();
            for (int i = 0; i < ifaces.length; i++) {
                if (TOUCH_LISTENER_IFACE.equals(ifaces[i].getName())) {
                    return ifaces[i];
                }
            }
            c = c.getSuperclass();
        }
        return null;
    }
}
