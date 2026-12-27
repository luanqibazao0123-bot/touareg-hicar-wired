package vwhicar;

import java.io.File;
import java.io.FileInputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.List;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;
import org.osgi.framework.ServiceRegistration;

/**
 * Pure in-memory [16, 59] Huawei HiCar Virtual CarLife Host for VW Touareg CR7 (MH2p P2878).
 * Compiled with -source 1.4 -target 1.4 (IBM J9 -jcl:foun11).
 *
 * Key identity (strictly isolated from VWScrcpyBridge 9001 & VWICCOABridge 9002):
 *   - VIRTUAL_DEVICE_ID   = 9003
 *   - VIRTUAL_DEVICE_NAME = "Huawei HiCar"
 *   - VIRTUAL_DEVICE_ADDR = "VW_HICAR_VIRTUAL_59"
 *   - Enable/Disable flags: /tmp/hicar_native59_enable & /tmp/hicar_native59_disable
 *
 * Retains full live-verified P2878 safety fuses & handshake + zero-conflict ICCOA coexistence:
 *   - Fuse 1: /tmp/hicar_native59_disable kill-switch
 *   - Fuse 2: read-only isCarLifeSWaP() check
 *   - Fuse 3: 6500ms handshake timeout clean rollback
 *   - Fuse 4: 0ms absolute priority yield to wired/wireless real CarPlay
 *             (/tmp/cl_status + ASLCarPlayServices 30s retry + DSICarplay + SPIAccessor + HMI view)
 *   - Peer ICCOA Coexistence: yields [16, 59] immediately whenever /tmp/iccoa_video_active exists
 *   - Persistence hygiene: removes VW_HICAR_VIRTUAL_59 while padding tail with INVALID_DEVICE
 *   - Forwards virtual DSICarlife.postButtonEvent(button, state) over UDP 127.0.0.1:50432 (-105)
 */
final class CarlifeNativeHost {
    static final int VIRTUAL_DEVICE_ID = 9003;
    static final String VIRTUAL_DEVICE_NAME = "Huawei HiCar";
    static final String VIRTUAL_DEVICE_ADDR = "VW_HICAR_VIRTUAL_59";
    static final int SCRCPY_VIRTUAL_DEVICE_ID = 9001;
    static final String SCRCPY_VIRTUAL_DEVICE_ADDR = "VW_SCRCPY_VIRTUAL_59";
    static final int ICCOA_VIRTUAL_DEVICE_ID = 9002;
    static final String ICCOA_VIRTUAL_DEVICE_ADDR = "VW_ICCOA_VIRTUAL_59";

    static final int CONNECTIONTYPE_USB = 1;
    static final int CONNECTIONMETHOD_MIRRORLINK = 1;
    static final int CONNECTIONMETHOD_CARLIFE = 32;
    static final int DEVICECONNECTIONSTATE_DISCONNECTED = 0;
    static final int DEVICECONNECTIONSTATE_CONNECTED = 1;
    static final int DEVICECONNECTIONSTATE_STARTED = 2;
    static final int DEVICECONNECTIONSTATE_STOPPED = 3;
    static final int VALIDFLAG_VALID = 1;

    static final int RESOURCEID_SCREEN = 1;
    static final int RESOURCEID_MIC = 2;
    static final int RESOURCEID_MEDIA = 3;
    static final int RESOURCEID_TTS = 4;
    static final int RESOURCEOWNER_MAINUNIT = 1;
    static final int RESOURCEOWNER_DEVICE = 2;

    static final int APPSTATEID_NAVI = 1;
    static final int APPSTATEID_SPEECH = 2;
    static final int APPOWNER_UNKNOWN = 0;

    static final int STREAM_W = 1672;
    static final int STREAM_H = 748;
    static final long HANDSHAKE_TIMEOUT_MS = 6500L;
    static final long MODE_REQ_DELAY_MS = 150L;
    static final long CIO_FALLBACK_DELAY_MS = 600L;
    static final long CIO_BIGTILE_PROMOTE_DELAY_MS = 1200L;
    static final long CIO_BIGTILE_PROMOTE_MAX_MS = 8000L;
    static final long IDLE_CARPLAY_PROBE_INTERVAL_MS = 1500L;
    static final long LISTENER_BUSY_GRACE_MS = 3000L;
    static final long CL_STATUS_STALE_MS = 6000L;
    static final long ASL_RETRY_COOLDOWN_MS = 10000L;
    static final long ASL_SLOW_RETRY_COOLDOWN_MS = 30000L;
    static final int ASL_MAX_TRANSIENT_FAILURES = 5;

    static final String ASL_CARPLAY_FACTORY_CLS = "de.vw.mib.asl.api.carplay.ASLCarPlayFactory";
    static final String DSI_CARPLAY_CLS = "org.dsi.ifc.carplay.DSICarplay";

    static final String SPI_SVC_CLS = "org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegration";
    static final String SPI_LSN_CLS = "org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegrationListener";
    static final String SPI_DEV_CLS = "org.dsi.ifc.smartphoneintegration.Device";
    static final String CARLIFE_SVC_CLS = "org.dsi.ifc.carlife.DSICarlife";
    static final String CARLIFE_LSN_CLS = "org.dsi.ifc.carlife.DSICarlifeListener";
    static final String CARLIFE_CONST_CLS = "org.dsi.ifc.carlife.Constants";
    static final String CARLIFE_RES_CLS = "org.dsi.ifc.carlife.Resource";
    static final String CARLIFE_APP_CLS = "org.dsi.ifc.carlife.AppState";
    static final String CARLIFE_DEVINFO_CLS = "org.dsi.ifc.carlife.DeviceInfo";
    static final String SPI_GLOBAL_PROP_CLS =
        "de.vw.mib.asl.internal.smartphoneintegration.common.SmartPhoneIntegrationGlobalProperyAccessor";
    static final String SPI_PERSISTENCE_CLS =
        "de.vw.mib.asl.internal.smartphoneintegration.persistence.SmartPhoneIntegrationPersistence";
    static final String CIO_DICT_SVC = "de.vw.mib.cio.CioDictionary";
    static final String CIO_DISP_SVC = "de.vw.mib.cio.CioDispatcher";
    static final String CONTENT_PROC_SVC = "de.vw.mib.app.desktop.ContentProcessor";

    private final BundleContext ctx;
    private final HmiViewProbe hmiProbe;
    private final UdpTouchForwarder udp;
    private final File flagEnable;
    private final File flagDisable;
    private final File flagClStatus;
    private final File flagIccoaVideoActive;
    private volatile MirrorLinkHider mirrorLinkHider = null;

    private volatile boolean active = false;
    private volatile boolean display59Confirmed = false;
    private volatile boolean realDeviceBusy = false;
    private volatile int realBusyDevId = -1;
    private volatile boolean realBusyFromAccessor = false;
    private volatile String realBusySource = "none";
    private volatile boolean iccoaPeerActive = false;
    private volatile int spiConnState = -1;
    private volatile String stateText = "idle";
    private volatile long activatedAtMs = 0L;
    private volatile long lastPollNowMs = 0L;
    private long lastReadOnlyProbeMs = -1L;
    private long lastListenerBusyMs = 0L;
    private long failedFileMod = -1L;

    // Lazy cached read-only ASLCarPlayServices reflection state:
    // permanent class/method errors disable immediately; transient boot NPE/runtime errors
    // retry with 10s backoff for first 5 failures, then switch to silent 30s slow retry.
    private String aslFactoryClassName = ASL_CARPLAY_FACTORY_CLS;
    private boolean aslProbeDisabled = false;
    private boolean aslProbeBound = false;
    private boolean aslBoundLogged = false;
    private boolean aslFallbackLogged = false;
    private boolean aslSlowRetryLogged = false;
    private boolean aslNotReadyLogged = false;
    private int aslTransientFailures = 0;
    private long aslNextRetryMs = 0L;
    private ClassLoader aslLastClassLoader = null;
    private Object aslCarPlayServicesObj = null;
    private Method mAslIsCarPlayActive = null;
    private Method mAslIsReady = null;

    // Lazy cached read-only org.dsi.ifc.carplay.DSICarplay probe (100% safe when class/service absent)
    private String dsiCarplayClassName = DSI_CARPLAY_CLS;
    private boolean dsiCarplayUnavailable = false;
    private ClassLoader dsiCarplayLastCl = null;

    private volatile boolean startServiceReceived = false;
    private volatile long startServiceAtMs = 0L;
    private volatile boolean modeChangeSent = false;
    private volatile boolean cioFallbackSent = false;
    private volatile boolean bigTilePromoteSent = false;
    private volatile boolean setModeVideoGranted = false;
    private volatile int currentScreenOwner = RESOURCEOWNER_MAINUNIT;
    private volatile int setModeCount = 0;
    private volatile long buttonEventsForwarded = 0L;
    private volatile long entryClickCount = 0L;

    private Object mirroredAppStates = null;

    private ClassLoader hmiCl = null;
    private Object dsiProxy = null;
    private Class clsSpiSvc = null;
    private Class clsSpiLsn = null;
    private Class clsSpiDev = null;
    private Class clsCarlifeSvc = null;
    private Class clsCarlifeLsn = null;
    private Class clsResource = null;
    private Class clsAppState = null;
    private Class clsDeviceInfo = null;

    private Hashtable carlifeBtnNames = null;
    private Hashtable carlifeBtnStateNames = null;

    private int spiTypeIdx = -1;
    private int spiMidConnect = -1;
    private int spiMidConnect2 = -1;
    private int spiMidDisconnect = -1;
    private int spiMidUpdateDevices = -1;
    private int spiMidUpdateConnState = -1;
    private int spiMidUpdateSwap = -1;

    private int carlifeTypeIdx = -1;
    private int clMidSetNotification = -1;
    private int clMidStartService = -1;
    private int clMidSetMode = -1;
    private int clMidRespModeChange = -1;
    private int clMidPostTouch = -1;
    private int clMidPostButton = -1;

    private Object spiSvcInterceptor = null;
    private Object spiLsnInterceptor = null;
    private Object carlifeSvcInterceptor = null;
    private ServiceRegistration carlifeServiceReg = null;

    private Object spiNotifListener = null;
    private volatile Object carlifeNotifListener = null;
    private volatile Object carlifeRespListener = null;
    private Object virtualDeviceObj = null;
    private Object lastRealDevices = null;

    CarlifeNativeHost(BundleContext ctx, HmiViewProbe hmiProbe, UdpTouchForwarder udp, String tmpDir) {
        String dir = (tmpDir != null) ? tmpDir : "/tmp";
        this.ctx = ctx;
        this.hmiProbe = hmiProbe;
        this.udp = udp;
        this.flagEnable = new File(dir, "hicar_native59_enable");
        this.flagDisable = new File(dir, "hicar_native59_disable");
        this.flagClStatus = new File(dir, "cl_status");
        this.flagIccoaVideoActive = new File(dir, "iccoa_video_active");
        this.mirrorLinkHider = (hmiProbe != null) ? hmiProbe.getMirrorLinkHider() : null;
    }

    void setMirrorLinkHider(MirrorLinkHider hider) {
        this.mirrorLinkHider = hider;
    }

    boolean isActive() { return active; }
    boolean isDisplay59Confirmed() { return display59Confirmed; }
    boolean isRealDeviceBusy() { return realDeviceBusy; }
    boolean isIccoaPeerActive() { return iccoaPeerActive; }
    int getRealBusyDevId() { return realBusyDevId; }
    String getRealBusySource() { return realBusySource; }
    int getSpiConnState() { return spiConnState; }
    boolean isAslProbeDisabled() { return aslProbeDisabled; }
    int getAslTransientFailures() { return aslTransientFailures; }
    void setAslFactoryClassNameForTest(String clsName) {
        this.aslFactoryClassName = (clsName != null) ? clsName : ASL_CARPLAY_FACTORY_CLS;
    }
    void setDsiCarplayClassNameForTest(String clsName) {
        this.dsiCarplayClassName = (clsName != null) ? clsName : DSI_CARPLAY_CLS;
        this.dsiCarplayUnavailable = false;
        this.dsiCarplayLastCl = null;
    }
    String getStateSummary() { return stateText; }
    int getCurrentScreenOwner() { return currentScreenOwner; }
    boolean isStartServiceReceived() { return startServiceReceived; }
    boolean isModeChangeSent() { return modeChangeSent; }
    boolean isCioFallbackSent() { return cioFallbackSent; }
    boolean isBigTilePromoteSent() { return bigTilePromoteSent; }
    int getSetModeCount() { return setModeCount; }
    long getButtonEventsForwarded() { return buttonEventsForwarded; }
    long getEntryClickCount() { return entryClickCount; }

    private long resolveClockMs() {
        long wall = System.currentTimeMillis();
        long pollMs = lastPollNowMs;
        if (pollMs > 0L) {
            long diff = wall - pollMs;
            if (diff > 60000L || diff < -60000L) {
                return pollMs;
            }
        }
        return wall;
    }

    private static boolean isAsciiSpace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    /**
     * Golden 0ms wired + wireless CarPlay truth source: /tmp/cl_status written by OEM cl_probe.so
     * (contains whitespace-delimited token "rx=1" AND mtime within +-6000ms of nowMs).
     */
    boolean isClStatusCarPlayActive(long nowMs) {
        try {
            if (!flagClStatus.exists()) return false;
            long mod = flagClStatus.lastModified();
            if (mod <= 0L) return false;
            long age = nowMs - mod;
            if (age > CL_STATUS_STALE_MS || age < -CL_STATUS_STALE_MS) {
                return false;
            }
            FileInputStream fis = null;
            try {
                fis = new FileInputStream(flagClStatus);
                byte[] buf = new byte[1024];
                int n = fis.read(buf);
                if (n <= 0) return false;
                String s = new String(buf, 0, n, "ISO-8859-1");
                int idx = 0;
                int len = s.length();
                while ((idx = s.indexOf("rx=1", idx)) >= 0) {
                    boolean leftOk = (idx == 0) || isAsciiSpace(s.charAt(idx - 1));
                    int end = idx + 4;
                    boolean rightOk = (end == len) || isAsciiSpace(s.charAt(end));
                    if (leftOk && rightOk) {
                        return true;
                    }
                    idx = end;
                }
            } finally {
                if (fis != null) {
                    try { fis.close(); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    synchronized void poll(long nowMs, boolean powerOff) {
        lastPollNowMs = nowMs;

        // Fuse 1: explicit disable kill-switch
        if (flagDisable.exists()) {
            if (active || spiLsnInterceptor != null) {
                deactivate("disabled_by_flag");
            }
            realDeviceBusy = false;
            realBusyDevId = -1;
            realBusyFromAccessor = false;
            realBusySource = "none";
            iccoaPeerActive = flagIccoaVideoActive.exists();
            spiConnState = -1;
            stateText = "disabled_by_flag";
            return;
        }

        if (powerOff) {
            if (active) {
                deactivate("power_off");
            }
            stateText = "power_off";
            return;
        }

        // Peer ICCOA Coexistence Guard: whenever /tmp/iccoa_video_active exists, NEVER grab [16, 59]
        // and immediately release [16, 59] if active so ICCOA CarLink keeps exclusive canvas ownership!
        boolean iccoaBusy = flagIccoaVideoActive.exists();
        if (iccoaBusy != iccoaPeerActive) {
            iccoaPeerActive = iccoaBusy;
            ProbeLog.log("[NATIVE59] peer ICCOA (/tmp/iccoa_video_active) -> "
                + (iccoaBusy ? "ACTIVE (yielding [16,59])" : "INACTIVE"));
        }
        if (iccoaBusy) {
            if (active || spiLsnInterceptor != null) {
                deactivate("yield_iccoa_active");
            }
            if (shouldRunReadOnlyProbe(nowMs)) {
                probeRealCarPlayReadOnly(nowMs);
            }
            stateText = flagEnable.exists() ? "yield_iccoa_active" : "idle";
            return;
        }

        // Fast 0ms /tmp/cl_status CarPlay yield check (unthrottled so active HiCar yields immediately!)
        if (isClStatusCarPlayActive(nowMs)) {
            boolean changed = !realDeviceBusy || !"cl_status".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = -2;
            realBusyFromAccessor = true;
            realBusySource = "cl_status";
            if (changed) {
                ProbeLog.log("[NATIVE59] 0ms cl_status probe: real CarPlay ACTIVE (rx=1) -> yielding immediately!");
            }
            if (active) {
                deactivate("yield_real_carplay");
            }
            if (flagEnable.exists()) {
                stateText = "yield_real_carplay";
            } else if (!"idle".equals(stateText)) {
                stateText = "idle";
            }
            return;
        }

        if (!flagEnable.exists()) {
            failedFileMod = -1L;
            if (active || spiLsnInterceptor != null) {
                deactivate("flag_removed");
            }
            if (shouldRunReadOnlyProbe(nowMs)) {
                probeRealCarPlayReadOnly(nowMs);
            }
            if (!"idle".equals(stateText)) {
                stateText = "idle";
            }
            return;
        }

        // Periodic read-only check while enabled (detects disconnect recovery & wireless CarPlay)
        if (shouldRunReadOnlyProbe(nowMs)) {
            boolean wasBusy = realDeviceBusy;
            probeRealCarPlayReadOnly(nowMs);
            if (wasBusy && !realDeviceBusy) {
                ProbeLog.log("[NATIVE59] pre-existing real smartphone disconnected -> ready to activate");
            }
        }

        // Fuse 4: real CarPlay / real smartphone connected -> absolute priority yield
        if (realDeviceBusy) {
            if (active) {
                deactivate("yield_real_carplay");
            }
            stateText = "yield_real_carplay";
            return;
        }

        if (active) {
            if (startServiceReceived && !display59Confirmed && startServiceAtMs > 0L) {
                long sinceStart = nowMs - startServiceAtMs;
                if (!modeChangeSent && sinceStart >= MODE_REQ_DELAY_MS) {
                    modeChangeSent = true;
                    sendCarlifeRequestModeChange(RESOURCEOWNER_DEVICE);
                }
                if (modeChangeSent && !cioFallbackSent && !setModeVideoGranted && sinceStart >= CIO_FALLBACK_DELAY_MS) {
                    boolean alreadyInCarlife = (hmiProbe != null && isCarlifeStageView(hmiProbe.getStageViewName()));
                    if (!alreadyInCarlife) {
                        cioFallbackSent = true;
                        dispatchForegroundCarlifeContext();
                    }
                }
            }

            if (!display59Confirmed && setModeVideoGranted && hmiProbe != null
                    && isCarlifeStageView(hmiProbe.getStageViewName())) {
                confirmDisplay59("setMode+Cm_429C");
            }

            // Issue #3/#1: On P2878, starting from Sm_B005 Home BigTile can leave [16,59]
            // confirmed inside Cm_429C with viewState=2 BIGTILE (423,173,1276x570) because
            // setModeVideoGranted arrived before CIO fallback ran. Attempt a single bounded
            // CIO ShowContent(HMI_SMARTPHONEINTEGRATION) promote during initial connect only.
            if (display59Confirmed && setModeVideoGranted && !bigTilePromoteSent && !cioFallbackSent
                    && startServiceAtMs > 0L && hmiProbe != null
                    && hmiProbe.isDisplay59Visible()
                    && hmiProbe.getViewState59() == UdpTouchForwarder.VIEW_STATE_BIGTILE
                    && !hmiProbe.isOverlayOccluded()
                    && !hmiProbe.isFloatingOverlayActive()) {
                long sinceStart = nowMs - startServiceAtMs;
                if (sinceStart >= CIO_BIGTILE_PROMOTE_DELAY_MS && sinceStart <= CIO_BIGTILE_PROMOTE_MAX_MS) {
                    bigTilePromoteSent = true;
                    cioFallbackSent = true;
                    ProbeLog.log("[NATIVE59] [16,59] initial connect stuck in BIGTILE (vs=2 rect=("
                        + hmiProbe.getCrop59X() + "," + hmiProbe.getCrop59Y() + ","
                        + hmiProbe.getCrop59W() + "x" + hmiProbe.getCrop59H()
                        + ") stage=" + hmiProbe.getStageViewName()
                        + ") -> one-shot CIO ShowContent promote to fullscreen");
                    dispatchForegroundCarlifeContext();
                }
            }

            // Fuse 3: 6500ms [16, 59] handshake timeout fuse
            if (!display59Confirmed && activatedAtMs > 0L) {
                long elapsed = nowMs - activatedAtMs;
                if (elapsed >= HANDSHAKE_TIMEOUT_MS) {
                    failedFileMod = flagEnable.lastModified();
                    ProbeLog.log("[NATIVE59] " + HANDSHAKE_TIMEOUT_MS
                        + "ms handshake timeout (startSvc=" + startServiceReceived
                        + " modeReq=" + modeChangeSent + " cio=" + cioFallbackSent
                        + " setModeVideo=" + setModeVideoGranted + ") -> clean fallback");
                    deactivate("timeout_fallback");
                    stateText = "timeout_fallback";
                }
            }
            return;
        }

        long mod = flagEnable.lastModified();
        if (mod == failedFileMod && failedFileMod != -1L) {
            return;
        }

        activate(nowMs, mod);
    }

    synchronized void onDisplay59VisibleChanged(boolean visible59) {
        if (active && visible59 && !display59Confirmed) {
            confirmDisplay59("showDisplayables(59)");
        }
    }

    synchronized void onStageViewChanged(String stageView) {
        if (active && !display59Confirmed && setModeVideoGranted && isCarlifeStageView(stageView)) {
            confirmDisplay59("setMode+Cm_429C");
        }
        if (isMirrorLinkStageView(stageView)) {
            entryClickCount++;
            if (active && !realDeviceBusy && !iccoaPeerActive) {
                ProbeLog.log("[NATIVE59] User opened MirrorLink/HiCar view (" + stageView
                    + ") while HiCar active -> redirecting to [16,59] CARLIFE_MAIN");
                sendCarlifeRequestModeChange(RESOURCEOWNER_DEVICE);
                dispatchForegroundCarlifeContext();
            } else {
                ProbeLog.log("[NATIVE59] User opened MirrorLink/HiCar entry (" + stageView
                    + ") while HiCar idle (connect Huawei phone via USB to launch HiCar)");
            }
        }
    }

    private void confirmDisplay59(String source) {
        display59Confirmed = true;
        stateText = "active_59";
        ProbeLog.log("[NATIVE59] [16,59] CONFIRMED active on display 0 via " + source + "!");
    }

    private static boolean isCarlifeStageView(String vn) {
        return vn != null && (vn.indexOf("Cm_429C") >= 0 || vn.indexOf("CARLIFE_MAIN") >= 0);
    }

    private static boolean isMirrorLinkStageView(String vn) {
        return vn != null && (vn.indexOf("Mm_FD5A") >= 0 || vn.indexOf("MIRRORLINK_MAIN") >= 0);
    }

    synchronized void stop() {
        if (active || carlifeServiceReg != null || spiSvcInterceptor != null || spiLsnInterceptor != null) {
            deactivate("bundle_stop");
        }
        stateText = "stopped";
    }

    private void loadCarlifeButtonConstants(ClassLoader cl) {
        if (carlifeBtnNames != null) return;
        carlifeBtnNames = new Hashtable();
        carlifeBtnStateNames = new Hashtable();
        String[] clsList = new String[] { CARLIFE_CONST_CLS, CARLIFE_SVC_CLS };
        for (int c = 0; c < clsList.length; c++) {
            try {
                Class cls = HmiReflect.loadClass(cl, clsList[c]);
                if (cls == null) continue;
                Field[] fs = cls.getFields();
                for (int i = 0; i < fs.length; i++) {
                    Field f = fs[i];
                    if (f.getType() != Integer.TYPE) continue;
                    String n = f.getName();
                    int v = f.getInt(null);
                    Integer k = new Integer(v);
                    if (n.startsWith("BUTTONSTATE_") && !carlifeBtnStateNames.containsKey(k)) {
                        carlifeBtnStateNames.put(k, n);
                    } else if (n.startsWith("BUTTON_") && !carlifeBtnNames.containsKey(k)) {
                        carlifeBtnNames.put(k, n);
                    }
                }
            } catch (Throwable ignored) {}
        }
    }

    private void activate(long nowMs, long flagMod) {
        if (flagIccoaVideoActive.exists()) {
            iccoaPeerActive = true;
            stateText = "yield_iccoa_active";
            ProbeLog.log("[NATIVE59] abort activate: /tmp/iccoa_video_active present");
            return;
        }
        ProbeLog.log("[NATIVE59] activating [16,59] virtual Huawei HiCar host (devId=" + VIRTUAL_DEVICE_ID + ")...");
        try {
            hmiCl = (hmiProbe != null) ? hmiProbe.getHmiClassLoader() : HmiReflect.resolveHmiClassLoader(ctx);
            loadCarlifeButtonConstants(hmiCl);

            // Fuse 2: Strictly read-only SmartPhoneIntegrationGlobalProperyAccessor check
            Object spiAcc = getSpiGlobalAccessor(hmiCl);
            Boolean swapOk = readCarLifeSWaP(spiAcc);
            if (swapOk != null && !swapOk.booleanValue()) {
                failedFileMod = flagMod;
                stateText = "fallback:carlife_swap_false";
                ProbeLog.log("[NATIVE59] native59_unavailable:carlife_swap_false");
                return;
            }

            dsiProxy = HmiReflect.resolveDsiProxy(ctx, hmiCl);
            Class intIface = HmiReflect.loadClass(hmiCl, HmiReflect.DSI_PROXY_INTERCEPTOR_CLS);
            clsSpiSvc = HmiReflect.loadClass(hmiCl, SPI_SVC_CLS);
            clsSpiLsn = HmiReflect.loadClass(hmiCl, SPI_LSN_CLS);
            clsSpiDev = HmiReflect.loadClass(hmiCl, SPI_DEV_CLS);
            clsCarlifeSvc = HmiReflect.loadClass(hmiCl, CARLIFE_SVC_CLS);
            clsCarlifeLsn = HmiReflect.loadClass(hmiCl, CARLIFE_LSN_CLS);
            clsResource = HmiReflect.loadClass(hmiCl, CARLIFE_RES_CLS);
            clsAppState = HmiReflect.loadClass(hmiCl, CARLIFE_APP_CLS);
            clsDeviceInfo = HmiReflect.loadClass(hmiCl, CARLIFE_DEVINFO_CLS);

            if (dsiProxy == null || intIface == null || clsSpiSvc == null || clsSpiLsn == null
                    || clsSpiDev == null || clsCarlifeSvc == null || clsCarlifeLsn == null
                    || clsResource == null || clsAppState == null) {
                failedFileMod = flagMod;
                stateText = "fallback:missing_dsi_classes";
                ProbeLog.log("[NATIVE59] ABORT activate: missing DSI classes");
                return;
            }

            spiTypeIdx = HmiReflect.resolveDsiTypeIndex(hmiCl, SPI_SVC_CLS);
            spiMidConnect = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, spiTypeIdx, "connectDevice",
                new Class[] { Integer.TYPE, Integer.TYPE });
            spiMidConnect2 = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, spiTypeIdx, "connectDevice2",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE });
            spiMidDisconnect = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, spiTypeIdx, "disconnectDevice",
                new Class[] { Integer.TYPE });
            spiMidUpdateDevices = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, true, spiTypeIdx, "updateDiscoveredDevices",
                new Class[] { Array.newInstance(clsSpiDev, 0).getClass(), Integer.TYPE });
            spiMidUpdateConnState = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, true, spiTypeIdx, "updateDeviceConnectionState",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE });
            spiMidUpdateSwap = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, true, spiTypeIdx, "updateSWaPStatus",
                new Class[] { Integer.TYPE, Integer.TYPE });

            if (spiAcc != null) {
                Object tempList = HmiReflect.invokeZeroArg(spiAcc, "getTempDsiDevicelist");
                if (tempList != null) {
                    Object preReal = filterRealDevicesOnly(tempList);
                    if (preReal != null && Array.getLength(preReal) > 0) {
                        lastRealDevices = preReal;
                        ProbeLog.log("[NATIVE59] preserved " + Array.getLength(preReal)
                            + " pre-existing real device(s) from getTempDsiDevicelist()");
                    }
                }
            }

            // Fuse 4 (pre-connected check): NEVER preempt an already-connected/started wired or wireless CarPlay!
            if (probeRealCarPlayReadOnly(nowMs)) {
                stateText = "yield_real_carplay";
                ensurePassiveSpiListenerRegistered(intIface);
                ProbeLog.log("[NATIVE59] pre-existing real smartphone active (src=" + realBusySource
                    + " devId=" + realBusyDevId + " dsiConnState=" + spiConnState
                    + ") -> yield_real_carplay (zero preemption!)");
                return;
            }

            virtualDeviceObj = createVirtualDevice(clsSpiDev);
            if (virtualDeviceObj == null) {
                failedFileMod = flagMod;
                stateText = "fallback:device_ctor_failed";
                ProbeLog.log("[NATIVE59] ABORT activate: cannot instantiate Device(" + VIRTUAL_DEVICE_ID + ")");
                return;
            }

            carlifeTypeIdx = HmiReflect.resolveDsiTypeIndex(hmiCl, CARLIFE_SVC_CLS);
            Class clsSvcCfg = HmiReflect.loadClass(hmiCl, "org.dsi.ifc.carlife.ServiceConfiguration");
            Class clsTouchEv = HmiReflect.loadClass(hmiCl, "org.dsi.ifc.carlife.TouchEvent");
            Class clsDsiLsn = HmiReflect.loadClass(hmiCl, "org.dsi.ifc.base.DSIListener");

            clMidStartService = (clsSvcCfg != null)
                ? HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "startService",
                    new Class[] { clsSvcCfg })
                : -1;
            clMidSetMode = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "setMode",
                new Class[] { Array.newInstance(clsResource, 0).getClass(),
                              Array.newInstance(clsAppState, 0).getClass() });
            clMidRespModeChange = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "responseModeChange",
                new Class[] { Array.newInstance(clsResource, 0).getClass(),
                              Array.newInstance(clsAppState, 0).getClass() });
            clMidPostTouch = (clsTouchEv != null)
                ? HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "postTouchEvent",
                    new Class[] { Integer.TYPE, Array.newInstance(clsTouchEv, 0).getClass(), Integer.TYPE })
                : -1;
            clMidPostButton = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "postButtonEvent",
                new Class[] { Integer.TYPE, Integer.TYPE });
            clMidSetNotification = (clsDsiLsn != null)
                ? HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, false, carlifeTypeIdx, "setNotification",
                    new Class[] { int[].class, clsDsiLsn })
                : -1;

            ClassLoader intCl = intIface.getClassLoader();
            if (intCl == null) intCl = hmiCl;
            spiSvcInterceptor = Proxy.newProxyInstance(intCl, new Class[] { intIface }, new SpiServiceInterceptor());
            boolean spiSvcOk = HmiReflect.registerDsiInterceptor(dsiProxy, false, clsSpiSvc, 0, spiSvcInterceptor);
            boolean spiLsnOk = ensurePassiveSpiListenerRegistered(intIface);
            if (!spiSvcOk || !spiLsnOk) {
                failedFileMod = flagMod;
                deactivate("spi_interceptor_failed");
                stateText = "fallback:spi_interceptor_failed";
                return;
            }

            ServiceReference[] existingCl = null;
            try {
                existingCl = ctx.getServiceReferences(CARLIFE_SVC_CLS, null);
            } catch (Throwable ignored) {}

            startServiceReceived = false;
            startServiceAtMs = 0L;
            modeChangeSent = false;
            cioFallbackSent = false;
            bigTilePromoteSent = false;
            setModeVideoGranted = false;
            setModeCount = 0;
            currentScreenOwner = RESOURCEOWNER_MAINUNIT;
            mirroredAppStates = null;
            carlifeNotifListener = null;
            carlifeRespListener = null;

            if (existingCl == null || existingCl.length == 0) {
                ClassLoader clProxyLoader = clsCarlifeSvc.getClassLoader();
                if (clProxyLoader == null) clProxyLoader = hmiCl;
                Object clProxy = Proxy.newProxyInstance(
                    clProxyLoader,
                    new Class[] { clsCarlifeSvc },
                    new VirtualCarlifeHandler()
                );
                Hashtable props = new Hashtable();
                props.put("DEVICE_NAME", CARLIFE_SVC_CLS);
                props.put("DEVICE_INSTANCE", new Integer(0));
                carlifeServiceReg = ctx.registerService(CARLIFE_SVC_CLS, clProxy, props);
                ProbeLog.log("[NATIVE59] registered virtual DSICarlife inst=0 OK (Huawei HiCar)");
            } else {
                ProbeLog.log("[NATIVE59] existing DSICarlife provider count=" + existingCl.length
                    + " -> attaching DSIProxy interceptor");
                carlifeSvcInterceptor = Proxy.newProxyInstance(intCl, new Class[] { intIface },
                    new ExistingCarlifeInterceptor());
                HmiReflect.registerDsiInterceptor(dsiProxy, false, clsCarlifeSvc, 0, carlifeSvcInterceptor);
                carlifeNotifListener = HmiReflect.findNotificationListener(dsiProxy, hmiCl, CARLIFE_SVC_CLS, clsCarlifeLsn);
                carlifeRespListener = HmiReflect.findResponseListener(ctx, hmiCl, CARLIFE_SVC_CLS, CARLIFE_LSN_CLS, clsCarlifeLsn);
            }

            spiNotifListener = HmiReflect.findNotificationListener(dsiProxy, hmiCl, SPI_SVC_CLS, clsSpiLsn);
            active = true;
            display59Confirmed = false;
            activatedAtMs = nowMs;
            stateText = "activating";

            if (spiNotifListener != null) {
                pushSpiDiscoveredDevices(true);
                pushSpiConnectionState(DEVICECONNECTIONSTATE_CONNECTED);
                ProbeLog.log("[NATIVE59] injected virtual Device(" + VIRTUAL_DEVICE_ID + ", "
                    + VIRTUAL_DEVICE_NAME + ", CARLIFE=32) + CONNECTED(1)");
            } else {
                ProbeLog.log("[NATIVE59] spiNotifListener not found in skeleton MX; waiting for south updateDiscoveredDevices");
            }
        } catch (Throwable t) {
            failedFileMod = flagMod;
            ProbeLog.log("[NATIVE59] activate err -> clean rollback: " + HmiReflect.describeErr(t));
            deactivate("activate_err");
            stateText = "fallback:activate_err";
        }
    }

    private boolean ensurePassiveSpiListenerRegistered(Class intIface) {
        if (spiLsnInterceptor != null) return true;
        if (dsiProxy == null || clsSpiLsn == null || intIface == null) return false;
        try {
            ClassLoader intCl = intIface.getClassLoader();
            if (intCl == null) intCl = hmiCl;
            Object proxy = Proxy.newProxyInstance(intCl, new Class[] { intIface }, new SpiListenerInterceptor());
            if (HmiReflect.registerDsiInterceptor(dsiProxy, true, clsSpiLsn, 0, proxy)) {
                spiLsnInterceptor = proxy;
                return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private synchronized void deactivate(String reason) {
        boolean wasActive = active;
        boolean keepPassiveLsn = "yield_real_carplay".equals(reason);
        active = false;
        display59Confirmed = false;
        activatedAtMs = 0L;
        startServiceAtMs = 0L;
        setModeVideoGranted = false;

        try {
            if (wasActive && (currentScreenOwner == RESOURCEOWNER_DEVICE || modeChangeSent)) {
                sendCarlifeRequestModeChange(RESOURCEOWNER_MAINUNIT);
            }
        } catch (Throwable ignored) {}
        currentScreenOwner = RESOURCEOWNER_MAINUNIT;
        modeChangeSent = false;
        cioFallbackSent = false;
        bigTilePromoteSent = false;

        try {
            if (wasActive && spiNotifListener != null) {
                pushSpiConnectionState(DEVICECONNECTIONSTATE_STOPPED);
                pushSpiConnectionState(DEVICECONNECTIONSTATE_DISCONNECTED);
                if (!keepPassiveLsn || lastRealDevices != null) {
                    pushSpiDiscoveredDevices(false);
                }
            }
        } catch (Throwable ignored) {}

        try {
            if (wasActive) {
                cleanVirtualDeviceFromPersistence();
            }
        } catch (Throwable ignored) {}

        try {
            if (carlifeServiceReg != null) {
                carlifeServiceReg.unregister();
                ProbeLog.log("[NATIVE59] unregistered virtual DSICarlife inst=0");
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] unregister DSICarlife err: " + HmiReflect.describeErr(t));
        }
        carlifeServiceReg = null;

        try {
            if (dsiProxy != null && clsCarlifeSvc != null && carlifeSvcInterceptor != null) {
                HmiReflect.unregisterDsiInterceptor(dsiProxy, false, clsCarlifeSvc, 0, carlifeSvcInterceptor);
            }
        } catch (Throwable ignored) {}
        carlifeSvcInterceptor = null;

        try {
            if (dsiProxy != null && clsSpiSvc != null && spiSvcInterceptor != null) {
                HmiReflect.unregisterDsiInterceptor(dsiProxy, false, clsSpiSvc, 0, spiSvcInterceptor);
            }
        } catch (Throwable ignored) {}
        spiSvcInterceptor = null;

        if (!keepPassiveLsn) {
            try {
                if (dsiProxy != null && clsSpiLsn != null && spiLsnInterceptor != null) {
                    HmiReflect.unregisterDsiInterceptor(dsiProxy, true, clsSpiLsn, 0, spiLsnInterceptor);
                }
            } catch (Throwable ignored) {}
            spiLsnInterceptor = null;
        }

        carlifeNotifListener = null;
        carlifeRespListener = null;
        if (!keepPassiveLsn) {
            spiNotifListener = null;
        }

        ProbeLog.log("[NATIVE59] deactivated cleanly (reason=" + reason + ")");
    }

    private void dispatchForegroundCarlifeContext() {
        if (ctx == null) return;
        try {
            ServiceReference srDict = ctx.getServiceReference(CIO_DICT_SVC);
            ServiceReference srDisp = ctx.getServiceReference(CIO_DISP_SVC);
            if (srDict != null && srDisp != null) {
                Object dict = ctx.getService(srDict);
                Object disp = ctx.getService(srDisp);
                if (dict != null && disp != null) {
                    Method mGet = HmiReflect.findMethod(dict.getClass(), "getCioIntent",
                        new Class[] { String.class, String.class });
                    if (mGet != null) {
                        Object intent = mGet.invoke(dict, new Object[] { "ShowContent", "HMI_SMARTPHONEINTEGRATION" });
                        if (intent != null) {
                            Method mDisp = findCioIntentDispatchMethod(disp.getClass(), intent);
                            if (mDisp != null) {
                                mDisp.invoke(disp, new Object[] { intent });
                                ProbeLog.log("[NATIVE59] T3 dispatched CIO ShowContent(HMI_SMARTPHONEINTEGRATION) OK");
                                return;
                            }
                        }
                    }
                }
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] T3 CIO dispatch err: " + HmiReflect.describeErr(t));
        }

        try {
            ServiceReference srCp = ctx.getServiceReference(CONTENT_PROC_SVC);
            if (srCp != null) {
                Object cp = ctx.getService(srCp);
                if (cp != null) {
                    Method mReq = HmiReflect.findMethod(cp.getClass(), "requestContent",
                        new Class[] { String.class, String.class });
                    if (mReq != null) {
                        mReq.invoke(cp, new Object[] { "ScreenAreaStage", "HMI_SMARTPHONEINTEGRATION" });
                        ProbeLog.log("[NATIVE59] T3 fallback ContentProcessor.requestContent OK");
                        return;
                    }
                }
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] T3 ContentProcessor fallback err: " + HmiReflect.describeErr(t));
        }
    }

    private Method findCioIntentDispatchMethod(Class dispCls, Object intent) {
        if (dispCls == null || intent == null) return null;
        try {
            Class clsCioIntent = HmiReflect.loadClass(hmiCl, "de.vw.mib.cio.CioIntent");
            if (clsCioIntent != null && clsCioIntent.isInstance(intent)) {
                Method exact = HmiReflect.findMethod(dispCls, "dispatch", new Class[] { clsCioIntent });
                if (exact != null) return exact;
            }
        } catch (Throwable ignored) {}
        try {
            Method[] ms = dispCls.getMethods();
            for (int i = 0; i < ms.length; i++) {
                if ("dispatch".equals(ms[i].getName())) {
                    Class[] pt = ms[i].getParameterTypes();
                    if (pt.length == 1 && pt[0].isInstance(intent)) {
                        try { ms[i].setAccessible(true); } catch (Throwable ignored) {}
                        return ms[i];
                    }
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private void cleanVirtualDeviceFromPersistence() {
        try {
            Object persist = extractPersistenceFromHolder(spiNotifListener);
            if (persist == null) {
                Object spiResp = HmiReflect.findResponseListener(ctx, hmiCl, SPI_SVC_CLS, SPI_LSN_CLS, clsSpiLsn);
                persist = extractPersistenceFromHolder(spiResp);
            }
            if (persist == null) {
                Object acc = getSpiGlobalAccessor(hmiCl);
                persist = extractPersistenceFromHolder(acc);
            }
            if (persist == null) {
                Class pCls = HmiReflect.loadClass(hmiCl, SPI_PERSISTENCE_CLS);
                if (pCls != null) {
                    persist = HmiReflect.invokeStaticZeroArg(pCls, "getInstance");
                }
            }
            if (persist == null) return;

            Object listObj = HmiReflect.readField(persist, "lastConnectedDevicesASLExtended2");
            if (listObj == null) {
                listObj = HmiReflect.invokeZeroArg(persist, "getLastConnectedDevicesList");
            }
            if (listObj == null) return;

            Object invalidDev = HmiReflect.readStaticField(persist.getClass(), "INVALID_DEVICE");
            int removed = 0;

            if (listObj instanceof List) {
                List list = (List) listObj;
                int origSize = list.size();
                int matchCount = 0;
                Object sampleElem = null;
                for (int i = 0; i < origSize; i++) {
                    Object item = list.get(i);
                    if (item != null && sampleElem == null) sampleElem = item;
                    if (isVirtualAddressDevice(item)) matchCount++;
                }
                if (matchCount == 0) return;

                Object[] padSlots = new Object[matchCount];
                for (int k = 0; k < matchCount; k++) {
                    padSlots[k] = createInvalidPersistenceSlot(sampleElem, invalidDev);
                    if (padSlots[k] == null) return;
                }

                for (int i = origSize - 1; i >= 0; i--) {
                    Object item = list.get(i);
                    if (isVirtualAddressDevice(item)) {
                        list.remove(i);
                        removed++;
                    }
                }
                for (int k = 0; k < removed && k < padSlots.length; k++) {
                    list.add(padSlots[k]);
                }
            } else if (listObj.getClass().isArray()) {
                int len = Array.getLength(listObj);
                int matchCount = 0;
                Object sampleElem = null;
                for (int i = 0; i < len; i++) {
                    Object item = Array.get(listObj, i);
                    if (item != null && sampleElem == null) sampleElem = item;
                    if (isVirtualAddressDevice(item)) matchCount++;
                }
                if (matchCount == 0) return;

                Object[] padSlots = new Object[matchCount];
                Class compType = listObj.getClass().getComponentType();
                for (int k = 0; k < matchCount; k++) {
                    Object slot = createInvalidPersistenceSlot(sampleElem, invalidDev);
                    if (slot == null || (compType != null && !compType.isInstance(slot))) return;
                    padSlots[k] = slot;
                }

                int writeIdx = 0;
                for (int i = 0; i < len; i++) {
                    Object item = Array.get(listObj, i);
                    if (isVirtualAddressDevice(item)) {
                        removed++;
                    } else {
                        Array.set(listObj, writeIdx++, item);
                    }
                }
                for (int k = 0; writeIdx < len && k < padSlots.length; k++) {
                    Array.set(listObj, writeIdx++, padSlots[k]);
                }
            }
            if (removed > 0) {
                try {
                    Method mDirty = HmiReflect.findMethod(persist.getClass(), "markDirty", new Class[] { Boolean.TYPE });
                    if (mDirty != null) {
                        mDirty.invoke(persist, new Object[] { Boolean.TRUE });
                    }
                } catch (Throwable ignored) {}
                ProbeLog.log("[NATIVE59] purged " + removed + " virtual HiCar entry(s) from persistence");
            }
        } catch (Throwable ignored) {}
    }

    private Object createInvalidPersistenceSlot(Object sampleElem, Object invalidDev) {
        try {
            Class elemCls = (sampleElem != null)
                ? sampleElem.getClass()
                : HmiReflect.loadClass(hmiCl, "de.vw.mib.asl.internal.smartphoneintegration.common.DeviceASLExtended");
            if (elemCls == null) return null;
            if (invalidDev != null && elemCls.isInstance(invalidDev)) {
                return invalidDev;
            }
            Object rawDev = invalidDev;
            if (rawDev == null && clsSpiDev != null) {
                try {
                    Constructor dCtor = clsSpiDev.getConstructor(new Class[] {
                        Integer.TYPE, String.class, Integer.TYPE, String.class, Integer.TYPE
                    });
                    rawDev = dCtor.newInstance(new Object[] {
                        new Integer(-1), "", new Integer(0), "", new Integer(0)
                    });
                } catch (Throwable ignored) {}
            }
            if (rawDev != null) {
                try {
                    Constructor ctor = elemCls.getConstructor(new Class[] { rawDev.getClass() });
                    Object created = ctor.newInstance(new Object[] { rawDev });
                    if (elemCls.isInstance(created)) return created;
                } catch (Throwable ignored) {}
                if (clsSpiDev != null && clsSpiDev.isInstance(rawDev)) {
                    try {
                        Constructor ctor = elemCls.getConstructor(new Class[] { clsSpiDev });
                        Object created = ctor.newInstance(new Object[] { rawDev });
                        if (elemCls.isInstance(created)) return created;
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static Object extractPersistenceFromHolder(Object obj) {
        if (obj == null) return null;
        try {
            Object p = HmiReflect.invokeZeroArg(obj, "getPersistence");
            if (p != null) return p;
            p = HmiReflect.readField(obj, "persistence");
            if (p != null) return p;
            String[] wrapFields = new String[] { "target", "hsmTarget", "listener", "dsiListener" };
            for (int i = 0; i < wrapFields.length; i++) {
                Object inner = HmiReflect.readField(obj, wrapFields[i]);
                if (inner != null && inner != obj) {
                    p = HmiReflect.invokeZeroArg(inner, "getPersistence");
                    if (p != null) return p;
                    p = HmiReflect.readField(inner, "persistence");
                    if (p != null) return p;
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isVirtualAddressDevice(Object devObj) {
        if (devObj == null) return false;
        String addr = getDeviceAddress(devObj);
        if (VIRTUAL_DEVICE_ADDR.equals(addr)) return true;
        return getDeviceId(devObj) == VIRTUAL_DEVICE_ID;
    }

    private static String getDeviceAddress(Object devObj) {
        if (devObj == null) return null;
        Object a = HmiReflect.readField(devObj, "deviceAddress");
        if (a instanceof String) return (String) a;
        Object r = HmiReflect.invokeZeroArg(devObj, "getDeviceAddress");
        if (r instanceof String) return (String) r;
        Object inner = HmiReflect.readField(devObj, "dsiDevice");
        if (inner == null) inner = HmiReflect.invokeZeroArg(devObj, "getDsiDevice");
        if (inner == null) inner = HmiReflect.readField(devObj, "device");
        if (inner == null) inner = HmiReflect.invokeZeroArg(devObj, "getDevice");
        if (inner != null && inner != devObj) {
            return getDeviceAddress(inner);
        }
        return null;
    }

    private static Object getSpiGlobalAccessor(ClassLoader cl) {
        try {
            Class accCls = HmiReflect.loadClass(cl, SPI_GLOBAL_PROP_CLS);
            if (accCls == null) return null;
            return HmiReflect.invokeStaticZeroArg(accCls, "getInstance");
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Boolean readCarLifeSWaP(Object spiAcc) {
        if (spiAcc == null) return null;
        try {
            Object swap = HmiReflect.invokeZeroArg(spiAcc, "isCarLifeSWaP");
            if (swap instanceof Boolean) return (Boolean) swap;
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isVirtualBridgeDeviceId(int devId) {
        return devId == VIRTUAL_DEVICE_ID
            || devId == ICCOA_VIRTUAL_DEVICE_ID
            || devId == SCRCPY_VIRTUAL_DEVICE_ID;
    }

    private static boolean isVirtualBridgeDevice(Object devObj, int devId) {
        if (isVirtualBridgeDeviceId(devId)) return true;
        if (devObj != null) {
            String addr = getDeviceAddress(devObj);
            if (VIRTUAL_DEVICE_ADDR.equals(addr)
                    || ICCOA_VIRTUAL_DEVICE_ADDR.equals(addr)
                    || SCRCPY_VIRTUAL_DEVICE_ADDR.equals(addr)) {
                return true;
            }
        }
        return false;
    }

    private boolean shouldRunReadOnlyProbe(long nowMs) {
        if (lastReadOnlyProbeMs < 0L) return true;
        long delta = nowMs - lastReadOnlyProbeMs;
        return (delta >= IDLE_CARPLAY_PROBE_INTERVAL_MS || delta < 0L);
    }

    private ClassLoader resolveReadOnlyClassLoader() {
        if (hmiProbe != null) {
            ClassLoader probeCl = hmiProbe.getHmiClassLoader();
            if (probeCl != null) {
                hmiCl = probeCl;
                return probeCl;
            }
        }
        if (hmiCl != null) return hmiCl;
        return HmiReflect.resolveHmiClassLoader(ctx);
    }

    private static Throwable unwrapTarget(Throwable t) {
        if (t instanceof InvocationTargetException) {
            Throwable target = ((InvocationTargetException) t).getTargetException();
            if (target != null) return target;
        }
        return t;
    }

    private static boolean isPermanentAslError(Throwable t) {
        Throwable u = unwrapTarget(t);
        if (u == null) return false;
        return (u instanceof ClassNotFoundException)
            || (u instanceof NoSuchMethodException)
            || (u instanceof NoClassDefFoundError)
            || (u instanceof NoSuchMethodError)
            || (u instanceof LinkageError)
            || (u instanceof IllegalAccessException);
    }

    private Class loadAslFactoryClass(ClassLoader cl) throws ClassNotFoundException {
        if (cl != null) {
            try {
                return Class.forName(aslFactoryClassName, true, cl);
            } catch (ClassNotFoundException cnfe) {
                return Class.forName(aslFactoryClassName);
            }
        }
        return Class.forName(aslFactoryClassName);
    }

    private void disableAslProbe(String reason) {
        aslProbeDisabled = true;
        aslProbeBound = false;
        aslNextRetryMs = 0L;
        aslCarPlayServicesObj = null;
        mAslIsCarPlayActive = null;
        mAslIsReady = null;
        if (!aslFallbackLogged) {
            aslFallbackLogged = true;
            ProbeLog.log("[NATIVE59] ASLCarPlayServices unavailable (" + reason
                + ") -> silent fallback to SPIAccessor");
        }
    }

    private void handleAslFailure(String tag, Throwable t, long nowMs) {
        if (t != null && isPermanentAslError(t)) {
            disableAslProbe(tag + ":" + HmiReflect.describeErr(t));
            return;
        }
        aslProbeBound = false;
        aslCarPlayServicesObj = null;
        mAslIsCarPlayActive = null;
        mAslIsReady = null;
        aslTransientFailures++;
        String detail = (t != null) ? (tag + ":" + HmiReflect.describeErr(t)) : tag;
        if (aslTransientFailures >= ASL_MAX_TRANSIENT_FAILURES) {
            aslNextRetryMs = nowMs + ASL_SLOW_RETRY_COOLDOWN_MS;
            if (!aslSlowRetryLogged) {
                aslSlowRetryLogged = true;
                ProbeLog.log("[NATIVE59] ASLCarPlayServices transient err (" + detail
                    + ", " + aslTransientFailures + "x) -> silent "
                    + ASL_SLOW_RETRY_COOLDOWN_MS + "ms slow retry (fallback DSICarplay/SPIAccessor)");
            }
            return;
        }
        aslNextRetryMs = nowMs + ASL_RETRY_COOLDOWN_MS;
        if (aslTransientFailures == 1) {
            ProbeLog.log("[NATIVE59] ASLCarPlayServices transient err (" + detail
                + ", fail " + aslTransientFailures + "/" + ASL_MAX_TRANSIENT_FAILURES
                + ") -> retry in " + ASL_RETRY_COOLDOWN_MS + "ms (fallback DSICarplay/SPIAccessor)");
        }
    }

    private Boolean queryAslCarPlayActive(ClassLoader cl, long nowMs) {
        if (aslProbeDisabled) {
            if (cl != null && cl != aslLastClassLoader
                    && aslLastClassLoader == CarlifeNativeHost.class.getClassLoader()) {
                aslProbeDisabled = false;
                aslProbeBound = false;
                aslTransientFailures = 0;
                aslSlowRetryLogged = false;
                aslNotReadyLogged = false;
                aslNextRetryMs = 0L;
                mAslIsReady = null;
            } else {
                return null;
            }
        }
        aslLastClassLoader = cl;

        if (aslNextRetryMs > 0L) {
            long rem = aslNextRetryMs - nowMs;
            if (rem > 0L && rem <= ASL_SLOW_RETRY_COOLDOWN_MS) {
                return null;
            }
            aslNextRetryMs = 0L;
        }

        if (!aslProbeBound) {
            try {
                Class fc = loadAslFactoryClass(cl);
                Method mApi = fc.getMethod("getCarPlayApi", new Class[0]);
                try { mApi.setAccessible(true); } catch (Throwable ignored) {}
                Object api = mApi.invoke(null, new Object[0]);
                if (api == null) {
                    handleAslFailure("getCarPlayApi_null", null, nowMs);
                    return null;
                }
                Method mSvc = api.getClass().getMethod("getServices", new Class[0]);
                try { mSvc.setAccessible(true); } catch (Throwable ignored) {}
                Object svcs = mSvc.invoke(api, new Object[0]);
                if (svcs == null) {
                    handleAslFailure("getServices_null", null, nowMs);
                    return null;
                }
                Method mAct = svcs.getClass().getMethod("isCarPlayActive", new Class[0]);
                try { mAct.setAccessible(true); } catch (Throwable ignored) {}
                Method mRdy = null;
                try {
                    mRdy = svcs.getClass().getMethod("isReady", new Class[0]);
                    try { mRdy.setAccessible(true); } catch (Throwable ignored) {}
                } catch (Throwable ignored) {}
                aslCarPlayServicesObj = svcs;
                mAslIsCarPlayActive = mAct;
                mAslIsReady = mRdy;
                aslProbeBound = true;
                if (!aslBoundLogged) {
                    aslBoundLogged = true;
                    ProbeLog.log("[NATIVE59] bound read-only ASLCarPlayServices probe OK (hasIsReady="
                        + (mRdy != null) + ")");
                }
            } catch (Throwable t) {
                handleAslFailure("bind_err", t, nowMs);
                return null;
            }
        }

        if (aslCarPlayServicesObj != null && mAslIsCarPlayActive != null) {
            try {
                if (mAslIsReady != null) {
                    Object rdy = mAslIsReady.invoke(aslCarPlayServicesObj, new Object[0]);
                    if (rdy instanceof Boolean && !((Boolean) rdy).booleanValue()) {
                        if (!aslNotReadyLogged) {
                            aslNotReadyLogged = true;
                            ProbeLog.log("[NATIVE59] ASLCarPlayServices.isReady()==false (CarPlay not initialized yet) -> returning false cleanly");
                        }
                        aslNextRetryMs = 0L;
                        return Boolean.FALSE;
                    }
                    if (aslNotReadyLogged) {
                        aslNotReadyLogged = false;
                        ProbeLog.log("[NATIVE59] ASLCarPlayServices.isReady()==true -> live CarPlay probe active");
                    }
                }
                Object r = mAslIsCarPlayActive.invoke(aslCarPlayServicesObj, new Object[0]);
                if (r instanceof Boolean) {
                    if (aslTransientFailures > 0) {
                        ProbeLog.log("[NATIVE59] ASLCarPlayServices recovered after "
                            + aslTransientFailures + " transient failure(s)");
                        aslTransientFailures = 0;
                        aslSlowRetryLogged = false;
                    }
                    aslNextRetryMs = 0L;
                    return (Boolean) r;
                }
                disableAslProbe("non_boolean:" + r);
                return null;
            } catch (Throwable t) {
                handleAslFailure("invoke_err", t, nowMs);
                return null;
            }
        }
        return null;
    }

    private Boolean queryDsiCarplayActive(ClassLoader cl) {
        try {
            Object svc = null;
            if (ctx != null) {
                try {
                    ServiceReference sr = ctx.getServiceReference(dsiCarplayClassName);
                    if (sr != null) {
                        svc = ctx.getService(sr);
                    }
                } catch (Throwable ignored) {}
            }
            if (svc == null) {
                if (dsiCarplayUnavailable && cl == dsiCarplayLastCl) {
                    return null;
                }
                dsiCarplayLastCl = cl;
                Class cls = HmiReflect.loadClass(cl, dsiCarplayClassName);
                if (cls == null) {
                    if (cl != null && cl != CarlifeNativeHost.class.getClassLoader()) {
                        dsiCarplayUnavailable = true;
                    }
                    return null;
                }
                Object rStatic = HmiReflect.invokeStaticZeroArg(cls, "isCarPlayActive");
                if (rStatic instanceof Boolean) {
                    return (Boolean) rStatic;
                }
                return null;
            }

            dsiCarplayUnavailable = false;
            String[] boolGetters = new String[] {
                "isCarPlayActive", "isSessionActive", "isConnected", "isActive"
            };
            boolean sawSignal = false;
            for (int i = 0; i < boolGetters.length; i++) {
                Object r = HmiReflect.invokeZeroArg(svc, boolGetters[i]);
                if (r instanceof Boolean) {
                    sawSignal = true;
                    if (((Boolean) r).booleanValue()) {
                        return Boolean.TRUE;
                    }
                }
            }
            String[] intGetters = new String[] {
                "getConnectionState", "getSessionState", "getDeviceConnectionState"
            };
            for (int i = 0; i < intGetters.length; i++) {
                Object r = HmiReflect.invokeZeroArg(svc, intGetters[i]);
                if (r instanceof Number) {
                    sawSignal = true;
                    int v = ((Number) r).intValue();
                    if (v == DEVICECONNECTIONSTATE_CONNECTED || v == DEVICECONNECTIONSTATE_STARTED) {
                        return Boolean.TRUE;
                    }
                }
            }
            String[] boolFields = new String[] { "carPlayActive", "sessionActive", "connected" };
            for (int i = 0; i < boolFields.length; i++) {
                Object f = HmiReflect.readField(svc, boolFields[i]);
                if (f instanceof Boolean) {
                    sawSignal = true;
                    if (((Boolean) f).booleanValue()) {
                        return Boolean.TRUE;
                    }
                }
            }
            return sawSignal ? Boolean.FALSE : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * Pure read-only real CarPlay / smartphone session probe (zero DSI registration, zero virtual injection).
     * Probe priority: /tmp/cl_status -> ASLCarPlayServices -> DSICarplay -> SPIAccessor -> HMI CarPlay view.
     */
    synchronized boolean probeRealCarPlayReadOnly(long nowMs) {
        lastReadOnlyProbeMs = nowMs;
        ClassLoader cl = resolveReadOnlyClassLoader();

        Object spiAcc = getSpiGlobalAccessor(cl);
        int st = readSpiConnectionState(spiAcc);
        spiConnState = st;

        // 0) 0ms truth probe: /tmp/cl_status (rx=1 && fresh <= 6s)
        if (isClStatusCarPlayActive(nowMs)) {
            boolean changed = !realDeviceBusy || !"cl_status".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = -2;
            realBusyFromAccessor = true;
            realBusySource = "cl_status";
            if (changed) {
                ProbeLog.log("[NATIVE59] read-only probe: real CarPlay ACTIVE (src=cl_status spiConnState=" + st + ")");
            }
            return true;
        }

        // 1) Primary HMI probe: ASLCarPlayFactory.getCarPlayApi().getServices().isCarPlayActive()
        Boolean aslActive = queryAslCarPlayActive(cl, nowMs);
        if (aslActive != null && aslActive.booleanValue()) {
            int devId = -2;
            if (spiAcc != null) {
                Object curDev = HmiReflect.invokeZeroArg(spiAcc, "getCurrentConnectedDevice");
                int id = (curDev != null) ? getDeviceId(curDev) : -1;
                if (id >= 0 && !isVirtualBridgeDevice(curDev, id)) {
                    devId = id;
                }
            }
            boolean changed = !realDeviceBusy || !"asl_carplay".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = devId;
            realBusyFromAccessor = true;
            realBusySource = "asl_carplay";
            if (changed) {
                ProbeLog.log("[NATIVE59] read-only probe: real CarPlay ACTIVE (src=asl_carplay devId="
                    + realBusyDevId + " spiConnState=" + st + ")");
            }
            return true;
        }

        // 2) Secondary read-only probe: org.dsi.ifc.carplay.DSICarplay (wired & wireless CarPlay)
        Boolean dsiCpActive = queryDsiCarplayActive(cl);
        if (dsiCpActive != null && dsiCpActive.booleanValue()) {
            int devId = -2;
            if (spiAcc != null) {
                Object curDev = HmiReflect.invokeZeroArg(spiAcc, "getCurrentConnectedDevice");
                int id = (curDev != null) ? getDeviceId(curDev) : -1;
                if (id >= 0 && !isVirtualBridgeDevice(curDev, id)) {
                    devId = id;
                }
            }
            boolean changed = !realDeviceBusy || !"dsi_carplay".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = devId;
            realBusyFromAccessor = true;
            realBusySource = "dsi_carplay";
            if (changed) {
                ProbeLog.log("[NATIVE59] read-only probe: real CarPlay ACTIVE (src=dsi_carplay devId="
                    + realBusyDevId + " spiConnState=" + st + ")");
            }
            return true;
        }

        // 3) Tertiary / fallback probe: SPIAccessor (cross-validated against IDLE state & tempDsiDevicelist)
        if (spiAcc != null && isRealSmartphoneActiveInAccessor(spiAcc, active)) {
            Object curDev = readCurrentConnectedDevice(spiAcc);
            int id = (curDev != null) ? getDeviceId(curDev) : -1;
            int devId = (id >= 0 && !isVirtualBridgeDevice(curDev, id)) ? id : -2;
            boolean changed = !realDeviceBusy || !"spi_accessor".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = devId;
            realBusyFromAccessor = true;
            realBusySource = "spi_accessor";
            if (changed) {
                ProbeLog.log("[NATIVE59] read-only probe: real smartphone ACTIVE (src=spi_accessor devId="
                    + realBusyDevId + " spiConnState=" + st + ")");
            }
            return true;
        }

        // 4) Positive HMI stage-view safety net: if OEM CarPlay view (Cm_0409) is actively on-screen
        if (hmiProbe != null && isCarPlayStageView(hmiProbe.getStageViewName())) {
            boolean changed = !realDeviceBusy || !"hmi_carplay_view".equals(realBusySource);
            realDeviceBusy = true;
            realBusyDevId = -2;
            realBusyFromAccessor = true;
            realBusySource = "hmi_carplay_view";
            if (changed) {
                ProbeLog.log("[NATIVE59] read-only probe: real CarPlay ACTIVE (src=hmi_carplay_view view="
                    + hmiProbe.getStageViewName() + " spiConnState=" + st + ")");
            }
            return true;
        }

        // Guard against immediate overwrite when SpiListenerInterceptor just saw CONNECTED/STARTED
        if (realDeviceBusy && !realBusyFromAccessor) {
            long sinceLsn = nowMs - lastListenerBusyMs;
            if (sinceLsn >= 0L && sinceLsn < LISTENER_BUSY_GRACE_MS) {
                return true;
            }
        }

        boolean wasBusy = realDeviceBusy;
        String prevSrc = realBusySource;
        realDeviceBusy = false;
        realBusyDevId = -1;
        realBusyFromAccessor = false;
        realBusySource = "none";
        if (wasBusy) {
            ProbeLog.log("[NATIVE59] read-only probe: real CarPlay INACTIVE (prevSrc=" + prevSrc
                + " spiConnState=" + st + ")");
        }
        return false;
    }

    private static int readSpiConnectionState(Object spiAcc) {
        if (spiAcc == null) return -1;
        try {
            Object stObj = HmiReflect.invokeZeroArg(spiAcc, "getDsiConnectionState");
            return HmiReflect.toInt(stObj, -1);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static boolean isCarPlayStageView(String viewName) {
        if (viewName == null || viewName.length() == 0) return false;
        if (viewName.indexOf("Cm_0409") >= 0) return true;
        return viewName.toLowerCase().indexOf("carplay") >= 0;
    }

    private static Object readCurrentConnectedDevice(Object spiAcc) {
        if (spiAcc == null) return null;
        try {
            Object d = HmiReflect.invokeZeroArg(spiAcc, "getCurrentConnectedDevice");
            if (d != null) return d;
        } catch (Throwable ignored) {}
        try {
            Object ext = HmiReflect.invokeZeroArg(spiAcc, "getCurrentConnectedDeviceASLExtended");
            if (ext != null) return ext;
        } catch (Throwable ignored) {}
        try {
            Object extF = HmiReflect.readField(spiAcc, "currentConnectedDeviceASLExtended");
            if (extF != null) return extF;
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isSpiCurrentConnectionStateIdle(Object spiAcc) {
        if (spiAcc == null) return false;
        try {
            Object curSt = HmiReflect.invokeZeroArg(spiAcc, "getCurrentConnectionState");
            if (!(curSt instanceof Number)) return false;
            int curVal = ((Number) curSt).intValue();
            int idleVal = 0;
            Object idleConst = HmiReflect.readField(spiAcc, "CONST_CONNECTIONSTATE_IDLE");
            if (idleConst instanceof Number) {
                idleVal = ((Number) idleConst).intValue();
            }
            return curVal == idleVal;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static int countRealDevicesInTempList(Object spiAcc) {
        if (spiAcc == null) return -1;
        try {
            Object tempList = HmiReflect.invokeZeroArg(spiAcc, "getTempDsiDevicelist");
            if (tempList == null) return -1;
            int realCnt = 0;
            if (tempList instanceof Collection) {
                Iterator it = ((Collection) tempList).iterator();
                while (it.hasNext()) {
                    Object d = it.next();
                    if (d == null) continue;
                    int id = getDeviceId(d);
                    if (!isVirtualBridgeDevice(d, id) && id >= 0) {
                        realCnt++;
                    }
                }
                return realCnt;
            } else if (tempList.getClass().isArray()) {
                int len = Array.getLength(tempList);
                for (int i = 0; i < len; i++) {
                    Object d = Array.get(tempList, i);
                    if (d == null) continue;
                    int id = getDeviceId(d);
                    if (!isVirtualBridgeDevice(d, id) && id >= 0) {
                        realCnt++;
                    }
                }
                return realCnt;
            }
            return -1;
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static boolean tempDeviceListContainsDeviceId(Object spiAcc, int targetId) {
        if (spiAcc == null || targetId < 0) return false;
        try {
            Object tempList = HmiReflect.invokeZeroArg(spiAcc, "getTempDsiDevicelist");
            if (tempList == null) return true;
            if (tempList instanceof Collection) {
                Iterator it = ((Collection) tempList).iterator();
                while (it.hasNext()) {
                    Object d = it.next();
                    if (d == null) continue;
                    int id = getDeviceId(d);
                    if (!isVirtualBridgeDevice(d, id) && id == targetId) {
                        return true;
                    }
                }
                return false;
            } else if (tempList.getClass().isArray()) {
                int len = Array.getLength(tempList);
                for (int i = 0; i < len; i++) {
                    Object d = Array.get(tempList, i);
                    if (d == null) continue;
                    int id = getDeviceId(d);
                    if (!isVirtualBridgeDevice(d, id) && id == targetId) {
                        return true;
                    }
                }
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return true;
        }
    }

    static boolean isRealSmartphoneActiveInAccessor(Object spiAcc) {
        return isRealSmartphoneActiveInAccessor(spiAcc, false);
    }

    private static boolean isRealSmartphoneActiveInAccessor(Object spiAcc, boolean selfActive) {
        if (spiAcc == null) return false;

        int st = readSpiConnectionState(spiAcc);
        if (st != DEVICECONNECTIONSTATE_CONNECTED && st != DEVICECONNECTIONSTATE_STARTED) {
            return false;
        }

        if (isSpiCurrentConnectionStateIdle(spiAcc)) {
            return false;
        }

        int realListCnt = countRealDevicesInTempList(spiAcc);
        if (realListCnt == 0) {
            return false;
        }

        Object curDev = readCurrentConnectedDevice(spiAcc);
        if (curDev != null) {
            int id = getDeviceId(curDev);
            // Exclude ALL virtual bridge devices: Scrcpy (9001), ICCOA (9002), HiCar (9003)
            if (isVirtualBridgeDevice(curDev, id)) {
                return false;
            }
            if (id >= 0) {
                if (realListCnt > 0 && !tempDeviceListContainsDeviceId(spiAcc, id)) {
                    return false;
                }
                return true;
            }
            if (selfActive || realListCnt <= 0) {
                return false;
            }
            return true;
        }

        if (selfActive || realListCnt <= 0) {
            return false;
        }
        return true;
    }

    private static Object createVirtualDevice(Class devCls) {
        try {
            Constructor ctor = devCls.getConstructor(new Class[] {
                Integer.TYPE, String.class, Integer.TYPE, String.class, Integer.TYPE
            });
            return ctor.newInstance(new Object[] {
                new Integer(VIRTUAL_DEVICE_ID),
                VIRTUAL_DEVICE_NAME,
                new Integer(CONNECTIONTYPE_USB),
                VIRTUAL_DEVICE_ADDR,
                new Integer(CONNECTIONMETHOD_CARLIFE)
            });
        } catch (Throwable ignored) {}
        try {
            Object d = devCls.newInstance();
            setField(d, "deviceID", new Integer(VIRTUAL_DEVICE_ID));
            setField(d, "deviceName", VIRTUAL_DEVICE_NAME);
            setField(d, "connectionType", new Integer(CONNECTIONTYPE_USB));
            setField(d, "deviceAddress", VIRTUAL_DEVICE_ADDR);
            setField(d, "connectionMethod", new Integer(CONNECTIONMETHOD_CARLIFE));
            return d;
        } catch (Throwable ignored) {}
        return null;
    }

    private static void setField(Object obj, String name, Object val) {
        try {
            Field f = HmiReflect.findField(obj.getClass(), name);
            if (f != null) f.set(obj, val);
        } catch (Throwable ignored) {}
    }

    private Object filterRealDevicesOnly(Object rawDevices) {
        if (clsSpiDev == null) return rawDevices;
        if (rawDevices instanceof Collection) {
            Collection col = (Collection) rawDevices;
            int realCnt = 0;
            Iterator it1 = col.iterator();
            while (it1.hasNext()) {
                Object d = it1.next();
                int id = (d != null && clsSpiDev.isInstance(d)) ? getDeviceId(d) : -1;
                if (id >= 0 && id != VIRTUAL_DEVICE_ID) {
                    realCnt++;
                }
            }
            Object out = Array.newInstance(clsSpiDev, realCnt);
            int idx = 0;
            Iterator it2 = col.iterator();
            while (it2.hasNext()) {
                Object d = it2.next();
                int id = (d != null && clsSpiDev.isInstance(d)) ? getDeviceId(d) : -1;
                if (id >= 0 && id != VIRTUAL_DEVICE_ID) {
                    Array.set(out, idx++, d);
                }
            }
            return out;
        }
        int realCnt = 0;
        int rawLen = (rawDevices != null && rawDevices.getClass().isArray())
            ? Array.getLength(rawDevices) : 0;
        for (int i = 0; i < rawLen; i++) {
            Object d = Array.get(rawDevices, i);
            int id = (d != null && clsSpiDev.isInstance(d)) ? getDeviceId(d) : -1;
            if (id >= 0 && id != VIRTUAL_DEVICE_ID) {
                realCnt++;
            }
        }
        Object out = Array.newInstance(clsSpiDev, realCnt);
        int idx = 0;
        for (int i = 0; i < rawLen; i++) {
            Object d = Array.get(rawDevices, i);
            int id = (d != null && clsSpiDev.isInstance(d)) ? getDeviceId(d) : -1;
            if (id >= 0 && id != VIRTUAL_DEVICE_ID) {
                Array.set(out, idx++, d);
            }
        }
        return out;
    }

    private Object buildMergedDevices(Object realDevicesArray, boolean includeVirtual) {
        int realLen = (realDevicesArray != null && realDevicesArray.getClass().isArray())
            ? Array.getLength(realDevicesArray) : 0;
        boolean appendVirt = includeVirtual && !realDeviceBusy && !iccoaPeerActive && virtualDeviceObj != null;
        Object out = Array.newInstance(clsSpiDev, realLen + (appendVirt ? 1 : 0));
        for (int i = 0; i < realLen; i++) {
            Array.set(out, i, Array.get(realDevicesArray, i));
        }
        if (appendVirt) {
            Array.set(out, realLen, virtualDeviceObj);
        }
        return out;
    }

    private static int getDeviceId(Object deviceObj) {
        if (deviceObj == null) return -1;
        Object id = HmiReflect.readField(deviceObj, "deviceID");
        if (id instanceof Number) return ((Number) id).intValue();
        Object r = HmiReflect.invokeZeroArg(deviceObj, "getDeviceID");
        if (r instanceof Number) return ((Number) r).intValue();
        Object inner = HmiReflect.readField(deviceObj, "dsiDevice");
        if (inner == null) inner = HmiReflect.invokeZeroArg(deviceObj, "getDsiDevice");
        if (inner == null) inner = HmiReflect.readField(deviceObj, "device");
        if (inner == null) inner = HmiReflect.invokeZeroArg(deviceObj, "getDevice");
        if (inner != null && inner != deviceObj) {
            return getDeviceId(inner);
        }
        return -1;
    }

    private void pushSpiDiscoveredDevices(boolean includeVirtual) {
        Object lsn = spiNotifListener;
        if (lsn == null || clsSpiDev == null) return;
        try {
            Object merged = buildMergedDevices(lastRealDevices, includeVirtual);
            Method m = HmiReflect.findMethodByNameAndArity(lsn.getClass(), "updateDiscoveredDevices", 2);
            if (m != null) {
                m.invoke(lsn, new Object[] { merged, new Integer(VALIDFLAG_VALID) });
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] pushSpiDiscoveredDevices err: " + HmiReflect.describeErr(t));
        }
    }

    private void pushSpiConnectionState(int connState) {
        Object lsn = spiNotifListener;
        if (lsn == null) return;
        try {
            Method m = HmiReflect.findMethodByNameAndArity(lsn.getClass(), "updateDeviceConnectionState", 4);
            if (m != null) {
                m.invoke(lsn, new Object[] {
                    new Integer(VIRTUAL_DEVICE_ID),
                    new Integer(connState),
                    new Integer(CONNECTIONMETHOD_CARLIFE),
                    new Integer(VALIDFLAG_VALID)
                });
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] pushSpiConnectionState(" + connState + ") err: " + HmiReflect.describeErr(t));
        }
    }

    private Object ensureCarlifeResponseListener() {
        if (carlifeRespListener != null) return carlifeRespListener;
        carlifeRespListener = HmiReflect.findResponseListener(ctx, hmiCl, CARLIFE_SVC_CLS, CARLIFE_LSN_CLS, clsCarlifeLsn);
        return carlifeRespListener;
    }

    private void sendCarlifeUpdateStreamParameters() {
        Object notif = carlifeNotifListener;
        if (notif == null) return;
        try {
            Method m = HmiReflect.findMethodByNameAndArity(notif.getClass(), "updateStreamParameters", 7);
            if (m != null) {
                m.invoke(notif, new Object[] {
                    new Integer(STREAM_W), new Integer(STREAM_H),
                    new Integer(STREAM_W), new Integer(STREAM_H),
                    new Integer(0), new Integer(0),
                    new Integer(VALIDFLAG_VALID)
                });
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] updateStreamParameters err: " + HmiReflect.describeErr(t));
        }
    }

    private void sendCarlifeUpdateDeviceInfo() {
        Object notif = carlifeNotifListener;
        if (notif == null || clsDeviceInfo == null) return;
        try {
            Object info = clsDeviceInfo.newInstance();
            setField(info, "os", "HarmonyOS");
            setField(info, "brand", "Huawei");
            setField(info, "model", VIRTUAL_DEVICE_NAME);
            Method m = HmiReflect.findMethodByNameAndArity(notif.getClass(), "updateDeviceInfo", 2);
            if (m != null) {
                m.invoke(notif, new Object[] { info, new Integer(VALIDFLAG_VALID) });
            }
        } catch (Throwable ignored) {}
    }

    private void sendCarlifeUpdateVideoAvailable(boolean available) {
        Object notif = carlifeNotifListener;
        if (notif == null) return;
        try {
            Method m = HmiReflect.findMethodByNameAndArity(notif.getClass(), "updateVideoAvailable", 2);
            if (m != null) {
                m.invoke(notif, new Object[] {
                    available ? Boolean.TRUE : Boolean.FALSE,
                    new Integer(VALIDFLAG_VALID)
                });
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] updateVideoAvailable(" + available + ") err: " + HmiReflect.describeErr(t));
        }
    }

    private void sendCarlifeResponseSetMode(int screenOwner) {
        Object resp = ensureCarlifeResponseListener();
        if (resp == null) return;
        try {
            Object resArr = buildResources(screenOwner);
            Object appArr = cloneOrDefaultAppStates();
            Method m = HmiReflect.findMethodByNameAndArity(resp.getClass(), "responseSetMode", 2);
            if (m != null) {
                m.invoke(resp, new Object[] { resArr, appArr });
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] responseSetMode err: " + HmiReflect.describeErr(t));
        }
    }

    private void sendCarlifeRequestModeChange(int screenOwner) {
        Object resp = ensureCarlifeResponseListener();
        if (resp == null) return;
        try {
            Object resArr = buildResources(screenOwner);
            Object appArr = cloneOrDefaultAppStates();
            Method m = HmiReflect.findMethodByNameAndArity(resp.getClass(), "requestModeChange", 2);
            if (m != null) {
                m.invoke(resp, new Object[] { resArr, appArr });
                ProbeLog.log("[NATIVE59] requestModeChange(screen=" + screenOwner + ") 2-arg sent OK");
            }
        } catch (Throwable t) {
            ProbeLog.log("[NATIVE59] requestModeChange err: " + HmiReflect.describeErr(t));
        }
    }

    private Object createResource(int resId, int owner) throws Exception {
        try {
            Constructor ctor = clsResource.getConstructor(new Class[] { Integer.TYPE, Integer.TYPE });
            return ctor.newInstance(new Object[] { new Integer(resId), new Integer(owner) });
        } catch (Throwable ignored) {}
        Object r = clsResource.newInstance();
        setField(r, "resourceID", new Integer(resId));
        setField(r, "owner", new Integer(owner));
        return r;
    }

    private Object createAppState(int appId, int owner) throws Exception {
        try {
            Constructor ctor = clsAppState.getConstructor(new Class[] { Integer.TYPE, Integer.TYPE });
            return ctor.newInstance(new Object[] { new Integer(appId), new Integer(owner) });
        } catch (Throwable ignored) {}
        Object a = clsAppState.newInstance();
        setField(a, "appStateID", new Integer(appId));
        setField(a, "owner", new Integer(owner));
        return a;
    }

    private Object buildResources(int screenOwner) throws Exception {
        Object arr = Array.newInstance(clsResource, 4);
        Array.set(arr, 0, createResource(RESOURCEID_SCREEN, screenOwner));
        Array.set(arr, 1, createResource(RESOURCEID_MIC, RESOURCEOWNER_MAINUNIT));
        Array.set(arr, 2, createResource(RESOURCEID_MEDIA, RESOURCEOWNER_MAINUNIT));
        Array.set(arr, 3, createResource(RESOURCEID_TTS, RESOURCEOWNER_MAINUNIT));
        return arr;
    }

    private Object cloneOrDefaultAppStates() throws Exception {
        Object src = mirroredAppStates;
        if (src != null && src.getClass().isArray() && Array.getLength(src) > 0) {
            int len = Array.getLength(src);
            Object out = Array.newInstance(clsAppState, len);
            for (int i = 0; i < len; i++) {
                Object elem = Array.get(src, i);
                int id = (i == 0) ? APPSTATEID_NAVI : APPSTATEID_SPEECH;
                int ow = APPOWNER_UNKNOWN;
                if (elem != null) {
                    int rid = HmiReflect.toInt(HmiReflect.readField(elem, "appStateID"), -1);
                    if (rid < 0) rid = HmiReflect.toInt(HmiReflect.invokeZeroArg(elem, "getAppStateID"), -1);
                    if (rid > 0) id = rid;
                    int row = HmiReflect.toInt(HmiReflect.readField(elem, "owner"), -1);
                    if (row < 0) row = HmiReflect.toInt(HmiReflect.invokeZeroArg(elem, "getOwner"), -1);
                    if (row >= 0) ow = row;
                }
                Array.set(out, i, createAppState(id, ow));
            }
            return out;
        }
        Object arr = Array.newInstance(clsAppState, 2);
        Array.set(arr, 0, createAppState(APPSTATEID_NAVI, APPOWNER_UNKNOWN));
        Array.set(arr, 1, createAppState(APPSTATEID_SPEECH, APPOWNER_UNKNOWN));
        return arr;
    }

    private void captureMirroredAppStates(Object rawAppStates) {
        if (rawAppStates == null || !rawAppStates.getClass().isArray() || Array.getLength(rawAppStates) == 0) {
            return;
        }
        try {
            int len = Array.getLength(rawAppStates);
            Object copy = Array.newInstance(clsAppState, len);
            for (int i = 0; i < len; i++) {
                Object elem = Array.get(rawAppStates, i);
                int id = (i == 0) ? APPSTATEID_NAVI : APPSTATEID_SPEECH;
                int ow = APPOWNER_UNKNOWN;
                if (elem != null) {
                    int rid = HmiReflect.toInt(HmiReflect.readField(elem, "appStateID"), -1);
                    if (rid < 0) rid = HmiReflect.toInt(HmiReflect.invokeZeroArg(elem, "getAppStateID"), -1);
                    if (rid > 0) id = rid;
                    int row = HmiReflect.toInt(HmiReflect.readField(elem, "owner"), -1);
                    if (row < 0) row = HmiReflect.toInt(HmiReflect.invokeZeroArg(elem, "getOwner"), -1);
                    if (row >= 0) ow = row;
                }
                Array.set(copy, i, createAppState(id, ow));
            }
            mirroredAppStates = copy;
        } catch (Throwable ignored) {}
    }

    private static int extractRequestedScreenOwner(Object resArray, int defaultOwner) {
        if (resArray == null || !resArray.getClass().isArray()) return defaultOwner;
        int len = Array.getLength(resArray);
        for (int i = 0; i < len; i++) {
            Object r = Array.get(resArray, i);
            if (r == null) continue;
            int id = HmiReflect.toInt(HmiReflect.readField(r, "resourceID"), -1);
            if (id < 0) id = HmiReflect.toInt(HmiReflect.invokeZeroArg(r, "getResourceID"), -1);
            if (id == RESOURCEID_SCREEN) {
                int owner = HmiReflect.toInt(HmiReflect.readField(r, "owner"), -1);
                if (owner < 0) owner = HmiReflect.toInt(HmiReflect.invokeZeroArg(r, "getOwner"), -1);
                if (owner == RESOURCEOWNER_MAINUNIT || owner == RESOURCEOWNER_DEVICE) {
                    return owner;
                }
            }
        }
        return defaultOwner;
    }

    /**
     * Maps DSICarlife.postButtonEvent(button, buttonState) into UDP 127.0.0.1:50432 (-105 KEY_EVENT).
     */
    private void handlePostButtonEvent(int button, int btnState) {
        if (realDeviceBusy || iccoaPeerActive || udp == null) return;
        int keycode = mapCarlifeButtonToKeycode(button);
        if (keycode <= 0) return;

        int action = UdpTouchForwarder.KEY_ACTION_DOWN;
        String stName = (carlifeBtnStateNames != null)
            ? (String) carlifeBtnStateNames.get(new Integer(btnState)) : null;
        if ("BUTTONSTATE_RELEASED".equals(stName)) {
            action = UdpTouchForwarder.KEY_ACTION_UP;
        } else if ("BUTTONSTATE_PRESSED".equals(stName)) {
            action = UdpTouchForwarder.KEY_ACTION_DOWN;
        } else {
            action = (btnState == 1) ? UdpTouchForwarder.KEY_ACTION_UP : UdpTouchForwarder.KEY_ACTION_DOWN;
        }

        buttonEventsForwarded++;
        udp.sendKeyEvent(action, keycode, UdpTouchForwarder.KEY_SOURCE_DSICARLIFE, button, btnState);
        ProbeLog.log("[NATIVE59] postButtonEvent(btn=" + button + ", st=" + btnState
            + ") -> UDP keycode=" + keycode + " action=" + action);
    }

    private int mapCarlifeButtonToKeycode(int button) {
        String name = (carlifeBtnNames != null) ? (String) carlifeBtnNames.get(new Integer(button)) : null;
        if (name != null) {
            if ("BUTTON_VOICE".equals(name)) return UdpTouchForwarder.KEYCODE_HICAR_VR_START;
            if ("BUTTON_HOME".equals(name)) return UdpTouchForwarder.KEYCODE_HICAR_MAIN;
            if ("BUTTON_BACK".equals(name)) return UdpTouchForwarder.KEYCODE_BACK;
            if ("BUTTON_SKIP_FORWARD".equals(name) || "BUTTON_SEEK_FORWARD".equals(name)) {
                return UdpTouchForwarder.KEYCODE_MEDIA_NEXT;
            }
            if ("BUTTON_SKIP_BACKWARD".equals(name) || "BUTTON_SEEK_BACKWARD".equals(name)) {
                return UdpTouchForwarder.KEYCODE_MEDIA_PREVIOUS;
            }
            if ("BUTTON_PLAY_PAUSE".equals(name) || "BUTTON_PLAY".equals(name) || "BUTTON_PAUSE".equals(name)) {
                return UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE;
            }
            if ("BUTTON_ACCEPT_CALL".equals(name)) return UdpTouchForwarder.KEYCODE_CALL;
            if ("BUTTON_END_CALL".equals(name)) return UdpTouchForwarder.KEYCODE_ENDCALL;
            if ("BUTTON_UP".equals(name)) return UdpTouchForwarder.KEYCODE_DPAD_UP;
            if ("BUTTON_DOWN".equals(name)) return UdpTouchForwarder.KEYCODE_DPAD_DOWN;
            if ("BUTTON_LEFT".equals(name)) return UdpTouchForwarder.KEYCODE_DPAD_LEFT;
            if ("BUTTON_RIGHT".equals(name)) return UdpTouchForwarder.KEYCODE_DPAD_RIGHT;
            if ("BUTTON_SELECT".equals(name)) return UdpTouchForwarder.KEYCODE_DPAD_CENTER;
        }
        switch (button) {
            case 1:  return UdpTouchForwarder.KEYCODE_DPAD_CENTER;
            case 2:  return UdpTouchForwarder.KEYCODE_HICAR_MAIN;
            case 3:  return UdpTouchForwarder.KEYCODE_BACK;
            case 4:  return UdpTouchForwarder.KEYCODE_HICAR_VR_START;
            case 5:  return UdpTouchForwarder.KEYCODE_DPAD_LEFT;
            case 6:  return UdpTouchForwarder.KEYCODE_DPAD_RIGHT;
            case 7:  return UdpTouchForwarder.KEYCODE_DPAD_UP;
            case 8:  return UdpTouchForwarder.KEYCODE_DPAD_DOWN;
            case 9:  return UdpTouchForwarder.KEYCODE_MEDIA_NEXT;
            case 10: return UdpTouchForwarder.KEYCODE_MEDIA_PREVIOUS;
            case 11: return UdpTouchForwarder.KEYCODE_MEDIA_NEXT;
            case 12: return UdpTouchForwarder.KEYCODE_MEDIA_PREVIOUS;
            case 13: return UdpTouchForwarder.KEYCODE_CALL;
            case 14: return UdpTouchForwarder.KEYCODE_ENDCALL;
            case 15: return UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE;
            case 18: return UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE;
            case 19: return UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE;
            default: return -1;
        }
    }

    private void handleCarlifeInbound(String methodName, Object[] args) {
        if ("setNotification".equals(methodName)) {
            if (args != null && args.length > 0) {
                Object lsn = args[args.length - 1];
                if (lsn != null) {
                    carlifeNotifListener = lsn;
                    ensureCarlifeResponseListener();
                    ProbeLog.log("[NATIVE59] CarlifeHSMTarget subscribed setNotification (respReady="
                        + (carlifeRespListener != null) + ")");
                    sendCarlifeUpdateStreamParameters();
                    sendCarlifeUpdateDeviceInfo();
                }
            }
        } else if ("clearNotification".equals(methodName)) {
            if (args == null || args.length <= 1) {
                carlifeNotifListener = null;
            }
        } else if ("startService".equals(methodName)) {
            if (args != null && args.length >= 1 && args[0] != null) {
                Object initApp = HmiReflect.readField(args[0], "initialAppState");
                if (initApp == null) initApp = HmiReflect.invokeZeroArg(args[0], "getInitialAppState");
                captureMirroredAppStates(initApp);
            }
            startServiceReceived = true;
            startServiceAtMs = resolveClockMs();
            modeChangeSent = false;
            cioFallbackSent = false;
            bigTilePromoteSent = false;
            if (!display59Confirmed) stateText = "service_started";

            ProbeLog.log("[NATIVE59] startService received -> pushing STARTED(2) + streamParams + videoAvailable(true)");
            pushSpiConnectionState(DEVICECONNECTIONSTATE_STARTED);
            sendCarlifeUpdateStreamParameters();
            sendCarlifeUpdateDeviceInfo();
            sendCarlifeUpdateVideoAvailable(true);
        } else if ("setMode".equals(methodName)) {
            setModeCount++;
            if (args != null && args.length >= 2 && args[1] != null) {
                captureMirroredAppStates(args[1]);
            }
            int reqScreen = (args != null && args.length >= 1)
                ? extractRequestedScreenOwner(args[0], RESOURCEOWNER_DEVICE)
                : RESOURCEOWNER_DEVICE;
            currentScreenOwner = reqScreen;
            sendCarlifeResponseSetMode(reqScreen);
            if (reqScreen == RESOURCEOWNER_DEVICE) {
                setModeVideoGranted = true;
                sendCarlifeUpdateVideoAvailable(true);
                if (!display59Confirmed && hmiProbe != null && isCarlifeStageView(hmiProbe.getStageViewName())) {
                    confirmDisplay59("setMode+Cm_429C");
                }
            }
            ProbeLog.log("[NATIVE59] setMode #" + setModeCount + " (screenOwner=" + reqScreen
                + " stage=" + ((hmiProbe != null) ? hmiProbe.getStageViewName() : "none")
                + " vs=" + ((hmiProbe != null) ? hmiProbe.getViewState59() : -1)
                + " rect=(" + ((hmiProbe != null) ? (hmiProbe.getCrop59X() + "," + hmiProbe.getCrop59Y() + ","
                    + hmiProbe.getCrop59W() + "x" + hmiProbe.getCrop59H()) : "none") + "))");
        } else if ("responseModeChange".equals(methodName)) {
            if (args != null && args.length >= 2 && args[1] != null) {
                captureMirroredAppStates(args[1]);
            }
            int grantedScreen = (args != null && args.length >= 1)
                ? extractRequestedScreenOwner(args[0], RESOURCEOWNER_DEVICE)
                : RESOURCEOWNER_DEVICE;
            currentScreenOwner = grantedScreen;
            if (grantedScreen == RESOURCEOWNER_DEVICE) {
                sendCarlifeUpdateVideoAvailable(true);
            }
            ProbeLog.log("[NATIVE59] responseModeChange (screenOwner=" + grantedScreen
                + " stage=" + ((hmiProbe != null) ? hmiProbe.getStageViewName() : "none")
                + " vs=" + ((hmiProbe != null) ? hmiProbe.getViewState59() : -1) + ")");
        } else if ("postButtonEvent".equals(methodName)) {
            if (args != null && args.length >= 2) {
                int btn = HmiReflect.toInt(args[0], -1);
                int st = HmiReflect.toInt(args[1], -1);
                handlePostButtonEvent(btn, st);
            }
        } else if ("postTouchEvent".equals(methodName)) {
            // Intentional NOP: native TouchInputDeviceListener handles 50Hz dual-finger touch
        }
    }

    private final class VirtualCarlifeHandler implements InvocationHandler {
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String mn = method.getName();
            if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(proxy));
            if ("toString".equals(mn)) return "vwhicar.VirtualDSICarlife(inst=0)";
            try {
                handleCarlifeInbound(mn, args);
            } catch (Throwable t) {
                ProbeLog.log("[NATIVE59] virtual DSICarlife." + mn + " err: " + HmiReflect.describeErr(t));
            }
            return defaultReturn(method.getReturnType());
        }
    }

    private final class ExistingCarlifeInterceptor implements InvocationHandler {
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String mn = method.getName();
            if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(proxy));
            if ("toString".equals(mn)) return "vwhicar.ExistingCarlifeInterceptor";
            if ("before".equals(mn) && args != null && args.length >= 4) {
                if (!active || realDeviceBusy || iccoaPeerActive) return Boolean.TRUE;
                try {
                    int mid = HmiReflect.toInt(args[2], -1);
                    Object[] callArgs = (args[3] instanceof Object[]) ? (Object[]) args[3] : null;
                    String resolved = resolveCarlifeMethod(mid);
                    if ("startService".equals(resolved) || "setMode".equals(resolved)
                            || "responseModeChange".equals(resolved) || "postTouchEvent".equals(resolved)
                            || "postButtonEvent".equals(resolved)) {
                        handleCarlifeInbound(resolved, callArgs);
                        return Boolean.FALSE;
                    }
                    if ("setNotification".equals(resolved)) {
                        handleCarlifeInbound(resolved, callArgs);
                        return Boolean.TRUE;
                    }
                } catch (Throwable ignored) {}
                return Boolean.TRUE;
            }
            return defaultReturn(method.getReturnType());
        }
    }

    private String resolveCarlifeMethod(int mid) {
        if (mid >= 0) {
            if (mid == clMidStartService) return "startService";
            if (mid == clMidSetMode) return "setMode";
            if (mid == clMidRespModeChange) return "responseModeChange";
            if (mid == clMidPostTouch) return "postTouchEvent";
            if (mid == clMidPostButton) return "postButtonEvent";
            if (mid == clMidSetNotification) return "setNotification";
        }
        return HmiReflect.resolveRuntimeMethodName(hmiCl, false, carlifeTypeIdx, mid);
    }

    private String resolveSpiServiceMethod(int mid) {
        if (mid >= 0) {
            if (mid == spiMidConnect) return "connectDevice";
            if (mid == spiMidConnect2) return "connectDevice2";
            if (mid == spiMidDisconnect) return "disconnectDevice";
        }
        return HmiReflect.resolveRuntimeMethodName(hmiCl, false, spiTypeIdx, mid);
    }

    private String resolveSpiListenerMethod(int mid) {
        if (mid >= 0) {
            if (mid == spiMidUpdateDevices) return "updateDiscoveredDevices";
            if (mid == spiMidUpdateConnState) return "updateDeviceConnectionState";
            if (mid == spiMidUpdateSwap) return "updateSWaPStatus";
        }
        return HmiReflect.resolveRuntimeMethodName(hmiCl, true, spiTypeIdx, mid);
    }

    private final class SpiServiceInterceptor implements InvocationHandler {
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String mn = method.getName();
            if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(proxy));
            if ("toString".equals(mn)) return "vwhicar.SpiServiceInterceptor";
            if ("before".equals(mn) && args != null && args.length >= 4) {
                if (!active) return Boolean.TRUE;
                try {
                    int mid = HmiReflect.toInt(args[2], -1);
                    Object[] callArgs = (args[3] instanceof Object[]) ? (Object[]) args[3] : null;
                    String resolved = resolveSpiServiceMethod(mid);
                    if (callArgs != null && callArgs.length >= 1) {
                        int devId = HmiReflect.toInt(callArgs[0], -1);
                        if (devId == VIRTUAL_DEVICE_ID) {
                            if ("connectDevice".equals(resolved) || "connectDevice2".equals(resolved)) {
                                int reqMethod = (callArgs.length >= 2)
                                    ? HmiReflect.toInt(callArgs[1], CONNECTIONMETHOD_CARLIFE)
                                    : CONNECTIONMETHOD_CARLIFE;
                                entryClickCount++;
                                ProbeLog.log("[NATIVE59] User clicked Huawei HiCar entry (" + resolved
                                    + " devId=" + VIRTUAL_DEVICE_ID + " method=" + reqMethod
                                    + ") -> routing to CARLIFE(32) [16,59]");
                                pushSpiConnectionState(DEVICECONNECTIONSTATE_CONNECTED);
                                if (startServiceReceived && !realDeviceBusy && !iccoaPeerActive) {
                                    sendCarlifeRequestModeChange(RESOURCEOWNER_DEVICE);
                                    dispatchForegroundCarlifeContext();
                                }
                                return Boolean.FALSE;
                            }
                            if ("disconnectDevice".equals(resolved)) {
                                ProbeLog.log("[NATIVE59] short-circuited disconnectDevice(" + VIRTUAL_DEVICE_ID + ") -> STOPPED+DISCONNECTED");
                                pushSpiConnectionState(DEVICECONNECTIONSTATE_STOPPED);
                                pushSpiConnectionState(DEVICECONNECTIONSTATE_DISCONNECTED);
                                return Boolean.FALSE;
                            }
                        }
                    }
                } catch (Throwable ignored) {}
                return Boolean.TRUE;
            }
            return defaultReturn(method.getReturnType());
        }
    }

    private final class SpiListenerInterceptor implements InvocationHandler {
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String mn = method.getName();
            if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(proxy));
            if ("toString".equals(mn)) return "vwhicar.SpiListenerInterceptor";
            if ("before".equals(mn) && args != null && args.length >= 4) {
                try {
                    int mid = HmiReflect.toInt(args[2], -1);
                    Object[] callArgs = (args[3] instanceof Object[]) ? (Object[]) args[3] : null;
                    String resolved = resolveSpiListenerMethod(mid);
                    if ("updateDiscoveredDevices".equals(resolved) && callArgs != null && callArgs.length >= 1) {
                        Object realOnly = filterRealDevicesOnly(callArgs[0]);
                        lastRealDevices = realOnly;
                        if (active && !realDeviceBusy && !iccoaPeerActive) {
                            callArgs[0] = buildMergedDevices(realOnly, true);
                        }
                    } else if ("updateDeviceConnectionState".equals(resolved) && callArgs != null && callArgs.length >= 2) {
                        int devId = HmiReflect.toInt(callArgs[0], -1);
                        int st = HmiReflect.toInt(callArgs[1], -1);
                        if (devId >= 0 && !isVirtualBridgeDeviceId(devId)) {
                            spiConnState = st;
                            if (st == DEVICECONNECTIONSTATE_CONNECTED || st == DEVICECONNECTIONSTATE_STARTED) {
                                realDeviceBusy = true;
                                realBusyDevId = devId;
                                realBusyFromAccessor = false;
                                realBusySource = "spi_listener";
                                lastListenerBusyMs = resolveClockMs();
                                ProbeLog.log("[NATIVE59] REAL smartphone device active (devId=" + devId
                                    + " state=" + st + ") -> yielding [16,59] immediately!");
                                if (active) {
                                    deactivate("yield_real_carplay");
                                    stateText = "yield_real_carplay";
                                }
                            } else if ((st == DEVICECONNECTIONSTATE_DISCONNECTED || st == DEVICECONNECTIONSTATE_STOPPED)
                                    && (devId == realBusyDevId || realBusyDevId < 0)) {
                                realDeviceBusy = false;
                                realBusyDevId = -1;
                                realBusyFromAccessor = false;
                                realBusySource = "none";
                                ProbeLog.log("[NATIVE59] real smartphone device inactive (devId=" + devId + " state=" + st + ")");
                            }
                        }
                    } else if ("updateSWaPStatus".equals(resolved) && callArgs != null && callArgs.length >= 1) {
                        MirrorLinkHider mlh = mirrorLinkHider;
                        if (mlh != null) {
                            mlh.maskSwapStatusArgs(callArgs, "spi_listener");
                        }
                    }
                } catch (Throwable ignored) {}
                return Boolean.TRUE;
            }
            return defaultReturn(method.getReturnType());
        }
    }

    private static Object defaultReturn(Class retType) {
        if (retType == null || retType == Void.TYPE || !retType.isPrimitive()) return null;
        if (retType == Boolean.TYPE) return Boolean.FALSE;
        if (retType == Integer.TYPE) return new Integer(0);
        if (retType == Long.TYPE) return new Long(0L);
        if (retType == Short.TYPE) return new Short((short) 0);
        if (retType == Byte.TYPE) return new Byte((byte) 0);
        if (retType == Float.TYPE) return new Float(0.0f);
        if (retType == Double.TYPE) return new Double(0.0d);
        if (retType == Character.TYPE) return new Character((char) 0);
        return null;
    }
}
