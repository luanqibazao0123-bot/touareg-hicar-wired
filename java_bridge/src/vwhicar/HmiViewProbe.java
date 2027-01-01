package vwhicar;

import java.io.File;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Iterator;
import java.util.Map;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

/**
 * Strictly read-only + 0ms event-driven HMI observer for VW Touareg CR7 (MH2p P2878, J9 -jcl:foun11).
 * Tracks DSIDisplayManagement ([16, 59] BigTile <-> Fullscreen), ESAM full/ClimateBar pushups,
 * PopupStackManager blocking popups, reverse camera (rvcOpsIsActive), climate context, and
 * Strategy-A vehicle power/backlight separation.
 */
final class HmiViewProbe implements Runnable {
    interface EventCallback {
        void onPowerStateChanged(boolean powerOff, int reason, int rawState, String detail);
        void onBacklightOffChanged(boolean backlightOff, String detail);
        void onDisplay59Changed(boolean visible59, int viewState, int x, int y, int w, int h);
        void onOverlayOcclusionChanged(boolean fullOccluded, String fullReason,
                                       boolean pushupActive, String pushupReason);
        void onStageViewChanged(String prevView, String newView);
        void onHomeButtonRectDiscovered(int x, int y, int w, int h);
    }

    static final String DSI_DISPLAY_MGMT_CLS = "org.dsi.ifc.displaymanagement.DSIDisplayManagement";
    static final String ASL_SYSTEM_FACTORY_CLS = "de.vw.mib.asl.api.system.ASLSystemFactory";
    static final String ASL_SYSTEM_API_SVC = "de.vw.mib.asl.api.system.ASLSystemAPI";
    static final String SYSTEM_ACCESSOR_CLS = "de.vw.mib.asl.internal.system.SystemAccessor";
    static final String POPUP_STACK_SVC = "de.vw.mib.event.consumer.PopupStackManagerEventConsumer";
    static final String POWER_TARGET_SVC = "de.vw.mib.event.consumer.PopupStackChangeEventConsumer";
    static final String DESKTOP_MGR_SVC = "de.vw.mib.desktop.DesktopManager";
    static final String ESAM_SVC = "de.vw.mib.app.esam.EsamService";
    static final String ESAM_DIAG_SVC = "de.vw.mib.app.framework.diag.EsamDiagService";
    static final String SPI_GLOBAL_PROP_CLS =
        "de.vw.mib.asl.internal.smartphoneintegration.common.SmartPhoneIntegrationGlobalProperyAccessor";
    static final String DISPLAY_OFF_POPUP = "PoDisplayCurrentlyOffViewHandler";

    private static final String[] PROBE_IFACES = new String[] {
        "de.vw.mib.viewmanager.internal.ViewHandlerFactory",
        "de.vw.mib.view.internal.ViewHandlerAppServices",
        "de.vw.mib.app.framework.AppFramework",
        "de.vw.mib.app.desktop.DesktopManager",
        "de.vw.mib.desktop.DesktopManager",
        "de.vw.mib.sm.StatemachineManager",
        "de.vw.mib.graphics.display.DisplayManager",
        "de.vw.mib.hmi.internal.ServiceManagerCommon",
        "de.vw.mib.asl.api.smartphoneintegration.ASLSmartphoneIntegrationAPI",
        "de.vw.mib.asl.api.system.ASLSystemAPI",
        "de.vw.mib.asl.api.car.ASLCarAPI",
        "de.vw.mib.asl.api.car.climate.ASLCarClimateAPI"
    };

    private static final String[] VIEW_OCCLUDING_SCREEN_AREAS = new String[] {
        "ScreenAreaParking",
        "ScreenAreaSpeech"
    };

    private static final String[] FLOATING_OVERLAY_SCREEN_AREAS = new String[] {
        "ScreenAreaControlCenter",
        "ScreenAreaHighPrioPopups",
        "ScreenAreaMediumPrioPopups",
        "ScreenAreaFavoritesConfiguration",
        "ScreenAreaCleanUp"
    };

    private static final String[] SEAT_SUB_AREAS = new String[] {
        "ScreenAreaClimate.ScreenAreaLeftSeatMenu",
        "ScreenAreaClimate.ScreenareaSeatMenu"
    };

    private static final String[] VIEW_OCCLUDING_ESAM_MEMBERS = new String[] {
        "EsamMember.Parking.IPA",
        "EsamMember.Parking.ParkingActive",
        "EsamMember.Parking.ParkingMenu",
        "EsamMember.Phone.IncomingCall",
        "EsamMember.SpeechGeneral.Speech"
    };

    private static final String[] FLOATING_OVERLAY_ESAM_MEMBERS = new String[] {
        "EsamMember.Popups.High",
        "EsamMember.Popups.Medium",
        "EsamMember.Climate.CLIMATE",
        "EsamMember.CarAmbienceLight.AmbienceLight",
        "EsamMember.CarESC.ESC",
        "EsamMember.CarFPA.FPA",
        "EsamMember.CarFPKSetup.FpkSetup",
        "EsamMember.CarUGDO.UGDO",
        "EsamMember.CarUGDO.UGDO.Parking",
        "EsamMember.FavoritesConfiguration.JokerkeySetup",
        "EsamMember.GridMenu.Button",
        "EsamMember.GridMenu.MenuButton",
        "EsamMember.GridMenu.ShortcutButton"
    };

    private static final String[] CLIMATE_PUSHUP_ESAM_MEMBERS = new String[] {
        "EsamMember.ClimateBar.SeatVentilation_L",
        "EsamMember.ClimateBar.SeatVentilation_R",
        "EsamMember.ClimateBar.SeatHeating_L",
        "EsamMember.ClimateBar.SeatHeating_R",
        "EsamMember.ClimateBar.Temperature_L",
        "EsamMember.ClimateBar.Temperature_R",
        "EsamMember.ClimateBar.AUTO",
        "EsamMember.ClimateBar.SeatConfig_L",
        "EsamMember.ClimateBar.SeatConfig_R"
    };

    static final long CLAMP15_OFF_DEBOUNCE_MS = 1500L;
    static final int MIN_VALID_CROP59_W = 600;
    static final int MIN_VALID_CROP59_H = 200;
    static final int STD_FULL_X = 240;
    static final int STD_FULL_Y = 80;
    static final int STD_FULL_W = 1672;
    static final int STD_FULL_H = 748;
    static final long BIGTILE_ANIM_DEBOUNCE_MS = 150L;
    static final int BIGTILE_JITTER_PX = 8;
    static final long DM_FRONT_REASSERT_DELAY_MS = 80L;

    private final BundleContext ctx;
    private final File flagPowerOffOnClamp15;
    private final File flagNoCropFix;
    private final File flagNoDmFront;
    private volatile boolean virtualHiCarActive = false;
    private volatile boolean unitHasCenteredCarlifeBox = false;
    private volatile int rawCenteredDstX = 423;
    private volatile int rawCenteredDstY = 173;
    private volatile int rawCenteredDstW = 1276;
    private volatile int rawCenteredDstH = 570;
    private volatile boolean centeredCropPromoted = false;
    private volatile boolean dmFrontActive = false;
    private volatile boolean selfDmCall = false;
    private volatile int lastDmSessionId = 0;
    private int dmSessionSeq = 50000;
    private long pendingDmFrontReassertMs = 0L;
    private Object dmSvc = null;
    private Method mDmShowDisplayables = null;
    private Method mDmSetCropping = null;
    private boolean dmBindFailedLogged = false;
    private boolean dmSvcBoundLogged = false;
    private boolean dmFrontUsedForSession = false;
    private final long delayMs;
    private final MirrorLinkHider mirrorLinkHider;
    private volatile EventCallback callback = null;

    private volatile String summary = "pending";
    private volatile ClassLoader hmiClassLoader = null;
    private volatile Object desktopMgr = null;
    private volatile Object popupStackMgr = null;
    private volatile Method mIsTouchThrough = null;
    private volatile Method mGetUpmostPopup = null;
    private volatile Object powerTarget = null;
    private volatile Object displayPowerHandler = null;
    private volatile Object esamService = null;
    private volatile Method mIsEsamVisible = null;
    private volatile Object esamDiagService = null;
    private volatile Method mGetVisibleEsam = null;
    private volatile String currentView = "unknown";

    private Object powerStateService = null;
    private Object powerStateListenerProxy = null;
    private Object clampSignalService = null;
    private Object clampSignalListenerProxy = null;
    private Object esamListenerProxy = null;
    private Object dsiProxyRef = null;
    private Class clsDisplayMgmt = null;
    private Object dmInterceptorProxy = null;
    private int dmTypeIdx = -1;
    private int dmMidSwitchPower = -1;
    private int dmMidSetCropping = -1;
    private int dmMidShowDisplayables = -1;
    private int dmHookSeenLogCount = 0;

    private volatile boolean powerOff = false;
    private volatile String powerStateDetail = "ON";
    private volatile boolean backlightOffPaused = false;
    private volatile boolean clamp15Active = true;
    private volatile boolean clampSActive = true;
    private volatile boolean backlightOn = true;
    private volatile boolean displayNightMode = false;
    private volatile int rawPowerState = 2;
    private volatile int rawPmState = 1;
    private volatile int rawHmiState = -1;
    private long clamp15OffSinceMs = 0L;
    private String lastPowerRawSig = "";

    private volatile boolean fullOverlayOccluded = false;
    private volatile String fullOverlayReason = "none";
    private volatile boolean floatingOverlayActive = false;
    private volatile String floatingOverlayReason = "none";
    private volatile boolean climatePushupActive = false;
    private volatile String climatePushupReason = "none";
    private volatile boolean seenShowDisplayables = false;
    private volatile boolean seenDisplay4 = false;
    private volatile int[] display4Ids = null;
    private volatile boolean display59Visible = false;
    private volatile boolean hasCrop59 = false;
    private volatile int crop59X = TouchZoneFilter.DEFAULT_X;
    private volatile int crop59Y = TouchZoneFilter.DEFAULT_Y;
    private volatile int crop59W = TouchZoneFilter.DEFAULT_W;
    private volatile int crop59H = TouchZoneFilter.DEFAULT_H;
    private volatile int viewState59 = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
    private long lastBigTileCropMs = 0L;
    private boolean hasPendingBigTileCrop = false;
    private int pendingCrop59X = 0;
    private int pendingCrop59Y = 0;
    private int pendingCrop59W = 0;
    private int pendingCrop59H = 0;
    private volatile int existingCarlifeServices = -1;
    private volatile String carlifeSwapDiag = "unknown";

    private volatile boolean hasHomeBtnRect = false;
    private int homeBtnProbeAttempts = 0;
    private volatile int homeBtnX = 0;
    private volatile int homeBtnY = 0;
    private volatile int homeBtnW = 0;
    private volatile int homeBtnH = 0;

    private volatile boolean stopFlag = false;
    private Thread worker = null;

    HmiViewProbe(BundleContext ctx, long delayMs) {
        this(ctx, "/tmp", delayMs);
    }

    HmiViewProbe(BundleContext ctx, String tmpDir, long delayMs) {
        this.ctx = ctx;
        String dir = (tmpDir != null) ? tmpDir : "/tmp";
        this.flagPowerOffOnClamp15 = new File(dir, "hicar_poweroff_on_clamp15");
        this.flagNoCropFix = new File(dir, "hicar_no_crop_fix");
        this.flagNoDmFront = new File(dir, "hicar_no_dm_front");
        this.delayMs = delayMs;
        this.mirrorLinkHider = new MirrorLinkHider(ctx, tmpDir);
    }

    void setVirtualHiCarActive(boolean active) {
        boolean wasActive = this.virtualHiCarActive;
        this.virtualHiCarActive = active;
        if (!wasActive && active) {
            if (unitHasCenteredCarlifeBox) {
                if (!flagNoCropFix.exists() && !flagNoDmFront.exists()) {
                    centeredCropPromoted = true;
                    dmFrontUsedForSession = true;
                    ProbeLog.log("[DM_HOOK] re-armed [59,16] for reconnect (unitHasCenteredCarlifeBox=true)");
                } else {
                    centeredCropPromoted = false;
                    dmFrontUsedForSession = false;
                    invokeDmSetCroppingRect(rawCenteredDstX, rawCenteredDstY, rawCenteredDstW, rawCenteredDstH,
                        "reconnect_optout_raw");
                }
            }
        } else if (wasActive && !active) {
            if (dmFrontActive) {
                invokeDmShowDisplayables(false, "session_end");
            }
            dmFrontActive = false;
            centeredCropPromoted = false;
            dmFrontUsedForSession = false;
            pendingDmFrontReassertMs = 0L;
        }
    }

    boolean isVirtualHiCarActive() {
        return virtualHiCarActive;
    }

    boolean hasSeenDisplay4() {
        return seenDisplay4;
    }

    int[] getDisplay4Ids() {
        int[] src = display4Ids;
        if (src == null) return null;
        int[] copy = new int[src.length];
        System.arraycopy(src, 0, copy, 0, src.length);
        return copy;
    }

    synchronized void handleDisplay4ShowDisplayables(int[] displayables) {
        seenDisplay4 = true;
        if (displayables == null) {
            display4Ids = new int[0];
        } else {
            int[] copy = new int[displayables.length];
            System.arraycopy(displayables, 0, copy, 0, displayables.length);
            display4Ids = copy;
        }
    }

    boolean isCropFixEnabled() {
        return !flagNoCropFix.exists();
    }

    boolean isDmFrontEnabled() {
        return !flagNoDmFront.exists();
    }

    boolean isDmFrontActive() {
        return dmFrontActive;
    }

    boolean isCenteredCropPromoted() {
        return centeredCropPromoted;
    }

    boolean isUnitCenteredCarlifeBox() {
        return unitHasCenteredCarlifeBox;
    }

    boolean isOverlayBlockingFront() {
        return fullOverlayOccluded || floatingOverlayActive || climatePushupActive
            || backlightOffPaused || powerOff;
    }

    void setDmServiceForTest(Object svc, Method showMethod, Method cropMethod) {
        this.dmSvc = svc;
        this.mDmShowDisplayables = showMethod;
        this.mDmSetCropping = cropMethod;
    }

    /**
     * Normalizes abnormal P2878 Cm_429C setCropping(0, 59) viewports ONLY while our virtual
     * Huawei HiCar session is active (never touches OEM CarPlay / ICCOA) and unless opted out
     * via /tmp/hicar_no_crop_fix:
     *   1) Shifted fullscreen (Issue #4): dst=(395,80,1525x720) -> (240,80,1672x748)
     *      (Displayable 16 already has a fullscreen cutout on #4; Z-order stays [16,59].)
     *   2) Centered scaled-down CarLife frame (Issue #1/#3 stock unpatched Cm_429C.jxe):
     *      dst=(423,173,1276x570) -> (240,80,1672x748), also expanding src if clipped, AND
     *      arms centeredCropPromoted so showDisplayables(0,[16,59]) promotes to [59,16]
     *      (preventing stock Displayable 16's 1276x570 cutout from clipping all 4 sides).
     *      If /tmp/hicar_no_dm_front exists, centered-small is intentionally left untouched
     *      at (423,173,1276x570) so it never regresses into the r3 peephole crop!
     * Leaves normal fullscreen (e.g. Issue #2 dst=(240,84,1680x751)) untouched.
     */
    boolean maybeFixSetCropping59Args(Object[] callArgs) {
        if (selfDmCall) return false;
        if (!virtualHiCarActive || callArgs == null || callArgs.length < 10) return false;
        if (flagNoCropFix.exists()) {
            if (dmFrontActive) {
                invokeDmShowDisplayables(false, "no_crop_fix");
                dmFrontActive = false;
                pendingDmFrontReassertMs = 0L;
            }
            centeredCropPromoted = false;
            return false;
        }
        int dispId = HmiReflect.toInt(callArgs[0], -1);
        int displayable = HmiReflect.toInt(callArgs[1], -1);
        if (dispId != 0 || displayable != 59) return false;

        int srcX = HmiReflect.toInt(callArgs[2], 0);
        int srcY = HmiReflect.toInt(callArgs[3], 0);
        int srcW = HmiReflect.toInt(callArgs[4], 0);
        int srcH = HmiReflect.toInt(callArgs[5], 0);
        int dstX = HmiReflect.toInt(callArgs[6], 0);
        int dstY = HmiReflect.toInt(callArgs[7], 0);
        int dstW = HmiReflect.toInt(callArgs[8], 0);
        int dstH = HmiReflect.toInt(callArgs[9], 0);

        boolean shiftedFull = (dstW >= 1400 && dstH >= 640 && dstH <= 780
            && dstX > STD_FULL_X + 20 && (dstX + dstW) >= 1880 && dstW < STD_FULL_W - 12);
        boolean centeredCarlifeBox = (dstX >= 380 && dstX <= 480
            && dstY >= 140 && dstY <= 210
            && dstW >= 1180 && dstW <= 1360
            && dstH >= 520 && dstH <= 620);

        if (centeredCarlifeBox) {
            unitHasCenteredCarlifeBox = true;
            rawCenteredDstX = dstX;
            rawCenteredDstY = dstY;
            rawCenteredDstW = dstW;
            rawCenteredDstH = dstH;
        }

        if (centeredCarlifeBox && flagNoDmFront.exists()) {
            centeredCropPromoted = false;
            if (dmFrontActive) {
                invokeDmShowDisplayables(false, "no_dm_front");
                dmFrontActive = false;
                pendingDmFrontReassertMs = 0L;
            }
            ProbeLog.log("[DM_HOOK] setCropping(0, 59) centered-small pass (hicar_no_dm_front) src=("
                + srcX + "," + srcY + "," + srcW + "x" + srcH
                + ") dst=(" + dstX + "," + dstY + "," + dstW + "x" + dstH + ") fixed=false");
            return false;
        }

        if (!shiftedFull && !centeredCarlifeBox) {
            if (dstW >= 1400 && dstH >= 640) {
                unitHasCenteredCarlifeBox = false;
                centeredCropPromoted = false;
                if (dmFrontActive) {
                    invokeDmShowDisplayables(false, "normal_full");
                    dmFrontActive = false;
                    pendingDmFrontReassertMs = 0L;
                }
            }
            if (dstW > 0 && dstH > 0) {
                ProbeLog.log("[DM_HOOK] setCropping(0, 59) pass src=(" + srcX + "," + srcY + "," + srcW + "x" + srcH
                    + ") dst=(" + dstX + "," + dstY + "," + dstW + "x" + dstH + ") fixed=false");
            }
            return false;
        }

        if (centeredCarlifeBox) {
            centeredCropPromoted = true;
            dmFrontUsedForSession = true;
        } else {
            unitHasCenteredCarlifeBox = false;
            centeredCropPromoted = false;
            if (dmFrontActive) {
                invokeDmShowDisplayables(false, "shifted_full");
                dmFrontActive = false;
                pendingDmFrontReassertMs = 0L;
            }
        }

        boolean srcFixed = false;
        if (srcX == 0 && srcY == 0 && srcW > 0 && srcH > 0
                && (srcW < STD_FULL_W || srcH < STD_FULL_H)) {
            callArgs[2] = new Integer(0);
            callArgs[3] = new Integer(0);
            callArgs[4] = new Integer(STD_FULL_W);
            callArgs[5] = new Integer(STD_FULL_H);
            srcFixed = true;
        }
        callArgs[6] = new Integer(STD_FULL_X);
        callArgs[7] = new Integer(STD_FULL_Y);
        callArgs[8] = new Integer(STD_FULL_W);
        callArgs[9] = new Integer(STD_FULL_H);
        ProbeLog.log("[DM_HOOK] setCropping(0, 59) corrected "
            + (centeredCarlifeBox ? "centered-small(arm [59,16])" : "shifted-full")
            + " src=(" + srcX + "," + srcY + "," + srcW + "x" + srcH
            + ") dst=(" + dstX + "," + dstY + "," + dstW + "x" + dstH
            + ") -> dst=(" + STD_FULL_X + "," + STD_FULL_Y + "," + STD_FULL_W + "x" + STD_FULL_H
            + ") src_fixed=" + srcFixed);
        return true;
    }

    /**
     * Promotes showDisplayables(0, [16, 59], sid) -> [59, 16] ONLY when virtualHiCarActive
     * and stock unpatched Cm_429C centered-small was expanded to (240,80,1672x748), and NO
     * overlay / popup / climate pushup / parking / backlight-off / power-off is active.
     * Never touches [16, 17] (RVC) or any array that is not the exact {16, 59} pair.
     */
    boolean maybePromoteShowDisplayablesArgs(Object[] callArgs, long nowMs) {
        if (selfDmCall || callArgs == null || callArgs.length < 2) return false;
        int dispId = HmiReflect.toInt(callArgs[0], -1);
        if (dispId != 0 || !(callArgs[1] instanceof int[])) return false;
        if (callArgs.length >= 3) {
            int sid = HmiReflect.toInt(callArgs[2], -1);
            if (sid > 0) {
                lastDmSessionId = sid;
            }
        }
        int[] arr = (int[]) callArgs[1];
        boolean has59 = false;
        for (int i = 0; i < arr.length; i++) {
            if (arr[i] == 59) {
                has59 = true;
                break;
            }
        }
        if (!has59) {
            dmFrontActive = false;
            pendingDmFrontReassertMs = 0L;
            return false;
        }
        boolean isPair16And59 = (arr.length == 2
            && ((arr[0] == 16 && arr[1] == 59) || (arr[0] == 59 && arr[1] == 16)));
        if (!virtualHiCarActive || !centeredCropPromoted || !isPair16And59
                || flagNoCropFix.exists() || flagNoDmFront.exists()) {
            if (!isPair16And59 && dmFrontActive) {
                dmFrontActive = false;
                pendingDmFrontReassertMs = 0L;
            }
            return false;
        }
        if (isOverlayBlockingFront()) {
            dmFrontActive = false;
            pendingDmFrontReassertMs = 0L;
            if (arr[0] == 59 && arr[1] == 16) {
                callArgs[1] = new int[] { 16, 59 };
            }
            ProbeLog.log("[DM_HOOK] showDisplayables(0, [16,59]) kept behind HMI (overlay/power active)");
            return false;
        }
        if (arr[0] == 16 && arr[1] == 59) {
            callArgs[1] = new int[] { 59, 16 };
            dmFrontActive = true;
            pendingDmFrontReassertMs = nowMs + DM_FRONT_REASSERT_DELAY_MS;
            ProbeLog.log("[DM_HOOK] showDisplayables(0, [16,59]) promoted -> [59,16] (unclipped fullscreen)");
            return true;
        }
        if (arr[0] == 59 && arr[1] == 16) {
            dmFrontActive = true;
            pendingDmFrontReassertMs = nowMs + DM_FRONT_REASSERT_DELAY_MS;
        }
        return false;
    }

    private int nextDmSessionId() {
        if (dmSessionSeq <= lastDmSessionId) {
            dmSessionSeq = lastDmSessionId + 1;
        }
        return ++dmSessionSeq;
    }

    private void ensureDisplayMgmtServiceBound() {
        if (dmSvc != null && mDmShowDisplayables != null) return;
        try {
            Object proxy = dsiProxyRef;
            Class dmCls = clsDisplayMgmt;
            if (proxy == null || dmCls == null) return;
            Object svc = invokeGetService(proxy, dmCls);
            if (svc == null) {
                if (!dmBindFailedLogged) {
                    dmBindFailedLogged = true;
                    ProbeLog.log("[DM_HOOK] getService(DSIDisplayManagement) returned null (will retry)");
                }
                return;
            }
            Method ms = HmiReflect.findMethod(dmCls, "showDisplayables",
                new Class[] { Integer.TYPE, int[].class, Integer.TYPE });
            if (ms == null) {
                ms = HmiReflect.findMethod(svc.getClass(), "showDisplayables",
                    new Class[] { Integer.TYPE, int[].class, Integer.TYPE });
            }
            Method mc = HmiReflect.findMethod(dmCls, "setCropping",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE,
                              Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE });
            if (mc == null) {
                mc = HmiReflect.findMethod(svc.getClass(), "setCropping",
                    new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE,
                                  Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE });
            }
            dmSvc = svc;
            mDmShowDisplayables = ms;
            mDmSetCropping = mc;
            if (!dmSvcBoundLogged) {
                dmSvcBoundLogged = true;
                ProbeLog.log("[DM_HOOK] bound DSIDisplayManagement svc OK (show=" + (ms != null)
                    + " crop=" + (mc != null) + ")");
            }
        } catch (Throwable t) {
            if (!dmBindFailedLogged) {
                dmBindFailedLogged = true;
                ProbeLog.log("[DM_HOOK] bind DSIDisplayManagement svc err: " + HmiReflect.describeErr(t));
            }
        }
    }

    private static Object invokeGetService(Object dsiProxy, Class svcCls) {
        Method[] ms = dsiProxy.getClass().getMethods();
        for (int i = 0; i < ms.length; i++) {
            if (!"getService".equals(ms[i].getName())) continue;
            Class[] pt = ms[i].getParameterTypes();
            if (pt.length == 2 && pt[1] == Class.class) {
                try {
                    Object r = ms[i].invoke(dsiProxy, new Object[] { null, svcCls });
                    if (r != null) return r;
                } catch (Throwable ignored) {}
            }
        }
        for (int i = 0; i < ms.length; i++) {
            if (!"getService".equals(ms[i].getName())) continue;
            Class[] pt = ms[i].getParameterTypes();
            if (pt.length == 3 && pt[1] == Class.class && pt[2] == Integer.TYPE) {
                try {
                    Object r = ms[i].invoke(dsiProxy, new Object[] { null, svcCls, new Integer(0) });
                    if (r != null) return r;
                } catch (Throwable ignored) {}
            }
        }
        return null;
    }

    private boolean invokeDmShowDisplayables(boolean front, String reason) {
        ensureDisplayMgmtServiceBound();
        Object svc = dmSvc;
        Method ms = mDmShowDisplayables;
        if (svc == null || ms == null) {
            ProbeLog.log("[DM_HOOK] skip showDisplayables(" + (front ? "[59,16]" : "[16,59]")
                + ") reason=" + reason + " (dmSvc unbound)");
            return false;
        }
        int[] order = front ? new int[] { 59, 16 } : new int[] { 16, 59 };
        int sid = nextDmSessionId();
        boolean prevSelf = selfDmCall;
        selfDmCall = true;
        try {
            ms.invoke(svc, new Object[] { new Integer(0), order, new Integer(sid) });
            ProbeLog.log("[DM_HOOK] applied showDisplayables(0, "
                + (front ? "[59,16]" : "[16,59]") + ", sid=" + sid + ") reason=" + reason);
            return true;
        } catch (Throwable t) {
            ProbeLog.log("[DM_HOOK] showDisplayables err (" + reason + "): " + HmiReflect.describeErr(t));
            return false;
        } finally {
            selfDmCall = prevSelf;
        }
    }

    private boolean invokeDmSetCroppingFull(String reason) {
        return invokeDmSetCroppingRect(STD_FULL_X, STD_FULL_Y, STD_FULL_W, STD_FULL_H, reason);
    }

    private boolean invokeDmSetCroppingRect(int dx, int dy, int dw, int dh, String reason) {
        ensureDisplayMgmtServiceBound();
        Object svc = dmSvc;
        Method mc = mDmSetCropping;
        if (svc == null || mc == null) return false;
        boolean prevSelf = selfDmCall;
        selfDmCall = true;
        try {
            mc.invoke(svc, new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(STD_FULL_W), new Integer(STD_FULL_H),
                new Integer(dx), new Integer(dy), new Integer(dw), new Integer(dh)
            });
            ProbeLog.log("[DM_HOOK] reassert setCropping(0, 59, 0,0," + STD_FULL_W + "x" + STD_FULL_H
                + " -> " + dx + "," + dy + "," + dw + "x" + dh
                + ") reason=" + reason);
            return true;
        } catch (Throwable t) {
            ProbeLog.log("[DM_HOOK] setCropping reassert err (" + reason + "): " + HmiReflect.describeErr(t));
            return false;
        } finally {
            selfDmCall = prevSelf;
        }
    }

    synchronized void syncDmFrontState(long nowMs) {
        if (!dmFrontUsedForSession && !dmFrontActive && !unitHasCenteredCarlifeBox) return;

        boolean wantFront = virtualHiCarActive
            && display59Visible
            && centeredCropPromoted
            && !flagNoCropFix.exists()
            && !flagNoDmFront.exists()
            && !isOverlayBlockingFront();

        if (dmFrontActive && !wantFront) {
            pendingDmFrontReassertMs = 0L;
            boolean optOut = flagNoCropFix.exists() || flagNoDmFront.exists();
            String reason = !virtualHiCarActive ? "inactive"
                : (!display59Visible ? "hidden59"
                : (flagNoCropFix.exists() ? "no_crop_fix"
                : (flagNoDmFront.exists() ? "no_dm_front"
                : (!centeredCropPromoted ? "not_centered" : "overlay_or_power"))));
            invokeDmShowDisplayables(false, reason);
            if (optOut && unitHasCenteredCarlifeBox) {
                invokeDmSetCroppingRect(rawCenteredDstX, rawCenteredDstY, rawCenteredDstW, rawCenteredDstH, reason);
            }
            dmFrontActive = false;
            return;
        }

        if (!dmFrontActive && wantFront) {
            pendingDmFrontReassertMs = 0L;
            if (invokeDmShowDisplayables(true, "restore_front")) {
                invokeDmSetCroppingFull("restore_front");
                dmFrontActive = true;
            }
            return;
        }

        if (dmFrontActive && wantFront && pendingDmFrontReassertMs > 0L
                && nowMs >= pendingDmFrontReassertMs) {
            pendingDmFrontReassertMs = 0L;
            invokeDmShowDisplayables(true, "reassert_fullscreen");
            invokeDmSetCroppingFull("reassert_fullscreen");
        }
    }

    void setCallback(EventCallback cb) {
        this.callback = cb;
        if (cb != null && hasHomeBtnRect) {
            try {
                cb.onHomeButtonRectDiscovered(homeBtnX, homeBtnY, homeBtnW, homeBtnH);
            } catch (Throwable ignored) {}
        }
    }

    void start() {
        if (worker != null || ctx == null) return;
        stopFlag = false;
        worker = new Thread(this, "vwhicar-hmi-probe");
        worker.setDaemon(true);
        worker.start();
    }

    void stop() {
        stopFlag = true;
        unregisterHooks();
        if (worker != null) {
            try { worker.interrupt(); } catch (Throwable ignored) {}
            worker = null;
        }
    }

    private synchronized void unregisterHooks() {
        try {
            if (dmFrontActive) {
                invokeDmShowDisplayables(false, "unregister");
                dmFrontActive = false;
                pendingDmFrontReassertMs = 0L;
            }
        } catch (Throwable ignored) {}
        try {
            if (dsiProxyRef != null && clsDisplayMgmt != null && dmInterceptorProxy != null) {
                HmiReflect.unregisterDsiInterceptor(dsiProxyRef, false, clsDisplayMgmt, 0, dmInterceptorProxy);
            }
        } catch (Throwable ignored) {}
        dmInterceptorProxy = null;
        dmSvc = null;
        mDmShowDisplayables = null;
        mDmSetCropping = null;

        try {
            if (esamService != null && esamListenerProxy != null) {
                Method rm = HmiReflect.findMethodByNameAndArity(esamService.getClass(), "unregisterEsamChangeListener", 1);
                if (rm != null) rm.invoke(esamService, new Object[] { esamListenerProxy });
            }
        } catch (Throwable ignored) {}
        esamListenerProxy = null;

        try {
            if (powerStateService != null && powerStateListenerProxy != null) {
                Method rm = HmiReflect.findMethodByNameAndArity(powerStateService.getClass(), "removeListener", 1);
                if (rm != null) rm.invoke(powerStateService, new Object[] { powerStateListenerProxy });
            }
        } catch (Throwable ignored) {}
        powerStateListenerProxy = null;

        try {
            if (clampSignalService != null && clampSignalListenerProxy != null) {
                Method rm = HmiReflect.findMethodByNameAndArity(clampSignalService.getClass(), "removeListener", 1);
                if (rm != null) rm.invoke(clampSignalService, new Object[] { clampSignalListenerProxy });
            }
        } catch (Throwable ignored) {}
        clampSignalListenerProxy = null;

        try {
            mirrorLinkHider.stop();
        } catch (Throwable ignored) {}
    }

    ClassLoader getHmiClassLoader() {
        if (hmiClassLoader == null) {
            hmiClassLoader = HmiReflect.resolveHmiClassLoader(ctx);
        }
        return hmiClassLoader;
    }

    String getSummary() { return summary; }
    String getCurrentView() { return currentView; }
    String getStageViewName() { return currentView; }
    boolean isPowerOff() { return powerOff; }
    String getPowerStateDetail() { return powerStateDetail; }
    boolean isBacklightOffPaused() { return backlightOffPaused; }
    boolean isClamp15Active() { return clamp15Active; }
    boolean isClampSActive() { return clampSActive; }
    boolean isBacklightOn() { return backlightOn; }
    int getRawPmState() { return rawPmState; }
    int getRawHmiState() { return rawHmiState; }
    boolean isOverlayOccluded() { return fullOverlayOccluded; }
    String getOverlayReason() { return fullOverlayReason; }
    boolean isFloatingOverlayActive() { return floatingOverlayActive; }
    String getFloatingOverlayReason() { return floatingOverlayReason; }
    boolean isClimatePushupActive() { return climatePushupActive; }
    String getClimatePushupReason() { return climatePushupReason; }
    boolean hasSeenShowDisplayables() { return seenShowDisplayables; }
    boolean isDisplay59Visible() { return display59Visible; }
    int getViewState59() { return viewState59; }
    int getCrop59X() { return crop59X; }
    int getCrop59Y() { return crop59Y; }
    int getCrop59W() { return crop59W; }
    int getCrop59H() { return crop59H; }
    String getCarlifeSwapDiag() { return carlifeSwapDiag; }
    MirrorLinkHider getMirrorLinkHider() { return mirrorLinkHider; }
    String getMirrorLinkHideStatus() { return mirrorLinkHider.getStatusSummary(); }
    boolean hasHomeButtonRect() { return hasHomeBtnRect; }
    int getHomeBtnX() { return homeBtnX; }
    int getHomeBtnY() { return homeBtnY; }
    int getHomeBtnW() { return homeBtnW; }
    int getHomeBtnH() { return homeBtnH; }

    void pollState() {
        pollState(System.currentTimeMillis());
    }

    void pollState(long nowMs) {
        flushPendingBigTileCrop(nowMs);
        pollViewChange();
        pollOverlayAndPopupState();
        pollPowerBackupState(nowMs);
        syncDmFrontState(nowMs);
        mirrorLinkHider.poll(nowMs);
    }

    void pollViewChange() {
        Object dm = desktopMgr;
        if (dm == null) return;
        if (!hasHomeBtnRect && homeBtnProbeAttempts < 15) {
            homeBtnProbeAttempts++;
            discoverHomeButtonRect();
        }
        String vn = null;
        try {
            Object mapObj = HmiReflect.readField(dm, "screenAreaDudes");
            if (mapObj instanceof Map) {
                vn = readAreaCurrentViewNoCreate((Map) mapObj, "ScreenAreaStage", false);
            }
            if (vn == null) {
                Object res = HmiReflect.invokeZeroArg(dm, "getCurrentViewName");
                if (res != null) {
                    String s = res.toString().trim();
                    if (s.length() > 0) vn = s;
                }
            }
        } catch (Throwable ignored) {}

        if (vn != null && !vn.equals(currentView)) {
            String prev = currentView;
            currentView = vn;
            ProbeLog.log("[STAGE_VIEW] " + prev + " -> " + vn);
            EventCallback cb = callback;
            if (cb != null) {
                try {
                    cb.onStageViewChanged(prev, vn);
                } catch (Throwable ignored) {}
            }
        }
    }

    synchronized void pollOverlayAndPopupState() {
        String fullReason = null;
        String floatReason = null;
        String pushupReason = null;
        boolean displayOffPopupDetected = false;

        Object psm = popupStackMgr;
        if (psm != null) {
            try {
                String upmost = null;
                if (mGetUpmostPopup != null) {
                    Object u = mGetUpmostPopup.invoke(psm, new Object[0]);
                    if (u != null) upmost = u.toString();
                }
                if (DISPLAY_OFF_POPUP.equals(upmost)) {
                    displayOffPopupDetected = true;
                } else {
                    boolean touchThrough = true;
                    if (mIsTouchThrough != null) {
                        Object tt = mIsTouchThrough.invoke(psm, new Object[0]);
                        touchThrough = HmiReflect.toBool(tt, true);
                    } else {
                        Object blk = HmiReflect.readField(psm, "nrOfBlockingPopups");
                        touchThrough = (HmiReflect.toInt(blk, 0) <= 0);
                    }
                    if (!touchThrough) {
                        floatReason = "popup:" + ((upmost != null && upmost.length() > 0) ? upmost : "blocking");
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (!displayOffPopupDetected) {
            String[] esamResult = inspectVisibleEsamMembers();
            if (fullReason == null && esamResult[0] != null) {
                fullReason = esamResult[0];
            }
            if (floatReason == null && esamResult[1] != null) {
                floatReason = esamResult[1];
            }
            if (esamResult[2] != null) {
                pushupReason = esamResult[2];
            }
        }

        if (!displayOffPopupDetected && desktopMgr != null) {
            try {
                Object mapObj = HmiReflect.readField(desktopMgr, "screenAreaDudes");
                if (mapObj instanceof Map) {
                    Map dudes = (Map) mapObj;
                    if (fullReason == null) {
                        for (int i = 0; i < VIEW_OCCLUDING_SCREEN_AREAS.length; i++) {
                            String area = VIEW_OCCLUDING_SCREEN_AREAS[i];
                            String vn = readAreaCurrentViewNoCreate(dudes, area, true);
                            if (vn != null) {
                                fullReason = area + ":" + vn;
                                break;
                            }
                        }
                    }
                    if (floatReason == null) {
                        for (int i = 0; i < FLOATING_OVERLAY_SCREEN_AREAS.length; i++) {
                            String area = FLOATING_OVERLAY_SCREEN_AREAS[i];
                            String vn = readAreaCurrentViewNoCreate(dudes, area, true);
                            if (vn != null) {
                                floatReason = area + ":" + vn;
                                break;
                            }
                        }
                        if (floatReason == null && psm == null) {
                            String pvn = readAreaCurrentViewNoCreate(dudes, "ScreenAreaPopup", true);
                            if (DISPLAY_OFF_POPUP.equals(pvn)) {
                                displayOffPopupDetected = true;
                            } else if (pvn != null) {
                                floatReason = "ScreenAreaPopup:" + pvn;
                            }
                        }
                    }
                    if (pushupReason == null) {
                        for (int i = 0; i < SEAT_SUB_AREAS.length; i++) {
                            String subArea = SEAT_SUB_AREAS[i];
                            String vn = readAreaCurrentViewNoCreate(dudes, subArea, false);
                            if (vn != null) {
                                pushupReason = subArea + ":" + vn;
                                break;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (powerTarget != null) {
            try {
                if (fullReason == null) {
                    Object rvc = HmiReflect.readField(powerTarget, "rvcOpsIsActive");
                    if (HmiReflect.toBool(rvc, false)) {
                        fullReason = "rvc_ops";
                    }
                }
                if (floatReason == null) {
                    Object clima = HmiReflect.readField(powerTarget, "climaContextIsActive");
                    if (HmiReflect.toBool(clima, false)) {
                        floatReason = "climate_ctx";
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (displayOffPopupDetected) {
            updatePowerState(true, UdpTouchForwarder.POWER_REASON_DISPLAY, 0, "popup:" + DISPLAY_OFF_POPUP);
        }

        boolean newFull = (fullReason != null);
        String newFullStr = (fullReason != null) ? fullReason : "none";
        boolean newFloat = (floatReason != null);
        String newFloatStr = (floatReason != null) ? floatReason : "none";
        boolean newPushup = (pushupReason != null);
        String newPushupStr = (pushupReason != null) ? pushupReason : "none";

        boolean changed = (newFull != fullOverlayOccluded) || !newFullStr.equals(fullOverlayReason)
            || (newFloat != floatingOverlayActive) || !newFloatStr.equals(floatingOverlayReason)
            || (newPushup != climatePushupActive) || !newPushupStr.equals(climatePushupReason);

        if (changed) {
            fullOverlayOccluded = newFull;
            fullOverlayReason = newFullStr;
            floatingOverlayActive = newFloat;
            floatingOverlayReason = newFloatStr;
            climatePushupActive = newPushup;
            climatePushupReason = newPushupStr;
            ProbeLog.log("[OVERLAY] full=" + newFull + "(" + newFullStr + ") float=" + newFloat
                + "(" + newFloatStr + ") pushup=" + newPushup + "(" + newPushupStr + ")");
            syncDmFrontState(System.currentTimeMillis());
            EventCallback cb = callback;
            if (cb != null) {
                try {
                    cb.onOverlayOcclusionChanged(newFull, newFullStr, newPushup, newPushupStr);
                } catch (Throwable ignored) {}
            }
        }
    }

    private String[] inspectVisibleEsamMembers() {
        String[] res = new String[3];
        Object diag = esamDiagService;
        Method gm = mGetVisibleEsam;
        if (diag != null && gm != null) {
            try {
                Object vis = gm.invoke(diag, new Object[0]);
                if (vis instanceof Collection) {
                    Iterator it = ((Collection) vis).iterator();
                    while (it.hasNext()) {
                        Object o = it.next();
                        if (o != null) classifyEsamMember(o.toString(), res);
                    }
                    return res;
                } else if (vis instanceof String[]) {
                    String[] arr = (String[]) vis;
                    for (int i = 0; i < arr.length; i++) {
                        if (arr[i] != null) classifyEsamMember(arr[i], res);
                    }
                    return res;
                }
            } catch (Throwable ignored) {}
        }

        Object svc = esamService;
        Method iv = mIsEsamVisible;
        if (svc != null && iv != null) {
            try {
                for (int i = 0; i < VIEW_OCCLUDING_ESAM_MEMBERS.length && res[0] == null; i++) {
                    Object r = iv.invoke(svc, new Object[] { VIEW_OCCLUDING_ESAM_MEMBERS[i] });
                    if (HmiReflect.toBool(r, false)) {
                        res[0] = "esam:" + VIEW_OCCLUDING_ESAM_MEMBERS[i];
                    }
                }
                for (int i = 0; i < FLOATING_OVERLAY_ESAM_MEMBERS.length && res[1] == null; i++) {
                    Object r = iv.invoke(svc, new Object[] { FLOATING_OVERLAY_ESAM_MEMBERS[i] });
                    if (HmiReflect.toBool(r, false)) {
                        res[1] = "esam:" + FLOATING_OVERLAY_ESAM_MEMBERS[i];
                    }
                }
                for (int i = 0; i < CLIMATE_PUSHUP_ESAM_MEMBERS.length && res[2] == null; i++) {
                    Object r = iv.invoke(svc, new Object[] { CLIMATE_PUSHUP_ESAM_MEMBERS[i] });
                    if (HmiReflect.toBool(r, false)) {
                        res[2] = "esam:" + CLIMATE_PUSHUP_ESAM_MEMBERS[i];
                    }
                }
            } catch (Throwable ignored) {}
        }
        return res;
    }

    static void classifyEsamMember(String name, String[] out) {
        if (name == null || name.length() == 0) return;
        if (name.indexOf("EsamMember.ClimateBar.") == 0) {
            if (out[2] == null) out[2] = "esam:" + name;
            return;
        }
        if (name.indexOf("SpaceGesture") >= 0 || name.indexOf("ContentProcessor") >= 0
                || name.indexOf("Homebutton") >= 0) {
            return;
        }
        if (name.indexOf("EsamMember.Parking.") == 0
                || name.indexOf("EsamMember.Phone.") == 0
                || name.indexOf("EsamMember.SpeechGeneral.") == 0) {
            if (out[0] == null) out[0] = "esam:" + name;
            return;
        }
        if (name.indexOf("EsamMember.Popups.") == 0
                || name.indexOf("EsamMember.Climate.") == 0
                || name.indexOf("EsamMember.CarAmbienceLight.") == 0
                || name.indexOf("EsamMember.CarESC.") == 0
                || name.indexOf("EsamMember.CarFPA.") == 0
                || name.indexOf("EsamMember.CarFPKSetup.") == 0
                || name.indexOf("EsamMember.CarUGDO.") == 0
                || name.indexOf("EsamMember.FavoritesConfiguration.") == 0
                || name.indexOf("EsamMember.GridMenu.") == 0) {
            if (out[1] == null) out[1] = "esam:" + name;
        }
    }

    void pollPowerBackupState(long nowMs) {
        Object pt = powerTarget;
        if (pt == null) {
            checkOptionalClamp15Off(nowMs);
            return;
        }
        try {
            Object dph = displayPowerHandler;
            if (dph == null) {
                dph = HmiReflect.invokeZeroArg(pt, "getDisplayPowerHandler");
                if (dph != null) displayPowerHandler = dph;
            }

            Boolean dispState = null;
            if (dph != null) {
                Object ds = HmiReflect.readField(dph, "displayState");
                if (ds instanceof Boolean) dispState = (Boolean) ds;
            }
            Object blObj = HmiReflect.readField(pt, "backlightOn");
            Boolean blOn = (blObj instanceof Boolean) ? (Boolean) blObj : null;
            Object dnmObj = HmiReflect.readField(pt, "displayNightMode");
            Boolean dnm = (dnmObj instanceof Boolean) ? (Boolean) dnmObj : null;
            Object lockObj = HmiReflect.readField(pt, "isCarLockActive");
            Boolean carLock = (lockObj instanceof Boolean) ? (Boolean) lockObj : null;
            Object pmObj = HmiReflect.readField(pt, "powerManagementState");
            Integer pmState = (pmObj instanceof Number) ? new Integer(((Number) pmObj).intValue()) : null;
            Object hmiObj = HmiReflect.readField(pt, "hmiState");
            Integer hmiSt = (hmiObj instanceof Number) ? new Integer(((Number) hmiObj).intValue()) : null;
            Object c15Obj = HmiReflect.readField(pt, "valueClamp15");
            Boolean c15 = (c15Obj instanceof Boolean) ? (Boolean) c15Obj : null;
            Object csObj = HmiReflect.readField(pt, "valueClampS");
            Boolean cs = (csObj instanceof Boolean) ? (Boolean) csObj : null;

            if (blOn != null) backlightOn = blOn.booleanValue();
            if (dnm != null) displayNightMode = dnm.booleanValue();
            if (pmState != null) rawPmState = pmState.intValue();
            if (hmiSt != null) rawHmiState = hmiSt.intValue();
            if (c15 != null) clamp15Active = c15.booleanValue();
            if (cs != null) clampSActive = cs.booleanValue();

            String sig = "disp=" + dispState + ",bl=" + blOn + ",night=" + dnm
                + ",pm=" + pmState + ",hmi=" + hmiSt + ",c15=" + c15 + ",cS=" + cs + ",lock=" + carLock;
            if (!sig.equals(lastPowerRawSig)) {
                if (lastPowerRawSig.length() > 0) {
                    ProbeLog.log("[POWER_RAW] " + sig);
                }
                lastPowerRawSig = sig;
            }

            boolean lockAct = (carLock != null && carLock.booleanValue());
            boolean pmOff = (pmState != null && (pmState.intValue() == 0 || pmState.intValue() == 2
                || pmState.intValue() == 4 || pmState.intValue() == 9));
            boolean dispOff = (dispState != null && !dispState.booleanValue());
            boolean blOff = (blOn != null && !blOn.booleanValue());
            boolean tempNightScreenOff = displayNightMode && blOff && clampSActive && !lockAct && !pmOff;

            if (!clampSActive) {
                updatePowerState(true, UdpTouchForwarder.POWER_REASON_CLAMP, 0, "poll:ClampS=false");
                return;
            }
            if (lockAct) {
                updatePowerState(true, UdpTouchForwarder.POWER_REASON_POWER_STATE, 0, "poll:isCarLockActive=true");
                return;
            }
            if (pmOff) {
                updatePowerState(true, UdpTouchForwarder.POWER_REASON_POWER_STATE, pmState.intValue(), "poll:pmState=" + pmState.intValue());
                return;
            }
            if (dispOff && !tempNightScreenOff) {
                updatePowerState(true, UdpTouchForwarder.POWER_REASON_DISPLAY, 0, "poll:displayState=false");
                return;
            }

            if (checkOptionalClamp15Off(nowMs)) {
                return;
            }

            if (blOff && !powerOff) {
                updateBacklightOff(true, displayNightMode ? "backlight=false(nightMode)" : "backlight=false");
                return;
            }
            if (backlightOffPaused && backlightOn && !powerOff) {
                updateBacklightOff(false, "backlight=true");
            }

            if (powerOff) {
                boolean dispOk = (dispState == null || dispState.booleanValue());
                boolean pmOk = (pmState == null || pmState.intValue() == 1);
                boolean c15Ok = (!flagPowerOffOnClamp15.exists() || clamp15Active);
                boolean hasPositive = (dispState != null && dispState.booleanValue())
                    || (pmState != null && pmState.intValue() == 1);
                if (hasPositive && dispOk && !lockAct && pmOk && clampSActive && c15Ok) {
                    int raw = (pmState != null) ? pmState.intValue() : 1;
                    updatePowerState(false, UdpTouchForwarder.POWER_REASON_POWER_STATE, raw, "poll:ON");
                }
            }
        } catch (Throwable ignored) {}
    }

    private boolean checkOptionalClamp15Off(long nowMs) {
        if (flagPowerOffOnClamp15.exists() && !clamp15Active) {
            if (clamp15OffSinceMs <= 0L) {
                clamp15OffSinceMs = nowMs;
            } else if ((nowMs - clamp15OffSinceMs) >= CLAMP15_OFF_DEBOUNCE_MS) {
                updatePowerState(true, UdpTouchForwarder.POWER_REASON_CLAMP, 15, "Clamp15=false(opt)");
                return true;
            }
        } else {
            clamp15OffSinceMs = 0L;
        }
        return false;
    }

    private static String readAreaCurrentViewNoCreate(Map dudes, String areaName, boolean checkIsVisible) {
        if (dudes == null || areaName == null) return null;
        try {
            Object dude = dudes.get(areaName);
            if (dude == null) return null;
            if (checkIsVisible) {
                Object vis = HmiReflect.invokeZeroArg(dude, "isVisible");
                if (vis instanceof Boolean && !((Boolean) vis).booleanValue()) {
                    return null;
                }
            }
            Object vn = HmiReflect.invokeZeroArg(dude, "getCurrentViewName");
            if (vn == null) return null;
            String s = vn.toString().trim();
            return (s.length() > 0) ? s : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    synchronized void updatePowerState(boolean off, int reason, int rawState, String detail) {
        String label = (off ? "OFF(" : "ON(") + detail + ")";
        powerStateDetail = label;
        if (off) {
            backlightOffPaused = false;
        }
        if (off == powerOff) return;
        powerOff = off;
        ProbeLog.log("[POWER] state -> " + label + " reason=" + reason + " raw=" + rawState);
        syncDmFrontState(System.currentTimeMillis());
        EventCallback cb = callback;
        if (cb != null) {
            try {
                cb.onPowerStateChanged(off, reason, rawState, detail);
            } catch (Throwable ignored) {}
        }
    }

    synchronized void updateBacklightOff(boolean off, String detail) {
        if (powerOff && off) return;
        if (off == backlightOffPaused) return;
        backlightOffPaused = off;
        ProbeLog.log("[POWER] temporary screen-off pause -> " + off + " (" + detail + ")");
        syncDmFrontState(System.currentTimeMillis());
        EventCallback cb = callback;
        if (cb != null) {
            try {
                cb.onBacklightOffChanged(off, detail);
            } catch (Throwable ignored) {}
        }
    }

    synchronized void handleSetCropping59(int destX, int destY, int destW, int destH) {
        handleSetCropping59(destX, destY, destW, destH, System.currentTimeMillis());
    }

    synchronized void handleSetCropping59(int destX, int destY, int destW, int destH, long nowMs) {
        if (destW <= 0 || destH <= 0) {
            hasPendingBigTileCrop = false;
            viewState59 = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
            ProbeLog.log("[DM_HOOK] setCropping(0, 59) -> empty (" + destW + "x" + destH + ") viewState=0");
            if (display59Visible) {
                notifyDisplay59Changed();
            }
            return;
        }
        if (destW < MIN_VALID_CROP59_W || destH < MIN_VALID_CROP59_H) {
            return;
        }
        int prevVs = viewState59;
        int vs = (destW < 1400 || destH < 640)
            ? UdpTouchForwarder.VIEW_STATE_BIGTILE
            : UdpTouchForwarder.VIEW_STATE_FULLSCREEN;

        if (vs == UdpTouchForwarder.VIEW_STATE_BIGTILE && prevVs == UdpTouchForwarder.VIEW_STATE_BIGTILE && hasCrop59) {
            if (destW < 800) {
                return;
            }
            int dx = destX - crop59X; if (dx < 0) dx = -dx;
            int dy = destY - crop59Y; if (dy < 0) dy = -dy;
            int dw = destW - crop59W; if (dw < 0) dw = -dw;
            int dh = destH - crop59H; if (dh < 0) dh = -dh;
            if (dx < BIGTILE_JITTER_PX && dy < BIGTILE_JITTER_PX
                    && dw < BIGTILE_JITTER_PX && dh < BIGTILE_JITTER_PX) {
                hasPendingBigTileCrop = false;
                return;
            }
            long dt = nowMs - lastBigTileCropMs;
            if (dt >= 0L && dt < BIGTILE_ANIM_DEBOUNCE_MS) {
                pendingCrop59X = destX;
                pendingCrop59Y = destY;
                pendingCrop59W = destW;
                pendingCrop59H = destH;
                hasPendingBigTileCrop = true;
                return;
            }
            hasPendingBigTileCrop = false;
            lastBigTileCropMs = nowMs;
        } else if (vs == UdpTouchForwarder.VIEW_STATE_BIGTILE) {
            hasPendingBigTileCrop = false;
            lastBigTileCropMs = nowMs;
        } else {
            hasPendingBigTileCrop = false;
        }

        commitCrop59(destX, destY, destW, destH, vs);
    }

    synchronized void flushPendingBigTileCrop(long nowMs) {
        if (!hasPendingBigTileCrop) return;
        if (!display59Visible || viewState59 != UdpTouchForwarder.VIEW_STATE_BIGTILE) {
            hasPendingBigTileCrop = false;
            return;
        }
        long dt = nowMs - lastBigTileCropMs;
        if (dt >= 0L && dt < BIGTILE_ANIM_DEBOUNCE_MS) {
            return;
        }
        int px = pendingCrop59X;
        int py = pendingCrop59Y;
        int pw = pendingCrop59W;
        int ph = pendingCrop59H;
        hasPendingBigTileCrop = false;
        int dx = px - crop59X; if (dx < 0) dx = -dx;
        int dy = py - crop59Y; if (dy < 0) dy = -dy;
        int dw = pw - crop59W; if (dw < 0) dw = -dw;
        int dh = ph - crop59H; if (dh < 0) dh = -dh;
        if (dx < BIGTILE_JITTER_PX && dy < BIGTILE_JITTER_PX
                && dw < BIGTILE_JITTER_PX && dh < BIGTILE_JITTER_PX) {
            return;
        }
        lastBigTileCropMs = nowMs;
        commitCrop59(px, py, pw, ph, UdpTouchForwarder.VIEW_STATE_BIGTILE);
    }

    private void commitCrop59(int destX, int destY, int destW, int destH, int vs) {
        crop59X = destX;
        crop59Y = destY;
        crop59W = destW;
        crop59H = destH;
        hasCrop59 = true;
        viewState59 = vs;
        ProbeLog.log("[DM_HOOK] setCropping(0, 59) -> (" + destX + "," + destY + ","
            + destW + "x" + destH + ") viewState=" + vs);
        if (display59Visible) {
            notifyDisplay59Changed();
        }
    }

    synchronized void handleShowDisplayables(int[] displayables) {
        seenShowDisplayables = true;
        boolean has59 = false;
        StringBuffer sb = new StringBuffer(32);
        sb.append('[');
        if (displayables != null) {
            for (int i = 0; i < displayables.length; i++) {
                if (i > 0) sb.append(',');
                sb.append(displayables[i]);
                if (displayables[i] == 59) has59 = true;
            }
        }
        sb.append(']');

        boolean prev = display59Visible;
        display59Visible = has59;
        if (has59) {
            if (!hasCrop59 || viewState59 == UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED) {
                viewState59 = (hasCrop59 && (crop59W < 1400 || crop59H < 640))
                    ? UdpTouchForwarder.VIEW_STATE_BIGTILE
                    : UdpTouchForwarder.VIEW_STATE_FULLSCREEN;
            }
        } else {
            hasPendingBigTileCrop = false;
            viewState59 = UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED;
        }
        if (prev != has59 || has59) {
            ProbeLog.log("[DM_HOOK] showDisplayables(0, " + sb.toString() + ") -> has59=" + has59
                + " rect=(" + crop59X + "," + crop59Y + "," + crop59W + "x" + crop59H + ")");
            notifyDisplay59Changed();
        }
    }

    private void notifyDisplay59Changed() {
        EventCallback cb = callback;
        if (cb != null) {
            try {
                cb.onDisplay59Changed(display59Visible, viewState59, crop59X, crop59Y, crop59W, crop59H);
            } catch (Throwable ignored) {}
        }
    }

    public void run() {
        if (delayMs > 0L) {
            try { Thread.sleep(delayMs); } catch (InterruptedException e) { return; }
        }
        if (stopFlag) return;

        int found = 0;
        try {
            hmiClassLoader = HmiReflect.resolveHmiClassLoader(ctx);

            for (int i = 0; i < PROBE_IFACES.length; i++) {
                String iface = PROBE_IFACES[i];
                try {
                    ServiceReference sr = ctx.getServiceReference(iface);
                    if (sr != null) {
                        Object svc = ctx.getService(sr);
                        found++;
                        if (DESKTOP_MGR_SVC.equals(iface) && svc != null) {
                            attachDesktopManager(svc);
                        }
                    }
                } catch (Throwable ignored) {}
            }

            discoverPopupStackManager();
            discoverEsamServices();
            discoverPowerManagement();
            installAslSystemPowerListeners();
            installDisplayManagementObserver();
            logStageAReadOnlyDiagnostics();
            mirrorLinkHider.install(hmiClassLoader);

            summary = "known=" + found
                + ",psm=" + (popupStackMgr != null) + ",esam=" + (esamDiagService != null || esamService != null)
                + ",pwr=" + (powerTarget != null) + ",dmHook=" + (dmInterceptorProxy != null);
        } catch (Throwable t) {
            summary = "err:" + t.toString();
        }
    }

    private void attachDesktopManager(Object svc) {
        desktopMgr = svc;
        discoverHomeButtonRect();
        pollViewChange();
    }

    private void discoverHomeButtonRect() {
        if (desktopMgr == null) return;
        try {
            Object mapObj = HmiReflect.readField(desktopMgr, "screenAreaDudes");
            if (!(mapObj instanceof Map)) return;
            Object homeDude = ((Map) mapObj).get("ScreenAreaHomeButton");
            if (homeDude == null) return;
            Object sa = HmiReflect.invokeZeroArg(homeDude, "getScreenArea");
            if (sa == null) return;

            int x = readWidgetInt(sa, "getAbsX", "get_x", "getX", "x", -1);
            int y = readWidgetInt(sa, "getAbsY", "get_y", "getY", "y", -1);
            int w = readWidgetInt(sa, "get_width", "getWidth", null, "width", -1);
            int h = readWidgetInt(sa, "get_height", "getHeight", null, "height", -1);
            if (x >= 0 && y >= 0 && w >= 40 && h >= 40 && w <= 260 && h <= 240
                    && (x + w) <= 1920 && (y + h) <= 1060) {
                homeBtnX = x;
                homeBtnY = y;
                homeBtnW = w;
                homeBtnH = h;
                hasHomeBtnRect = true;
                EventCallback cb = callback;
                if (cb != null) {
                    try { cb.onHomeButtonRectDiscovered(x, y, w, h); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
    }

    private static int readWidgetInt(Object widget, String fn1, String fn2, String fn3, String fld, int defVal) {
        if (fn1 != null) {
            Object r = HmiReflect.invokeZeroArg(widget, fn1);
            if (r instanceof Number) {
                int v = ((Number) r).intValue();
                if (v >= 0) return v;
            }
        }
        if (fn2 != null) {
            Object r = HmiReflect.invokeZeroArg(widget, fn2);
            if (r instanceof Number) {
                int v = ((Number) r).intValue();
                if (v >= 0) return v;
            }
        }
        if (fn3 != null) {
            Object r = HmiReflect.invokeZeroArg(widget, fn3);
            if (r instanceof Number) {
                int v = ((Number) r).intValue();
                if (v >= 0) return v;
            }
        }
        if (fld != null) {
            Object r = HmiReflect.readField(widget, fld);
            if (r instanceof Number) {
                int v = ((Number) r).intValue();
                if (v >= 0) return v;
            }
        }
        return defVal;
    }

    private void discoverPopupStackManager() {
        if (ctx == null) return;
        try {
            ServiceReference sr = ctx.getServiceReference(POPUP_STACK_SVC);
            if (sr != null) {
                Object svc = ctx.getService(sr);
                if (svc != null) {
                    popupStackMgr = svc;
                    mIsTouchThrough = HmiReflect.findMethodByNameAndArity(svc.getClass(), "isTouchThrough", 0);
                    mGetUpmostPopup = HmiReflect.findMethodByNameAndArity(
                        svc.getClass(), "getNameOfUpmostPopupViewHandler", 0);
                }
            }
        } catch (Throwable ignored) {}
    }

    private void discoverEsamServices() {
        if (ctx == null) return;
        try {
            ServiceReference srDiag = ctx.getServiceReference(ESAM_DIAG_SVC);
            if (srDiag != null) {
                Object svc = ctx.getService(srDiag);
                if (svc != null) {
                    esamDiagService = svc;
                    mGetVisibleEsam = HmiReflect.findMethodByNameAndArity(svc.getClass(), "getVisibleEsamMembers", 0);
                }
            }
        } catch (Throwable ignored) {}

        try {
            ServiceReference srSvc = ctx.getServiceReference(ESAM_SVC);
            if (srSvc != null) {
                Object svc = ctx.getService(srSvc);
                if (svc != null) {
                    esamService = svc;
                    mIsEsamVisible = HmiReflect.findMethodByNameAndArity(svc.getClass(), "isEsamMemberVisible", 1);
                    Method regM = HmiReflect.findMethodByNameAndArity(svc.getClass(), "registerEsamChangeListener", 1);
                    if (regM != null) {
                        Class lsnIface = regM.getParameterTypes()[0];
                        if (lsnIface != null && lsnIface.isInterface()) {
                            ClassLoader cl = lsnIface.getClassLoader();
                            if (cl == null) cl = getHmiClassLoader();
                            Object proxy = Proxy.newProxyInstance(cl, new Class[] { lsnIface },
                                new InvocationHandler() {
                                    public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                                        String mn = m.getName();
                                        if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                                        if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(p));
                                        if ("toString".equals(mn)) return "vwhicar.EsamChangeListenerProxy";
                                        if ("onEsamChanged".equals(mn)) {
                                            try { pollOverlayAndPopupState(); } catch (Throwable ignored) {}
                                        }
                                        return null;
                                    }
                                });
                            regM.invoke(svc, new Object[] { proxy });
                            esamListenerProxy = proxy;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            ProbeLog.log("[HMI_PROBE] EsamService hook err: " + HmiReflect.describeErr(t));
        }
    }

    private void discoverPowerManagement() {
        try {
            Class accCls = HmiReflect.loadClass(getHmiClassLoader(), SYSTEM_ACCESSOR_CLS);
            if (accCls != null) {
                Object pt = HmiReflect.invokeStaticZeroArg(accCls, "getPowerManagementTarget");
                if (pt != null) powerTarget = pt;
            }
        } catch (Throwable ignored) {}

        if (powerTarget == null && ctx != null) {
            try {
                ServiceReference sr = ctx.getServiceReference(POWER_TARGET_SVC);
                if (sr != null) {
                    Object svc = ctx.getService(sr);
                    if (svc != null) powerTarget = svc;
                }
            } catch (Throwable ignored) {}
        }

        if (powerTarget != null) {
            try {
                displayPowerHandler = HmiReflect.invokeZeroArg(powerTarget, "getDisplayPowerHandler");
                Object bl = HmiReflect.readField(powerTarget, "backlightOn");
                Object dnm = HmiReflect.readField(powerTarget, "displayNightMode");
                Object pm = HmiReflect.readField(powerTarget, "powerManagementState");
                Object hmi = HmiReflect.readField(powerTarget, "hmiState");
                Object c15 = HmiReflect.readField(powerTarget, "valueClamp15");
                Object cs = HmiReflect.readField(powerTarget, "valueClampS");
                if (bl instanceof Boolean) backlightOn = ((Boolean) bl).booleanValue();
                if (dnm instanceof Boolean) displayNightMode = ((Boolean) dnm).booleanValue();
                if (pm instanceof Number) rawPmState = ((Number) pm).intValue();
                if (hmi instanceof Number) rawHmiState = ((Number) hmi).intValue();
                if (c15 instanceof Boolean) clamp15Active = ((Boolean) c15).booleanValue();
                if (cs instanceof Boolean) clampSActive = ((Boolean) cs).booleanValue();
            } catch (Throwable ignored) {}
        }
    }

    private void installAslSystemPowerListeners() {
        Object sysApi = null;
        try {
            Class facCls = HmiReflect.loadClass(getHmiClassLoader(), ASL_SYSTEM_FACTORY_CLS);
            if (facCls != null) sysApi = HmiReflect.invokeStaticZeroArg(facCls, "getSystemApi");
        } catch (Throwable ignored) {}

        if (sysApi == null && ctx != null) {
            try {
                ServiceReference sr = ctx.getServiceReference(ASL_SYSTEM_API_SVC);
                if (sr != null) sysApi = ctx.getService(sr);
            } catch (Throwable ignored) {}
        }
        if (sysApi == null) return;

        try {
            Object pss = HmiReflect.invokeZeroArg(sysApi, "getPowerStateService");
            if (pss != null) {
                Method addM = HmiReflect.findMethodByNameAndArity(pss.getClass(), "addListener", 1);
                if (addM != null) {
                    Class lsnIface = addM.getParameterTypes()[0];
                    if (lsnIface != null && lsnIface.isInterface()) {
                        ClassLoader cl = lsnIface.getClassLoader();
                        if (cl == null) cl = getHmiClassLoader();
                        Object proxy = Proxy.newProxyInstance(cl, new Class[] { lsnIface },
                            new InvocationHandler() {
                                public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                                    String mn = m.getName();
                                    if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                                    if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(p));
                                    if ("toString".equals(mn)) return "vwhicar.PowerStateListenerProxy";
                                    if ("onNewPowerState".equals(mn) && args != null && args.length >= 1) {
                                        int st = HmiReflect.toInt(args[0], -1);
                                        if (st != rawPowerState) {
                                            ProbeLog.log("[POWER_RAW] PowerStateService " + rawPowerState + " -> " + st);
                                            rawPowerState = st;
                                        }
                                        if (st == 0 || st == 1) {
                                            updatePowerState(true, UdpTouchForwarder.POWER_REASON_POWER_STATE, st, "PowerState=" + st);
                                        } else if (st == 2) {
                                            updatePowerState(false, UdpTouchForwarder.POWER_REASON_POWER_STATE, st, "PowerState=ON");
                                        }
                                    }
                                    return null;
                                }
                            });
                        addM.invoke(pss, new Object[] { proxy });
                        powerStateService = pss;
                        powerStateListenerProxy = proxy;
                    }
                }
            }
        } catch (Throwable ignored) {}

        try {
            Object css = HmiReflect.invokeZeroArg(sysApi, "getClampSignalService");
            if (css != null) {
                Method addM = HmiReflect.findMethodByNameAndArity(css.getClass(), "addListener", 1);
                if (addM != null) {
                    Class lsnIface = addM.getParameterTypes()[0];
                    if (lsnIface != null && lsnIface.isInterface()) {
                        ClassLoader cl = lsnIface.getClassLoader();
                        if (cl == null) cl = getHmiClassLoader();
                        Object proxy = Proxy.newProxyInstance(cl, new Class[] { lsnIface },
                            new InvocationHandler() {
                                public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                                    String mn = m.getName();
                                    if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                                    if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(p));
                                    if ("toString".equals(mn)) return "vwhicar.ClampSignalListenerProxy";
                                    if ("onClampSValueChanged".equals(mn) && args != null && args.length >= 1) {
                                        boolean active = HmiReflect.toBool(args[0], true);
                                        if (active != clampSActive) {
                                            clampSActive = active;
                                        }
                                        if (!active) {
                                            updatePowerState(true, UdpTouchForwarder.POWER_REASON_CLAMP, 0, "ClampS=false");
                                        } else {
                                            updatePowerState(false, UdpTouchForwarder.POWER_REASON_CLAMP, 1, "ClampS=true");
                                        }
                                    } else if ("onClamp15ValueChanged".equals(mn) && args != null && args.length >= 1) {
                                        boolean active = HmiReflect.toBool(args[0], true);
                                        if (active != clamp15Active) {
                                            clamp15Active = active;
                                        }
                                        if (active) {
                                            clamp15OffSinceMs = 0L;
                                            if (powerOff && flagPowerOffOnClamp15.exists() && clampSActive) {
                                                updatePowerState(false, UdpTouchForwarder.POWER_REASON_CLAMP, 15, "Clamp15=true");
                                            }
                                        }
                                    }
                                    return null;
                                }
                            });
                        addM.invoke(css, new Object[] { proxy });
                        clampSignalService = css;
                        clampSignalListenerProxy = proxy;
                    }
                }
            }
        } catch (Throwable ignored) {}
    }

    private void installDisplayManagementObserver() {
        try {
            ClassLoader cl = getHmiClassLoader();
            Object dsiProxy = HmiReflect.resolveDsiProxy(ctx, cl);
            Class dmCls = HmiReflect.loadClass(cl, DSI_DISPLAY_MGMT_CLS);
            Class intIface = HmiReflect.loadClass(cl, HmiReflect.DSI_PROXY_INTERCEPTOR_CLS);
            if (dsiProxy == null || dmCls == null || intIface == null) return;

            dmTypeIdx = HmiReflect.resolveDsiTypeIndex(cl, DSI_DISPLAY_MGMT_CLS);
            dmMidSwitchPower = HmiReflect.resolveMethodIndex(dsiProxy, cl, false, dmTypeIdx, "switchDisplayPower",
                new Class[] { Integer.TYPE, Integer.TYPE });
            dmMidSetCropping = HmiReflect.resolveMethodIndex(dsiProxy, cl, false, dmTypeIdx, "setCropping",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE,
                              Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE });
            dmMidShowDisplayables = HmiReflect.resolveMethodIndex(dsiProxy, cl, false, dmTypeIdx, "showDisplayables",
                new Class[] { Integer.TYPE, int[].class, Integer.TYPE });
            if (dmMidShowDisplayables < 0) {
                dmMidShowDisplayables = HmiReflect.resolveMethodIndex(dsiProxy, cl, false, dmTypeIdx, "showDisplayables",
                    new Class[] { Integer.TYPE, int[].class });
            }

            final ClassLoader hmiCl = cl;
            ClassLoader proxyCl = intIface.getClassLoader();
            if (proxyCl == null) proxyCl = cl;
            Object proxy = Proxy.newProxyInstance(proxyCl, new Class[] { intIface },
                new InvocationHandler() {
                    public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                        String mn = m.getName();
                        if ("equals".equals(mn)) return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                        if ("hashCode".equals(mn)) return new Integer(System.identityHashCode(p));
                        if ("toString".equals(mn)) return "vwhicar.DisplayMgmtObserver";
                        if ("before".equals(mn) && args != null && args.length >= 4) {
                            try {
                                int methodId = HmiReflect.toInt(args[2], -1);
                                Object[] callArgs = (args[3] instanceof Object[]) ? (Object[]) args[3] : null;
                                onDisplayManagementCall(hmiCl, methodId, callArgs);
                            } catch (Throwable ignored) {}
                            return Boolean.TRUE;
                        }
                        return null;
                    }
                });

            if (HmiReflect.registerDsiInterceptor(dsiProxy, false, dmCls, 0, proxy)) {
                dsiProxyRef = dsiProxy;
                clsDisplayMgmt = dmCls;
                dmInterceptorProxy = proxy;
                ensureDisplayMgmtServiceBound();
                ProbeLog.log("[DM_HOOK] Read-only DSIDisplayManagement observer registered OK (typeIdx=" + dmTypeIdx + ")");
            }
        } catch (Throwable t) {
            ProbeLog.log("[DM_HOOK] observer install err: " + HmiReflect.describeErr(t));
        }
    }

    private void onDisplayManagementCall(ClassLoader hmiCl, int methodId, Object[] callArgs) {
        if (selfDmCall || callArgs == null) return;
        String resolved = null;
        if (methodId >= 0 && methodId == dmMidSwitchPower) {
            resolved = "switchDisplayPower";
        } else if (methodId >= 0 && methodId == dmMidSetCropping) {
            resolved = "setCropping";
        } else if (methodId >= 0 && methodId == dmMidShowDisplayables) {
            resolved = "showDisplayables";
        } else {
            resolved = HmiReflect.resolveRuntimeMethodName(hmiCl, false, dmTypeIdx, methodId);
        }
        if (dmHookSeenLogCount < 5) {
            dmHookSeenLogCount++;
            ProbeLog.log("[DM_HOOK] seen #" + dmHookSeenLogCount + " mid=" + methodId
                + " -> " + resolved + " argc=" + callArgs.length);
        }
        if (resolved == null) return;

        if ("switchDisplayPower".equals(resolved) && callArgs.length >= 2) {
            int dispId = HmiReflect.toInt(callArgs[0], -1);
            int pwr = HmiReflect.toInt(callArgs[1], -1);
            if (dispId == 0 && pwr == 0) {
                if (displayNightMode && clampSActive && rawPowerState == 2) {
                    updateBacklightOff(true, "switchDisplayPower(0,0)+nightMode");
                } else {
                    updatePowerState(true, UdpTouchForwarder.POWER_REASON_DISPLAY, 0, "switchDisplayPower(0,0)");
                }
            } else if (dispId == 0 && pwr == 1) {
                if (backlightOffPaused) {
                    updateBacklightOff(false, "switchDisplayPower(0,1)");
                }
                if (powerOff) {
                    updatePowerState(false, UdpTouchForwarder.POWER_REASON_DISPLAY, 1, "switchDisplayPower(0,1)");
                }
            }
        } else if ("setCropping".equals(resolved) && callArgs.length >= 10) {
            int dispId = HmiReflect.toInt(callArgs[0], -1);
            int displayable = HmiReflect.toInt(callArgs[1], -1);
            if (dispId == 0 && displayable == 59) {
                maybeFixSetCropping59Args(callArgs);
                int destX = HmiReflect.toInt(callArgs[6], 0);
                int destY = HmiReflect.toInt(callArgs[7], 0);
                int destW = HmiReflect.toInt(callArgs[8], 0);
                int destH = HmiReflect.toInt(callArgs[9], 0);
                handleSetCropping59(destX, destY, destW, destH);
            }
        } else if ("showDisplayables".equals(resolved) && callArgs.length >= 2) {
            int dispId = HmiReflect.toInt(callArgs[0], -1);
            if (dispId == 0 && callArgs[1] instanceof int[]) {
                maybePromoteShowDisplayablesArgs(callArgs, System.currentTimeMillis());
                handleShowDisplayables((int[]) callArgs[1]);
            } else if (dispId == 4 && callArgs[1] instanceof int[]) {
                // Strictly read-only observation for Display 4 instrument cluster map context
                handleDisplay4ShowDisplayables((int[]) callArgs[1]);
            }
        }
    }

    private void logStageAReadOnlyDiagnostics() {
        try {
            ServiceReference[] refs = ctx.getServiceReferences("org.dsi.ifc.carlife.DSICarlife", null);
            existingCarlifeServices = (refs != null) ? refs.length : 0;
            ProbeLog.log("[STAGE_A] Existing OSGi DSICarlife count=" + existingCarlifeServices);
        } catch (Throwable ignored) {}

        try {
            Class accCls = HmiReflect.loadClass(getHmiClassLoader(), SPI_GLOBAL_PROP_CLS);
            if (accCls != null) {
                Object inst = HmiReflect.invokeStaticZeroArg(accCls, "getInstance");
                if (inst != null) {
                    Object diag = HmiReflect.invokeZeroArg(inst, "isCarLifeDIAG");
                    Object swap = HmiReflect.invokeZeroArg(inst, "isCarLifeSWaP");
                    carlifeSwapDiag = "diag=" + diag + ",swap=" + swap;
                    ProbeLog.log("[STAGE_A] CarLife read-only flags: " + carlifeSwapDiag);
                }
            }
        } catch (Throwable ignored) {}
    }
}
