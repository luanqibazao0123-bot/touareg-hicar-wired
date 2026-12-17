package vwhicar;

import java.io.File;
import java.io.FileInputStream;

/**
 * Pure Java 1.4 (-jcl:foun11) touch zone & gesture state machine for VW Touareg CR7 (MH2p P2878).
 * Uses dedicated /tmp/hicar_* flags (zero conflict with touareg-iccoa or touareg-scrcpy).
 * Retains zero-stat 50Hz RAM flag cache, bottom climate/seat bar y>=830 zero-disturbance,
 * dynamic [16, 59] BigTile/Fullscreen rect tracking, 5-tap top-bar panic escape, and 300s auto-disarm.
 */
final class TouchZoneFilter {
    static final int MODE_OBSERVE = 0;
    static final int MODE_INTERCEPT = 1;
    static final int MODE_OFF = 2;

    static final int STATE_IDLE = 0;
    static final int STATE_CAPTURED = 1;
    static final int STATE_PASSTHROUGH = 2;

    static final int GESTURE_UNKNOWN = 0;
    static final int GESTURE_TAP = 1;
    static final int GESTURE_DOUBLETAP = 2;
    static final int GESTURE_RELEASE = 3;
    static final int GESTURE_PRESS = 4;
    static final int GESTURE_DRAG = 5;
    static final int GESTURE_FLICK = 6;
    static final int GESTURE_ROTATE = 7;
    static final int GESTURE_PRESS2 = 8;
    static final int GESTURE_DRAG2 = 9;
    static final int GESTURE_FLICK2 = 10;
    static final int GESTURE_ZOOM = 11;
    static final int GESTURE_RIGHTCLICK = 12;
    static final int GESTURE_COORDINATES = 13;
    static final int GESTURE_RAW2 = 14;
    static final int GESTURE_RAW2PLUS = 15;
    static final int GESTURE_LONGPRESS = 16;
    static final int GESTURE_FORCE_TAP = 17;
    static final int GESTURE_FORCE_PRESS = 18;
    static final int GESTURE_FORCE_RELEASE = 19;
    static final int GESTURE_TAP2 = 20;
    static final int GESTURE_DOUBLETAP2 = 21;

    static final int DEFAULT_X = 240;
    static final int DEFAULT_Y = 80;
    static final int DEFAULT_W = 1672;
    static final int DEFAULT_H = 748;
    static final int BOTTOM_CLIMATE_BAR_Y = 830;

    static final int DEFAULT_HOME_X = 990;
    static final int DEFAULT_HOME_Y = 840;
    static final int DEFAULT_HOME_W = 142;
    static final int DEFAULT_HOME_H = 160;

    static final long GESTURE_STALE_MS = 1500L;
    static final long LOST_TAIL_PRESS_MS = 350L;
    static final long RELEASE_GRACE_MS = 180L;
    static final long INTERCEPT_TIMEOUT_MS = 300000L;
    static final long HEARTBEAT_FRESH_MS = 4000L;
    static final long PANIC_WINDOW_MS = 3000L;
    static final int PANIC_TAP_TARGET = 5;

    static final class Decision {
        int mode;
        boolean swallow;
        boolean inZone;
        int relX;
        int relY;
        int prevState;
        int nextState;
        boolean autoDisarmedNow;
        boolean panicDisarmedNow;
        boolean dockHideTriggered;
        boolean homeHideTriggered;
        boolean quietLogging;
    }

    private final File flagIntercept;
    private final File flagRaw2;
    private final File flagOff;
    private final File fileRect;
    private final File flagDockAutoHide;
    private final File flagQuiet;
    private final File flagRequireHb;
    private final File fileVideoActive;

    private boolean flagCacheActive = false;
    private boolean cachedOff = false;
    private boolean cachedInterceptExists = false;
    private long cachedInterceptMod = -1L;
    private boolean cachedRaw2 = false;
    private boolean cachedDockAutoHide = false;
    private boolean cachedQuiet = false;
    private boolean cachedRequireHb = false;
    private boolean cachedHbExists = false;
    private long cachedHbMod = -1L;

    private int fileZoneX = DEFAULT_X;
    private int fileZoneY = DEFAULT_Y;
    private int fileZoneW = DEFAULT_W;
    private int fileZoneH = DEFAULT_H;
    private boolean hasFileRect = false;
    private long lastRectMod = -1L;

    private boolean dynamicRectActive = false;
    private int dynZoneX = DEFAULT_X;
    private int dynZoneY = DEFAULT_Y;
    private int dynZoneW = DEFAULT_W;
    private int dynZoneH = DEFAULT_H;

    private boolean homeBtnActive = true;
    private int homeBtnX = DEFAULT_HOME_X;
    private int homeBtnY = DEFAULT_HOME_Y;
    private int homeBtnW = DEFAULT_HOME_W;
    private int homeBtnH = DEFAULT_HOME_H;

    private int zoneX = DEFAULT_X;
    private int zoneY = DEFAULT_Y;
    private int zoneW = DEFAULT_W;
    private int zoneH = DEFAULT_H;

    private boolean native59Active = false;
    private boolean overlaySuspended = false;
    private String overlayReason = "none";
    private boolean powerOffActive = false;

    private int state = STATE_IDLE;
    private long lastEventMs = 0L;
    private long lastCapturedEndMs = 0L;

    private long interceptSeenFileMod = -1L;
    private long interceptArmedAtMs = 0L;
    private long autoDisarmedFileMod = -1L;
    private boolean lastAutoDisarmed = false;

    private int panicTapCount = 0;
    private long panicFirstTapMs = 0L;
    private boolean emergencyStopped = false;
    private boolean emergencyHadVideoActive = false;
    private boolean forceDeleteFailForTest = false;

    private long totalEvents = 0L;
    private long swallowedEvents = 0L;
    private long passedEvents = 0L;
    private long twoFingerEvents = 0L;
    private long dockHideCount = 0L;
    private long homeHideCount = 0L;
    private long panicDisarmCount = 0L;
    private long bottomBarPassCount = 0L;

    private int minX = 99999;
    private int maxX = -99999;
    private int minY = 99999;
    private int maxY = -99999;

    TouchZoneFilter(String tmpDir) {
        this.flagIntercept = new File(tmpDir, "hicar_probe_intercept");
        this.flagRaw2 = new File(tmpDir, "hicar_probe_raw2");
        this.flagOff = new File(tmpDir, "hicar_touch_off");
        this.fileRect = new File(tmpDir, "hicar_probe_rect");
        this.flagDockAutoHide = new File(tmpDir, "hicar_dock_autohide");
        this.flagQuiet = new File(tmpDir, "hicar_probe_quiet");
        this.flagRequireHb = new File(tmpDir, "hicar_require_hb");
        this.fileVideoActive = new File(tmpDir, "hicar_video_active");
    }

    private void recomputeEffectiveZone() {
        if (dynamicRectActive) {
            zoneX = dynZoneX;
            zoneY = dynZoneY;
            zoneW = dynZoneW;
            zoneH = dynZoneH;
        } else if (hasFileRect) {
            zoneX = fileZoneX;
            zoneY = fileZoneY;
            zoneW = fileZoneW;
            zoneH = fileZoneH;
        } else {
            zoneX = DEFAULT_X;
            zoneY = DEFAULT_Y;
            zoneW = DEFAULT_W;
            zoneH = DEFAULT_H;
        }
    }

    synchronized boolean setDynamicRect(boolean active, int x, int y, int w, int h) {
        if (!active) {
            if (!dynamicRectActive) return false;
            dynamicRectActive = false;
            recomputeEffectiveZone();
            ProbeLog.log("RECT dynamic cleared -> (" + zoneX + "," + zoneY + "," + zoneW + "x" + zoneH + ")");
            return true;
        }
        if (x < 0 || y < 0 || w < 100 || h < 100 || x >= 1920 || y >= 1020) {
            return false;
        }
        int clampedW = w;
        if ((x + clampedW) > 1920) {
            clampedW = 1920 - x;
        }
        int clampedH = h;
        if (y < BOTTOM_CLIMATE_BAR_Y && (y + clampedH) > BOTTOM_CLIMATE_BAR_Y) {
            clampedH = BOTTOM_CLIMATE_BAR_Y - y;
        } else if ((y + clampedH) > 1020) {
            clampedH = 1020 - y;
        }
        if (clampedW < 100 || clampedH < 100) {
            return false;
        }
        boolean changed = !dynamicRectActive || dynZoneX != x || dynZoneY != y
            || dynZoneW != clampedW || dynZoneH != clampedH;
        dynamicRectActive = true;
        dynZoneX = x;
        dynZoneY = y;
        dynZoneW = clampedW;
        dynZoneH = clampedH;
        recomputeEffectiveZone();
        if (changed) {
            ProbeLog.log("RECT dynamic updated -> (" + zoneX + "," + zoneY + "," + zoneW + "x" + zoneH + ")");
        }
        return changed;
    }

    synchronized void setHomeButtonRect(boolean active, int x, int y, int w, int h) {
        if (!active || w < 40 || h < 40 || w > 260 || h > 240 || x < 0 || y < 0
                || (x + w) > 1920 || (y + h) > 1060) {
            homeBtnActive = false;
            return;
        }
        int nx = x;
        int nw = w;
        if (nw > 160) {
            nx += 20;
            nw -= 40;
        }
        int ny = y;
        int bottom = y + h;
        if (bottom > 1020) bottom = 1020;
        if (ny < BOTTOM_CLIMATE_BAR_Y + 10) {
            ny = BOTTOM_CLIMATE_BAR_Y + 10;
        }
        int nh = bottom - ny;
        if (nw < 40 || nh < 40) {
            homeBtnActive = false;
            return;
        }
        homeBtnActive = true;
        homeBtnX = nx;
        homeBtnY = ny;
        homeBtnW = nw;
        homeBtnH = nh;
    }

    synchronized boolean isInHomeButton(int x, int y) {
        return homeBtnActive
            && x >= homeBtnX && x < (homeBtnX + homeBtnW)
            && y >= homeBtnY && y < (homeBtnY + homeBtnH);
    }

    synchronized void setNative59Active(boolean active) {
        this.native59Active = active;
    }

    synchronized boolean isNative59Active() {
        return native59Active;
    }

    synchronized boolean setOverlaySuspended(boolean suspended, String reason) {
        boolean changed = (this.overlaySuspended != suspended);
        this.overlaySuspended = suspended;
        this.overlayReason = (reason != null && reason.length() > 0) ? reason : (suspended ? "overlay" : "none");
        if (suspended && state != STATE_IDLE) {
            state = STATE_IDLE;
        }
        return changed;
    }

    synchronized boolean isOverlaySuspended() {
        return overlaySuspended;
    }

    synchronized String getOverlayReason() {
        return overlayReason;
    }

    synchronized void setPowerOffState(boolean off) {
        this.powerOffActive = off;
        if (off) {
            disarmInterceptFile();
            state = STATE_IDLE;
            lastEventMs = 0L;
            panicTapCount = 0;
            panicFirstTapMs = 0L;
        }
    }

    synchronized boolean isPowerOffActive() {
        return powerOffActive;
    }

    synchronized void forceDisarmToObserve() {
        disarmInterceptFile();
        state = STATE_IDLE;
        lastEventMs = 0L;
    }

    synchronized void refreshFlags() {
        cachedOff = flagOff.exists();
        boolean intEx = flagIntercept.exists();
        cachedInterceptExists = intEx;
        cachedInterceptMod = intEx ? flagIntercept.lastModified() : -1L;
        cachedRaw2 = flagRaw2.exists();
        cachedDockAutoHide = flagDockAutoHide.exists();
        cachedQuiet = flagQuiet.exists();
        cachedRequireHb = flagRequireHb.exists();
        boolean hbEx = fileVideoActive.exists();
        cachedHbExists = hbEx;
        cachedHbMod = hbEx ? fileVideoActive.lastModified() : -1L;
        flagCacheActive = true;
        updateEmergencyStopLatch(hbEx, intEx);
    }

    private void updateEmergencyStopLatch(boolean hbEx, boolean intEx) {
        if (!emergencyStopped) return;
        if (emergencyHadVideoActive) {
            if (!hbEx) {
                emergencyStopped = false;
                emergencyHadVideoActive = false;
                ProbeLog.log("PANIC_LATCH cleared: /tmp/hicar_video_active disappeared");
            }
        } else {
            if (hbEx) {
                emergencyHadVideoActive = true;
            } else if (!intEx) {
                emergencyStopped = false;
                ProbeLog.log("PANIC_LATCH cleared: /tmp/hicar_probe_intercept removed");
            }
        }
    }

    synchronized boolean isEmergencyStopped() {
        return emergencyStopped;
    }

    synchronized void setForceDeleteFailForTest(boolean fail) {
        this.forceDeleteFailForTest = fail;
    }

    synchronized boolean isFlagCacheActive() {
        return flagCacheActive;
    }

    private boolean readFlagOff() {
        return flagCacheActive ? cachedOff : flagOff.exists();
    }

    synchronized boolean isTouchOffActive() {
        return readFlagOff();
    }

    private boolean readFlagInterceptExists() {
        return flagCacheActive ? cachedInterceptExists : flagIntercept.exists();
    }

    private long readFlagInterceptMod() {
        return flagCacheActive ? cachedInterceptMod : flagIntercept.lastModified();
    }

    private boolean readFlagRaw2() {
        return flagCacheActive ? cachedRaw2 : flagRaw2.exists();
    }

    private boolean readFlagDockAutoHide() {
        return flagCacheActive ? cachedDockAutoHide : flagDockAutoHide.exists();
    }

    private boolean readFlagQuiet() {
        return flagCacheActive ? cachedQuiet : flagQuiet.exists();
    }

    private boolean readFlagRequireHb() {
        return flagCacheActive ? cachedRequireHb : flagRequireHb.exists();
    }

    private boolean readHbExists() {
        return flagCacheActive ? cachedHbExists : fileVideoActive.exists();
    }

    private long readHbMod() {
        return flagCacheActive ? cachedHbMod : fileVideoActive.lastModified();
    }

    synchronized boolean isInterceptFlagPresent() {
        return readFlagInterceptExists();
    }

    synchronized String describeBlockReason(long nowMs) {
        if (readFlagOff()) return "touch_off";
        if (powerOffActive) return "power_off";
        if (overlaySuspended) return "overlay:" + overlayReason;
        updateEmergencyStopLatch(readHbExists(), readFlagInterceptExists());
        if (emergencyStopped) return "emergency_stopped";
        if (!readFlagInterceptExists()) return "no_flag";
        long mod = readFlagInterceptMod();
        if (mod == autoDisarmedFileMod && autoDisarmedFileMod != -1L) return "auto_disarmed_timeout";
        if (readFlagRequireHb() && !isVideoHeartbeatFresh(nowMs)) return "stale_heartbeat";
        return "none";
    }

    synchronized void reloadRectIfChanged() {
        if (!fileRect.exists()) {
            if (lastRectMod != -1L || hasFileRect) {
                hasFileRect = false;
                fileZoneX = DEFAULT_X;
                fileZoneY = DEFAULT_Y;
                fileZoneW = DEFAULT_W;
                fileZoneH = DEFAULT_H;
                lastRectMod = -1L;
                recomputeEffectiveZone();
                ProbeLog.log("RECT reset to default -> (" + zoneX + "," + zoneY + "," + zoneW + "x" + zoneH + ")");
            }
            return;
        }
        long mod = fileRect.lastModified();
        if (mod == lastRectMod) return;
        lastRectMod = mod;

        FileInputStream fis = null;
        try {
            fis = new FileInputStream(fileRect);
            byte[] buf = new byte[128];
            int n = fis.read(buf);
            if (n > 0) {
                String s = new String(buf, 0, n, "UTF-8").trim();
                parseRectString(s);
            }
        } catch (Throwable ignored) {
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private void parseRectString(String s) {
        int[] vals = new int[4];
        int count = 0;
        int start = 0;
        int len = s.length();
        for (int i = 0; i <= len && count < 4; i++) {
            if (i == len || s.charAt(i) == ',' || s.charAt(i) == ' ') {
                if (i > start) {
                    try {
                        vals[count++] = Integer.parseInt(s.substring(start, i).trim());
                    } catch (NumberFormatException e) {
                        return;
                    }
                }
                start = i + 1;
            }
        }
        if (count != 4) return;
        int x = vals[0];
        int y = vals[1];
        int w = vals[2];
        int h = vals[3];
        if (x >= 0 && y >= 0 && w >= 200 && h >= 200 && (x + w) <= 1920 && (y + h) <= 1020) {
            fileZoneX = x;
            fileZoneY = y;
            fileZoneW = w;
            fileZoneH = h;
            hasFileRect = true;
            recomputeEffectiveZone();
            ProbeLog.log("RECT updated from file -> (" + zoneX + "," + zoneY + "," + zoneW + "x" + zoneH + ")");
        }
    }

    synchronized boolean isQuietLogging() {
        return readFlagQuiet();
    }

    synchronized boolean isDockAutoHideEnabled() {
        return readFlagDockAutoHide();
    }

    synchronized boolean isVideoHeartbeatFresh(long nowMs) {
        if (!readHbExists()) return false;
        long m = readHbMod();
        if (m <= 0L) return false;
        long age = nowMs - m;
        return age >= -1000L && age < HEARTBEAT_FRESH_MS;
    }

    synchronized boolean isRaw2Wanted(long nowMs) {
        int m = evaluateMode(nowMs);
        if (m == MODE_OFF) return false;
        if (m == MODE_INTERCEPT) return true;
        return readFlagRaw2();
    }

    synchronized int evaluateMode(long nowMs) {
        lastAutoDisarmed = false;
        if (readFlagOff()) {
            interceptSeenFileMod = -1L;
            autoDisarmedFileMod = -1L;
            return MODE_OFF;
        }
        boolean hbEx = readHbExists();
        boolean intEx = readFlagInterceptExists();
        updateEmergencyStopLatch(hbEx, intEx);
        if (emergencyStopped) {
            return MODE_OBSERVE;
        }
        if (powerOffActive || overlaySuspended) {
            return MODE_OBSERVE;
        }
        if (!intEx) {
            interceptSeenFileMod = -1L;
            autoDisarmedFileMod = -1L;
            return MODE_OBSERVE;
        }
        long mod = readFlagInterceptMod();
        if (mod == autoDisarmedFileMod) {
            return MODE_OBSERVE;
        }
        if (mod != interceptSeenFileMod) {
            interceptSeenFileMod = mod;
            interceptArmedAtMs = nowMs;
        }

        boolean hbFresh = isVideoHeartbeatFresh(nowMs);
        if (readFlagRequireHb() && !hbFresh) {
            return MODE_OBSERVE;
        }
        if (hbFresh) {
            interceptArmedAtMs = nowMs;
            return MODE_INTERCEPT;
        }

        long elapsed = nowMs - interceptArmedAtMs;
        if (elapsed < 0L) {
            interceptArmedAtMs = nowMs;
            return MODE_INTERCEPT;
        }
        if (elapsed >= INTERCEPT_TIMEOUT_MS) {
            autoDisarmedFileMod = mod;
            lastAutoDisarmed = true;
            return MODE_OBSERVE;
        }
        return MODE_INTERCEPT;
    }

    synchronized boolean isInZone(int x, int y) {
        return x >= zoneX && x < (zoneX + zoneW) && y >= zoneY && y < (zoneY + zoneH);
    }

    static boolean isInBottomClimateBar(int y) {
        return y >= BOTTOM_CLIMATE_BAR_Y;
    }

    synchronized boolean isInLeftDock(int x, int y) {
        return x >= 0 && x < zoneX && y >= zoneY && y < (zoneY + zoneH) && y < BOTTOM_CLIMATE_BAR_Y;
    }

    static boolean isReleaseType(int type) {
        return type == GESTURE_RELEASE || type == GESTURE_FORCE_RELEASE;
    }

    static boolean isGestureEnd(int type, int g1) {
        if (g1 <= 0) return true;
        return type == GESTURE_TAP
            || type == GESTURE_DOUBLETAP
            || type == GESTURE_RELEASE
            || type == GESTURE_RIGHTCLICK
            || type == GESTURE_FORCE_TAP
            || type == GESTURE_FORCE_RELEASE
            || type == GESTURE_TAP2
            || type == GESTURE_DOUBLETAP2;
    }

    static boolean isTwoFingerType(int type) {
        return type == GESTURE_ROTATE
            || type == GESTURE_PRESS2
            || type == GESTURE_DRAG2
            || type == GESTURE_FLICK2
            || type == GESTURE_ZOOM
            || type == GESTURE_RAW2
            || type == GESTURE_RAW2PLUS
            || type == GESTURE_TAP2
            || type == GESTURE_DOUBLETAP2;
    }

    static String gestureName(int type) {
        switch (type) {
            case GESTURE_UNKNOWN:       return "UNKNOWN";
            case GESTURE_TAP:           return "TAP";
            case GESTURE_DOUBLETAP:     return "DOUBLETAP";
            case GESTURE_RELEASE:       return "RELEASE";
            case GESTURE_PRESS:         return "PRESS";
            case GESTURE_DRAG:          return "DRAG";
            case GESTURE_FLICK:         return "FLICK";
            case GESTURE_ROTATE:        return "ROTATE";
            case GESTURE_PRESS2:        return "PRESS2";
            case GESTURE_DRAG2:         return "DRAG2";
            case GESTURE_FLICK2:        return "FLICK2";
            case GESTURE_ZOOM:          return "ZOOM";
            case GESTURE_RIGHTCLICK:    return "RIGHTCLICK";
            case GESTURE_COORDINATES:   return "COORDS";
            case GESTURE_RAW2:          return "RAW2";
            case GESTURE_RAW2PLUS:      return "RAW2PLUS";
            case GESTURE_LONGPRESS:     return "LONGPRESS";
            case GESTURE_FORCE_TAP:     return "FORCE_TAP";
            case GESTURE_FORCE_PRESS:   return "FORCE_PRESS";
            case GESTURE_FORCE_RELEASE: return "FORCE_RELEASE";
            case GESTURE_TAP2:          return "TAP2";
            case GESTURE_DOUBLETAP2:    return "DOUBLETAP2";
            default:                    return "G" + type;
        }
    }

    static String modeName(int mode) {
        if (mode == MODE_INTERCEPT) return "INT";
        if (mode == MODE_OFF) return "OFF";
        return "OBS";
    }

    static String stateName(int st) {
        if (st == STATE_CAPTURED) return "CAPTURED";
        if (st == STATE_PASSTHROUGH) return "PASSTHROUGH";
        return "IDLE";
    }

    synchronized Decision decide(int type, int g1, int x, int y, long nowMs) {
        totalEvents++;
        if (isTwoFingerType(type) || g1 >= 2) {
            twoFingerEvents++;
        }
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;

        Decision d = new Decision();
        d.quietLogging = readFlagQuiet();
        boolean inZone = isInZone(x, y);
        d.inZone = inZone;

        int rx = x - zoneX;
        if (rx < 0) rx = 0;
        else if (rx >= zoneW) rx = zoneW - 1;
        int ry = y - zoneY;
        if (ry < 0) ry = 0;
        else if (ry >= zoneH) ry = zoneH - 1;
        d.relX = rx;
        d.relY = ry;

        int mode = evaluateMode(nowMs);
        d.autoDisarmedNow = lastAutoDisarmed;

        int panicBarH = (zoneY >= 40) ? zoneY : DEFAULT_Y;
        if (mode == MODE_INTERCEPT && type == GESTURE_PRESS) {
            if (y >= 0 && y < panicBarH) {
                if (panicTapCount == 0 || (nowMs - panicFirstTapMs) > PANIC_WINDOW_MS || nowMs < panicFirstTapMs) {
                    panicTapCount = 1;
                    panicFirstTapMs = nowMs;
                } else {
                    panicTapCount++;
                }
                if (panicTapCount >= PANIC_TAP_TARGET) {
                    panicTapCount = 0;
                    panicFirstTapMs = 0L;
                    emergencyStopped = true;
                    emergencyHadVideoActive = readHbExists();
                    disarmInterceptFile();
                    panicDisarmCount++;
                    d.panicDisarmedNow = true;
                    mode = MODE_OBSERVE;
                }
            } else {
                panicTapCount = 0;
                panicFirstTapMs = 0L;
            }
        }

        d.mode = mode;

        if (mode != MODE_INTERCEPT) {
            d.prevState = state;
            state = STATE_IDLE;
            d.nextState = STATE_IDLE;
            d.swallow = false;
            passedEvents++;
            if (isInBottomClimateBar(y)) {
                bottomBarPassCount++;
            }
            return d;
        }

        if (state != STATE_IDLE && lastEventMs > 0L) {
            long dt = nowMs - lastEventMs;
            if (dt > GESTURE_STALE_MS || dt < 0L) {
                state = STATE_IDLE;
            }
        }

        if (state != STATE_IDLE && (type == GESTURE_PRESS || type == GESTURE_PRESS2) && lastEventMs > 0L) {
            long dt = nowMs - lastEventMs;
            if (dt > LOST_TAIL_PRESS_MS || dt < 0L) {
                state = STATE_IDLE;
            }
        }

        d.prevState = state;
        lastEventMs = nowMs;

        boolean end = isGestureEnd(type, g1);
        boolean swallow = false;

        if (state == STATE_IDLE) {
            if (end) {
                if (inZone) {
                    swallow = true;
                } else if (lastCapturedEndMs > 0L && nowMs >= lastCapturedEndMs
                        && (nowMs - lastCapturedEndMs) <= RELEASE_GRACE_MS) {
                    swallow = true;
                } else {
                    swallow = false;
                }
                state = STATE_IDLE;
            } else if (inZone) {
                swallow = true;
                state = STATE_CAPTURED;
            } else {
                swallow = false;
                if (isInBottomClimateBar(y)) {
                    bottomBarPassCount++;
                    if (!native59Active && readFlagDockAutoHide() && isInHomeButton(x, y)) {
                        d.dockHideTriggered = true;
                        d.homeHideTriggered = true;
                        dockHideCount++;
                        homeHideCount++;
                        disarmInterceptFile();
                        state = STATE_IDLE;
                    } else {
                        state = STATE_PASSTHROUGH;
                    }
                } else if (!native59Active && readFlagDockAutoHide() && isInLeftDock(x, y)) {
                    d.dockHideTriggered = true;
                    dockHideCount++;
                    disarmInterceptFile();
                    state = STATE_IDLE;
                } else {
                    state = STATE_PASSTHROUGH;
                }
            }
        } else if (state == STATE_CAPTURED) {
            swallow = true;
            if (end) {
                state = STATE_IDLE;
                lastCapturedEndMs = nowMs;
            }
        } else {
            swallow = false;
            if (isInBottomClimateBar(y)) {
                bottomBarPassCount++;
            }
            if (end) {
                state = STATE_IDLE;
            }
        }

        d.nextState = state;
        d.swallow = swallow;
        if (swallow) {
            swallowedEvents++;
        } else {
            passedEvents++;
        }
        return d;
    }

    private void disarmInterceptFile() {
        autoDisarmedFileMod = interceptSeenFileMod;
        boolean deleted = false;
        try {
            if (!forceDeleteFailForTest && flagIntercept.exists()) {
                deleted = flagIntercept.delete();
            } else if (!flagIntercept.exists()) {
                deleted = true;
            }
        } catch (Throwable ignored) {}
        if (deleted) {
            cachedInterceptExists = false;
            cachedInterceptMod = -1L;
            interceptSeenFileMod = -1L;
            autoDisarmedFileMod = -1L;
        }
    }

    synchronized void resetState() {
        state = STATE_IDLE;
        lastEventMs = 0L;
        panicTapCount = 0;
        panicFirstTapMs = 0L;
    }

    synchronized long getInterceptRemainingSec(long nowMs) {
        int m = evaluateMode(nowMs);
        if (m != MODE_INTERCEPT) return 0L;
        if (isVideoHeartbeatFresh(nowMs)) return 999L;
        long rem = INTERCEPT_TIMEOUT_MS - (nowMs - interceptArmedAtMs);
        if (rem < 0L) rem = 0L;
        return rem / 1000L;
    }

    synchronized int getZoneX() { return zoneX; }
    synchronized int getZoneY() { return zoneY; }
    synchronized int getZoneW() { return zoneW; }
    synchronized int getZoneH() { return zoneH; }
    synchronized boolean isDynamicRectActive() { return dynamicRectActive; }
    synchronized long getTotalEvents() { return totalEvents; }
    synchronized long getSwallowedEvents() { return swallowedEvents; }
    synchronized long getPassedEvents() { return passedEvents; }
    synchronized long getTwoFingerEvents() { return twoFingerEvents; }
    synchronized long getDockHideCount() { return dockHideCount; }
    synchronized long getHomeHideCount() { return homeHideCount; }
    synchronized long getPanicDisarmCount() { return panicDisarmCount; }
    synchronized long getBottomBarPassCount() { return bottomBarPassCount; }

    synchronized String formatBoundsSummary() {
        if (totalEvents == 0L) return "none";
        return "x=" + minX + ".." + maxX + ",y=" + minY + ".." + maxY;
    }
}
