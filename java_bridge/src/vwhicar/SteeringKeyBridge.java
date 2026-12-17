package vwhicar;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import org.osgi.framework.BundleContext;

/**
 * Steering wheel & hardware key panel bridge (DSIKeyPanel ATTR_KEY2, Java 1.4 / -jcl:foun11).
 *
 * Uses pure reflection + dynamic Proxy (zero compile-time DSI stub dependencies, modeled on
 * live-verified P2878 DSIKeyPanel usage):
 *   - Subscribes to DSIKeyPanel ATTR_KEY2.
 *   - Voice / PTT key (KEY_MFW_PTT_ON / KEY_VOICE / KEY_ASSIST): measures press duration;
 *     ONLY short press (< 550ms) triggers HiCar VR_START (0x1FAB -> Xiaoyi), leaving >= 550ms
 *     long press cleanly untouched for OEM voice control!
 *   - Track next/prev, play/pause, call accept/hangup forwarded via UDP 127.0.0.1:50432
 *     (type=-105, source=KEY_SOURCE_DSIKEYPANEL).
 *   - Strictly gated: ONLY forwards when HiCar session is active AND neither real CarPlay
 *     nor peer ICCOA CarLink (/tmp/iccoa_video_active) is active.
 */
final class SteeringKeyBridge implements Runnable, InvocationHandler {
    static final String KEYPANEL_SVC_CLS = "org.dsi.ifc.keypanel.DSIKeyPanel";
    static final String KEYPANEL_LSN_CLS = "org.dsi.ifc.keypanel.DSIKeyPanelListener";
    static final String KEYPANEL_CONST_CLS = "org.dsi.ifc.keypanel.Constants";
    static final String DSI_LISTENER_CLS = "org.dsi.ifc.base.DSIListener";

    static final long SHORT_PRESS_VOICE_MAX_MS = 550L;
    static final int VALIDFLAG_VALID = 1;

    private final BundleContext ctx;
    private final HmiViewProbe hmiProbe;
    private final CarlifeNativeHost nativeHost;
    private final TouchZoneFilter filter;
    private final UdpTouchForwarder udp;
    private final long bootDelayMs;

    private volatile boolean stopFlag = false;
    private volatile boolean subscribed = false;
    private volatile String status = "pending";
    private Thread worker = null;

    private Class kpCls = null;
    private Object kpSvc = null;
    private Method mSetNotif = null;
    private Method mClearNotif = null;
    private Object listenerProxy = null;
    private int[] subAttrs = null;

    private Hashtable kbdNames = null;
    private Hashtable keyNames = null;
    private Hashtable kstNames = null;

    private final Hashtable downAt = new Hashtable();
    private final Hashtable longPressed = new Hashtable();

    private long eventsSeen = 0L;
    private long eventsForwarded = 0L;
    private long voiceShortTriggers = 0L;
    private long voiceLongIgnored = 0L;

    SteeringKeyBridge(BundleContext ctx, HmiViewProbe hmiProbe, CarlifeNativeHost nativeHost,
                      TouchZoneFilter filter, UdpTouchForwarder udp, long bootDelayMs) {
        this.ctx = ctx;
        this.hmiProbe = hmiProbe;
        this.nativeHost = nativeHost;
        this.filter = filter;
        this.udp = udp;
        this.bootDelayMs = (bootDelayMs >= 0L) ? bootDelayMs : 0L;
    }

    synchronized void start() {
        if (worker != null || ctx == null) return;
        stopFlag = false;
        worker = new Thread(this, "vwhicar-keybridge");
        worker.setDaemon(true);
        worker.start();
    }

    synchronized void stop() {
        stopFlag = true;
        unsubscribe();
        if (worker != null) {
            try { worker.interrupt(); } catch (Throwable ignored) {}
            worker = null;
        }
        status = "stopped";
    }

    boolean isSubscribed() { return subscribed; }
    String getStatus() { return status; }
    synchronized long getEventsSeen() { return eventsSeen; }
    synchronized long getEventsForwarded() { return eventsForwarded; }
    synchronized long getVoiceShortTriggers() { return voiceShortTriggers; }
    synchronized long getVoiceLongIgnored() { return voiceLongIgnored; }

    /**
     * Unit-test hook to inject constant maps without requiring live DSIKeyPanel classes.
     */
    synchronized void setConstNamesForTest(Hashtable keys, Hashtable ksts) {
        this.keyNames = keys;
        this.kstNames = ksts;
        if (this.kbdNames == null) this.kbdNames = new Hashtable();
    }

    public void run() {
        if (bootDelayMs > 0L) {
            try {
                Thread.sleep(bootDelayMs);
            } catch (InterruptedException e) {
                if (stopFlag) return;
            }
        }
        int attempts = 0;
        while (!stopFlag && !subscribed && attempts < 20) {
            attempts++;
            if (subscribe()) {
                return;
            }
            try {
                Thread.sleep(3000L);
            } catch (InterruptedException e) {
                if (stopFlag) return;
            }
        }
        if (!subscribed && !stopFlag) {
            status = "unavailable";
            ProbeLog.log("[KEY] DSIKeyPanel unavailable after " + attempts + " attempts");
        }
    }

    private void loadConstNames(ClassLoader cl) {
        if (keyNames != null && kstNames != null) return;
        kbdNames = new Hashtable();
        keyNames = new Hashtable();
        kstNames = new Hashtable();
        String[] clsList = new String[] { KEYPANEL_CONST_CLS, KEYPANEL_SVC_CLS };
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
                    Integer key = new Integer(v);
                    if (n.startsWith("KBD_") && !kbdNames.containsKey(key)) kbdNames.put(key, n);
                    else if (n.startsWith("KEY_") && !keyNames.containsKey(key)) keyNames.put(key, n);
                    else if (n.startsWith("KST_") && !kstNames.containsKey(key)) kstNames.put(key, n);
                }
            } catch (Throwable ignored) {}
        }
        ProbeLog.log("[KEY] loaded DSIKeyPanel consts kbd=" + kbdNames.size()
            + " key=" + keyNames.size() + " kst=" + kstNames.size());
    }

    private static int readStaticInt(Class cls, String name) {
        Object val = HmiReflect.readStaticField(cls, name);
        return HmiReflect.toInt(val, -1);
    }

    private synchronized boolean subscribe() {
        try {
            ClassLoader cl = (hmiProbe != null) ? hmiProbe.getHmiClassLoader() : HmiReflect.resolveHmiClassLoader(ctx);
            loadConstNames(cl);

            if (kpCls == null) kpCls = HmiReflect.loadClass(cl, KEYPANEL_SVC_CLS);
            Class kplCls = HmiReflect.loadClass(cl, KEYPANEL_LSN_CLS);
            Class dsiLsnCls = HmiReflect.loadClass(cl, DSI_LISTENER_CLS);
            if (kpCls == null || kplCls == null || dsiLsnCls == null) {
                status = "missing_classes";
                return false;
            }

            if (subAttrs == null) {
                int attrKey2 = readStaticInt(kpCls, "ATTR_KEY2");
                if (attrKey2 < 0) attrKey2 = readStaticInt(HmiReflect.loadClass(cl, KEYPANEL_CONST_CLS), "ATTR_KEY2");
                if (attrKey2 < 0) {
                    status = "no_attr_key2";
                    return false;
                }
                subAttrs = new int[] { attrKey2 };
            }

            if (kpSvc == null) {
                Object dsiProxy = HmiReflect.resolveDsiProxy(ctx, cl);
                if (dsiProxy != null) {
                    Method mGetSvc = HmiReflect.findMethod(dsiProxy.getClass(), "getService",
                        new Class[] { HmiReflect.loadClass(cl, "de.vw.mib.genericevents.Target"), Class.class });
                    if (mGetSvc == null) {
                        mGetSvc = HmiReflect.findMethodByNameAndArity(dsiProxy.getClass(), "getService", 2);
                    }
                    if (mGetSvc != null) {
                        kpSvc = mGetSvc.invoke(dsiProxy, new Object[] { null, kpCls });
                    }
                }
            }
            if (kpSvc == null) {
                status = "waiting_service";
                return false;
            }

            if (mSetNotif == null) {
                Class[] sig = new Class[] { int[].class, dsiLsnCls };
                mSetNotif = HmiReflect.findMethod(kpCls, "setNotification", sig);
                mClearNotif = HmiReflect.findMethod(kpCls, "clearNotification", sig);
            }
            if (mSetNotif == null) {
                status = "no_setNotification";
                return false;
            }

            if (listenerProxy == null) {
                ClassLoader proxyCl = kplCls.getClassLoader();
                if (proxyCl == null) proxyCl = cl;
                listenerProxy = Proxy.newProxyInstance(proxyCl, new Class[] { kplCls }, this);
            }

            mSetNotif.invoke(kpSvc, new Object[] { subAttrs, listenerProxy });
            subscribed = true;
            status = "subscribed(ATTR_KEY2=" + subAttrs[0] + ")";
            ProbeLog.log("[KEY] subscribed to DSIKeyPanel ATTR_KEY2=" + subAttrs[0] + " OK");
            return true;
        } catch (Throwable t) {
            status = "err:" + t.getClass().getName();
            ProbeLog.log("[KEY] DSIKeyPanel subscribe err: " + HmiReflect.describeErr(t));
            return false;
        }
    }

    private synchronized void unsubscribe() {
        if (subscribed && kpSvc != null && listenerProxy != null && subAttrs != null && mClearNotif != null) {
            try {
                mClearNotif.invoke(kpSvc, new Object[] { subAttrs, listenerProxy });
            } catch (Throwable ignored) {}
        }
        subscribed = false;
        downAt.clear();
        longPressed.clear();
    }

    private boolean isForwardingAllowed(long nowMs) {
        if (stopFlag || udp == null) return false;
        // Fuse 4 & peer ICCOA coexistence: NEVER steal steering wheel keys from real CarPlay or active ICCOA!
        if (nativeHost != null && (nativeHost.isRealDeviceBusy() || nativeHost.isIccoaPeerActive())) {
            return false;
        }
        if (filter != null) {
            if (filter.isTouchOffActive() || filter.isPowerOffActive()) {
                return false;
            }
        }
        boolean hicarActive = (nativeHost != null && nativeHost.isActive())
            || (filter != null && (filter.isVideoHeartbeatFresh(nowMs) || filter.isInterceptFlagPresent()));
        return hicarActive;
    }

    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String name = method.getName();
        if ("equals".equals(name)) {
            return (args != null && args.length == 1 && proxy == args[0]) ? Boolean.TRUE : Boolean.FALSE;
        }
        if ("hashCode".equals(name)) {
            return new Integer(System.identityHashCode(proxy));
        }
        if ("toString".equals(name)) {
            return "vwhicar.SteeringKeyBridge";
        }
        try {
            if ("updateKey2".equals(name) && args != null && args.length >= 5) {
                int kbd = HmiReflect.toInt(args[0], 0);
                int key = HmiReflect.toInt(args[1], 0);
                int st  = HmiReflect.toInt(args[2], 0);
                int arg3 = HmiReflect.toInt(args[3], 0);
                int valid = HmiReflect.toInt(args[4], 0);
                handleKey2(kbd, key, st, arg3, valid, System.currentTimeMillis());
            }
        } catch (Throwable t) {
            ProbeLog.log("[KEY] invoke err: " + HmiReflect.describeErr(t));
        }
        Class rt = method.getReturnType();
        if (rt == Boolean.TYPE) return Boolean.FALSE;
        if (rt == Integer.TYPE) return new Integer(0);
        if (rt == Long.TYPE) return new Long(0L);
        return null;
    }

    /**
     * Core ATTR_KEY2 processor (callable directly in unit tests with deterministic timestamps).
     */
    synchronized void handleKey2(int kbd, int key, int st, int arg3, int valid, long nowMs) {
        if (valid != VALIDFLAG_VALID) return;
        eventsSeen++;

        String keyName = (keyNames != null) ? (String) keyNames.get(new Integer(key)) : null;
        String stName = (kstNames != null) ? (String) kstNames.get(new Integer(st)) : null;
        String id = kbd + ":" + key;

        boolean isPressed = "KST_PRESSED".equals(stName);
        boolean isReleased = "KST_RELEASED".equals(stName);
        boolean isLong = (stName != null && stName.startsWith("KST_LONGPRESSED"));

        if (isPressed) {
            downAt.put(id, new Long(nowMs));
            longPressed.remove(id);
        } else if (isLong) {
            longPressed.put(id, Boolean.TRUE);
        }

        if (!isForwardingAllowed(nowMs)) {
            if (isReleased) {
                downAt.remove(id);
                longPressed.remove(id);
            }
            return;
        }

        // 1. Voice / PTT key: short press (< 550ms) wakes Xiaoyi (0x1FAB); long press ignored for OEM speech
        if (isVoicePttKey(keyName)) {
            if (isReleased) {
                Long t0 = (Long) downAt.remove(id);
                boolean wasLong = (longPressed.remove(id) != null);
                long dt = (t0 != null) ? (nowMs - t0.longValue()) : -1L;
                if (!wasLong && dt >= 0L && dt < SHORT_PRESS_VOICE_MAX_MS) {
                    voiceShortTriggers++;
                    eventsForwarded++;
                    udp.sendKeyEvent(
                        UdpTouchForwarder.KEY_ACTION_CLICK,
                        UdpTouchForwarder.KEYCODE_HICAR_VR_START,
                        UdpTouchForwarder.KEY_SOURCE_DSIKEYPANEL,
                        (int) dt,
                        key
                    );
                    ProbeLog.log("[KEY] VOICE short press (" + keyName + " dt=" + dt
                        + "ms <550ms) -> UDP VR_START (0x1FAB, Xiaoyi)");
                } else {
                    voiceLongIgnored++;
                    ProbeLog.log("[KEY] VOICE long/invalid press ignored (" + keyName
                        + " dt=" + dt + "ms long=" + wasLong + ")");
                }
            }
            return;
        }

        if ("KEY_MFW_PTT_CANCEL".equals(keyName)) {
            if (isPressed) {
                eventsForwarded++;
                udp.sendKeyEvent(
                    UdpTouchForwarder.KEY_ACTION_CLICK,
                    UdpTouchForwarder.KEYCODE_HICAR_VR_STOP,
                    UdpTouchForwarder.KEY_SOURCE_DSIKEYPANEL,
                    0,
                    key
                );
                ProbeLog.log("[KEY] VOICE cancel (" + keyName + ") -> UDP VR_STOP (0x1FAC)");
            } else if (isReleased) {
                downAt.remove(id);
                longPressed.remove(id);
            }
            return;
        }

        // 2. Track Next / Prev / PlayPause / Call Accept / Call Hangup / Back
        int mappedCode = mapInstantSteeringKey(keyName);
        if (mappedCode > 0 && isPressed) {
            eventsForwarded++;
            udp.sendKeyEvent(
                UdpTouchForwarder.KEY_ACTION_CLICK,
                mappedCode,
                UdpTouchForwarder.KEY_SOURCE_DSIKEYPANEL,
                key,
                st
            );
            ProbeLog.log("[KEY] steering " + keyName + " -> UDP keycode=" + mappedCode);
        }

        if (isReleased) {
            downAt.remove(id);
            longPressed.remove(id);
        }
    }

    private static boolean isVoicePttKey(String keyName) {
        if (keyName == null) return false;
        return "KEY_MFW_PTT_ON".equals(keyName)
            || "KEY_VOICE".equals(keyName)
            || "KEY_ASSIST".equals(keyName);
    }

    private static int mapInstantSteeringKey(String keyName) {
        if (keyName == null) return -1;
        if ("KEY_NEXT".equals(keyName)
                || "KEY_MFW_ARROW_RIGHT".equals(keyName)
                || "KEY_MFW_ARROW_A_UP".equals(keyName)
                || "KEY_MFW_ARROW_B_UP".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_MEDIA_NEXT;
        }
        if ("KEY_PREV".equals(keyName)
                || "KEY_MFW_ARROW_LEFT".equals(keyName)
                || "KEY_MFW_ARROW_A_DOWN".equals(keyName)
                || "KEY_MFW_ARROW_B_DOWN".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_MEDIA_PREVIOUS;
        }
        if ("KEY_PLAYPAUSE".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE;
        }
        if ("KEY_MFW_HOOK".equals(keyName)
                || "KEY_MFW_OFFHOOK".equals(keyName)
                || "KEY_TEL".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_CALL;
        }
        if ("KEY_MFW_HANGUP".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_ENDCALL;
        }
        if ("KEY_BACK".equals(keyName) || "KEY_MFW_CANCEL".equals(keyName)) {
            return UdpTouchForwarder.KEYCODE_BACK;
        }
        return -1;
    }
}
