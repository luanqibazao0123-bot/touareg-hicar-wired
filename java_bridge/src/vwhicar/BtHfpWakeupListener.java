package vwhicar;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import org.osgi.framework.BundleContext;

/**
 * Strictly read-only DSIBluetooth wakeup observer (Java 1.4 / IBM J9 -jcl:foun11).
 *
 * Subscribes ONLY to org.dsi.ifc.bluetooth.DSIBluetooth.ATTR_TRUSTEDDEVICES via safe reflection.
 * NEVER invokes disconnect/connect/suspend or blocks OEM Bluetooth/HMI startup; any Throwable
 * degrades silently. When a paired phone connects to OEM HFP, emits a lightweight UDP packet
 * "BT_HFP_CONNECTED:<MAC>" to 127.0.0.1:50432 (touareg_hicard) to trigger hands-free wireless
 * HiCar reverse-dial reconnection.
 */
final class BtHfpWakeupListener implements Runnable, InvocationHandler {
    private static final String SVC_BT = "org.dsi.ifc.bluetooth.DSIBluetooth";
    private static final String LSN_BT = "org.dsi.ifc.bluetooth.DSIBluetoothListener";

    private final BundleContext ctx;
    private final HmiViewProbe hmiProbe;
    private final UdpTouchForwarder udp;
    private final Object lock = new Object();

    private volatile boolean stopFlag = false;
    private volatile boolean bound = false;
    private volatile String status = "pending";
    private volatile int notifySentCount = 0;
    private volatile int callbackCount = 0;
    private volatile String lastNotifiedMac = null;

    private Thread bindThread = null;
    private Object dsiProxyObj = null;
    private Class btCls = null;
    private Class btLsnCls = null;
    private Object btSvc = null;
    private Object btLsn = null;
    private int[] btAttrs = null;
    private int hfpMaskConst = 0;

    // Tracks MACs currently active in HFP -> fires on rising edge (disconnected -> connected)
    private final Hashtable activeHfpMacs = new Hashtable();
    // Per-MAC cooldown timestamps to suppress duplicate rapid DSI callbacks
    private final Hashtable lastNotifyMsByMac = new Hashtable();

    // Tunable for fast deterministic host unit tests
    long bootDelayMs = 3000L;
    long retryStepMs = 2000L;
    long maxBindWaitMs = 60000L;
    long notifyCooldownMs = 15000L;

    private Object testDsiProxy = null;
    private ClassLoader testClassLoader = null;

    BtHfpWakeupListener(BundleContext ctx, HmiViewProbe hmiProbe, UdpTouchForwarder udp) {
        this.ctx = ctx;
        this.hmiProbe = hmiProbe;
        this.udp = udp;
    }

    void setTestHooks(Object dsiProxy, ClassLoader cl) {
        synchronized (lock) {
            this.testDsiProxy = dsiProxy;
            this.testClassLoader = cl;
        }
    }

    boolean isBound() { return bound; }
    String getStatus() { return status; }
    int getNotifySentCount() { return notifySentCount; }
    int getCallbackCount() { return callbackCount; }
    String getLastNotifiedMac() { return lastNotifiedMac; }

    synchronized void start() {
        try {
            if (bindThread != null) return;
            stopFlag = false;
            bindThread = new Thread(this, "vwhicar-bt-wakeup");
            bindThread.setDaemon(true);
            bindThread.start();
        } catch (Throwable ignored) {
            status = "degraded";
        }
    }

    synchronized void stop() {
        stopFlag = true;
        if (bindThread != null) {
            try { bindThread.interrupt(); } catch (Throwable ignored) {}
            bindThread = null;
        }
        unsubscribe();
        status = "stopped";
    }

    public void run() {
        try {
            if (bootDelayMs > 0L) {
                try { Thread.sleep(bootDelayMs); } catch (InterruptedException e) { return; }
            }
            long deadline = System.currentTimeMillis() + maxBindWaitMs;
            while (!stopFlag && System.currentTimeMillis() < deadline) {
                if (tryBindOnce()) {
                    return;
                }
                try {
                    Thread.sleep(retryStepMs);
                } catch (InterruptedException e) {
                    return;
                }
            }
            if (!bound && !stopFlag) {
                status = "degraded";
            }
        } catch (Throwable ignored) {
            status = "degraded";
        }
    }

    boolean tryBindOnce() {
        synchronized (lock) {
            if (bound && btSvc != null) return true;
            if (stopFlag) return false;
            try {
                ClassLoader cl = testClassLoader;
                if (cl == null) {
                    cl = (hmiProbe != null) ? hmiProbe.getHmiClassLoader() : HmiReflect.resolveHmiClassLoader(ctx);
                }
                Object dsiProxy = (testDsiProxy != null) ? testDsiProxy : HmiReflect.resolveDsiProxy(ctx, cl);
                if (dsiProxy == null) return false;

                Class svcCls = HmiReflect.loadClass(cl, SVC_BT);
                Class lsnCls = HmiReflect.loadClass(cl, LSN_BT);
                if (svcCls == null || lsnCls == null) {
                    status = "degraded";
                    return false;
                }

                Object svc = invokeGetService(dsiProxy, svcCls);
                if (svc == null) return false;

                int attrTrusted = discoverStaticInt(svcCls, "ATTR_TRUSTEDDEVICES", -1);
                if (attrTrusted <= 0) {
                    status = "degraded";
                    return false;
                }
                int[] attrs = new int[] { attrTrusted };
                int hfpMask = discoverBtHfpServiceMask(svcCls);
                // Publish hfpMask BEFORE setNotification in case DSI fires a synchronous initial snapshot
                this.hfpMaskConst = hfpMask;

                ClassLoader proxyCl = lsnCls.getClassLoader();
                if (proxyCl == null) proxyCl = Thread.currentThread().getContextClassLoader();
                if (proxyCl == null) proxyCl = ClassLoader.getSystemClassLoader();

                Object lsnProxy = Proxy.newProxyInstance(proxyCl, new Class[] { lsnCls }, this);
                invokeAddResponseListener(dsiProxy, lsnCls, lsnProxy);
                invokeSetNotification(svc, svcCls, attrs, lsnProxy);

                this.dsiProxyObj = dsiProxy;
                this.btCls = svcCls;
                this.btLsnCls = lsnCls;
                this.btSvc = svc;
                this.btLsn = lsnProxy;
                this.btAttrs = attrs;
                this.bound = true;
                this.status = "bound";
                ProbeLog.log("[BTW] read-only DSIBluetooth wakeup bound (attr=" + attrTrusted
                    + " hfpMask=0x" + Integer.toHexString(hfpMask) + ")");
                return true;
            } catch (Throwable ignored) {
                // Silent degrade: never interfere with OEM Bluetooth or J9 startup
                status = "degraded";
                return false;
            }
        }
    }

    private void unsubscribe() {
        synchronized (lock) {
            try {
                if (btSvc != null && btCls != null && btAttrs != null && btLsn != null) {
                    Method[] ms = btCls.getMethods();
                    for (int i = 0; i < ms.length; i++) {
                        if (!"clearNotification".equals(ms[i].getName())) continue;
                        Class[] pt = ms[i].getParameterTypes();
                        if (pt.length == 2 && pt[0] == int[].class) {
                            ms[i].invoke(btSvc, new Object[] { btAttrs, btLsn });
                            break;
                        }
                    }
                }
            } catch (Throwable ignored) {}
            try {
                if (dsiProxyObj != null && btLsnCls != null && btLsn != null) {
                    Method[] ms = dsiProxyObj.getClass().getMethods();
                    for (int i = 0; i < ms.length; i++) {
                        if (!"removeResponseListener".equals(ms[i].getName())) continue;
                        Class[] pt = ms[i].getParameterTypes();
                        if (pt.length == 3 && pt[1] == Class.class) {
                            ms[i].invoke(dsiProxyObj, new Object[] { null, btLsnCls, btLsn });
                            break;
                        }
                    }
                }
            } catch (Throwable ignored) {}
            bound = false;
            btSvc = null;
            btLsn = null;
            activeHfpMacs.clear();
        }
    }

    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        try {
            String name = (method != null) ? method.getName() : "";
            if ("toString".equals(name)) {
                return "vwhicar.BtHfpWakeupListener";
            }
            if ("hashCode".equals(name)) {
                return new Integer(System.identityHashCode(this));
            }
            if ("equals".equals(name)) {
                return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
            }
            if ("updateTrustedDevices".equals(name) && args != null && args.length >= 1 && args[0] != null) {
                handleTrustedDevices(args[0], System.currentTimeMillis());
            }
        } catch (Throwable ignored) {
            // Strictly swallow any exception in DSI callback so OEM Bluetooth is never disturbed
        }
        if (method != null) {
            Class rt = method.getReturnType();
            if (rt == Boolean.TYPE) return Boolean.FALSE;
            if (rt == Integer.TYPE) return new Integer(0);
            if (rt == Long.TYPE) return new Long(0L);
        }
        return null;
    }

    void handleTrustedDevices(Object arrObj, long nowMs) {
        try {
            if (arrObj == null || !arrObj.getClass().isArray()) return;
            callbackCount++;
            int len = Array.getLength(arrObj);
            int filter = hfpMaskConst;
            Hashtable currentConnected = new Hashtable();

            for (int i = 0; i < len; i++) {
                Object dev = Array.get(arrObj, i);
                if (dev == null) continue;
                String rawAddr = extractDeviceAddress(dev);
                String mac = normalizeBtMac(rawAddr);
                if (mac == null) continue;

                Object actObj = HmiReflect.invokeZeroArg(dev, "getActiveServiceTypes");
                if (actObj == null) actObj = HmiReflect.readField(dev, "activeServiceTypes");
                int actSvc = HmiReflect.toInt(actObj, 0);
                if (actSvc == 0) continue;

                boolean hfpActive = (filter != 0) ? ((actSvc & filter) != 0) : true;
                if (hfpActive) {
                    currentConnected.put(mac, Boolean.TRUE);
                }
            }

            synchronized (lock) {
                // Detect newly connected HFP MACs (rising edge)
                java.util.Enumeration en = currentConnected.keys();
                while (en.hasMoreElements()) {
                    String mac = (String) en.nextElement();
                    if (!activeHfpMacs.containsKey(mac)) {
                        Long lastObj = (Long) lastNotifyMsByMac.get(mac);
                        boolean inCooldown = (lastObj != null && nowMs >= lastObj.longValue()
                            && (nowMs - lastObj.longValue()) < notifyCooldownMs);
                        if (!inCooldown) {
                            lastNotifyMsByMac.put(mac, new Long(nowMs));
                            emitWakeupLocked(mac);
                        }
                    }
                }
                activeHfpMacs.clear();
                java.util.Enumeration en2 = currentConnected.keys();
                while (en2.hasMoreElements()) {
                    Object k = en2.nextElement();
                    activeHfpMacs.put(k, Boolean.TRUE);
                }
            }
        } catch (Throwable ignored) {}
    }

    private void emitWakeupLocked(String mac) {
        if (udp == null || mac == null) return;
        try {
            if (udp.sendBtHfpConnected(mac)) {
                notifySentCount++;
                lastNotifiedMac = mac;
                ProbeLog.log("[BTW] HFP connected (" + maskMac(mac) + ") -> UDP BT_HFP_CONNECTED sent");
            }
        } catch (Throwable ignored) {}
    }

    static String normalizeBtMac(String raw) {
        if (raw == null) return null;
        String t = raw.trim();
        int n = t.length();
        StringBuffer hex = new StringBuffer(12);
        if (n == 17) {
            char sep = t.charAt(2);
            if (sep != ':' && sep != '-') return null;
            for (int i = 0; i < 17; i++) {
                char c = t.charAt(i);
                if (i == 2 || i == 5 || i == 8 || i == 11 || i == 14) {
                    if (c != sep) return null;
                } else if (isHexChar(c)) {
                    hex.append(toUpperAscii(c));
                } else {
                    return null;
                }
            }
        } else if (n == 12) {
            for (int i = 0; i < 12; i++) {
                char c = t.charAt(i);
                if (!isHexChar(c)) return null;
                hex.append(toUpperAscii(c));
            }
        } else {
            return null;
        }
        String h = hex.toString();
        if ("000000000000".equals(h) || "FFFFFFFFFFFF".equals(h)) return null;
        StringBuffer out = new StringBuffer(17);
        for (int i = 0; i < 12; i += 2) {
            if (i > 0) out.append(':');
            out.append(h.charAt(i)).append(h.charAt(i + 1));
        }
        return out.toString();
    }

    private static boolean isHexChar(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static char toUpperAscii(char c) {
        return (c >= 'a' && c <= 'f') ? (char) (c - ('a' - 'A')) : c;
    }

    private static String maskMac(String mac) {
        if (mac == null || mac.length() <= 5) return "***";
        return "***" + mac.substring(mac.length() - 5);
    }

    private static String extractDeviceAddress(Object dev) {
        String[] getters = new String[] { "getDeviceAddress", "getBtDeviceAddress", "getMacAddress", "getAddress" };
        for (int i = 0; i < getters.length; i++) {
            Object v = HmiReflect.invokeZeroArg(dev, getters[i]);
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (s.length() > 0) return s;
            }
        }
        String[] fields = new String[] { "deviceAddress", "btDeviceAddress", "macAddress", "address" };
        for (int i = 0; i < fields.length; i++) {
            Object v = HmiReflect.readField(dev, fields[i]);
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (s.length() > 0) return s;
            }
        }
        return null;
    }

    private static int discoverStaticInt(Class cls, String fieldName, int defVal) {
        try {
            Field f = cls.getField(fieldName);
            if (Modifier.isStatic(f.getModifiers()) && f.getType() == Integer.TYPE) {
                return f.getInt(null);
            }
        } catch (Throwable ignored) {}
        return defVal;
    }

    private static int discoverBtHfpServiceMask(Class svcCls) {
        int mask = 0;
        try {
            Field[] fs = svcCls.getFields();
            for (int i = 0; i < fs.length; i++) {
                Field f = fs[i];
                if (!Modifier.isStatic(f.getModifiers()) || f.getType() != Integer.TYPE) continue;
                String n = f.getName();
                if (n.indexOf("SERVICETYPE_TELEPHONY_") == 0
                        || (n.indexOf("SERVICETYPE_") == 0 && n.indexOf("HFP") >= 0)) {
                    if (n.indexOf("SIMAP") >= 0) continue;
                    try {
                        int val = f.getInt(null);
                        if (val != 0) mask |= val;
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}
        return mask;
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

    private static void invokeAddResponseListener(Object dsiProxy, Class lsnCls, Object lsnObj) {
        try {
            Method[] ms = dsiProxy.getClass().getMethods();
            for (int i = 0; i < ms.length; i++) {
                if (!"addResponseListener".equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 3 && pt[1] == Class.class) {
                    ms[i].invoke(dsiProxy, new Object[] { null, lsnCls, lsnObj });
                    return;
                }
            }
            for (int i = 0; i < ms.length; i++) {
                if (!"addResponseListener".equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 4 && pt[1] == Class.class && pt[2] == Integer.TYPE) {
                    ms[i].invoke(dsiProxy, new Object[] { null, lsnCls, new Integer(0), lsnObj });
                    return;
                }
            }
        } catch (Throwable ignored) {}
    }

    private static void invokeSetNotification(Object svc, Class svcCls, int[] attrs, Object lsnObj) throws Exception {
        Method[] ms = svcCls.getMethods();
        for (int i = 0; i < ms.length; i++) {
            if (!"setNotification".equals(ms[i].getName())) continue;
            Class[] pt = ms[i].getParameterTypes();
            if (pt.length == 2 && pt[0] == int[].class) {
                ms[i].invoke(svc, new Object[] { attrs, lsnObj });
                return;
            }
        }
    }
}
