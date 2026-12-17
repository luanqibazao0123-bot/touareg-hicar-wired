package vwhicar;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

/**
 * Strictly try/catch-protected Java 1.4 (-jcl:foun11) reflection helpers for VW MH2p P2878 HMI.
 * Zero side effects on read helpers; zero hardcoded MMAO methodId indices.
 */
final class HmiReflect {
    private static final String[] CL_ANCHORS = new String[] {
        "org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegration",
        "de.vw.mib.desktop.DesktopManager",
        "de.vw.mib.event.consumer.PopupStackChangeEventConsumer",
        "de.vw.mib.graphics.display.DisplayManager",
        "de.vw.mib.asl.api.system.ASLSystemAPI"
    };

    static final String DSI_PROXY_FACTORY_CLS = "de.vw.mib.asl.framework.api.dsiproxy.DSIProxyFactory";
    static final String DSI_PROXY_INTERCEPTOR_CLS = "de.vw.mib.asl.framework.api.dsiproxy.DSIProxyInterceptor";
    static final String DSI_PROXY_SVC = "de.vw.mib.asl.framework.api.dsiproxy.DSIProxy";
    static final String DSI_UTILS_CLS = "de.vw.mib.asl.framework.internal.framework.dsi.util.Utils";
    static final String DSI_CONSTANTS_CLS = "de.vw.mib.asl.framework.internal.framework.dsi.util.Constants";
    static final String DSI_RT_CONSTANTS_CLS = "de.vw.mib.asl.framework.internal.framework.dsi.util.RuntimeGeneratedConstants";
    static final String DSI_SKELETON_CLS = "de.vw.mib.asl.framework.internal.framework.dsi.skeleton.DSISkeletonTarget";

    static ClassLoader resolveHmiClassLoader(BundleContext ctx) {
        if (ctx != null) {
            for (int i = 0; i < CL_ANCHORS.length; i++) {
                try {
                    ServiceReference sr = ctx.getServiceReference(CL_ANCHORS[i]);
                    if (sr != null) {
                        Object svc = ctx.getService(sr);
                        if (svc != null && svc.getClass().getClassLoader() != null) {
                            return svc.getClass().getClassLoader();
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }
        try {
            ClassLoader cl = Thread.currentThread().getContextClassLoader();
            if (cl != null) return cl;
        } catch (Throwable ignored) {}
        return HmiReflect.class.getClassLoader();
    }

    static Class loadClass(ClassLoader cl, String name) {
        if (name == null) return null;
        try {
            if (cl != null) {
                return Class.forName(name, true, cl);
            }
        } catch (Throwable ignored) {}
        try {
            return Class.forName(name);
        } catch (Throwable ignored) {}
        return null;
    }

    static Field findField(Class cls, String fieldName) {
        Class c = cls;
        while (c != null && c != Object.class) {
            try {
                Field f = c.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            } catch (Throwable t) {
                return null;
            }
        }
        return null;
    }

    static Object readField(Object obj, String fieldName) {
        if (obj == null || fieldName == null) return null;
        try {
            Field f = findField(obj.getClass(), fieldName);
            return (f != null) ? f.get(obj) : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static Object readStaticField(Class cls, String fieldName) {
        if (cls == null || fieldName == null) return null;
        try {
            Field f = findField(cls, fieldName);
            return (f != null) ? f.get(null) : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    static Method findMethodByNameAndArity(Class cls, String name, int arity) {
        if (cls == null || name == null) return null;
        try {
            Method[] pub = cls.getMethods();
            for (int i = 0; i < pub.length; i++) {
                if (name.equals(pub[i].getName()) && pub[i].getParameterTypes().length == arity) {
                    pub[i].setAccessible(true);
                    return pub[i];
                }
            }
        } catch (Throwable ignored) {}
        Class c = cls;
        while (c != null && c != Object.class) {
            try {
                Method[] decl = c.getDeclaredMethods();
                for (int i = 0; i < decl.length; i++) {
                    if (name.equals(decl[i].getName()) && decl[i].getParameterTypes().length == arity) {
                        decl[i].setAccessible(true);
                        return decl[i];
                    }
                }
            } catch (Throwable ignored) {}
            c = c.getSuperclass();
        }
        return null;
    }

    static Method findMethod(Class cls, String name, Class[] paramTypes) {
        if (cls == null || name == null) return null;
        try {
            Method m = cls.getMethod(name, paramTypes);
            m.setAccessible(true);
            return m;
        } catch (Throwable ignored) {}
        Class c = cls;
        while (c != null && c != Object.class) {
            try {
                Method m = c.getDeclaredMethod(name, paramTypes);
                m.setAccessible(true);
                return m;
            } catch (NoSuchMethodException e) {
                c = c.getSuperclass();
            } catch (Throwable t) {
                return null;
            }
        }
        return null;
    }

    static Object invokeZeroArg(Object target, String methodName) {
        if (target == null || methodName == null) return null;
        try {
            Method m = findMethodByNameAndArity(target.getClass(), methodName, 0);
            if (m == null) return null;
            return m.invoke(target, new Object[0]);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static Object invokeStaticZeroArg(Class cls, String methodName) {
        if (cls == null || methodName == null) return null;
        try {
            Method m = findMethodByNameAndArity(cls, methodName, 0);
            if (m == null) return null;
            return m.invoke(null, new Object[0]);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static int toInt(Object o, int defVal) {
        return (o instanceof Number) ? ((Number) o).intValue() : defVal;
    }

    static boolean toBool(Object o, boolean defVal) {
        return (o instanceof Boolean) ? ((Boolean) o).booleanValue() : defVal;
    }

    static String describeErr(Throwable t) {
        if (t == null) return "null";
        if (t instanceof InvocationTargetException) {
            Throwable target = ((InvocationTargetException) t).getTargetException();
            if (target != null) return target.toString();
        }
        return t.toString();
    }

    static Object resolveDsiProxy(BundleContext ctx, ClassLoader hmiCl) {
        try {
            Class factoryCls = loadClass(hmiCl, DSI_PROXY_FACTORY_CLS);
            if (factoryCls != null) {
                Object api = invokeStaticZeroArg(factoryCls, "getDSIProxyAPI");
                if (api != null) {
                    Object proxy = invokeZeroArg(api, "getDSIProxy");
                    if (proxy != null) return proxy;
                }
            }
        } catch (Throwable ignored) {}
        if (ctx != null) {
            try {
                ServiceReference sr = ctx.getServiceReference(DSI_PROXY_SVC);
                if (sr != null) {
                    Object proxy = ctx.getService(sr);
                    if (proxy != null) return proxy;
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    static int resolveDsiTypeIndex(ClassLoader hmiCl, String serviceClassName) {
        if (serviceClassName == null) return -1;
        try {
            Class utilsCls = loadClass(hmiCl, DSI_UTILS_CLS);
            if (utilsCls != null) {
                Method m = findMethod(utilsCls, "getTypeIndex", new Class[] { String.class });
                if (m != null) {
                    Object r = m.invoke(null, new Object[] { serviceClassName });
                    int idx = toInt(r, -1);
                    if (idx >= 0) return idx;
                }
            }
        } catch (Throwable ignored) {}
        try {
            Class rtCls = loadClass(hmiCl, DSI_RT_CONSTANTS_CLS);
            if (rtCls != null) {
                Object arr = readStaticField(rtCls, "SERVICE_TS_NS");
                if (arr instanceof String[]) {
                    String[] names = (String[]) arr;
                    for (int i = 0; i < names.length; i++) {
                        if (serviceClassName.equals(names[i])) {
                            return i;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return -1;
    }

    static int resolveInstDepObjIdx(ClassLoader hmiCl, int typeIdx, int instanceId) {
        if (typeIdx < 0) return -1;
        try {
            Class utilsCls = loadClass(hmiCl, DSI_UTILS_CLS);
            if (utilsCls != null) {
                Method m = findMethod(utilsCls, "getInstDepObjIdx", new Class[] { Integer.TYPE, Integer.TYPE });
                if (m != null) {
                    Object r = m.invoke(null, new Object[] { new Integer(typeIdx), new Integer(instanceId) });
                    int idx = toInt(r, -1);
                    if (idx >= 0) return idx;
                }
            }
        } catch (Throwable ignored) {}
        return typeIdx;
    }

    static String resolveRuntimeMethodName(ClassLoader hmiCl, boolean isListener, int typeIdx, int methodId) {
        if (typeIdx < 0) return null;
        try {
            Class utilsCls = loadClass(hmiCl, DSI_UTILS_CLS);
            if (utilsCls == null) return null;
            String fn = isListener ? "getRuntimeListenerMethodName" : "getRuntimeServiceMethodName";
            Method m = findMethod(utilsCls, fn, new Class[] { Integer.TYPE, Integer.TYPE });
            if (m != null) {
                Object r = m.invoke(null, new Object[] { new Integer(typeIdx), new Integer(methodId) });
                if (r != null) return r.toString();
            }
        } catch (Throwable ignored) {}
        return null;
    }

    static int resolveMethodIndex(Object dsiProxy, ClassLoader hmiCl, boolean isListener, int typeIdx,
                                  String methodName, Class[] paramTypes) {
        if (typeIdx < 0 || methodName == null) return -1;
        if (paramTypes != null) {
            for (int i = 0; i < paramTypes.length; i++) {
                if (paramTypes[i] == null) return -1;
            }
        }
        Class[] pts = (paramTypes != null) ? paramTypes : new Class[0];
        String fn = isListener ? "getListenerMethodIndex" : "getServiceMethodIndex";

        if (dsiProxy != null) {
            try {
                Object skel = readField(dsiProxy, "skeletonTarget");
                if (skel != null) {
                    Method m = findMethod(skel.getClass(), fn,
                        new Class[] { Integer.TYPE, String.class, Class[].class });
                    if (m != null) {
                        Object r = m.invoke(skel, new Object[] { new Integer(typeIdx), methodName, pts });
                        int idx = toInt(r, -1);
                        if (idx >= 0) return idx;
                    }
                }
            } catch (Throwable ignored) {}
        }

        String[] candidates = new String[] { DSI_SKELETON_CLS, DSI_UTILS_CLS };
        for (int i = 0; i < candidates.length; i++) {
            try {
                Class c = loadClass(hmiCl, candidates[i]);
                if (c == null) continue;
                Method m = findMethod(c, fn, new Class[] { Integer.TYPE, String.class, Class[].class });
                if (m != null) {
                    Object r = m.invoke(null, new Object[] { new Integer(typeIdx), methodName, pts });
                    int idx = toInt(r, -1);
                    if (idx >= 0) return idx;
                }
            } catch (Throwable ignored) {}
        }
        return -1;
    }

    static boolean registerDsiInterceptor(Object dsiProxy, boolean isListener, Class targetClass,
                                          int instanceId, Object interceptor) {
        if (dsiProxy == null || targetClass == null || interceptor == null) return false;
        String mName = isListener ? "addListenerInterceptor" : "addServiceInterceptor";
        try {
            Method[] ms = dsiProxy.getClass().getMethods();
            for (int i = 0; i < ms.length; i++) {
                if (!mName.equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 3 && pt[0] == Class.class && pt[1] == Integer.TYPE
                        && pt[2].isInstance(interceptor)) {
                    ms[i].setAccessible(true);
                    ms[i].invoke(dsiProxy, new Object[] { targetClass, new Integer(instanceId), interceptor });
                    return true;
                }
            }
            for (int i = 0; i < ms.length; i++) {
                if (!mName.equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 2 && pt[0] == Class.class && pt[1].isInstance(interceptor)) {
                    ms[i].setAccessible(true);
                    ms[i].invoke(dsiProxy, new Object[] { targetClass, interceptor });
                    return true;
                }
            }
        } catch (Throwable t) {
            ProbeLog.log("[DSI] " + mName + "(" + targetClass.getName() + ") err: " + describeErr(t));
        }
        return false;
    }

    static void unregisterDsiInterceptor(Object dsiProxy, boolean isListener, Class targetClass,
                                         int instanceId, Object interceptor) {
        if (dsiProxy == null || targetClass == null || interceptor == null) return;
        String mName = isListener ? "removeListenerInterceptor" : "removeServiceInterceptor";
        try {
            Method[] ms = dsiProxy.getClass().getMethods();
            for (int i = 0; i < ms.length; i++) {
                if (!mName.equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 3 && pt[0] == Class.class && pt[1] == Integer.TYPE
                        && pt[2].isInstance(interceptor)) {
                    ms[i].setAccessible(true);
                    ms[i].invoke(dsiProxy, new Object[] { targetClass, new Integer(instanceId), interceptor });
                    return;
                }
            }
            for (int i = 0; i < ms.length; i++) {
                if (!mName.equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 2 && pt[0] == Class.class && pt[1].isInstance(interceptor)) {
                    ms[i].setAccessible(true);
                    ms[i].invoke(dsiProxy, new Object[] { targetClass, interceptor });
                    return;
                }
            }
        } catch (Throwable ignored) {}
    }

    private static Object lookupSkeletonArray(Object arr, int mxIdx, int typeIdx, Class listenerIface) {
        if (arr == null || !arr.getClass().isArray()) return null;
        int len = Array.getLength(arr);
        if (mxIdx >= 0 && mxIdx < len) {
            Object item = Array.get(arr, mxIdx);
            if (item != null && (listenerIface == null || listenerIface.isInstance(item))) {
                return item;
            }
        }
        if (typeIdx >= 0 && typeIdx != mxIdx && typeIdx < len) {
            Object item = Array.get(arr, typeIdx);
            if (item != null && (listenerIface == null || listenerIface.isInstance(item))) {
                return item;
            }
        }
        if (listenerIface != null) {
            for (int i = 0; i < len; i++) {
                Object item = Array.get(arr, i);
                if (item != null && listenerIface.isInstance(item)) {
                    return item;
                }
            }
        }
        return null;
    }

    static Object findNotificationListener(Object dsiProxy, ClassLoader hmiCl,
                                           String serviceClassName, Class listenerIface) {
        int typeIdx = resolveDsiTypeIndex(hmiCl, serviceClassName);
        int mxIdx = resolveInstDepObjIdx(hmiCl, typeIdx, 0);

        try {
            Class constCls = loadClass(hmiCl, DSI_CONSTANTS_CLS);
            Object arr = readStaticField(constCls, "NOTIF_LISTENER_SKELETON_MX");
            Object found = lookupSkeletonArray(arr, mxIdx, typeIdx, listenerIface);
            if (found != null) return found;
        } catch (Throwable ignored) {}

        if (typeIdx >= 0 && dsiProxy != null) {
            try {
                Object skel = readField(dsiProxy, "skeletonTarget");
                if (skel != null) {
                    Method m = findMethod(skel.getClass(), "getNotificationListener",
                        new Class[] { Integer.TYPE, Integer.TYPE });
                    if (m != null) {
                        Object item = m.invoke(skel, new Object[] { new Integer(typeIdx), new Integer(0) });
                        if (item != null && (listenerIface == null || listenerIface.isInstance(item))) {
                            return item;
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (typeIdx >= 0) {
            try {
                Class skelCls = loadClass(hmiCl, DSI_SKELETON_CLS);
                Method m = findMethod(skelCls, "getNotificationListener",
                    new Class[] { Integer.TYPE, Integer.TYPE });
                if (m != null) {
                    Object item = m.invoke(null, new Object[] { new Integer(typeIdx), new Integer(0) });
                    if (item != null && (listenerIface == null || listenerIface.isInstance(item))) {
                        return item;
                    }
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    static Object findResponseListener(BundleContext ctx, ClassLoader hmiCl, String serviceClassName,
                                       String listenerClassName, Class listenerIface) {
        if (ctx != null && listenerClassName != null) {
            try {
                String filter = "(&(DEVICE_NAME=" + listenerClassName + ")(DEVICE_INSTANCE=0))";
                ServiceReference[] refs = ctx.getServiceReferences("org.dsi.ifc.base.DSIListener", filter);
                if (refs != null && refs.length > 0) {
                    Object svc = ctx.getService(refs[0]);
                    if (svc != null && (listenerIface == null || listenerIface.isInstance(svc))) {
                        return svc;
                    }
                }
            } catch (Throwable ignored) {}
            try {
                ServiceReference[] refs = ctx.getServiceReferences("org.dsi.ifc.base.DSIListener", null);
                if (refs != null) {
                    for (int i = 0; i < refs.length; i++) {
                        Object dn = refs[i].getProperty("DEVICE_NAME");
                        Object di = refs[i].getProperty("DEVICE_INSTANCE");
                        if (listenerClassName.equals(dn) && (di == null || toInt(di, -1) == 0)) {
                            Object svc = ctx.getService(refs[i]);
                            if (svc != null && (listenerIface == null || listenerIface.isInstance(svc))) {
                                return svc;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }

        try {
            Class constCls = loadClass(hmiCl, DSI_CONSTANTS_CLS);
            Object arr = readStaticField(constCls, "RES_LISTENER_SKELETON_MX");
            int typeIdx = resolveDsiTypeIndex(hmiCl, serviceClassName);
            int mxIdx = resolveInstDepObjIdx(hmiCl, typeIdx, 0);
            Object found = lookupSkeletonArray(arr, mxIdx, typeIdx, listenerIface);
            if (found != null) return found;
        } catch (Throwable ignored) {}
        return null;
    }
}
