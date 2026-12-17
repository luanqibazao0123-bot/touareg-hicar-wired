package vwhicar;

import java.io.File;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

/**
 * Pure in-memory MirrorLink UI hider for VW Touareg CR7 (MH2p P2878, IBM J9 -jcl:foun11, Java 1.4).
 *
 * 4-point coordinated suppression (zero blank tile, native horizontal auto-recenter):
 *   1. ASL 1610052 (MIRROR_LINK -> Model 10770) = false (Smlbt / Sm_B005 / Pgwpm / Ssfs)
 *   2. FeatureFlag 182 ("ASL.Configuration.isMirrorLink") = false
 *   3. ASL 2910057 (MIRRORLINK_SWAP -> Model 70458) = false (Ssm_5458 Setup)
 *   4. SmartPhoneIntegrationGlobalProperyAccessor.setMirrorlinkDIAG(false) & setMirrorlinkSWaP(false)
 *
 * Rebound shields:
 *   - ConfigurationManagerDiag.addFeatureFlagValueChangeReceiver(182): re-applies on late Adaptation
 *   - DSISmartphoneIntegrationListener.updateSWaPStatus bit 0 mask (collaborates with CarlifeNativeHost)
 *
 * Safety escape valves & HiCar App-Connect icon coexistence:
 *   - Automatically bypasses all suppression when /mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink
 *     exists (HUAWEI HiCar skin patch installed on the MirrorLink slot -> CarPlay + ICCOA + HiCar 3-icon bar).
 *   - Also honors /tmp/hicar_show_mirrorlink and /tmp/iccoa_show_mirrorlink escape valves without reflashing.
 */
final class MirrorLinkHider {
    static final String ICON_ON_MIRRORLINK_FLAG =
        "/mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink";
    static final int ASL_PROP_MIRROR_LINK = 1610052;
    static final int ASL_PROP_MIRRORLINK_SWAP = 2910057;
    static final int FEAT_IS_MIRROR_LINK = 182;
    static final String RT_IS_MIRROR_LINK = "ASL.Configuration.isMirrorLink";
    static final int SWAP_BIT_MIRRORLINK = 1; // bit 0 only; preserves bit 1 CarPlay, bit 2 GAL, bit 3 CarLife

    static final String SERVICE_MGR_CLS = "de.vw.mib.asl.framework.internal.framework.ServiceManager";
    static final String ASL_PROP_MGR_SVC = "de.vw.mib.asl.ASLPropertyManager";
    static final String CFG_MGR_DIAG_SVC = "de.vw.mib.configuration.ConfigurationManagerDiag";
    static final String FF_RECEIVER_IFACE = "de.vw.mib.configuration.FeatureFlagValueChangeReceiver";
    static final String SPI_GLOBAL_PROP_CLS =
        "de.vw.mib.asl.internal.smartphoneintegration.common.SmartPhoneIntegrationGlobalProperyAccessor";
    static final String DSI_SPI_SVC_CLS =
        "org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegration";
    static final String DSI_SPI_LISTENER_CLS =
        "org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegrationListener";

    static final long REBOUND_FOLLOWUP_MS = 250L;
    static final long REBOUND_RATE_WINDOW_MS = 1000L;
    static final int REBOUND_MAX_PER_WINDOW = 8;
    static final long RETRY_INTERVAL_MS = 2000L;
    static final int MAX_LAZY_RETRIES = 5;
    static final long BYPASS_CHECK_INTERVAL_MS = 2000L;

    private final BundleContext ctx;
    private final File bypassFlag;
    private final File iccoaBypassFlag;
    private final File iconOnMirrorlinkFlag;
    private volatile String bypassSource = "none";

    private volatile ClassLoader lastHmiCl = null;
    private volatile boolean installed = false;
    private volatile boolean stopped = false;
    private volatile boolean bypassedCached = false;
    private volatile boolean applying = false;

    private volatile boolean prop10770Ok = false;
    private volatile boolean ff182Ok = false;
    private volatile boolean swap70458Ok = false;
    private volatile boolean spiDiagOk = false;
    private volatile boolean spiSwapOk = false;
    private volatile boolean ffGuardInstalled = false;
    private volatile boolean swapMaskInstalled = false;

    private volatile int applyCount = 0;
    private volatile int reboundCount = 0;
    private volatile int swapMaskCount = 0;
    private volatile int errCount = 0;

    private Object cfgMgrRef = null;
    private Object ffReceiverProxy = null;
    private Object dsiProxyRef = null;
    private Class clsSpiListener = null;
    private Object swapInterceptorProxy = null;
    private int spiTypeIdx = -1;
    private int midUpdateSwap = -1;

    private volatile long reboundFollowupDueMs = 0L;
    private long reboundWindowStartMs = 0L;
    private int reboundWindowHits = 0;
    private long lastRetryMs = 0L;
    private int lazyRetryAttempts = 0;
    private long lastBypassCheckMs = 0L;
    private int swapMaskLogCount = 0;

    MirrorLinkHider(BundleContext ctx, String tmpDir) {
        this(ctx, tmpDir, new File(ICON_ON_MIRRORLINK_FLAG));
    }

    MirrorLinkHider(BundleContext ctx, String tmpDir, File iconOnMirrorlinkFlag) {
        String dir = (tmpDir != null) ? tmpDir : "/tmp";
        this.ctx = ctx;
        this.bypassFlag = new File(dir, "hicar_show_mirrorlink");
        this.iccoaBypassFlag = new File(dir, "iccoa_show_mirrorlink");
        this.iconOnMirrorlinkFlag = iconOnMirrorlinkFlag;
    }

    static int maskSwapStatus(int status) {
        return status & (~SWAP_BIT_MIRRORLINK);
    }

    boolean isBypassed() {
        boolean b = false;
        String src = "none";
        try {
            if (iconOnMirrorlinkFlag != null && iconOnMirrorlinkFlag.exists()) {
                b = true;
                src = iconOnMirrorlinkFlag.getPath();
            } else if (bypassFlag != null && bypassFlag.exists()) {
                b = true;
                src = bypassFlag.getPath();
            } else if (iccoaBypassFlag != null && iccoaBypassFlag.exists()) {
                b = true;
                src = iccoaBypassFlag.getPath();
            }
        } catch (Throwable ignored) {}
        bypassedCached = b;
        bypassSource = src;
        return b;
    }

    String getBypassSource() { return bypassSource; }

    boolean isProp10770Applied() { return prop10770Ok; }
    boolean isFf182Applied() { return ff182Ok; }
    boolean isSwap70458Applied() { return swap70458Ok; }
    boolean isSpiAccessorApplied() { return spiDiagOk && spiSwapOk; }
    boolean isFfGuardInstalled() { return ffGuardInstalled; }
    boolean isSwapMaskInstalled() { return swapMaskInstalled; }
    int getApplyCount() { return applyCount; }
    int getReboundCount() { return reboundCount; }
    int getSwapMaskCount() { return swapMaskCount; }
    int getErrCount() { return errCount; }

    String getStatusSummary() {
        if (stopped) return "stopped";
        if (bypassedCached) return "bypassed";
        if (!installed) return "pending";

        boolean coreOk = prop10770Ok && swap70458Ok && (spiDiagOk && spiSwapOk);
        boolean anyOk = prop10770Ok || ff182Ok || swap70458Ok || spiDiagOk || spiSwapOk;
        String prefix = coreOk ? "ok" : (anyOk ? "partial" : "degraded");

        StringBuffer sb = new StringBuffer(64);
        sb.append(prefix);
        sb.append("(p=").append(prop10770Ok ? 1 : 0);
        sb.append(",f=").append(ff182Ok ? 1 : 0);
        sb.append(",s=").append(swap70458Ok ? 1 : 0);
        sb.append(",a=").append((spiDiagOk && spiSwapOk) ? 1 : 0);
        sb.append(",g=").append(ffGuardInstalled ? 1 : 0);
        sb.append(",m=").append(swapMaskInstalled ? 1 : 0);
        sb.append(",rb=").append(reboundCount);
        sb.append(",mk=").append(swapMaskCount);
        if (errCount > 0) {
            sb.append(",e=").append(errCount);
        }
        sb.append(')');
        return sb.toString();
    }

    synchronized void install(ClassLoader hmiCl) {
        stopped = false;
        lastHmiCl = (hmiCl != null) ? hmiCl : HmiReflect.resolveHmiClassLoader(ctx);
        lastBypassCheckMs = System.currentTimeMillis();
        if (isBypassed()) {
            ProbeLog.log("[ML_HIDE] Bypassed via " + bypassSource + " (MirrorLink/HiCar slot visible)");
            return;
        }
        installed = true;
        applyHideNow(lastHmiCl, "init");
        installFeatureFlagGuard(lastHmiCl);
        installSwapListenerMask(lastHmiCl);
        lastRetryMs = System.currentTimeMillis();
    }

    void poll(long nowMs) {
        if (stopped || !installed) return;

        if ((nowMs - lastBypassCheckMs) >= BYPASS_CHECK_INTERVAL_MS || nowMs < lastBypassCheckMs) {
            lastBypassCheckMs = nowMs;
            isBypassed();
        }
        if (bypassedCached) {
            reboundFollowupDueMs = 0L;
            return;
        }

        long due = reboundFollowupDueMs;
        if (due > 0L && nowMs >= due) {
            reboundFollowupDueMs = 0L;
            applyHideNow(lastHmiCl, "ff182-followup");
        }

        boolean needsRetry = (!prop10770Ok || !ff182Ok || !swap70458Ok || !spiDiagOk || !spiSwapOk
            || !ffGuardInstalled || !swapMaskInstalled);
        if (needsRetry && lazyRetryAttempts < MAX_LAZY_RETRIES) {
            if ((nowMs - lastRetryMs) >= RETRY_INTERVAL_MS || nowMs < lastRetryMs) {
                lastRetryMs = nowMs;
                lazyRetryAttempts++;
                ClassLoader cl = (lastHmiCl != null) ? lastHmiCl : HmiReflect.resolveHmiClassLoader(ctx);
                lastHmiCl = cl;
                if (!prop10770Ok || !ff182Ok || !swap70458Ok || !spiDiagOk || !spiSwapOk) {
                    applyHideNow(cl, "retry#" + lazyRetryAttempts);
                }
                if (!ffGuardInstalled) {
                    installFeatureFlagGuard(cl);
                }
                if (!swapMaskInstalled) {
                    installSwapListenerMask(cl);
                }
            }
        }
    }

    void applyHideNow(ClassLoader hmiCl, String reason) {
        if (stopped || applying || isBypassed()) return;
        applying = true;
        try {
            ClassLoader cl = (hmiCl != null) ? hmiCl : lastHmiCl;
            if (cl == null) {
                cl = HmiReflect.resolveHmiClassLoader(ctx);
            }
            lastHmiCl = cl;

            boolean ok1 = false;
            boolean ok2 = false;
            boolean ok3 = false;
            boolean okDiag = false;
            boolean okSwap = false;

            // 1 & 3. ASLPropertyManager: 1610052 (-> Model 10770) & 2910057 (-> Model 70458)
            Object propMgr = resolveAslPropertyManager(cl);
            if (propMgr != null) {
                Method mBool = findValueChangedBoolean(propMgr.getClass());
                if (mBool != null) {
                    try {
                        mBool.invoke(propMgr, new Object[] { new Integer(ASL_PROP_MIRROR_LINK), Boolean.FALSE });
                        ok1 = true;
                    } catch (Throwable t) {
                        logErrThrottled("prop10770", t);
                    }
                    try {
                        mBool.invoke(propMgr, new Object[] { new Integer(ASL_PROP_MIRRORLINK_SWAP), Boolean.FALSE });
                        ok3 = true;
                    } catch (Throwable t) {
                        logErrThrottled("swap70458", t);
                    }
                }
            }

            // 2. ConfigurationManagerDiag: setFeatureFlagValue("ASL.Configuration.isMirrorLink", false)
            Object cfgMgr = resolveConfigManagerDiag(cl);
            if (cfgMgr != null) {
                try {
                    Method mSetStr = HmiReflect.findMethod(cfgMgr.getClass(), "setFeatureFlagValue",
                        new Class[] { String.class, Boolean.TYPE });
                    if (mSetStr != null) {
                        mSetStr.invoke(cfgMgr, new Object[] { RT_IS_MIRROR_LINK, Boolean.FALSE });
                        ok2 = true;
                    } else {
                        Method mSetInt = HmiReflect.findMethod(cfgMgr.getClass(), "setFeatureFlagValue",
                            new Class[] { Integer.TYPE, Boolean.TYPE });
                        if (mSetInt != null) {
                            mSetInt.invoke(cfgMgr, new Object[] { new Integer(FEAT_IS_MIRROR_LINK), Boolean.FALSE });
                            ok2 = true;
                        }
                    }
                } catch (Throwable t) {
                    logErrThrottled("ff182", t);
                }
            }

            // 4. SmartPhoneIntegrationGlobalProperyAccessor: setMirrorlinkDIAG(false) & setMirrorlinkSWaP(false)
            try {
                Class accCls = HmiReflect.loadClass(cl, SPI_GLOBAL_PROP_CLS);
                if (accCls != null) {
                    Object inst = HmiReflect.invokeStaticZeroArg(accCls, "getInstance");
                    if (inst != null) {
                        Method mDiag = findSingleBoolMethod(inst.getClass(), "setMirrorlinkDIAG");
                        if (mDiag != null) {
                            try {
                                mDiag.invoke(inst, new Object[] { Boolean.FALSE });
                                okDiag = true;
                            } catch (Throwable t) {
                                logErrThrottled("spiDiag", t);
                            }
                        }
                        Method mSwap = findSingleBoolMethod(inst.getClass(), "setMirrorlinkSWaP");
                        if (mSwap != null) {
                            try {
                                mSwap.invoke(inst, new Object[] { Boolean.FALSE });
                                okSwap = true;
                            } catch (Throwable t) {
                                logErrThrottled("spiSwap", t);
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                logErrThrottled("spiAcc", t);
            }

            prop10770Ok = ok1;
            ff182Ok = ok2;
            swap70458Ok = ok3;
            spiDiagOk = okDiag;
            spiSwapOk = okSwap;
            applyCount++;

            if (applyCount <= 5 || (applyCount % 20) == 0 || "init".equals(reason)) {
                ProbeLog.log("[ML_HIDE] applied (" + reason + "): prop10770=" + ok1
                    + " ff182=" + ok2 + " swap70458=" + ok3 + " spiAcc=" + (okDiag && okSwap));
            }
        } catch (Throwable t) {
            logErrThrottled("apply", t);
        } finally {
            applying = false;
        }
    }

    /**
     * Masks bit 0 (MirrorLink) out of DSISmartphoneIntegrationListener.updateSWaPStatus(status, validFlag)
     * while preserving bit 1 (CarPlay), bit 2 (GAL/Android Auto), bit 3 (CarLife/HiCar), and all higher bits.
     * Strictly idempotent across MirrorLinkHider, CarlifeNativeHost, and coexisting VWICCOABridge.
     */
    boolean maskSwapStatusArgs(Object[] callArgs, String source) {
        try {
            if (stopped || callArgs == null || callArgs.length < 1) return false;
            if (isBypassed()) return false;
            if (!(callArgs[0] instanceof Number)) return false;

            int status = ((Number) callArgs[0]).intValue();
            if ((status & SWAP_BIT_MIRRORLINK) != 0) {
                int masked = maskSwapStatus(status);
                callArgs[0] = new Integer(masked);
                swapMaskCount++;
                swapMaskLogCount++;
                if (swapMaskLogCount <= 10 || (swapMaskLogCount % 20) == 0) {
                    ProbeLog.log("[ML_HIDE] Masked updateSWaPStatus(" + source + ") "
                        + status + " -> " + masked);
                }
                return true;
            }
        } catch (Throwable t) {
            logErrThrottled("swapMaskCall", t);
        }
        return false;
    }

    private void onFeatureFlagRebound(ClassLoader hmiCl, int fid, boolean val) {
        try {
            if (stopped || fid != FEAT_IS_MIRROR_LINK || !val) return;
            if (applying || isBypassed()) return;

            reboundCount++;
            long now = System.currentTimeMillis();
            if (reboundWindowStartMs <= 0L || (now - reboundWindowStartMs) >= REBOUND_RATE_WINDOW_MS
                    || now < reboundWindowStartMs) {
                reboundWindowStartMs = now;
                reboundWindowHits = 0;
            }
            reboundWindowHits++;
            reboundFollowupDueMs = now + REBOUND_FOLLOWUP_MS;
            if (reboundWindowHits <= REBOUND_MAX_PER_WINDOW) {
                applyHideNow(hmiCl, "ff182-rebound");
            }
        } catch (Throwable t) {
            logErrThrottled("ff182Cb", t);
        }
    }

    private void installFeatureFlagGuard(final ClassLoader hmiCl) {
        if (ffReceiverProxy != null || stopped) return;
        try {
            Object cfgMgr = resolveConfigManagerDiag(hmiCl);
            Class recvIface = HmiReflect.loadClass(hmiCl, FF_RECEIVER_IFACE);
            if (cfgMgr == null || recvIface == null || !recvIface.isInterface()) return;

            Method addM = HmiReflect.findMethod(cfgMgr.getClass(), "addFeatureFlagValueChangeReceiver",
                new Class[] { recvIface, Integer.TYPE });
            if (addM == null) return;

            ClassLoader pcl = recvIface.getClassLoader();
            if (pcl == null) pcl = hmiCl;
            Object proxy = Proxy.newProxyInstance(pcl, new Class[] { recvIface },
                new InvocationHandler() {
                    public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                        String mn = m.getName();
                        if ("equals".equals(mn)) {
                            return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                        }
                        if ("hashCode".equals(mn)) {
                            return new Integer(System.identityHashCode(p));
                        }
                        if ("toString".equals(mn)) {
                            return "vwhicar.MirrorLinkFFGuard";
                        }
                        if ("receiveFeatureFlagValue".equals(mn) && args != null && args.length >= 2) {
                            int fid = HmiReflect.toInt(args[0], -1);
                            boolean val = HmiReflect.toBool(args[1], false);
                            onFeatureFlagRebound(hmiCl, fid, val);
                        }
                        return null;
                    }
                });
            addM.invoke(cfgMgr, new Object[] { proxy, new Integer(FEAT_IS_MIRROR_LINK) });
            cfgMgrRef = cfgMgr;
            ffReceiverProxy = proxy;
            ffGuardInstalled = true;
            ProbeLog.log("[ML_HIDE] FeatureFlagValueChangeReceiver(182) registered OK");
        } catch (Throwable t) {
            logErrThrottled("ffGuard", t);
        }
    }

    private void installSwapListenerMask(final ClassLoader hmiCl) {
        if (swapInterceptorProxy != null || stopped) return;
        try {
            Object dsiProxy = HmiReflect.resolveDsiProxy(ctx, hmiCl);
            Class lsnCls = HmiReflect.loadClass(hmiCl, DSI_SPI_LISTENER_CLS);
            Class intIface = HmiReflect.loadClass(hmiCl, HmiReflect.DSI_PROXY_INTERCEPTOR_CLS);
            if (dsiProxy == null || lsnCls == null || intIface == null || !intIface.isInterface()) return;

            spiTypeIdx = HmiReflect.resolveDsiTypeIndex(hmiCl, DSI_SPI_SVC_CLS);
            if (spiTypeIdx < 0) {
                spiTypeIdx = HmiReflect.resolveDsiTypeIndex(hmiCl, DSI_SPI_LISTENER_CLS);
            }
            midUpdateSwap = HmiReflect.resolveMethodIndex(dsiProxy, hmiCl, true, spiTypeIdx,
                "updateSWaPStatus", new Class[] { Integer.TYPE, Integer.TYPE });

            ClassLoader pcl = intIface.getClassLoader();
            if (pcl == null) pcl = hmiCl;
            Object proxy = Proxy.newProxyInstance(pcl, new Class[] { intIface },
                new InvocationHandler() {
                    public Object invoke(Object p, Method m, Object[] args) throws Throwable {
                        String mn = m.getName();
                        if ("equals".equals(mn)) {
                            return (args != null && args.length == 1 && args[0] == p) ? Boolean.TRUE : Boolean.FALSE;
                        }
                        if ("hashCode".equals(mn)) {
                            return new Integer(System.identityHashCode(p));
                        }
                        if ("toString".equals(mn)) {
                            return "vwhicar.MirrorLinkSwapMask";
                        }
                        if ("before".equals(mn) && args != null && args.length >= 4) {
                            try {
                                int mid = HmiReflect.toInt(args[2], -1);
                                boolean isSwapCall = (midUpdateSwap >= 0 && mid == midUpdateSwap);
                                if (!isSwapCall && midUpdateSwap < 0 && spiTypeIdx >= 0) {
                                    String resolved = HmiReflect.resolveRuntimeMethodName(hmiCl, true, spiTypeIdx, mid);
                                    isSwapCall = "updateSWaPStatus".equals(resolved);
                                }
                                if (isSwapCall && args[3] instanceof Object[]) {
                                    maskSwapStatusArgs((Object[]) args[3], "hider_dsi");
                                }
                            } catch (Throwable t) {
                                logErrThrottled("swapBefore", t);
                            }
                            return Boolean.TRUE;
                        }
                        return null;
                    }
                });

            if (HmiReflect.registerDsiInterceptor(dsiProxy, true, lsnCls, 0, proxy)) {
                dsiProxyRef = dsiProxy;
                clsSpiListener = lsnCls;
                swapInterceptorProxy = proxy;
                swapMaskInstalled = true;
                ProbeLog.log("[ML_HIDE] DSISmartphoneIntegrationListener updateSWaPStatus mask registered OK (typeIdx="
                    + spiTypeIdx + " mid=" + midUpdateSwap + ")");
            }
        } catch (Throwable t) {
            logErrThrottled("swapMask", t);
        }
    }

    synchronized void stop() {
        stopped = true;
        reboundFollowupDueMs = 0L;
        try {
            if (dsiProxyRef != null && clsSpiListener != null && swapInterceptorProxy != null) {
                HmiReflect.unregisterDsiInterceptor(dsiProxyRef, true, clsSpiListener, 0, swapInterceptorProxy);
            }
        } catch (Throwable ignored) {}
        try {
            if (cfgMgrRef != null && ffReceiverProxy != null) {
                Method rm = HmiReflect.findMethodByNameAndArity(
                    cfgMgrRef.getClass(), "removeFeatureFlagValueChangeReceiver", 2);
                if (rm != null) {
                    rm.invoke(cfgMgrRef, new Object[] { ffReceiverProxy, new Integer(FEAT_IS_MIRROR_LINK) });
                }
            }
        } catch (Throwable ignored) {}
        swapInterceptorProxy = null;
        ffReceiverProxy = null;
        cfgMgrRef = null;
        dsiProxyRef = null;
        clsSpiListener = null;
        ffGuardInstalled = false;
        swapMaskInstalled = false;
    }

    private Object resolveAslPropertyManager(ClassLoader hmiCl) {
        try {
            if (ctx != null) {
                ServiceReference sr = ctx.getServiceReference(ASL_PROP_MGR_SVC);
                if (sr != null) {
                    Object s = ctx.getService(sr);
                    if (s != null) return s;
                }
            }
        } catch (Throwable t) {
            logErrThrottled("osgiPropMgr", t);
        }
        try {
            Class sm = HmiReflect.loadClass(hmiCl, SERVICE_MGR_CLS);
            if (sm != null) {
                return HmiReflect.readStaticField(sm, "aslPropertyManager");
            }
        } catch (Throwable t) {
            logErrThrottled("smPropMgr", t);
        }
        return null;
    }

    private Object resolveConfigManagerDiag(ClassLoader hmiCl) {
        try {
            if (ctx != null) {
                ServiceReference sr = ctx.getServiceReference(CFG_MGR_DIAG_SVC);
                if (sr != null) {
                    Object s = ctx.getService(sr);
                    if (s != null) return s;
                }
            }
        } catch (Throwable t) {
            logErrThrottled("osgiCfgMgr", t);
        }
        try {
            Class sm = HmiReflect.loadClass(hmiCl, SERVICE_MGR_CLS);
            if (sm != null) {
                return HmiReflect.readStaticField(sm, "configManagerDiag");
            }
        } catch (Throwable t) {
            logErrThrottled("smCfgMgr", t);
        }
        return null;
    }

    private static Method findValueChangedBoolean(Class cls) {
        Method exact = HmiReflect.findMethod(cls, "valueChangedBoolean",
            new Class[] { Integer.TYPE, Boolean.TYPE });
        if (exact != null) return exact;
        return HmiReflect.findMethodByNameAndArity(cls, "valueChangedBoolean", 2);
    }

    private static Method findSingleBoolMethod(Class cls, String name) {
        Method exact = HmiReflect.findMethod(cls, name, new Class[] { Boolean.TYPE });
        if (exact != null) return exact;
        return HmiReflect.findMethodByNameAndArity(cls, name, 1);
    }

    private void logErrThrottled(String tag, Throwable t) {
        errCount++;
        if (errCount <= 3 || (errCount % 20) == 0) {
            ProbeLog.log("[ML_HIDE] " + tag + " err (#" + errCount + "): " + HmiReflect.describeErr(t));
        }
    }
}
