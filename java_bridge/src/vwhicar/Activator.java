package vwhicar;

import java.io.File;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;

/**
 * OSGi BundleActivator for VWHicarBridge v2.0.0 (Touareg CR7 / MH2p P2878 / J9 -jcl:foun11).
 * Independent package (vwhicar), OSGi symbolic name (vwhicar.VWHicarBridge), UDP port (50432),
 * and local AudioFocus + Wireless QR HTTP port (6036) so it coexists cleanly alongside OEM CarPlay,
 * VWICCOABridge (vwiccoa / 50431 / 6035), VWScrcpyBridge (vwsc), and VWClusterNav (vwcn).
 */
public final class Activator implements BundleActivator {
    private static final String DISABLE_FILE = "/mnt/app/eso/bin/apps/touareg_hicar/disable";

    private TouchProbeManager touchManager = null;
    private HmiViewProbe hmiProbe = null;
    private CarlifeNativeHost nativeHost = null;
    private SteeringKeyBridge keyBridge = null;
    private HicarSupervisor hicarSup = null;
    private AudioFocusServer audioFocusServer = null;
    private BtHfpWakeupListener btWakeup = null;
    private ClusterSwitchController clusterSwitch = null;

    public void start(BundleContext ctx) {
        try {
            if (new File(DISABLE_FILE).exists()) {
                ProbeLog.log("VWHicarBridge v2.0.0 disabled via " + DISABLE_FILE);
                return;
            }
            TouchZoneFilter filter = new TouchZoneFilter("/tmp");
            UdpTouchForwarder udp = new UdpTouchForwarder("/tmp");
            hmiProbe = new HmiViewProbe(ctx, "/tmp", 14000L);
            nativeHost = new CarlifeNativeHost(ctx, hmiProbe, udp, "/tmp");
            keyBridge = new SteeringKeyBridge(ctx, hmiProbe, nativeHost, filter, udp, 16000L);
            hicarSup = new HicarSupervisor();
            audioFocusServer = new AudioFocusServer(ctx, hmiProbe);
            // Hook at +12s (2s after VWICCOABridge's +10s) so when both coexist in the same J9 JVM,
            // VWHicarBridge chains cleanly onto VWICCOABridge's TouchListenerProxy with zero double-touch.
            touchManager = new TouchProbeManager(
                ctx, filter, udp, hmiProbe, nativeHost, keyBridge, hicarSup,
                "/tmp", 12000L, 200L
            );
            touchManager.start();
            hmiProbe.start();
            keyBridge.start();
            hicarSup.start();
            audioFocusServer.start();
            audioFocusServer.startPrebind();
            // Strictly read-only DSIBluetooth HFP wakeup observer (isolated try/catch; silent degrade)
            try {
                btWakeup = new BtHfpWakeupListener(ctx, hmiProbe, udp);
                btWakeup.start();
            } catch (Throwable ignored) {
                btWakeup = null;
            }
            // Transparent BAP NavigationService OK double-tap cluster toggle (isolated try/catch)
            try {
                clusterSwitch = new ClusterSwitchController(ctx, hmiProbe, nativeHost, "/tmp");
                audioFocusServer.setClusterSwitchController(clusterSwitch);
                clusterSwitch.start();
            } catch (Throwable t) {
                ProbeLog.log("[CL_SW] init err: " + t);
                clusterSwitch = null;
            }
        } catch (Throwable t) {
            ProbeLog.log("VWHicarBridge Activator.start err: " + t);
        }
    }

    public void stop(BundleContext ctx) {
        try {
            ProbeLog.log("VWHicarBridge v2.0.0 Activator.stop");
            if (clusterSwitch != null) {
                try { clusterSwitch.stop(); } catch (Throwable ignored) {}
                clusterSwitch = null;
            }
            if (btWakeup != null) {
                try { btWakeup.stop(); } catch (Throwable ignored) {}
                btWakeup = null;
            }
            if (audioFocusServer != null) {
                audioFocusServer.stop();
                audioFocusServer = null;
            }
            if (hicarSup != null) {
                hicarSup.stop();
                hicarSup = null;
            }
            if (keyBridge != null) {
                keyBridge.stop();
                keyBridge = null;
            }
            if (touchManager != null) {
                touchManager.stop();
                touchManager = null;
            }
            if (nativeHost != null) {
                nativeHost.stop();
                nativeHost = null;
            }
            if (hmiProbe != null) {
                hmiProbe.stop();
                hmiProbe = null;
            }
        } catch (Throwable t) {
            ProbeLog.log("VWHicarBridge Activator.stop err: " + t);
        }
    }
}
