package vwhicar;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;
import org.osgi.framework.ServiceRegistration;
import de.vw.mib.asl.api.carplay.ASLCarPlayFactory;
import de.vw.mib.asl.framework.api.dsiproxy.DSIProxyInterceptor;
import de.vw.mib.asl.framework.internal.framework.ServiceManager;
import de.vw.mib.asl.framework.internal.framework.dsi.util.Utils;
import de.vw.mib.asl.internal.smartphoneintegration.common.SmartPhoneIntegrationGlobalProperyAccessor;
import de.vw.mib.configuration.FeatureFlagValueChangeReceiver;
import org.dsi.ifc.audio.DSIAudioManagement;
import org.dsi.ifc.audio.DSIAudioManagementListener;
import org.dsi.ifc.base.DSIListener;
import org.dsi.ifc.bluetooth.DSIBluetooth;
import org.dsi.ifc.bluetooth.DSIBluetoothListener;
import org.dsi.ifc.bluetooth.TrustedDevice;
import org.dsi.ifc.phonemanager.DSIPhoneManager;
import org.dsi.ifc.phonemanager.DSIPhoneManagerListener;
import org.dsi.ifc.phonemanager.Device;
import org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegrationListener;

/**
 * Comprehensive host-side unit test suite for VWHicarBridge (Java 1.4).
 * Verifies:
 *   1. TouchZoneFilter (zero-stat cache, BigTile/Fullscreen dynamic rect, bottom bar y>=830 safety, 5-tap panic)
 *   2. UdpTouchForwarder (24B LE VWTP touch + -105 KEY_EVENT wire format over loopback UDP)
 *   3. SteeringKeyBridge (DSIKeyPanel ATTR_KEY2: voice <550ms short press -> 0x1FAB Bixby, >=550ms long press ignored,
 *      track next/prev, call accept/hangup, and real-CarPlay suppression)
 *   4. CarlifeNativeHost (9002 / "ICCOA CarLink" / "VW_ICCOA_VIRTUAL_59" / hicar_native59_enable & disable flags,
 *      DSICarlife.postButtonEvent -> UDP -105)
 *   5. HicarSupervisor (boot launch, PID idempotency, /tmp/hicar_stop graceful SIGTERM, crash cooldown & 5/300s rate limit)
 */
public final class HicarBridgeTest {
    private static int passed = 0;

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("TEST FAILED: " + msg);
        }
        passed++;
    }

    private static int getLe32(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static short getLe16(byte[] b, int off) {
        return (short) ((b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8));
    }

    private static File makeTempDir(String tag) throws Exception {
        File f = File.createTempFile("vwhicar_" + tag + "_", "");
        f.delete();
        if (!f.mkdirs()) throw new RuntimeException("mkdir failed: " + f);
        return f;
    }

    private static void writeText(File f, String s) throws Exception {
        FileOutputStream fos = new FileOutputStream(f, false);
        try {
            fos.write(s.getBytes("UTF-8"));
        } finally {
            fos.close();
        }
    }

    private static String readText(File f) throws Exception {
        if (!f.exists()) return "";
        FileInputStream fis = new FileInputStream(f);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try {
            byte[] buf = new byte[1024];
            int n;
            while ((n = fis.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), "UTF-8");
        } finally {
            fis.close();
        }
    }

    private static int countLines(String s) {
        if (s == null || s.length() == 0) return 0;
        int cnt = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') cnt++;
        }
        return cnt;
    }

    private static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (int i = 0; i < children.length; i++) deleteTree(children[i]);
            }
        }
        f.delete();
    }

    private static void testTouchZoneAndBottomBar() throws Exception {
        File td = makeTempDir("zone");
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            TouchZoneFilter f = new TouchZoneFilter(td.getPath());
            long now = 100000L;

            // Default is OBSERVE ONLY
            f.refreshFlags();
            TouchZoneFilter.Decision d0 = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, now);
            check(d0.mode == TouchZoneFilter.MODE_OBSERVE && !d0.swallow, "default mode must be OBSERVE");

            // Arm intercept via /tmp/hicar_probe_intercept
            writeText(new File(td, "hicar_probe_intercept"), "1");
            f.refreshFlags();
            TouchZoneFilter.Decision d1 = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, now + 100L);
            check(d1.mode == TouchZoneFilter.MODE_INTERCEPT && d1.swallow, "inside zone press must swallow");
            check(d1.relX == 260 && d1.relY == 220, "rel coords inside default (240,80) zone");

            // End gesture
            f.decide(TouchZoneFilter.GESTURE_RELEASE, 0, 500, 300, now + 150L);

            // Bottom climate/seat bar (y >= 830) MUST ALWAYS pass through to OEM!
            TouchZoneFilter.Decision dBot = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 600, 880, now + 500L);
            check(!dBot.swallow && !dBot.inZone, "bottom climate bar y=880 must pass through");
            check(f.getBottomBarPassCount() >= 1, "bottom bar pass counted");

            // Dynamic rect clamping away from bottom climate bar
            f.setDynamicRect(true, 240, 80, 1680, 780);
            check(f.getZoneH() == 750, "dynamic rect bottom clamped to y=830 (h=750)");

            // 5-tap panic escape in top bar (y < 80)
            f.decide(TouchZoneFilter.GESTURE_RELEASE, 0, 600, 880, now + 520L);
            boolean panicked = false;
            for (int i = 0; i < 5; i++) {
                TouchZoneFilter.Decision dp = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 400, 30, now + 1000L + i * 200L);
                if (dp.panicDisarmedNow) panicked = true;
            }
            check(panicked, "5 rapid top-bar taps must trigger panic disarm");
            check(f.evaluateMode(now + 2500L) == TouchZoneFilter.MODE_OBSERVE, "after panic mode must be OBSERVE");
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testCrossUserEmergencyPanicFallback() throws Exception {
        File td = makeTempDir("panic_root");
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            File fIntercept = new File(td, "hicar_probe_intercept");
            File fVideoActive = new File(td, "hicar_video_active");
            long now = System.currentTimeMillis();

            // Simulate root-owned /tmp/hicar_probe_intercept + /tmp/hicar_video_active that 'java' cannot delete()
            writeText(fVideoActive, "1");
            writeText(fIntercept, "1");
            TouchZoneFilter f = new TouchZoneFilter(td.getPath());
            f.setForceDeleteFailForTest(true);
            f.refreshFlags();

            check(f.evaluateMode(now) == TouchZoneFilter.MODE_INTERCEPT, "armed before cross-user panic");
            check(!f.isEmergencyStopped(), "emergencyStopped false before panic");

            // Trigger 5 rapid top-bar taps
            boolean panicked = false;
            for (int i = 0; i < 5; i++) {
                TouchZoneFilter.Decision dp = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 25, now + 100L + i * 150L);
                if (dp.panicDisarmedNow) panicked = true;
            }
            check(panicked, "5-tap panic must fire even when delete() fails");
            check(fIntercept.exists(), "simulated root-owned hicar_probe_intercept still exists on disk");
            check(f.isEmergencyStopped(), "in-memory emergencyStopped MUST latch true");
            check(f.evaluateMode(now + 1000L) == TouchZoneFilter.MODE_OBSERVE, "mode MUST stay OBSERVE immediately after panic");
            check("emergency_stopped".equals(f.describeBlockReason(now + 1000L)), "blockReason == emergency_stopped");

            // Simulate refreshFlags() AND root modifying mtime of hicar_probe_intercept + refreshing video_active
            fIntercept.setLastModified(now + 5000L);
            fVideoActive.setLastModified(now + 5000L);
            f.refreshFlags();
            check(f.isEmergencyStopped(), "emergencyStopped MUST remain latched while video_active exists");
            check(f.evaluateMode(now + 5500L) == TouchZoneFilter.MODE_OBSERVE,
                "mode MUST stay OBSERVE even if root touches hicar_probe_intercept mtime");
            TouchZoneFilter.Decision dAfter = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, now + 5600L);
            check(!dAfter.swallow && dAfter.mode == TouchZoneFilter.MODE_OBSERVE,
                "touch inside zone MUST NOT swallow while emergencyStopped");

            // Session ends: root removes hicar_video_active and hicar_probe_intercept
            fVideoActive.delete();
            fIntercept.delete();
            f.refreshFlags();
            check(!f.isEmergencyStopped(), "emergencyStopped MUST reset once video_active disappears");

            // New session starts: root creates video_active & probe_intercept -> intercept resumes cleanly!
            writeText(fVideoActive, "2");
            writeText(fIntercept, "2");
            fVideoActive.setLastModified(now + 10000L);
            fIntercept.setLastModified(now + 10000L);
            f.refreshFlags();
            check(f.evaluateMode(now + 10100L) == TouchZoneFilter.MODE_INTERCEPT,
                "intercept MUST re-enable cleanly on next session after video_active reset");

            // Also verify delete()-failure panic when video_active is absent (manual test mode)
            fVideoActive.delete();
            f.refreshFlags();
            panicked = false;
            for (int i = 0; i < 5; i++) {
                TouchZoneFilter.Decision dp = f.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 25, now + 11000L + i * 150L);
                if (dp.panicDisarmedNow) panicked = true;
            }
            check(panicked, "5-tap panic fires without video_active");
            check(f.isEmergencyStopped(), "emergencyStopped latches when delete() fails without video_active");
            fIntercept.setLastModified(now + 15000L);
            f.refreshFlags();
            check(f.evaluateMode(now + 15100L) == TouchZoneFilter.MODE_OBSERVE,
                "stays OBSERVE without video_active until intercept file removed");
            fIntercept.delete();
            f.refreshFlags();
            check(!f.isEmergencyStopped(), "emergencyStopped resets once intercept file removed");
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testUdpAndSteeringKeys() throws Exception {
        File td = makeTempDir("keys");
        DatagramSocket rx = new DatagramSocket(0);
        rx.setSoTimeout(1000);
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            udp.setPortForTest(rx.getLocalPort());
            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            writeText(new File(td, "hicar_probe_intercept"), "1");
            filter.refreshFlags();

            SteeringKeyBridge kb = new SteeringKeyBridge(null, null, null, filter, udp, 0L);
            Hashtable keys = new Hashtable();
            keys.put(new Integer(10), "KEY_MFW_PTT_ON");
            keys.put(new Integer(11), "KEY_MFW_PTT_CANCEL");
            keys.put(new Integer(20), "KEY_NEXT");
            keys.put(new Integer(21), "KEY_PREV");
            keys.put(new Integer(22), "KEY_MFW_HOOK");
            keys.put(new Integer(23), "KEY_MFW_HANGUP");
            keys.put(new Integer(24), "KEY_PLAYPAUSE");
            Hashtable ksts = new Hashtable();
            ksts.put(new Integer(1), "KST_PRESSED");
            ksts.put(new Integer(2), "KST_RELEASED");
            ksts.put(new Integer(3), "KST_LONGPRESSED");
            kb.setConstNamesForTest(keys, ksts);

            // 1. Voice short press (280ms < 550ms) -> Bixby VR_START (0x1FAB)
            kb.handleKey2(5, 10, 1, 0, 1, 10000L);
            kb.handleKey2(5, 10, 2, 0, 1, 10280L);

            byte[] buf = new byte[24];
            DatagramPacket pkt = new DatagramPacket(buf, buf.length);
            rx.receive(pkt);
            check(pkt.getLength() == 24, "UDP packet must be 24B");
            check(getLe32(buf, 0) == UdpTouchForwarder.MAGIC, "magic VWTP");
            check(getLe32(buf, 4) == UdpTouchForwarder.TYPE_CTRL_KEY_EVENT, "type == -105");
            check(getLe32(buf, 8) == UdpTouchForwarder.KEY_ACTION_CLICK, "action == CLICK(2)");
            check(getLe32(buf, 12) == UdpTouchForwarder.KEYCODE_HICAR_VR_START, "keycode == 0x1FAB");
            check(getLe32(buf, 16) == UdpTouchForwarder.KEY_SOURCE_DSIKEYPANEL, "source == DSIKeyPanel(1)");
            check(getLe16(buf, 20) == 280, "press duration p1 == 280ms");

            // 2. Voice long press (620ms >= 550ms) -> MUST be ignored!
            long beforeSent = udp.getKeySentCount();
            kb.handleKey2(5, 10, 1, 0, 1, 20000L);
            kb.handleKey2(5, 10, 2, 0, 1, 20620L);
            check(udp.getKeySentCount() == beforeSent, "voice press >=550ms must NOT fire Bixby");
            check(kb.getVoiceLongIgnored() == 1, "voiceLongIgnored == 1");

            // 3. Voice with KST_LONGPRESSED even if release <550ms -> MUST be ignored!
            kb.handleKey2(5, 10, 1, 0, 1, 30000L);
            kb.handleKey2(5, 10, 3, 0, 1, 30400L);
            kb.handleKey2(5, 10, 2, 0, 1, 30450L);
            check(udp.getKeySentCount() == beforeSent, "KST_LONGPRESSED voice must be ignored");

            // 4. Next / Prev / Call Accept / Hangup / PlayPause
            int[][] seq = new int[][] {
                { 20, UdpTouchForwarder.KEYCODE_MEDIA_NEXT },
                { 21, UdpTouchForwarder.KEYCODE_MEDIA_PREVIOUS },
                { 22, UdpTouchForwarder.KEYCODE_CALL },
                { 23, UdpTouchForwarder.KEYCODE_ENDCALL },
                { 24, UdpTouchForwarder.KEYCODE_MEDIA_PLAY_PAUSE },
            };
            for (int i = 0; i < seq.length; i++) {
                kb.handleKey2(5, seq[i][0], 1, 0, 1, 40000L + i * 100L);
                rx.receive(pkt);
                check(getLe32(buf, 4) == UdpTouchForwarder.TYPE_CTRL_KEY_EVENT, "key pkt type -105");
                check(getLe32(buf, 12) == seq[i][1], "mapped keycode " + seq[i][1]);
            }

            // 5. Touch-off emergency switch suppresses key forwarding
            writeText(new File(td, "hicar_touch_off"), "1");
            filter.refreshFlags();
            long beforeOff = udp.getKeySentCount();
            kb.handleKey2(5, 20, 1, 0, 1, 50000L);
            check(udp.getKeySentCount() == beforeOff, "hicar_touch_off must block key forwarding");

            udp.close();
        } finally {
            rx.close();
            deleteTree(td);
        }
    }

    private static void testNativeHostIdentityAndFlags() throws Exception {
        File td = makeTempDir("native59");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            check(CarlifeNativeHost.VIRTUAL_DEVICE_ID == 9003, "VIRTUAL_DEVICE_ID must be 9003");
            check(UdpTouchForwarder.DEFAULT_PORT == 50432, "UDP DEFAULT_PORT must be 50432");
            check(AudioFocusServer.DEFAULT_PORT == 6036, "AudioFocusServer DEFAULT_PORT must be 6036");
            check("Huawei HiCar".equals(CarlifeNativeHost.VIRTUAL_DEVICE_NAME), "VIRTUAL_DEVICE_NAME must be Huawei HiCar");
            check("VW_HICAR_VIRTUAL_59".equals(CarlifeNativeHost.VIRTUAL_DEVICE_ADDR), "VIRTUAL_DEVICE_ADDR must be VW_HICAR_VIRTUAL_59");

            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());
            host.poll(1000L, false);
            check("idle".equals(host.getStateSummary()), "idle when hicar_native59_enable absent");

            writeText(new File(td, "hicar_native59_disable"), "1");
            host.poll(2000L, false);
            check("disabled_by_flag".equals(host.getStateSummary()), "Fuse 1 hicar_native59_disable must disable host");

            // Test DSICarlife.postButtonEvent reflection dispatch -> UDP -105 (source=2)
            DatagramSocket rx = new DatagramSocket(0);
            rx.setSoTimeout(1000);
            try {
                udp.setPortForTest(rx.getLocalPort());
                java.lang.reflect.Method m = CarlifeNativeHost.class.getDeclaredMethod(
                    "handleCarlifeInbound", new Class[] { String.class, Object[].class });
                m.setAccessible(true);
                m.invoke(host, new Object[] { "postButtonEvent", new Object[] { new Integer(4), new Integer(0) } });
                byte[] buf = new byte[24];
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                rx.receive(pkt);
                check(getLe32(buf, 0) == UdpTouchForwarder.MAGIC, "postButtonEvent magic");
                check(getLe32(buf, 4) == UdpTouchForwarder.TYPE_CTRL_KEY_EVENT, "postButtonEvent type -105");
                check(getLe32(buf, 8) == UdpTouchForwarder.KEY_ACTION_DOWN, "postButtonEvent action DOWN");
                check(getLe32(buf, 12) == UdpTouchForwarder.KEYCODE_HICAR_VR_START, "BUTTON_VOICE -> VR_START");
                check(getLe32(buf, 16) == UdpTouchForwarder.KEY_SOURCE_DSICARLIFE, "source == DSICarlife(2)");
                check(host.getButtonEventsForwarded() == 1L, "buttonEventsForwarded == 1");
            } finally {
                rx.close();
            }

            // Test BigTile <-> Fullscreen crop & showDisplayables tracking in HmiViewProbe
            HmiViewProbe probe = new HmiViewProbe(null, td.getPath(), 0L);
            probe.handleShowDisplayables(new int[] { 16, 59 });
            check(probe.isDisplay59Visible(), "display 59 visible");
            probe.handleSetCropping59(240, 80, 1152, 515, 1000L);
            check(probe.getViewState59() == UdpTouchForwarder.VIEW_STATE_BIGTILE, "1152x515 -> BIGTILE");
            // Sliver animation frame (<600w) must be filtered out
            probe.handleSetCropping59(240, 80, 314, 515, 1050L);
            check(probe.getCrop59W() == 1152, "sliver 314x515 filtered");
            probe.handleSetCropping59(240, 80, 1672, 748, 1200L);
            check(probe.getViewState59() == UdpTouchForwarder.VIEW_STATE_FULLSCREEN, "1672x748 -> FULLSCREEN");
            probe.handleShowDisplayables(new int[] { 16 });
            check(!probe.isDisplay59Visible(), "display 59 hidden when removed");
            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testIdleRealCarPlayProbeAndDisconnectRecovery() throws Exception {
        File td = makeTempDir("idle_cp");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());
            TouchProbeManager mgr = new TouchProbeManager(
                null, filter, udp, null, host, null, null, td.getPath(), 0L, 200L
            );

            // Idle state (NO hicar_native59_enable file!): real CarPlay devId=1, connState=STARTED(2)
            ASLCarPlayFactory.carPlayActive = false;
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(1, "iPhone", "AA:BB:CC:DD");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;

            mgr.pollRuntimeSwitches(1000L);
            check("idle".equals(host.getStateSummary()), "must stay idle without hicar_native59_enable");
            check(!host.isActive(), "must NOT activate virtual host in idle read-only probe");
            check(host.isRealDeviceBusy(), "idle real CarPlay (devId=1, connState=2) MUST report real_carplay_busy=true");
            check(host.getRealBusyDevId() == 1, "realBusyDevId == 1");
            check("spi_accessor".equals(host.getRealBusySource()), "realBusySource == spi_accessor");
            check(host.getSpiConnState() == 2, "spiConnState == 2");

            String snap1 = readText(stateFile);
            check(snap1.indexOf("version=2.0.0\n") >= 0, "state snapshot version=2.0.0");
            check(snap1.indexOf("real_carplay_busy=true\n") >= 0, "state snapshot real_carplay_busy=true");
            check(snap1.indexOf("real_carplay_src=spi_accessor\n") >= 0, "state snapshot real_carplay_src=spi_accessor");
            check(snap1.indexOf("spi_conn_state=2\n") >= 0, "state snapshot spi_conn_state=2");
            check(snap1.getBytes("UTF-8").length < 1400, "state snapshot stays compact (<1400 B)");

            // Verify throttle: within 1500ms window, accessor is not re-polled
            int callsAfterFirst = SmartPhoneIntegrationGlobalProperyAccessor.connStateCalls;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED;
            mgr.pollRuntimeSwitches(1600L); // +600ms < 1500ms
            check(SmartPhoneIntegrationGlobalProperyAccessor.connStateCalls == callsAfterFirst,
                "idle probe must be throttled inside 1500ms window");
            check(host.isRealDeviceBusy(), "cached busy state preserved inside throttle window");

            // After disconnect: stale devId=1 object STILL remains in accessor, but connState=0 (DISCONNECTED)
            // After throttle interval (>=1500ms), real_carplay_busy MUST drop back to false!
            mgr.pollRuntimeSwitches(2600L); // +1600ms >= 1500ms
            check(!host.isRealDeviceBusy(),
                "stale devId=1 with connState=0 MUST auto-recover to real_carplay_busy=false");
            check("none".equals(host.getRealBusySource()), "realBusySource reset to none after disconnect");
            check(host.getSpiConnState() == 0, "spiConnState updated to 0");

            String snap2 = readText(stateFile);
            check(snap2.indexOf("real_carplay_busy=false\n") >= 0, "state snapshot real_carplay_busy=false");
            check(snap2.indexOf("real_carplay_src=none\n") >= 0, "state snapshot real_carplay_src=none");
            check(snap2.indexOf("spi_conn_state=0\n") >= 0, "state snapshot spi_conn_state=0");

            // STOPPED(3) with stale devId=1 must ALSO remain false
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STOPPED;
            mgr.pollRuntimeSwitches(4200L);
            check(!host.isRealDeviceBusy(), "stale devId=1 with connState=STOPPED(3) MUST stay false");
            check(host.getSpiConnState() == 3, "spiConnState == 3");

            // CONNECTED(1) with real devId=1 reports true again
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_CONNECTED;
            mgr.pollRuntimeSwitches(5800L);
            check(host.isRealDeviceBusy(), "devId=1 with connState=CONNECTED(1) reports true");
            check(host.getSpiConnState() == 1, "spiConnState == 1");

            // ASLCarPlayServices returning TRUE immediately reports asl_carplay even if SPIAccessor is DISCONNECTED
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED;
            ASLCarPlayFactory.carPlayActive = true;
            mgr.pollRuntimeSwitches(7500L);
            check(host.isRealDeviceBusy(), "ASLCarPlayServices=true MUST report real_carplay_busy=true");
            check("asl_carplay".equals(host.getRealBusySource()), "realBusySource == asl_carplay");
            String snap3 = readText(stateFile);
            check(snap3.indexOf("real_carplay_busy=true\n") >= 0, "state snapshot busy=true from ASL");
            check(snap3.indexOf("real_carplay_src=asl_carplay\n") >= 0, "state snapshot src=asl_carplay");

            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testVirtualDevices9001And9002Excluded() throws Exception {
        File td = makeTempDir("virt_excl");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());

            ASLCarPlayFactory.carPlayActive = false;

            // 1. VWScrcpyBridge virtual device 9001 in STARTED(2) -> MUST be excluded!
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(9001, "Scrcpy", "VW_SCRCPY_VIRTUAL_59");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;
            host.poll(1000L, false);
            check(!host.isRealDeviceBusy(), "virtual device 9001 (Scrcpy) in connState=2 MUST be excluded");
            check("none".equals(host.getRealBusySource()), "9001 excluded -> src=none");
            check(host.getSpiConnState() == 2, "spiConnState still observed as 2");

            // 2. VWHicarBridge virtual device 9002 in STARTED(2) -> MUST be excluded!
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(9002, "ICCOA CarLink", "VW_ICCOA_VIRTUAL_59");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;
            host.poll(3000L, false);
            check(!host.isRealDeviceBusy(), "virtual device 9002 (ICCOA) in connState=2 MUST be excluded");
            check("none".equals(host.getRealBusySource()), "9002 excluded -> src=none");

            // 3. curDev == null + connState=2, but tempDsiDevicelist has ONLY virtual 9001 -> excluded!
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice = null;
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[] {
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(9001, "Scrcpy", "VW_SCRCPY_VIRTUAL_59")
            };
            host.poll(5000L, false);
            check(!host.isRealDeviceBusy(), "curDev=null with only virtual 9001 in tempList MUST be excluded");

            // 4. curDev == null + connState=1, tempDsiDevicelist has real device 0 -> detected as real busy!
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_CONNECTED;
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[] {
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(0, "RealCarPlay", "11:22:33:44")
            };
            host.poll(7000L, false);
            check(host.isRealDeviceBusy(), "curDev=null + connState=1 with real device in tempList MUST report busy");
            check("spi_accessor".equals(host.getRealBusySource()), "detected via spi_accessor");

            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testAslCarPlayExceptionFallbackNoSpam() throws Exception {
        File td = makeTempDir("asl_fb");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());

            // Case A (v1.6 P1-4): Boot-time transient NullPointerException MUST NOT permanently disable
            // ASLCarPlayServices; backs off for 10000ms without spam, then recovers & resets failure count!
            ASLCarPlayFactory.throwNpeOnIsActive = true;
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(2, "WirelessiPhone", "DE:AD:BE:EF");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;

            CarlifeNativeHost host1 = new CarlifeNativeHost(null, null, udp, td.getPath());
            host1.poll(1000L, false);
            check(!host1.isAslProbeDisabled(),
                "first transient NullPointerException MUST NOT permanently disable ASL probe");
            check(host1.getAslTransientFailures() == 1, "aslTransientFailures == 1 after first NPE");
            check(host1.isRealDeviceBusy(), "must gracefully fall back to SPIAccessor during cooldown");
            check("spi_accessor".equals(host1.getRealBusySource()), "fallback source == spi_accessor");
            check(ASLCarPlayFactory.isActiveCalls == 1, "isCarPlayActive called once before cooldown");
            int logLinesAfterFirstNpe = countLines(readText(logFile));

            // Inside 10000ms cooldown window: ZERO ASL retries and ZERO log spam!
            host1.poll(3000L, false);
            host1.poll(6000L, false);
            host1.poll(9000L, false);
            check(ASLCarPlayFactory.isActiveCalls == 1,
                "ASL probe MUST NOT re-invoke inside 10000ms cooldown window");
            check(countLines(readText(logFile)) == logLinesAfterFirstNpe,
                "zero log spam inside 10000ms cooldown window");

            // After 10000ms cooldown, HMI finishes boot -> NPE clears, CarPlay active via ASL only!
            ASLCarPlayFactory.throwNpeOnIsActive = false;
            ASLCarPlayFactory.carPlayActive = true;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED;
            host1.poll(11000L, false); // +10000ms since 1000L
            check(ASLCarPlayFactory.isActiveCalls == 2, "ASL probe retried after 10000ms cooldown");
            check(!host1.isAslProbeDisabled(), "ASL probe stays enabled after recovery");
            check(host1.getAslTransientFailures() == 0, "transient failure count MUST reset to 0 on success");
            check(host1.isRealDeviceBusy(), "recovered ASL probe detects active CarPlay");
            check("asl_carplay".equals(host1.getRealBusySource()), "recovered source == asl_carplay");

            // Subsequent inactive report works cleanly
            ASLCarPlayFactory.carPlayActive = false;
            host1.poll(13000L, false);
            check(!host1.isRealDeviceBusy() && "none".equals(host1.getRealBusySource()),
                "recovered ASL probe reports inactive when CarPlay ends");

            // Case B (v1.7): 5 consecutive transient failures (10s apart) switch to silent 30s slow retry
            // (NEVER permanently self-destruct!) and auto-recover once ASL initializes!
            ASLCarPlayFactory.reset();
            ASLCarPlayFactory.throwNpeOnIsActive = true;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;

            CarlifeNativeHost host2 = new CarlifeNativeHost(null, null, udp, td.getPath());
            for (int k = 1; k <= 4; k++) {
                host2.poll(1000L + (k - 1) * 10000L, false);
                check(!host2.isAslProbeDisabled(), "not permanently disabled after transient failure #" + k);
                check(host2.getAslTransientFailures() == k, "transient failures == " + k);
                check(host2.isRealDeviceBusy() && "spi_accessor".equals(host2.getRealBusySource()),
                    "SPIAccessor fallback works on transient failure #" + k);
            }
            // 5th consecutive failure enters silent 30s slow retry (NOT permanent disable!)
            host2.poll(41000L, false);
            check(!host2.isAslProbeDisabled(), "5th transient failure MUST NOT permanently disable ASL probe in v1.7");
            check(host2.getAslTransientFailures() == 5, "aslTransientFailures == 5");
            check(ASLCarPlayFactory.isActiveCalls == 5, "called 5 times before entering 30s slow retry");
            int logLinesAfter5x = countLines(readText(logFile));

            // Inside 30s slow-retry cooldown (41s..69s): ZERO ASL invocations and ZERO log spam
            host2.poll(55000L, false);
            host2.poll(69000L, false);
            check(ASLCarPlayFactory.isActiveCalls == 5, "ASL probe respects 30s slow-retry cooldown");
            check(countLines(readText(logFile)) == logLinesAfter5x,
                "steady-state polls inside 30s slow-retry MUST NOT spam log");

            // At +30s (71s, >=1500ms past 69s): 6th attempt silently retries & fails -> still ZERO new log lines!
            host2.poll(71000L, false);
            check(ASLCarPlayFactory.isActiveCalls == 6, "ASL probe retried after 30s slow cooldown");
            check(host2.getAslTransientFailures() == 6, "aslTransientFailures == 6");
            check(countLines(readText(logFile)) == logLinesAfter5x,
                "6th transient failure in slow retry MUST stay completely silent (zero log spam)");

            // SPIAccessor disconnect recovery continues to work cleanly while in slow retry
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED;
            host2.poll(85000L, false);
            check(!host2.isRealDeviceBusy(), "SPIAccessor fallback still recovers to false after disconnect");
            check(ASLCarPlayFactory.isActiveCalls == 6, "still inside 30s slow cooldown at 85s");

            // At +30s after 71s (101s): HMI CarPlay ASL finally initialized -> auto-recovers!
            ASLCarPlayFactory.throwNpeOnIsActive = false;
            ASLCarPlayFactory.carPlayActive = true;
            host2.poll(101000L, false);
            check(ASLCarPlayFactory.isActiveCalls == 7, "ASL retried at 101s and succeeded");
            check(!host2.isAslProbeDisabled(), "ASL remains enabled");
            check(host2.getAslTransientFailures() == 0, "transient failures reset to 0 on recovery");
            check(host2.isRealDeviceBusy() && "asl_carplay".equals(host2.getRealBusySource()),
                "ASL probe auto-recovered after >5 transient failures");

            // Case C: Permanent ClassNotFoundException MUST immediately disable on 1st attempt with zero spam!
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;
            CarlifeNativeHost host3 = new CarlifeNativeHost(null, null, udp, td.getPath());
            host3.setAslFactoryClassNameForTest("de.vw.mib.asl.api.carplay.MissingASLCarPlayFactory");
            host3.poll(1000L, false);
            check(host3.isAslProbeDisabled(),
                "ClassNotFoundException MUST immediately permanently disable ASL probe on 1st attempt");
            check(host3.isRealDeviceBusy() && "spi_accessor".equals(host3.getRealBusySource()),
                "ClassNotFoundException falls back cleanly to SPIAccessor");
            int logLinesAfterCnfe = countLines(readText(logFile));
            host3.poll(15000L, false);
            host3.poll(30000L, false);
            check(countLines(readText(logFile)) == logLinesAfterCnfe,
                "zero log spam after ClassNotFoundException immediate disable");

            // Case D: Permanent NoSuchMethodException & NoClassDefFoundError MUST immediately disable on 1st attempt!
            CarlifeNativeHost host4 = new CarlifeNativeHost(null, null, udp, td.getPath());
            host4.setAslFactoryClassNameForTest("java.lang.Object");
            host4.poll(1000L, false);
            check(host4.isAslProbeDisabled(),
                "NoSuchMethodException MUST immediately permanently disable ASL probe");

            ASLCarPlayFactory.reset();
            ASLCarPlayFactory.throwNoClassDefOnGetApi = true;
            CarlifeNativeHost host5 = new CarlifeNativeHost(null, null, udp, td.getPath());
            host5.poll(1000L, false);
            check(host5.isAslProbeDisabled(),
                "NoClassDefFoundError MUST immediately permanently disable ASL probe");
            check(ASLCarPlayFactory.getApiCalls == 1, "NoClassDefFoundError invoked exactly once");
            int logLinesAfterNcdf = countLines(readText(logFile));
            host5.poll(15000L, false);
            check(ASLCarPlayFactory.getApiCalls == 1, "NoClassDefFoundError never retried");
            check(countLines(readText(logFile)) == logLinesAfterNcdf, "zero spam after NoClassDefFoundError");

            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static List drainUdpPackets(DatagramSocket rx) throws Exception {
        List list = new ArrayList();
        byte[] buf = new byte[24];
        while (true) {
            DatagramPacket pkt = new DatagramPacket(buf, buf.length);
            try {
                rx.receive(pkt);
                if (pkt.getLength() == 24 && getLe32(buf, 0) == UdpTouchForwarder.MAGIC) {
                    list.add(new int[] {
                        getLe32(buf, 4),
                        getLe32(buf, 8),
                        getLe32(buf, 12),
                        getLe32(buf, 16),
                        getLe16(buf, 20),
                        getLe16(buf, 22)
                    });
                }
            } catch (SocketTimeoutException e) {
                break;
            }
        }
        return list;
    }

    private static boolean hasUdpPacket(List pkts, int type, int g1) {
        for (int i = 0; i < pkts.size(); i++) {
            int[] p = (int[]) pkts.get(i);
            if (p[0] == type && p[1] == g1) return true;
        }
        return false;
    }

    private static boolean hasAnyUdpType(List pkts, int type) {
        for (int i = 0; i < pkts.size(); i++) {
            int[] p = (int[]) pkts.get(i);
            if (p[0] == type) return true;
        }
        return false;
    }

    private static final class FakeEsamDiagService {
        final List visible = new ArrayList();
        public List getVisibleEsamMembers() {
            return visible;
        }
    }

    private static final class FakePopupStackManager {
        boolean touchThrough = true;
        String upmostPopup = null;
        public boolean isTouchThrough() { return touchThrough; }
        public String getNameOfUpmostPopupViewHandler() { return upmostPopup; }
    }

    private static final class FakePowerTarget {
        boolean rvcOpsIsActive = false;
        boolean climaContextIsActive = false;
    }

    private static final class FakeSpiNotifListener {
        final List connStates = new ArrayList();
        int discoveredCalls = 0;
        public void updateDeviceConnectionState(int devId, int state, int method, int valid) {
            connStates.add(new Integer(state));
        }
        public void updateDiscoveredDevices(Object devs, int valid) {
            discoveredCalls++;
        }
    }

    private static final class FakeCarlifeNotifListener {
        int videoAvailableCalls = 0;
        boolean lastVideoAvailable = false;
        public void updateVideoAvailable(boolean available, int valid) {
            videoAvailableCalls++;
            lastVideoAvailable = available;
        }
    }

    private static void testPopupOverlayDecoupledFromViewOccluded() throws Exception {
        File td = makeTempDir("popup_decouple");
        DatagramSocket rx = new DatagramSocket(0);
        rx.setSoTimeout(40);
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            FakeEsamDiagService esamDiag = new FakeEsamDiagService();
            FakePopupStackManager psm = new FakePopupStackManager();
            FakePowerTarget pwrTarget = new FakePowerTarget();
            FakeBundleContext ctx = new FakeBundleContext();
            ctx.putService(HmiViewProbe.ESAM_DIAG_SVC, esamDiag);
            ctx.putService(HmiViewProbe.POPUP_STACK_SVC, psm);
            ctx.putService(HmiViewProbe.POWER_TARGET_SVC, pwrTarget);

            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            udp.setPortForTest(rx.getLocalPort());
            HmiViewProbe hmiProbe = new HmiViewProbe(ctx, td.getPath(), 0L);
            CarlifeNativeHost host = new CarlifeNativeHost(ctx, hmiProbe, udp, td.getPath());
            TouchProbeManager mgr = new TouchProbeManager(
                ctx, filter, udp, hmiProbe, host, null, null, td.getPath(), 0L, 200L
            );

            // Wire HmiViewProbe services synchronously and simulate active NATIVE59 Fullscreen [16, 59]
            hmiProbe.run();
            Field fActive = CarlifeNativeHost.class.getDeclaredField("active");
            fActive.setAccessible(true);
            fActive.set(host, Boolean.TRUE);
            Field fConfirmed = CarlifeNativeHost.class.getDeclaredField("display59Confirmed");
            fConfirmed.setAccessible(true);
            fConfirmed.set(host, Boolean.TRUE);

            writeText(new File(td, "hicar_probe_intercept"), "1");
            filter.refreshFlags();

            hmiProbe.handleSetCropping59(240, 80, 1672, 748, 1000L);
            hmiProbe.handleShowDisplayables(new int[] { 16, 59 });
            List initPkts = drainUdpPackets(rx);
            check(hasUdpPacket(initPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_FULLSCREEN),
                "initial NATIVE59 [16,59] emits VIEW_RECT(1)");
            check(!mgr.isViewOccluded() && !mgr.isTouchSuspended(),
                "initial NATIVE59 fullscreen has viewOccluded=false & touchSuspended=false");

            TouchZoneFilter.Decision dBefore = filter.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, 1100L);
            check(dBefore.mode == TouchZoneFilter.MODE_INTERCEPT && dBefore.swallow,
                "touch swallowed normally before popup");
            filter.decide(TouchZoneFilter.GESTURE_RELEASE, 0, 500, 300, 1120L);

            // 1. EsamMember.Popups.Medium appears while native59 [16,59] stays visible underneath:
            //    MUST suspend touch (pass through to popup) & send RELEASE_ALL, MUST NOT send VIEW_RECT(0)!
            esamDiag.visible.add("EsamMember.Popups.Medium");
            hmiProbe.pollOverlayAndPopupState();
            List popupPkts = drainUdpPackets(rx);
            check(hmiProbe.isFloatingOverlayActive(),
                "EsamMember.Popups.Medium classified as floatingOverlayActive");
            check(!hmiProbe.isOverlayOccluded(),
                "EsamMember.Popups.Medium MUST NOT set fullOverlayOccluded");
            check(mgr.isTouchSuspended(),
                "EsamMember.Popups.Medium MUST set touchSuspended=true");
            check(!mgr.isViewOccluded(),
                "EsamMember.Popups.Medium MUST keep viewOccluded=false");
            check("esam:EsamMember.Popups.Medium".equals(filter.getOverlayReason()),
                "overlayReason reports esam:EsamMember.Popups.Medium");
            check(hasAnyUdpType(popupPkts, UdpTouchForwarder.TYPE_CTRL_RELEASE_ALL),
                "touch suspension sends TYPE_CTRL_RELEASE_ALL so finger never sticks");
            check(!hasUdpPacket(popupPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED),
                "EsamMember.Popups.Medium MUST NEVER send VIEW_RECT(0)!");
            check(!hasAnyUdpType(popupPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT),
                "EsamMember.Popups.Medium emits zero VIEW_RECT changes");

            TouchZoneFilter.Decision dDuringPopup = filter.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, 1500L);
            check(dDuringPopup.mode == TouchZoneFilter.MODE_OBSERVE && !dDuringPopup.swallow,
                "touch MUST pass through to OEM popup during EsamMember.Popups.Medium");

            // 2. EsamMember.Popups.Medium dismissed -> touch intercept resumes cleanly, still zero VIEW_RECT(0)
            esamDiag.visible.clear();
            hmiProbe.pollOverlayAndPopupState();
            List clearPkts = drainUdpPackets(rx);
            check(!mgr.isTouchSuspended() && !mgr.isViewOccluded(),
                "dismissing EsamMember.Popups.Medium clears touchSuspended");
            check(!hasAnyUdpType(clearPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT),
                "dismissing floating popup emits zero VIEW_RECT transitions");
            TouchZoneFilter.Decision dAfterPopup = filter.decide(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, 2000L);
            check(dAfterPopup.mode == TouchZoneFilter.MODE_INTERCEPT && dAfterPopup.swallow,
                "touch intercept resumes immediately after popup dismissal");
            filter.decide(TouchZoneFilter.GESTURE_RELEASE, 0, 500, 300, 2020L);

            // 3. Blocking PopupStackManager popup & Climate overlay also suspend touch without VIEW_RECT(0)
            psm.touchThrough = false;
            psm.upmostPopup = "PoVolumeToast";
            hmiProbe.pollOverlayAndPopupState();
            List psmPkts = drainUdpPackets(rx);
            check(mgr.isTouchSuspended() && !mgr.isViewOccluded(),
                "PopupStackManager blocking popup suspends touch only, never viewOccluded");
            check(!hasUdpPacket(psmPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED),
                "PopupStackManager popup MUST NEVER send VIEW_RECT(0)");
            psm.touchThrough = true;
            psm.upmostPopup = null;
            hmiProbe.pollOverlayAndPopupState();
            drainUdpPackets(rx);

            // 4. Truly leaving CarLink view (showDisplayables removes cid=59) -> MUST send VIEW_RECT(0)!
            hmiProbe.handleShowDisplayables(new int[] { 16 });
            List leavePkts = drainUdpPackets(rx);
            check(mgr.isViewOccluded() && mgr.isTouchSuspended(),
                "removing cid=59 from showDisplayables sets viewOccluded=true & touchSuspended=true");
            check(hasUdpPacket(leavePkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED),
                "leaving CarLink view (cid=59 removed) MUST emit VIEW_RECT(0)");

            // 5. Returning to CarLink view (showDisplayables restores [16, 59]) -> emits VIEW_RECT(1)
            hmiProbe.handleShowDisplayables(new int[] { 16, 59 });
            List retPkts = drainUdpPackets(rx);
            check(!mgr.isViewOccluded() && !mgr.isTouchSuspended(),
                "restoring [16, 59] clears viewOccluded & touchSuspended");
            check(hasUdpPacket(retPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_FULLSCREEN),
                "returning to CarLink view emits VIEW_RECT(1)");

            // 6. Reverse camera (rvcOpsIsActive=true) & EsamMember.Parking.ParkingActive -> MUST send VIEW_RECT(0)!
            pwrTarget.rvcOpsIsActive = true;
            hmiProbe.pollOverlayAndPopupState();
            List rvcPkts = drainUdpPackets(rx);
            check(mgr.isViewOccluded() && mgr.isTouchSuspended(),
                "rvcOpsIsActive=true sets viewOccluded=true & touchSuspended=true");
            check(hasUdpPacket(rvcPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_HIDDEN_OR_OCCLUDED),
                "reverse camera MUST emit VIEW_RECT(0)");
            pwrTarget.rvcOpsIsActive = false;
            hmiProbe.pollOverlayAndPopupState();
            List rvcEndPkts = drainUdpPackets(rx);
            check(hasUdpPacket(rvcEndPkts, UdpTouchForwarder.TYPE_CTRL_VIEW_RECT,
                UdpTouchForwarder.VIEW_STATE_FULLSCREEN),
                "exiting reverse camera restores VIEW_RECT(1)");

            // 7. Verify P2 fixes: MirrorLinkHider.reboundFollowupDueMs is volatile & deactivate() avoids NO_VIDEO flash
            Field fReboundDue = MirrorLinkHider.class.getDeclaredField("reboundFollowupDueMs");
            check(Modifier.isVolatile(fReboundDue.getModifiers()),
                "MirrorLinkHider.reboundFollowupDueMs MUST be volatile (ARMv7 64-bit safety)");

            FakeSpiNotifListener fakeSpi = new FakeSpiNotifListener();
            FakeCarlifeNotifListener fakeCl = new FakeCarlifeNotifListener();
            Field fSpiNotif = CarlifeNativeHost.class.getDeclaredField("spiNotifListener");
            fSpiNotif.setAccessible(true);
            fSpiNotif.set(host, fakeSpi);
            Field fClNotif = CarlifeNativeHost.class.getDeclaredField("carlifeNotifListener");
            fClNotif.setAccessible(true);
            fClNotif.set(host, fakeCl);
            Method mDeact = CarlifeNativeHost.class.getDeclaredMethod("deactivate", new Class[] { String.class });
            mDeact.setAccessible(true);
            mDeact.invoke(host, new Object[] { "flag_removed" });
            check(fakeCl.videoAvailableCalls == 0,
                "deactivate() MUST NOT send updateVideoAvailable(false) while STARTED (prevents NO_VIDEO flash)");
            check(fakeSpi.connStates.size() == 2
                && ((Integer) fakeSpi.connStates.get(0)).intValue() == CarlifeNativeHost.DEVICECONNECTIONSTATE_STOPPED
                && ((Integer) fakeSpi.connStates.get(1)).intValue() == CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED,
                "deactivate() pushes STOPPED -> DISCONNECTED directly");

            hmiProbe.stop();
            udp.close();
        } finally {
            rx.close();
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static final class FakeProcess extends Process {
        private final int exitCode;
        FakeProcess(int exitCode) { this.exitCode = exitCode; }
        public OutputStream getOutputStream() { return new ByteArrayOutputStream(); }
        public InputStream getInputStream() { return new ByteArrayInputStream(new byte[0]); }
        public InputStream getErrorStream() { return new ByteArrayInputStream(new byte[0]); }
        public int waitFor() { return exitCode; }
        public int exitValue() { return exitCode; }
        public void destroy() {}
    }

    private static void testSupervisorWatchdogAndRateLimit() throws Exception {
        File td = makeTempDir("sup");
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            File bin = new File(td, "touareg_hicard");
            File script = new File(td, "start_hicard.sh");
            File disable = new File(td, "disable");
            File stopFlag = new File(td, "hicar_stop");
            File pidFile = new File(td, "hicar_daemon.pid");
            File procDir = new File(td, "proc");
            procDir.mkdirs();
            writeText(bin, "#!/bin/sh\n");

            final List cmds = new ArrayList();
            HicarSupervisor.ProcessRunner mockRunner = new HicarSupervisor.ProcessRunner() {
                public Process exec(String[] cmd) {
                    cmds.add(cmd[cmd.length - 1]);
                    return new FakeProcess(0);
                }
            };

            HicarSupervisor sup = new HicarSupervisor(
                bin, script, disable, stopFlag, pidFile, procDir,
                "/bin/ksh", new File(td, "launch.log").getPath(),
                0L, 100L, 1000L, mockRunner
            );

            // 1. First tick launches daemon
            long t = 100000L;
            check(sup.tick(t), "tick 1 must launch daemon");
            check(sup.getTotalLaunches() == 1, "launch count == 1");
            check(((String) cmds.get(0)).indexOf("touareg_hicard") >= 0, "cmd invokes touareg_hicard");

            // 2. Simulate live PID in /proc/4321 -> watchdog sees running, does NOT relaunch
            writeText(pidFile, "4321\n");
            File p4321 = new File(procDir, "4321");
            p4321.mkdirs();
            check(!sup.tick(t + 5000L), "running daemon must not relaunch");
            check("running(pid=4321)".equals(sup.getStatus()), "status reports running(pid=4321)");

            // 3. Touch /tmp/hicar_stop -> graceful SIGTERM once, no restart
            writeText(stopFlag, "1");
            int cmdsBeforeStop = cmds.size();
            check(!sup.tick(t + 10000L), "hicar_stop must not launch");
            check("stopped_by_flag".equals(sup.getStatus()), "status == stopped_by_flag");
            check(cmds.size() == cmdsBeforeStop + 1 && ((String) cmds.get(cmds.size() - 1)).indexOf("kill -TERM 4321") >= 0,
                "hicar_stop sends SIGTERM to running pid");
            // Subsequent tick while stopped must NOT spam kill
            check(!sup.tick(t + 15000L), "still stopped");
            check(cmds.size() == cmdsBeforeStop + 1, "SIGTERM sent only once");

            // 4. Remove /tmp/hicar_stop & simulate process gone -> crash rate-limited restart
            stopFlag.delete();
            p4321.delete();
            // Trigger 4 more rapid crashes to hit 5/300s rate limit!
            long cur = t + 20000L;
            for (int k = 0; k < 4; k++) {
                boolean launched = sup.tick(cur);
                if (!launched) {
                    // advance past cooldown
                    cur += 65000L;
                    launched = sup.tick(cur);
                }
                check(launched, "crash restart #" + (k + 2) + " launched after cooldown");
                cur += 1000L;
                // Fail to stay up -> records crash & cooldown
                check(!sup.tick(cur), "crash detected -> enters cooldown");
                cur += 65000L;
            }
            check(sup.getTotalLaunches() == 5, "total launches reached 5");
            // 6th launch inside 300s window MUST be rate-limited!
            // Advance slightly past cooldown but still within 300s of launch #1 (t=100000) -> wait:
            // Let's test rate limit explicitly with a fresh supervisor inside a tight 300s window!
            HicarSupervisor sup2 = new HicarSupervisor(
                bin, script, disable, stopFlag, pidFile, procDir,
                "/bin/ksh", new File(td, "launch2.log").getPath(),
                0L, 100L, 1000L, mockRunner
            );
            long t2 = 500000L;
            int launched2 = 0;
            // Launch 5 times inside 200 seconds:
            // #1 at t+0 (no cooldown)
            // #2 after crash1 (cooldown 5s) at t+10s
            // #3 after crash2 (cooldown 10s) at t+25s
            // #4 after crash3 (cooldown 20s) at t+50s
            // #5 after crash4 (cooldown 40s) at t+95s
            // #6 after crash5 (cooldown 60s) at t+160s -> STILL inside 300s window of #1 -> RATE LIMITED!
            long[] offsets = new long[] { 0L, 10000L, 25000L, 50000L, 95000L };
            for (int i = 0; i < offsets.length; i++) {
                check(sup2.tick(t2 + offsets[i]), "sup2 launch #" + (i + 1));
                launched2++;
                // mark crashed 1s later
                check(!sup2.tick(t2 + offsets[i] + 1000L), "sup2 crash #" + (i + 1) + " cooldown");
            }
            check(launched2 == 5, "sup2 launched 5 times");
            check(!sup2.tick(t2 + 160000L), "6th launch inside 300s window MUST be blocked");
            check("rate_limited".equals(sup2.getStatus()), "status must be rate_limited, got " + sup2.getStatus());

            // Once oldest timestamp (t2+0) ages out (>300s), launch #6 is permitted again!
            check(sup2.tick(t2 + 301000L), "launch permitted after 300s window slides");
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testSupervisorRootManagedNoDoubleLaunch() throws Exception {
        File td = makeTempDir("sup_root");
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            File bin = new File(td, "touareg_hicard");
            File script = new File(td, "start_hicard.sh");
            File disable = new File(td, "disable");
            File stopFlag = new File(td, "hicar_stop");
            File pidFile = new File(td, "hicar_daemon.pid");
            File rootSupPidFile = new File(td, "hicar_root_sup.pid");
            File modkitScript = new File(td, "modkit_install.sh");
            File procDir = new File(td, "proc");
            procDir.mkdirs();
            writeText(bin, "#!/bin/sh\n");

            final List cmds = new ArrayList();
            HicarSupervisor.ProcessRunner mockRunner = new HicarSupervisor.ProcessRunner() {
                public Process exec(String[] cmd) {
                    cmds.add(cmd[cmd.length - 1]);
                    return new FakeProcess(0);
                }
            };

            HicarSupervisor sup = new HicarSupervisor(
                bin, script, disable, stopFlag, pidFile,
                rootSupPidFile, modkitScript, procDir,
                "/bin/ksh", new File(td, "launch.log").getPath(),
                0L, 100L, 1000L, mockRunner
            );

            // Case 1: ModKit Persist install.sh exists, daemon NOT yet up -> root_managed(waiting), ZERO forks!
            writeText(modkitScript, "#!/bin/ksh\n");
            long t = 100000L;
            check(sup.isRootManaged(), "modkitScript exists -> isRootManaged() true");
            check(!sup.tick(t), "root_managed(waiting) MUST NOT fork daemon");
            check("root_managed(waiting)".equals(sup.getStatus()),
                "expected root_managed(waiting), got " + sup.getStatus());
            check(cmds.size() == 0 && sup.getTotalLaunches() == 0, "zero exec calls while root_managed(waiting)");

            // Case 2: Root daemon starts and writes /tmp/hicar_daemon.pid -> root_managed(pid=7788), ZERO forks!
            writeText(pidFile, "7788\n");
            File p7788 = new File(procDir, "7788");
            p7788.mkdirs();
            check(!sup.tick(t + 5000L), "root_managed(pid=7788) MUST NOT fork daemon");
            check("root_managed(pid=7788)".equals(sup.getStatus()),
                "expected root_managed(pid=7788), got " + sup.getStatus());
            check(cmds.size() == 0, "still zero exec calls");

            // Case 3: Even if /tmp/hicar_stop is touched while root_managed, Java MUST NOT try to kill root pid!
            writeText(stopFlag, "1");
            check(!sup.tick(t + 10000L), "root_managed ignores stopFlag exec");
            check("root_managed(pid=7788)".equals(sup.getStatus()), "read-only status stays root_managed(pid=7788)");
            check(cmds.size() == 0, "zero kill/fork calls from java user in root_managed mode");
            stopFlag.delete();

            // Case 4: ModKit script removed, BUT /tmp/hicar_root_sup.pid is alive -> STILL root_managed!
            modkitScript.delete();
            writeText(rootSupPidFile, "6600\n");
            File p6600 = new File(procDir, "6600");
            p6600.mkdirs();
            p7788.delete();
            check(sup.isRootManaged(), "live root_sup pid -> isRootManaged() true");
            check(!sup.tick(t + 15000L), "live root_sup pid MUST NOT fork daemon");
            check("root_managed(waiting)".equals(sup.getStatus()), "waiting when daemon pid dead under live root_sup");
            check(cmds.size() == 0, "still zero exec calls");

            // Case 5: Both ModKit script absent AND root_sup pid dead -> cleanly falls back to Java fork!
            p6600.delete();
            check(!sup.isRootManaged(), "no modkit script and dead root_sup -> fallback mode");
            check(sup.tick(t + 20000L), "fallback mode launches daemon");
            check(sup.getTotalLaunches() == 1 && cmds.size() == 1, "fallback executed 1 launch");
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static final class FakeServiceRef implements ServiceReference {
        final String clazz;
        FakeServiceRef(String clazz) { this.clazz = clazz; }
        public Object getProperty(String key) { return null; }
        public String[] getPropertyKeys() { return new String[0]; }
    }

    private static final class FakeBundleContext implements BundleContext {
        final Hashtable services = new Hashtable();

        void putService(String clazz, Object svc) {
            services.put(clazz, svc);
        }

        public ServiceReference getServiceReference(String clazz) {
            return services.containsKey(clazz) ? new FakeServiceRef(clazz) : null;
        }

        public ServiceReference[] getServiceReferences(String clazz, String filter) {
            if (services.containsKey(clazz)) {
                return new ServiceReference[] { new FakeServiceRef(clazz) };
            }
            return null;
        }

        public Object getService(ServiceReference reference) {
            if (reference instanceof FakeServiceRef) {
                return services.get(((FakeServiceRef) reference).clazz);
            }
            return null;
        }

        public ServiceRegistration registerService(String clazz, Object service, Dictionary properties) {
            return null;
        }
    }

    private static final class FakeAslPropertyManager {
        final Hashtable boolValues = new Hashtable();
        int callCount = 0;
        boolean throwOnCall = false;

        public void valueChangedBoolean(int propId, boolean val) {
            callCount++;
            if (throwOnCall) {
                throw new RuntimeException("simulated ASLPropertyManager failure");
            }
            boolValues.put(new Integer(propId), val ? Boolean.TRUE : Boolean.FALSE);
        }

        Boolean getBool(int propId) {
            return (Boolean) boolValues.get(new Integer(propId));
        }
    }

    private static final class FakeConfigManagerDiag {
        final Hashtable flagValues = new Hashtable();
        final List receivers = new ArrayList();
        final List receiverFlagIds = new ArrayList();
        int setCount = 0;
        int addCount = 0;
        int removeCount = 0;
        boolean throwOnSet = false;
        boolean throwOnAdd = false;

        public void setFeatureFlagValue(String name, boolean val) {
            setCount++;
            if (throwOnSet) {
                throw new RuntimeException("simulated setFeatureFlagValue failure");
            }
            flagValues.put(name, val ? Boolean.TRUE : Boolean.FALSE);
            if (MirrorLinkHider.RT_IS_MIRROR_LINK.equals(name)) {
                // Mirror real ConfigurationManagerImplGenerated synchronous notification to verify zero recursion
                fireFeatureFlag(MirrorLinkHider.FEAT_IS_MIRROR_LINK, val);
            }
        }

        public void addFeatureFlagValueChangeReceiver(FeatureFlagValueChangeReceiver receiver, int flagId) {
            addCount++;
            if (throwOnAdd) {
                throw new RuntimeException("simulated addFeatureFlagValueChangeReceiver failure");
            }
            receivers.add(receiver);
            receiverFlagIds.add(new Integer(flagId));
        }

        public void removeFeatureFlagValueChangeReceiver(FeatureFlagValueChangeReceiver receiver, int flagId) {
            removeCount++;
            for (int i = receivers.size() - 1; i >= 0; i--) {
                if (receivers.get(i) == receiver && ((Integer) receiverFlagIds.get(i)).intValue() == flagId) {
                    receivers.remove(i);
                    receiverFlagIds.remove(i);
                }
            }
        }

        void fireFeatureFlag(int flagId, boolean val) {
            for (int i = 0; i < receivers.size(); i++) {
                if (((Integer) receiverFlagIds.get(i)).intValue() == flagId) {
                    ((FeatureFlagValueChangeReceiver) receivers.get(i)).receiveFeatureFlagValue(flagId, val);
                }
            }
        }
    }

    private static final class FakeDsiProxy {
        final List listenerInterceptors = new ArrayList();
        Class lastTargetClass = null;
        int lastInstanceId = -1;
        int addCount = 0;
        int removeCount = 0;
        boolean throwOnAdd = false;

        public void addListenerInterceptor(Class targetClass, int instanceId, DSIProxyInterceptor interceptor) {
            addCount++;
            if (throwOnAdd) {
                throw new RuntimeException("simulated addListenerInterceptor failure");
            }
            lastTargetClass = targetClass;
            lastInstanceId = instanceId;
            listenerInterceptors.add(interceptor);
        }

        public void removeListenerInterceptor(Class targetClass, int instanceId, DSIProxyInterceptor interceptor) {
            removeCount++;
            listenerInterceptors.remove(interceptor);
        }

        boolean dispatchListenerBefore(int methodId, Object[] callArgs) {
            boolean cont = true;
            for (int i = 0; i < listenerInterceptors.size(); i++) {
                DSIProxyInterceptor it = (DSIProxyInterceptor) listenerInterceptors.get(i);
                if (!it.before(MirrorLinkHider.DSI_SPI_LISTENER_CLS, 0, methodId, callArgs)) {
                    cont = false;
                }
            }
            return cont;
        }
    }

    private static void testMirrorLinkHiderFourPointAndGuards() throws Exception {
        File td = makeTempDir("ml_hide");
        ServiceManager.reset();
        Utils.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            FakeAslPropertyManager propMgr = new FakeAslPropertyManager();
            FakeConfigManagerDiag cfgMgr = new FakeConfigManagerDiag();
            FakeDsiProxy dsiProxy = new FakeDsiProxy();

            FakeBundleContext ctx = new FakeBundleContext();
            ctx.putService(MirrorLinkHider.ASL_PROP_MGR_SVC, propMgr);
            ctx.putService(MirrorLinkHider.CFG_MGR_DIAG_SVC, cfgMgr);
            ctx.putService(HmiReflect.DSI_PROXY_SVC, dsiProxy);

            // Seed initial MirrorLink enabled state
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRROR_LINK), Boolean.TRUE);
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRRORLINK_SWAP), Boolean.TRUE);
            cfgMgr.flagValues.put(MirrorLinkHider.RT_IS_MIRROR_LINK, Boolean.TRUE);
            SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG = true;
            SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP = true;

            MirrorLinkHider hider = new MirrorLinkHider(ctx, td.getPath());
            check("pending".equals(hider.getStatusSummary()), "status pending before install");

            hider.install(HicarBridgeTest.class.getClassLoader());

            // 1. Verify ASL 1610052 (-> Model 10770) & ASL 2910057 (-> Model 70458) set to false
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRROR_LINK)),
                "ASL 1610052 (MIRROR_LINK) must be set false");
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRRORLINK_SWAP)),
                "ASL 2910057 (MIRRORLINK_SWAP) must be set false");

            // 2. Verify FeatureFlag 182 string set to false
            check(Boolean.FALSE.equals(cfgMgr.flagValues.get(MirrorLinkHider.RT_IS_MIRROR_LINK)),
                "ASL.Configuration.isMirrorLink must be set false");

            // 3. Verify SmartPhoneIntegrationGlobalProperyAccessor.setMirrorlinkDIAG/SWaP(false)
            check(!SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG,
                "setMirrorlinkDIAG(false) must be invoked");
            check(!SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "setMirrorlinkSWaP(false) must be invoked");
            check(SmartPhoneIntegrationGlobalProperyAccessor.setMirrorlinkDiagCalls == 1,
                "setMirrorlinkDIAG called once on init");
            check(SmartPhoneIntegrationGlobalProperyAccessor.setMirrorlinkSwapCalls == 1,
                "setMirrorlinkSWaP called once on init");

            // 4. Verify shields registered
            check(hider.isFfGuardInstalled() && cfgMgr.addCount == 1 && cfgMgr.receivers.size() == 1,
                "FeatureFlagValueChangeReceiver(182) registered");
            check(((Integer) cfgMgr.receiverFlagIds.get(0)).intValue() == MirrorLinkHider.FEAT_IS_MIRROR_LINK,
                "FeatureFlag guard bound to ID 182");
            check(hider.isSwapMaskInstalled() && dsiProxy.addCount == 1
                && dsiProxy.lastTargetClass == DSISmartphoneIntegrationListener.class
                && dsiProxy.lastInstanceId == 0,
                "DSISmartphoneIntegrationListener interceptor registered on instance 0");
            check("ok(p=1,f=1,s=1,a=1,g=1,m=1,rb=0,mk=0)".equals(hider.getStatusSummary()),
                "compact status summary matches expected ok(...), got " + hider.getStatusSummary());

            // 5. Verify FeatureFlag 182 rebound callback re-suppresses all 4 points
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRROR_LINK), Boolean.TRUE);
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRRORLINK_SWAP), Boolean.TRUE);
            cfgMgr.flagValues.put(MirrorLinkHider.RT_IS_MIRROR_LINK, Boolean.TRUE);
            SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG = true;
            SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP = true;

            cfgMgr.fireFeatureFlag(MirrorLinkHider.FEAT_IS_MIRROR_LINK, true);
            check(hider.getReboundCount() == 1, "reboundCount == 1 after FF 182=true");
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRROR_LINK)),
                "FF 182 rebound re-suppressed ASL 1610052");
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRRORLINK_SWAP)),
                "FF 182 rebound re-suppressed ASL 2910057");
            check(Boolean.FALSE.equals(cfgMgr.flagValues.get(MirrorLinkHider.RT_IS_MIRROR_LINK)),
                "FF 182 rebound re-suppressed ASL.Configuration.isMirrorLink");
            check(!SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG
                && !SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "FF 182 rebound re-suppressed SPIAccessor DIAG & SWaP");

            // FF 182=false and unrelated flagId must NOT trigger rebound
            int applyBeforeNoop = hider.getApplyCount();
            cfgMgr.fireFeatureFlag(MirrorLinkHider.FEAT_IS_MIRROR_LINK, false);
            cfgMgr.fireFeatureFlag(99, true);
            check(hider.getReboundCount() == 1 && hider.getApplyCount() == applyBeforeNoop,
                "FF 182=false or unrelated flagId must not trigger rebound");

            // Followup poll after 250ms re-suppresses late AdaptationSetter overwrite
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRROR_LINK), Boolean.TRUE);
            hider.poll(System.currentTimeMillis() + MirrorLinkHider.REBOUND_FOLLOWUP_MS + 100L);
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRROR_LINK)),
                "post-rebound followup poll re-suppressed late ASL 1610052 overwrite");

            // 6. Verify updateSWaPStatus bit 0 mask preserves CarPlay(bit1), GAL(bit2), CarLife(bit3)
            check(MirrorLinkHider.maskSwapStatus(0x0F) == 0x0E, "0x0F -> 0x0E");
            check(MirrorLinkHider.maskSwapStatus(0x0B) == 0x0A, "0x0B -> 0x0A");
            check(MirrorLinkHider.maskSwapStatus(0x01) == 0x00, "0x01 -> 0x00");
            check(MirrorLinkHider.maskSwapStatus(0x0E) == 0x0E, "0x0E unchanged");
            check(MirrorLinkHider.maskSwapStatus(0x1F) == 0x1E, "high bits preserved");

            // Full SWaP bitmask: ML(1) | CarPlay(2) | GAL(4) | CarLife(8) = 0x0F -> 0x0E
            Object[] swapArgs1 = new Object[] { new Integer(0x0F), new Integer(1) };
            boolean pass1 = dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_SWAP_STATUS, swapArgs1);
            check(pass1, "updateSWaPStatus interceptor must return true (pass through)");
            check(((Integer) swapArgs1[0]).intValue() == 0x0E,
                "bit 0 (ML) cleared while CarPlay(bit1)+GAL(bit2)+CarLife(bit3) preserved (0x0E)");
            check(((Integer) swapArgs1[1]).intValue() == 1, "validFlag arg preserved");
            check(hider.getSwapMaskCount() == 1, "swapMaskCount == 1");

            // ML(1) | CarPlay(2) | CarLife(8) = 0x0B -> 0x0A (CarPlay + CarLife preserved)
            Object[] swapArgs2 = new Object[] { new Integer(0x0B), new Integer(1) };
            boolean pass2 = dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_SWAP_STATUS, swapArgs2);
            check(pass2 && ((Integer) swapArgs2[0]).intValue() == 0x0A,
                "0x0B -> 0x0A preserves CarPlay(2) + CarLife(8)");
            check(hider.getSwapMaskCount() == 2, "swapMaskCount == 2");

            // Already clear bit 0 (0x0A) -> untouched, no extra mask count
            Object[] swapArgs3 = new Object[] { new Integer(0x0A), new Integer(1) };
            dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_SWAP_STATUS, swapArgs3);
            check(((Integer) swapArgs3[0]).intValue() == 0x0A && hider.getSwapMaskCount() == 2,
                "0x0A with bit 0 already clear must remain unchanged");

            // Non-SWaP listener call (e.g. updateDeviceConnectionState) -> untouched
            Object[] otherArgs = new Object[] { new Integer(0x0F), new Integer(2) };
            boolean passOther = dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_CONN_STATE, otherArgs);
            check(passOther && ((Integer) otherArgs[0]).intValue() == 0x0F,
                "unrelated SPI listener method must not be modified");

            // 7. Verify clean stop() unregisters both shields
            hider.stop();
            check(dsiProxy.removeCount == 1 && dsiProxy.listenerInterceptors.size() == 0,
                "stop() unregistered DSI swap mask interceptor");
            check(cfgMgr.removeCount == 1 && cfgMgr.receivers.size() == 0,
                "stop() unregistered FeatureFlag 182 receiver");
            check("stopped".equals(hider.getStatusSummary()), "status == stopped after stop()");
        } finally {
            ServiceManager.reset();
            Utils.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testMirrorLinkHiderServiceManagerFallbackAndNativeHostCoop() throws Throwable {
        File td = makeTempDir("ml_coop");
        ServiceManager.reset();
        Utils.reset();
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            // 1. ServiceManager static field fallback (no OSGi BundleContext services!)
            FakeAslPropertyManager propMgr = new FakeAslPropertyManager();
            FakeConfigManagerDiag cfgMgr = new FakeConfigManagerDiag();
            ServiceManager.aslPropertyManager = propMgr;
            ServiceManager.configManagerDiag = cfgMgr;

            HmiViewProbe hmiProbe = new HmiViewProbe(null, td.getPath(), 0L);
            MirrorLinkHider hider = hmiProbe.getMirrorLinkHider();
            hider.install(HicarBridgeTest.class.getClassLoader());

            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRROR_LINK)),
                "ServiceManager fallback sets ASL 1610052=false");
            check(Boolean.FALSE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRRORLINK_SWAP)),
                "ServiceManager fallback sets ASL 2910057=false");
            check(Boolean.FALSE.equals(cfgMgr.flagValues.get(MirrorLinkHider.RT_IS_MIRROR_LINK)),
                "ServiceManager fallback sets isMirrorLink=false");
            check(!SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG
                && !SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "ServiceManager fallback sets SPIAccessor DIAG/SWaP=false");
            check(hider.isFfGuardInstalled(), "ServiceManager fallback installs FF 182 guard");

            // 2. Verify CarlifeNativeHost.SpiListenerInterceptor collaborates on updateSWaPStatus
            //    without breaking real CarPlay updateDeviceConnectionState handling
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, hmiProbe, udp, td.getPath());

            Field fSpiType = CarlifeNativeHost.class.getDeclaredField("spiTypeIdx");
            fSpiType.setAccessible(true);
            fSpiType.set(host, new Integer(Utils.SPI_TYPE_IDX));
            Field fMidConn = CarlifeNativeHost.class.getDeclaredField("spiMidUpdateConnState");
            fMidConn.setAccessible(true);
            fMidConn.set(host, new Integer(Utils.MID_UPDATE_CONN_STATE));
            Field fMidSwap = CarlifeNativeHost.class.getDeclaredField("spiMidUpdateSwap");
            fMidSwap.setAccessible(true);
            fMidSwap.set(host, new Integer(Utils.MID_UPDATE_SWAP_STATUS));

            Class spiLsnInner = Class.forName("vwhicar.CarlifeNativeHost$SpiListenerInterceptor");
            Constructor ctor = spiLsnInner.getDeclaredConstructor(new Class[] { CarlifeNativeHost.class });
            ctor.setAccessible(true);
            InvocationHandler spiHandler = (InvocationHandler) ctor.newInstance(new Object[] { host });
            Method mBefore = DSIProxyInterceptor.class.getMethod("before",
                new Class[] { String.class, Integer.TYPE, Integer.TYPE, Object[].class });

            // 2a. updateSWaPStatus(0x0F, 1) via CarlifeNativeHost.SpiListenerInterceptor -> 0x0E & pass-through
            Object[] swapArgs = new Object[] { new Integer(0x0F), new Integer(1) };
            Object retSwap = spiHandler.invoke(null, mBefore, new Object[] {
                MirrorLinkHider.DSI_SPI_LISTENER_CLS, new Integer(0),
                new Integer(Utils.MID_UPDATE_SWAP_STATUS), swapArgs
            });
            check(Boolean.TRUE.equals(retSwap), "CarlifeNativeHost SpiListenerInterceptor returns TRUE on updateSWaPStatus");
            check(((Integer) swapArgs[0]).intValue() == 0x0E,
                "CarlifeNativeHost SpiListenerInterceptor clears bit 0 and keeps CarPlay/GAL/CarLife (0x0E)");
            check(hider.getSwapMaskCount() == 1, "shared MirrorLinkHider counted mask once");

            // 2b. Idempotent second pass through MirrorLinkHider does not double-count or touch other bits
            boolean secondMasked = hider.maskSwapStatusArgs(swapArgs, "hider_dsi");
            check(!secondMasked && ((Integer) swapArgs[0]).intValue() == 0x0E && hider.getSwapMaskCount() == 1,
                "second mask pass is strictly idempotent");

            // 2c. Real CarPlay updateDeviceConnectionState still works 100% identically
            Object[] cpConnArgs = new Object[] {
                new Integer(1), new Integer(CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED),
                new Integer(2), new Integer(1)
            };
            Object retConn = spiHandler.invoke(null, mBefore, new Object[] {
                MirrorLinkHider.DSI_SPI_LISTENER_CLS, new Integer(0),
                new Integer(Utils.MID_UPDATE_CONN_STATE), cpConnArgs
            });
            check(Boolean.TRUE.equals(retConn), "updateDeviceConnectionState still returns TRUE");
            check(host.isRealDeviceBusy() && host.getRealBusyDevId() == 1
                && "spi_listener".equals(host.getRealBusySource()),
                "CarlifeNativeHost real CarPlay detection via SpiListenerInterceptor preserved zero-regression");

            // 3. Full TouchProbeManager state snapshot includes version=1.6 + mirrorlink_hide and stays < 1600 B
            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            SteeringKeyBridge keyBridge = new SteeringKeyBridge(null, hmiProbe, host, filter, udp, 0L);
            HicarSupervisor sup = new HicarSupervisor();
            TouchProbeManager mgr = new TouchProbeManager(
                null, filter, udp, hmiProbe, host, keyBridge, sup, td.getPath(), 0L, 200L
            );
            mgr.pollRuntimeSwitches(System.currentTimeMillis());

            String fullSnap = readText(stateFile);
            int fullLen = fullSnap.getBytes("UTF-8").length;
            check(fullSnap.indexOf("version=2.0.0\n") >= 0, "full snapshot reports version=2.0.0");
            check(fullSnap.indexOf("mirrorlink_hide=ok(p=1,f=1,s=1,a=1,g=1,m=0,rb=0,mk=1)\n") >= 0,
                "full snapshot exports compact mirrorlink_hide summary, got:\n" + fullSnap);
            check(fullLen < 1600, "full state snapshot MUST remain < 1600 B (got " + fullLen + " B)");

            hmiProbe.stop();
            udp.close();
        } finally {
            ServiceManager.reset();
            Utils.reset();
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testMirrorLinkHiderBypassValveAndExceptionResilience() throws Exception {
        File td = makeTempDir("ml_bypass_err");
        ServiceManager.reset();
        Utils.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            FakeAslPropertyManager propMgr = new FakeAslPropertyManager();
            FakeConfigManagerDiag cfgMgr = new FakeConfigManagerDiag();
            FakeDsiProxy dsiProxy = new FakeDsiProxy();
            FakeBundleContext ctx = new FakeBundleContext();
            ctx.putService(MirrorLinkHider.ASL_PROP_MGR_SVC, propMgr);
            ctx.putService(MirrorLinkHider.CFG_MGR_DIAG_SVC, cfgMgr);
            ctx.putService(HmiReflect.DSI_PROXY_SVC, dsiProxy);

            // Case A: /tmp/hicar_show_mirrorlink exists BEFORE install -> full bypass
            File bypassFile = new File(td, "hicar_show_mirrorlink");
            writeText(bypassFile, "1");
            MirrorLinkHider hBypass = new MirrorLinkHider(ctx, td.getPath());
            hBypass.install(HicarBridgeTest.class.getClassLoader());
            check(hBypass.isBypassed(), "isBypassed() true when hicar_show_mirrorlink exists");
            check("bypassed".equals(hBypass.getStatusSummary()), "status == bypassed");
            check(propMgr.callCount == 0 && cfgMgr.setCount == 0 && cfgMgr.addCount == 0 && dsiProxy.addCount == 0,
                "bypass valve skips all ASL/FF/DSI mutations");
            check(SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG
                && SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "bypass valve leaves SPIAccessor MirrorLink flags untouched");

            // Case B: Runtime creation of /tmp/hicar_show_mirrorlink skips rebound & SWaP masking
            bypassFile.delete();
            MirrorLinkHider hRuntime = new MirrorLinkHider(ctx, td.getPath());
            hRuntime.install(HicarBridgeTest.class.getClassLoader());
            check(hRuntime.isFfGuardInstalled() && hRuntime.isSwapMaskInstalled(), "installed cleanly without bypass");

            writeText(bypassFile, "1");
            propMgr.boolValues.put(new Integer(MirrorLinkHider.ASL_PROP_MIRROR_LINK), Boolean.TRUE);
            cfgMgr.fireFeatureFlag(MirrorLinkHider.FEAT_IS_MIRROR_LINK, true);
            check(Boolean.TRUE.equals(propMgr.getBool(MirrorLinkHider.ASL_PROP_MIRROR_LINK)),
                "runtime bypass valve skips FF 182 rebound suppression");
            check(hRuntime.getReboundCount() == 0, "reboundCount remains 0 while bypassed");

            Object[] swapArgs = new Object[] { new Integer(0x0F), new Integer(1) };
            dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_SWAP_STATUS, swapArgs);
            check(((Integer) swapArgs[0]).intValue() == 0x0F && hRuntime.getSwapMaskCount() == 0,
                "runtime bypass valve leaves updateSWaPStatus bit 0 unmasked");

            hRuntime.poll(System.currentTimeMillis() + 3000L);
            check("bypassed".equals(hRuntime.getStatusSummary()), "runtime bypass reflected in status summary");
            hRuntime.stop();
            bypassFile.delete();

            // Case C: Reflection exceptions on ASL/FF/DSI/DIAG must NEVER crash and must isolate working points + throttle logs
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            propMgr.throwOnCall = true;
            cfgMgr.throwOnSet = true;
            cfgMgr.throwOnAdd = true;
            dsiProxy.throwOnAdd = true;
            SmartPhoneIntegrationGlobalProperyAccessor.throwOnSetMirrorlinkDiag = true;
            SmartPhoneIntegrationGlobalProperyAccessor.throwOnSetMirrorlinkSwap = false;

            MirrorLinkHider hBroken = new MirrorLinkHider(ctx, td.getPath());
            hBroken.install(HicarBridgeTest.class.getClassLoader());
            check(!SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "isolated fault handling: setMirrorlinkSWaP(false) still succeeded despite other failures");
            check(hBroken.getErrCount() >= 5, "errors tracked without throwing");
            check(hBroken.getStatusSummary().indexOf("partial(") == 0,
                "partial status reported when 1 point succeeds, got " + hBroken.getStatusSummary());

            // Repeated failures must throttle logs (zero log spam)
            SmartPhoneIntegrationGlobalProperyAccessor.throwOnSetMirrorlinkSwap = true;
            int logLinesBeforeStorm = countLines(readText(logFile));
            for (int i = 0; i < 20; i++) {
                hBroken.applyHideNow(HicarBridgeTest.class.getClassLoader(), "storm#" + i);
            }
            int addedLogLines = countLines(readText(logFile)) - logLinesBeforeStorm;
            check(hBroken.getErrCount() >= 80, "all 20 storm cycles recorded errors safely");
            check(addedLogLines <= 12, "error & apply log throttling prevents spam (added " + addedLogLines + " lines)");
            check(hBroken.getStatusSummary().indexOf("degraded(") == 0,
                "degraded status reported when all points fail, got " + hBroken.getStatusSummary());
            hBroken.stop();

            // Case D: Completely empty environment (null ctx, null ServiceManager) -> zero crash
            ServiceManager.reset();
            MirrorLinkHider hEmpty = new MirrorLinkHider(null, td.getPath());
            hEmpty.install(HicarBridgeTest.class.getClassLoader());
            hEmpty.poll(System.currentTimeMillis() + 5000L);
            hEmpty.stop();
            check("stopped".equals(hEmpty.getStatusSummary()), "empty environment lifecycle clean");
        } finally {
            ServiceManager.reset();
            Utils.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static final class FakeDsiCarplaySvc {
        boolean active = false;
        public boolean isCarPlayActive() { return active; }
    }

    public static final class FakeDeviceInfo {
        public String os;
        public String brand;
        public String model;
    }

    private static final class FakeDeviceInfoNotifListener {
        Object lastInfo = null;
        public void updateDeviceInfo(Object info, int valid) {
            lastInfo = info;
        }
    }

    private static void testV17DsiCarplayProbeAndHicarBrand() throws Throwable {
        File td = makeTempDir("v17_dsi_brand");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());

            // 1. Environment without org.dsi.ifc.carplay.DSICarplay -> zero exception, inactive
            ASLCarPlayFactory.carPlayActive = false;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_DISCONNECTED;
            CarlifeNativeHost hostNoDsi = new CarlifeNativeHost(null, null, udp, td.getPath());
            hostNoDsi.poll(1000L, false);
            check(!hostNoDsi.isRealDeviceBusy() && "none".equals(hostNoDsi.getRealBusySource()),
                "missing DSICarplay class must cleanly report inactive without throwing");

            // 2. OSGi DSICarplay service reports active wireless CarPlay even when ASL & SPIAccessor are idle!
            FakeBundleContext ctx = new FakeBundleContext();
            FakeDsiCarplaySvc dsiCp = new FakeDsiCarplaySvc();
            dsiCp.active = true;
            ctx.putService(CarlifeNativeHost.DSI_CARPLAY_CLS, dsiCp);

            CarlifeNativeHost hostDsi = new CarlifeNativeHost(ctx, null, udp, td.getPath());
            hostDsi.poll(1000L, false);
            check(hostDsi.isRealDeviceBusy(), "DSICarplay read-only probe detects active wireless CarPlay");
            check("dsi_carplay".equals(hostDsi.getRealBusySource()), "realBusySource == dsi_carplay");

            dsiCp.active = false;
            hostDsi.poll(3000L, false);
            check(!hostDsi.isRealDeviceBusy() && "none".equals(hostDsi.getRealBusySource()),
                "DSICarplay read-only probe clears cleanly when session ends");

            // 3. Virtual device info brand is now "ICCOA" (not "Samsung")
            FakeDeviceInfoNotifListener notif = new FakeDeviceInfoNotifListener();
            Field fNotif = CarlifeNativeHost.class.getDeclaredField("carlifeNotifListener");
            fNotif.setAccessible(true);
            fNotif.set(hostDsi, notif);
            Field fClsInfo = CarlifeNativeHost.class.getDeclaredField("clsDeviceInfo");
            fClsInfo.setAccessible(true);
            fClsInfo.set(hostDsi, FakeDeviceInfo.class);
            Method mSendInfo = CarlifeNativeHost.class.getDeclaredMethod("sendCarlifeUpdateDeviceInfo", new Class[0]);
            mSendInfo.setAccessible(true);
            mSendInfo.invoke(hostDsi, new Object[0]);

            check(notif.lastInfo instanceof FakeDeviceInfo, "updateDeviceInfo invoked");
            FakeDeviceInfo info = (FakeDeviceInfo) notif.lastInfo;
            check("HarmonyOS".equals(info.os), "virtual DeviceInfo os == HarmonyOS");
            check("Huawei".equals(info.brand), "virtual DeviceInfo brand MUST be Huawei");
            check(CarlifeNativeHost.VIRTUAL_DEVICE_NAME.equals(info.model), "virtual DeviceInfo model == Huawei HiCar");

            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static final class FakeAudioManagement implements DSIAudioManagement {
        final List calls = new ArrayList();
        DSIAudioManagementListener listener = null;
        int setNotifCount = 0;
        int clearNotifCount = 0;
        int initialEntConn = 21;
        int curEntConn = 21;
        boolean failNext167 = false;
        int failMicConn = -1;
        boolean pauseNext168 = false;
        boolean startOnlyNoFade168 = false;
        boolean hfpBlocked104 = false;
        boolean stuckAnn112 = false;
        boolean annReleaseDropsToIdle = false;
        int activeConnOverride = -1;

        public void setNotification(int[] attrs, DSIListener l) {
            setNotifCount++;
            if (l instanceof DSIAudioManagementListener) {
                listener = (DSIAudioManagementListener) l;
            }
            calls.add("setNotification:" + (attrs != null ? attrs.length : 0));
        }

        public void clearNotification(int[] attrs, DSIListener l) {
            clearNotifCount++;
            calls.add("clearNotification");
        }

        public void getActiveConnection(int amp) {
            calls.add("getActiveConnection:" + amp);
            if (listener != null) {
                int act = (activeConnOverride >= 0) ? activeConnOverride : initialEntConn;
                listener.updateActiveConnection(act, 0, 1);
            }
        }

        public void getActiveEntertainmentConnection(int amp) {
            calls.add("getActiveEntertainmentConnection:" + amp);
            if (listener != null) {
                listener.updateActiveEntertainmentConnection(initialEntConn, 1, 1);
                listener.updateAMAvailable(3, 1);
            }
        }

        public void requestConnection(int conn, int amp, int chan) {
            calls.add("req:" + conn + "," + amp + "," + chan);
            if (listener == null) return;
            if (failNext167 && conn == 167) {
                failNext167 = false;
                listener.errorConnection(conn, amp, 5);
                return;
            }
            if (failMicConn == conn) {
                failMicConn = -1;
                listener.errorConnection(conn, amp, 2);
                return;
            }
            if (pauseNext168 && conn == 168) {
                pauseNext168 = false;
                listener.updateActiveConnection(104, amp, 1);
                listener.pauseConnection(conn, amp);
                return;
            }
            if (hfpBlocked104 && conn == 168) {
                listener.updateActiveConnection(104, amp, 1);
                listener.pauseConnection(conn, amp);
                return;
            }
            if (startOnlyNoFade168 && conn == 168) {
                listener.updateActiveConnection(104, amp, 1);
                listener.startConnection(conn, amp);
                return;
            }
            listener.startConnection(conn, amp);
        }

        public void fadeToConnection(int conn, int amp) {
            calls.add("fade:" + conn + "," + amp);
            if (listener == null) return;
            if (startOnlyNoFade168 && conn == 168) {
                startOnlyNoFade168 = false;
                // Simulate timeout: no fadedIn(168), activeConn remains 104!
                return;
            }
            listener.fadedIn(conn, amp);
            listener.updateActiveConnection(conn, amp, 1);
            if (conn != 168 && conn != 170) {
                curEntConn = conn;
                listener.updateActiveEntertainmentConnection(conn, amp, 1);
            }
        }

        public void releaseConnection(int conn, int amp) {
            calls.add("rel:" + conn + "," + amp);
            if (listener == null) return;
            if (conn == 104 || conn == 106 || conn == 174 || conn == 103) {
                if (hfpBlocked104 && conn == 104) {
                    hfpBlocked104 = false;
                    activeConnOverride = -1;
                    listener.stopConnection(conn, amp);
                    listener.updateActiveConnection(curEntConn, 0, 1);
                }
                return;
            }
            if (conn == 112 || conn == 117 || conn == 120 || conn == 122 || conn == 154 || conn == 160) {
                if (conn == 112) {
                    stuckAnn112 = false;
                    activeConnOverride = -1;
                }
                listener.stopConnection(conn, amp);
                listener.updateActiveConnection(annReleaseDropsToIdle ? 122 : curEntConn, 0, 1);
                return;
            }
            listener.stopConnection(conn, amp);
            if (conn == 168 || conn == 170) {
                listener.updateActiveConnection(curEntConn, 0, 1);
            } else {
                curEntConn = 0;
                listener.updateActiveConnection(0, 0, 1);
                listener.updateActiveEntertainmentConnection(0, 0, 1);
            }
        }
    }

    private static final class FakeBluetooth implements DSIBluetooth {
        final List calls = new ArrayList();
        final FakeAudioManagement linkedAm;
        DSIBluetoothListener listener = null;
        TrustedDevice[] initialDevices = null;
        int setNotifCount = 0;
        int clearNotifCount = 0;
        int[] lastSubscribedAttrs = null;
        boolean deliverOnFirstSub = true;
        boolean disconnectClearsHfp = true;

        FakeBluetooth(FakeAudioManagement linkedAm) {
            this.linkedAm = linkedAm;
        }

        public void setNotification(int[] attrs, DSIListener l) {
            setNotifCount++;
            lastSubscribedAttrs = attrs;
            calls.add("btSetNotif:" + (attrs != null ? attrs.length : 0));
            if (l instanceof DSIBluetoothListener) {
                listener = (DSIBluetoothListener) l;
                if (initialDevices != null && (deliverOnFirstSub || setNotifCount >= 2)) {
                    listener.updateTrustedDevices(initialDevices, 1);
                }
            }
        }

        public void clearNotification(int[] attrs, DSIListener l) {
            clearNotifCount++;
            calls.add("btClearNotif");
        }

        public void requestDisconnectService(String deviceAddress, int serviceType) {
            calls.add("btDisc:" + deviceAddress + ":" + serviceType);
            if (disconnectClearsHfp && linkedAm != null) {
                linkedAm.hfpBlocked104 = false;
                linkedAm.activeConnOverride = -1;
                if (linkedAm.listener != null) {
                    linkedAm.listener.updateActiveConnection(linkedAm.curEntConn, 0, 1);
                }
            }
        }

        public void requestConnectService(String deviceAddress, int serviceType, String pin) {
            calls.add("btConn:" + deviceAddress + ":" + serviceType);
        }

        public void requestReconnectSuspend(boolean suspend) {
            calls.add("btSuspend:" + suspend);
        }
    }

    private static final class FakePhoneManager implements DSIPhoneManager {
        final List calls = new ArrayList();
        final FakeAudioManagement linkedAm;
        DSIPhoneManagerListener listener = null;
        Device[] initialDevices = null;
        int[] lastSubscribedAttrs = null;
        int setNotifCount = 0;
        int clearNotifCount = 0;
        boolean deliverOnFirstSub = true;
        boolean disconnectClearsHfp = true;

        FakePhoneManager(FakeAudioManagement linkedAm) {
            this.linkedAm = linkedAm;
        }

        public void setNotification(int[] attrs, DSIListener l) {
            setNotifCount++;
            lastSubscribedAttrs = attrs;
            calls.add("pmSetNotif:" + (attrs != null ? attrs.length : 0));
            if (l instanceof DSIPhoneManagerListener) {
                listener = (DSIPhoneManagerListener) l;
                if (initialDevices != null && (deliverOnFirstSub || setNotifCount >= 2)) {
                    listener.updateKnownDevices(initialDevices, 1);
                }
            }
        }

        public void clearNotification(int[] attrs, DSIListener l) {
            clearNotifCount++;
            calls.add("pmClearNotif");
        }

        public void requestDisconnectService(String deviceId, int serviceType) {
            calls.add("pmDisc:" + deviceId + ":" + serviceType);
            if (disconnectClearsHfp && linkedAm != null) {
                linkedAm.hfpBlocked104 = false;
                linkedAm.activeConnOverride = -1;
                if (linkedAm.listener != null) {
                    linkedAm.listener.updateActiveConnection(linkedAm.curEntConn, 0, 1);
                }
            }
        }

        public void requestConnectService(String deviceId, int serviceType, String pin) {
            calls.add("pmConn:" + deviceId + ":" + serviceType);
        }

        public void requestReconnectSuspend(boolean suspend) {
            calls.add("pmSuspend:" + suspend);
        }
    }

    private static final class FakeAudioDsiProxy {
        final FakeAudioManagement svc;
        final FakeBluetooth btSvc;
        final FakePhoneManager pmSvc;
        int getServiceCount = 0;
        int addRespLsnCount = 0;
        int remRespLsnCount = 0;

        FakeAudioDsiProxy(FakeAudioManagement svc) {
            this(svc, null, null);
        }

        FakeAudioDsiProxy(FakeAudioManagement svc, FakeBluetooth btSvc) {
            this(svc, btSvc, null);
        }

        FakeAudioDsiProxy(FakeAudioManagement svc, FakeBluetooth btSvc, FakePhoneManager pmSvc) {
            this.svc = svc;
            this.btSvc = btSvc;
            this.pmSvc = pmSvc;
        }

        public Object getService(Object target, Class svcCls) {
            getServiceCount++;
            if (DSIAudioManagement.class.equals(svcCls)) return svc;
            if (DSIBluetooth.class.equals(svcCls)) return btSvc;
            if (DSIPhoneManager.class.equals(svcCls)) return pmSvc;
            return null;
        }

        public void addResponseListener(Object target, Class lsnCls, DSIListener l) {
            addRespLsnCount++;
            if (l instanceof DSIAudioManagementListener) {
                svc.listener = (DSIAudioManagementListener) l;
            }
            if (l instanceof DSIBluetoothListener && btSvc != null) {
                btSvc.listener = (DSIBluetoothListener) l;
            }
            if (l instanceof DSIPhoneManagerListener && pmSvc != null) {
                pmSvc.listener = (DSIPhoneManagerListener) l;
            }
        }

        public void removeResponseListener(Object target, Class lsnCls, DSIListener l) {
            remRespLsnCount++;
        }
    }

    private static String httpGetLocal(int port, String path) throws Exception {
        Socket s = new Socket("127.0.0.1", port);
        s.setSoTimeout(3000);
        try {
            OutputStream out = s.getOutputStream();
            String req = "GET " + path + " HTTP/1.0\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
            out.write(req.getBytes("ISO-8859-1"));
            out.flush();
            InputStream in = s.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), "UTF-8");
        } finally {
            s.close();
        }
    }

    private static String httpBody(String rawResp) {
        int idx = rawResp.indexOf("\r\n\r\n");
        return (idx >= 0) ? rawResp.substring(idx + 4) : rawResp;
    }

    private static void testAudioFocusServerLazyBindFocusReleaseAndHealth() throws Exception {
        File td = makeTempDir("af6036");
        AudioFocusServer srv = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());

            // 1. Query parser checks
            check(AudioFocusServer.parseQueryInt("conn=167", "conn", 99) == 167, "parse conn=167");
            check(AudioFocusServer.parseQueryInt("a=1&conn=156&b=2", "conn", 99) == 156, "parse conn=156 with siblings");
            check(AudioFocusServer.parseQueryInt("foo=bar", "conn", 167) == 167, "parse missing conn defaults 167");
            check(AudioFocusServer.parseQueryInt("conn=abc", "conn", 167) == 167, "parse invalid conn defaults 167");

            FakeAudioManagement fakeAm = new FakeAudioManagement();
            FakeAudioDsiProxy fakeProxy = new FakeAudioDsiProxy(fakeAm);

            srv = new AudioFocusServer(null, null, 0);
            srv.focusReqWaitMs = 200L;
            srv.focusFadeWaitMs = 200L;
            srv.releaseWaitMs = 200L;
            srv.releaseSettleMs = 5L;
            srv.restoreWaitMs = 150L;
            srv.pollStepMs = 5L;
            srv.setTestHooks(fakeProxy, HicarBridgeTest.class.getClassLoader());
            srv.start();

            int port = srv.getBoundPort();
            check(port > 0, "AudioFocusServer bound ephemeral port > 0");

            // 2. Strict lazy-bind check: start() + /health + /audio/release MUST NOT touch DSIProxy!
            check(!srv.isBound(), "MUST NOT bind DSIAudioManagement on start()");
            check(fakeProxy.getServiceCount == 0, "getServiceCount == 0 before /audio/focus");

            String h0 = httpGetLocal(port, "/health");
            check(h0.indexOf("200 OK") >= 0, "/health returns HTTP 200");
            check("OK: bound=false active=-1 ent=-1 held=-1".equals(httpBody(h0)),
                "/health before focus: " + httpBody(h0));
            check(!srv.isBound() && fakeProxy.getServiceCount == 0, "/health MUST NOT trigger lazy bind");

            String r0 = httpGetLocal(port, "/audio/release");
            check(r0.indexOf("200 OK") >= 0 && httpBody(r0).indexOf("OK: released=0") == 0,
                "/audio/release before focus returns OK: released=0, got " + httpBody(r0));
            check(!srv.isBound() && fakeProxy.getServiceCount == 0, "/audio/release MUST NOT trigger lazy bind");

            // 3. First /audio/focus?conn=167 triggers lazy bind once, invokes req(167,0,0) -> fade(167,0)
            String f167 = httpGetLocal(port, "/audio/focus?conn=167");
            String b167 = httpBody(f167);
            check(f167.indexOf("200 OK") >= 0, "/audio/focus?conn=167 HTTP 200");
            check(b167.indexOf("OK: conn=167") == 0, "focus 167 OK prefix, got: " + b167);
            check(b167.indexOf("err=0") > 0 && b167.indexOf("confirmed=true") > 0, "focus 167 confirmed, got: " + b167);
            check(b167.indexOf("active=167") > 0 && b167.indexOf("ent=167") > 0, "focus 167 active & ent, got: " + b167);
            check(srv.isBound() && fakeProxy.getServiceCount == 1 && fakeProxy.addRespLsnCount == 1
                && fakeAm.setNotifCount == 1, "lazy bind ran exactly once");
            int reqIdx = fakeAm.calls.indexOf("req:167,0,0");
            int fadeIdx = fakeAm.calls.indexOf("fade:167,0");
            check(reqIdx >= 0 && fadeIdx > reqIdx,
                "requestConnection(167,0,0) MUST run before fadeToConnection(167,0), calls=" + fakeAm.calls);

            // 4. /health reflects bound & held state
            String h1 = httpBody(httpGetLocal(port, "/health"));
            check("OK: bound=true active=167 ent=167 held=167".equals(h1), "/health after focus: " + h1);

            // 5. Second /audio/focus?conn=156 reuses existing binding (zero re-bind)
            String b156 = httpBody(httpGetLocal(port, "/audio/focus?conn=156"));
            check(b156.indexOf("OK: conn=156") == 0 && b156.indexOf("err=0 confirmed=true") > 0
                && b156.indexOf("active=156") > 0 && b156.indexOf("ent=156") > 0,
                "focus 156 OK, got: " + b156);
            check(fakeProxy.getServiceCount == 1, "second focus MUST NOT re-bind");

            // 6. Error callback returns ERR: ... err=5 confirmed=false
            fakeAm.failNext167 = true;
            String bErr = httpBody(httpGetLocal(port, "/audio/focus?conn=167"));
            check(bErr.indexOf("ERR: conn=167") == 0 && bErr.indexOf("err=5") > 0
                && bErr.indexOf("confirmed=false") > 0, "errorConnection returns ERR format, got: " + bErr);

            // 7. /audio/release releases heldConn (156) via releaseConnection(156, 0) and restores prevEnt (21)
            String bRel = httpBody(httpGetLocal(port, "/audio/release"));
            check(bRel.indexOf("OK: released=156") == 0, "release returns OK: released=156, got: " + bRel);
            check(fakeAm.calls.indexOf("rel:156,0") >= 0, "releaseConnection(156, 0) invoked, calls=" + fakeAm.calls);
            check(fakeAm.calls.indexOf("req:21,1,0") >= 0, "restored previous native entertainment conn 21");
            check(srv.getHeldConn() == -1, "heldConn cleared after release");

            // 8. Unknown path returns 404
            String r404 = httpGetLocal(port, "/nope");
            check(r404.indexOf("404 Not Found") >= 0 && httpBody(r404).indexOf("ERR:") == 0, "unknown path 404");

            // 9. stop() cleanly unsubscribes DSI listeners
            srv.stop();
            srv = null;
            check(fakeAm.clearNotifCount == 1 && fakeProxy.remRespLsnCount == 1,
                "stop() calls clearNotification & removeResponseListener");
        } finally {
            if (srv != null) srv.stop();
            deleteTree(td);
        }
    }

    private static void testV18AudioFocusServerSpeech168AndCarPlayFix() throws Exception {
        File td = makeTempDir("v18_fix");
        AudioFocusServer srv = null;
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());

            // 1. AudioFocusServer :6036 conn=168 (TEL6 speech) acquire & single-conn release without touching 167!
            FakeAudioManagement fakeAm = new FakeAudioManagement();
            FakeAudioDsiProxy fakeProxy = new FakeAudioDsiProxy(fakeAm);
            srv = new AudioFocusServer(null, null, 0);
            srv.focusReqWaitMs = 200L;
            srv.focusFadeWaitMs = 200L;
            srv.releaseWaitMs = 200L;
            srv.releaseSettleMs = 5L;
            srv.restoreWaitMs = 150L;
            srv.pollStepMs = 5L;
            srv.setTestHooks(fakeProxy, HicarBridgeTest.class.getClassLoader());
            srv.start();
            int port = srv.getBoundPort();
            check(port > 0, "v1.8 AudioFocusServer bound");

            // Acquire ent=167 first
            String b167 = httpBody(httpGetLocal(port, "/audio/focus?conn=167"));
            check(b167.indexOf("OK: conn=167") == 0 && srv.getHeldConn() == 167, "167 acquired");

            // Acquire speech conn=168: active=168, ent stays 167, heldConn stays 167, heldSpeechConn=168
            String b168 = httpBody(httpGetLocal(port, "/audio/focus?conn=168"));
            check(b168.indexOf("OK: conn=168") == 0 && b168.indexOf("active=168") > 0
                && b168.indexOf("ent=167") > 0, "focus 168 OK preserving ent=167, got: " + b168);
            check(srv.getHeldConn() == 167 && srv.getHeldSpeechConn() == 168,
                "heldConn=167 & heldSpeechConn=168");

            // Single-conn release /audio/release?conn=168 releases ONLY 168 (keeps heldConn=167, zero prevEnt restore!)
            int callsBefore = fakeAm.calls.size();
            String r168 = httpBody(httpGetLocal(port, "/audio/release?conn=168"));
            check(r168.indexOf("OK: released=168") == 0 && r168.indexOf("ent=167") > 0,
                "single-conn release 168 OK, got: " + r168);
            check(srv.getHeldConn() == 167 && srv.getHeldSpeechConn() == -1,
                "167 MUST remain held after /audio/release?conn=168");
            check(fakeAm.calls.subList(callsBefore, fakeAm.calls.size()).indexOf("rel:168,0") >= 0,
                "releaseConnection(168, 0) called");
            check(fakeAm.calls.subList(callsBefore, fakeAm.calls.size()).indexOf("rel:167,0") < 0,
                "releaseConnection(167, 0) MUST NOT be called on ?conn=168");
            check(fakeAm.calls.subList(callsBefore, fakeAm.calls.size()).indexOf("req:21,1,0") < 0,
                "prevEnt MUST NOT be restored on ?conn=168");

            // Simulated pauseConn(168) by HFP 104: returns ERR confirmed=false ev=pauseConn(168), cleans up 168, keeps 167!
            int callsBeforePause = fakeAm.calls.size();
            fakeAm.pauseNext168 = true;
            String p168 = httpBody(httpGetLocal(port, "/audio/focus?conn=168"));
            check(p168.indexOf("ERR: conn=168") == 0 && p168.indexOf("ev=pauseConn(168)") > 0
                && p168.indexOf("confirmed=false") > 0 && p168.indexOf("active=104") > 0,
                "pauseConn(168) cleanly reported, got: " + p168);
            check(fakeAm.calls.subList(callsBeforePause, fakeAm.calls.size()).indexOf("rel:168,0") >= 0,
                "pauseConn(168) MUST immediately release 168 from DSI stack");
            check(srv.getHeldConn() == 167 && srv.getHeldSpeechConn() == -1,
                "pauseConn(168) MUST leave heldConn=167 intact");

            // v1.8.0 P0 REGRESSION: startConnection(168) WITHOUT fadedIn/active=168 (timeout under HFP 104)
            // MUST return ERR confirmed=false, immediately call rel:168,0 (zero ghost 168!), and keep heldConn=167!
            int callsBeforeTimeout = fakeAm.calls.size();
            fakeAm.startOnlyNoFade168 = true;
            String t168 = httpBody(httpGetLocal(port, "/audio/focus?conn=168"));
            check(t168.indexOf("ERR: conn=168") == 0 && t168.indexOf("confirmed=false") > 0
                && t168.indexOf("active=104") > 0,
                "startConnection(168)-only timeout MUST return ERR confirmed=false active=104, got: " + t168);
            check(fakeAm.calls.subList(callsBeforeTimeout, fakeAm.calls.size()).indexOf("rel:168,0") >= 0,
                "unconfirmed startConnection(168) MUST immediately call releaseConnection(168, 0)");
            check(srv.getHeldConn() == 167 && srv.getHeldSpeechConn() == -1,
                "unconfirmed 168 MUST NOT leak heldSpeechConn and MUST keep heldConn=167");

            srv.stop();
            srv = null;

            // v1.8.0 P0 REGRESSION: Coexistence with VWTouaregPlus (:6030 holding ent=167 while :6036 holds ONLY 168):
            // srv2.stop() MUST release ONLY conn=168 and MUST NEVER release ent=167 or restore prevEnt!
            FakeAudioManagement fakeAm2 = new FakeAudioManagement();
            fakeAm2.initialEntConn = 167;
            fakeAm2.curEntConn = 167;
            fakeAm2.activeConnOverride = 104;
            FakeAudioDsiProxy fakeProxy2 = new FakeAudioDsiProxy(fakeAm2);
            AudioFocusServer srv2 = new AudioFocusServer(null, null, 0);
            srv2.focusReqWaitMs = 200L;
            srv2.focusFadeWaitMs = 200L;
            srv2.releaseWaitMs = 200L;
            srv2.releaseSettleMs = 5L;
            srv2.restoreWaitMs = 150L;
            srv2.pollStepMs = 5L;
            srv2.setTestHooks(fakeProxy2, HicarBridgeTest.class.getClassLoader());
            srv2.start();
            try {
                int port2 = srv2.getBoundPort();
                String s168 = httpBody(httpGetLocal(port2, "/audio/focus?conn=168"));
                check(s168.indexOf("OK: conn=168") == 0 && s168.indexOf("active=168") > 0
                    && s168.indexOf("ent=167") > 0, "coexist :6036 speech 168 OK, got: " + s168);
                check(srv2.getHeldConn() == -1 && srv2.getHeldSpeechConn() == 168,
                    "coexist mode: heldConn==-1 (:6030 owns 167) and heldSpeechConn==168");

                int callsBeforeStop = fakeAm2.calls.size();
                srv2.stop();
                List stopCalls = fakeAm2.calls.subList(callsBeforeStop, fakeAm2.calls.size());
                check(stopCalls.indexOf("rel:168,0") >= 0, "stop() releases ONLY heldSpeechConn=168, calls=" + stopCalls);
                check(stopCalls.indexOf("rel:167,0") < 0, "stop() MUST NOT steal/release :6030's ent=167, calls=" + stopCalls);
                check(stopCalls.indexOf("req:21,1,0") < 0, "stop() MUST NOT restore prevEnt when only 168 was held");
                srv2 = null;
            } finally {
                if (srv2 != null) srv2.stop();
            }

            // 2. P1-3: ASLCarPlayServices.isReady()==false prevents boot-time NPE & recovers instantly on ready=true!
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());

            ASLCarPlayFactory.ready = false;
            ASLCarPlayFactory.throwNpeOnIsActive = true;
            ASLCarPlayFactory.carPlayActive = false;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState = 0;

            host.poll(1000L, false);
            check(!host.isRealDeviceBusy(), "isReady==false reports not busy");
            check(ASLCarPlayFactory.isReadyCalls == 1 && ASLCarPlayFactory.isActiveCalls == 0,
                "isReady()==false MUST skip isCarPlayActive() with ZERO NPE!");

            // CarPlay initializes immediately on next probe (ZERO 10s/30s backoff!)
            ASLCarPlayFactory.ready = true;
            ASLCarPlayFactory.throwNpeOnIsActive = false;
            ASLCarPlayFactory.carPlayActive = true;
            host.poll(3000L, false);
            check(host.isRealDeviceBusy() && "asl_carplay".equals(host.getRealBusySource()),
                "ASL recovers immediately when isReady() flips true");

            // 3. P1-3: SPIAccessor stale unplugged-iPhone false-positive suppression
            ASLCarPlayFactory.carPlayActive = false;

            // 3a. Empty tempDsiDevicelist [] after iPhone unplug with stale curDev & stale st=STARTED(2)
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(1, "iPhone", "AA:BB:CC:DD");
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[0];
            host.poll(5000L, false);
            check(!host.isRealDeviceBusy(), "empty tempDsiDevicelist [] after unplug MUST suppress stale busy=true!");

            // 3b. Stale curDev(id=1) NOT present in non-empty tempDsiDevicelist([id=2])
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[] {
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(2, "Other", "22:33:44:55")
            };
            host.poll(7000L, false);
            check(!host.isRealDeviceBusy(), "unplugged curDev(id=1) missing from tempDsiDevicelist MUST suppress!");

            // 3c. currentConnectionState == CONST_CONNECTIONSTATE_IDLE(0) suppresses stale dsiConnectionState=2
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[] {
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(1, "iPhone", "AA:BB:CC:DD")
            };
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectionState =
                SmartPhoneIntegrationGlobalProperyAccessor.CONST_CONNECTIONSTATE_IDLE;
            host.poll(9000L, false);
            check(!host.isRealDeviceBusy(), "CONST_CONNECTIONSTATE_IDLE MUST suppress stale dsiConnectionState!");

            // 3d. curDev==null && tempDsiDevicelist==null with stale st=2 -> MUST return false
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectionState = -1;
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice = null;
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = null;
            host.poll(11000L, false);
            check(!host.isRealDeviceBusy(), "lone stale dsiConnectionState=2 with no device/list MUST NOT report busy!");

            // 3e. Real active iPhone wrapped in DeviceASLExtended + present in tempDsiDevicelist -> MUST detect!
            SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice realIphone =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(7, "iPhone16", "EE:FF:00:11");
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDeviceASLExtended =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeExtendedDevice(realIphone);
            SmartPhoneIntegrationGlobalProperyAccessor.tempDsiDevicelist = new Object[] { realIphone };
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectionState = 2;
            host.poll(13000L, false);
            check(host.isRealDeviceBusy() && host.getRealBusyDevId() == 7
                && "spi_accessor".equals(host.getRealBusySource()),
                "active DeviceASLExtended iPhone in tempDsiDevicelist MUST be detected (devId=7)!");

            udp.close();
        } finally {
            if (srv != null) srv.stop();
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testV19AudioFocusHfpYieldRestorePrebindAndStats() throws Exception {
        File td = makeTempDir("v19_hfp");
        AudioFocusServer srv = null;
        AudioFocusServer srv2 = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());

            // 1. Prebind + Tier 1 BT HFP yield + TEL6/168 success + stats + restore + stop() safety restore
            FakeAudioManagement am = new FakeAudioManagement();
            am.initialEntConn = 167;
            am.curEntConn = 167;
            am.activeConnOverride = 104;
            am.hfpBlocked104 = true;

            FakeBluetooth bt = new FakeBluetooth(am);
            bt.initialDevices = new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "AA:BB:CC:DD:EE:FF", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            };
            FakeAudioDsiProxy proxy = new FakeAudioDsiProxy(am, bt);

            File noYieldFlag = new File(td, "hicar_no_hfp_yield");
            srv = new AudioFocusServer(null, null, 0);
            srv.focusReqWaitMs = 150L;
            srv.focusFadeWaitMs = 150L;
            srv.releaseWaitMs = 150L;
            srv.releaseSettleMs = 5L;
            srv.restoreWaitMs = 100L;
            srv.hfpYieldWaitMs = 150L;
            srv.hfpDsiReleaseWaitMs = 100L;
            srv.prebindStepMs = 10L;
            srv.pollStepMs = 5L;
            srv.noHfpYieldFlagPath = noYieldFlag.getPath();
            srv.setTestHooks(proxy, HicarBridgeTest.class.getClassLoader());
            srv.start();
            srv.startPrebind();
            int port = srv.getBoundPort();
            check(port > 0, "v1.9 AudioFocusServer bound");

            // Wait for background prebind to bind both DSIAudioManagement and read-only DSIBluetooth
            long dl = System.currentTimeMillis() + 2000L;
            while (System.currentTimeMillis() < dl && (!srv.isBound() || !srv.isBtBound())) {
                Thread.sleep(10L);
            }
            check(srv.isBound() && srv.isBtBound(), "startPrebind() MUST prebind AM and read-only BT");
            check(bt.setNotifCount == 1, "DSIBluetooth read-only setNotification called once");

            // /health keeps exact backward-compatible format; /audio/stats & /health?verbose=1 expose v1.9 telemetry
            String h0 = httpBody(httpGetLocal(port, "/health"));
            check("OK: bound=true active=104 ent=167 held=-1".equals(h0), "backward-compatible /health: " + h0);
            String st0 = httpBody(httpGetLocal(port, "/audio/stats"));
            check(st0.indexOf("btBound=true") > 0 && st0.indexOf("btHfp=present") > 0
                && st0.indexOf("yldActive=false") > 0, "/audio/stats before call: " + st0);
            String hv0 = httpBody(httpGetLocal(port, "/health?verbose=1"));
            check(hv0.indexOf("spReq=0") > 0 && hv0.indexOf("btHfp=present") > 0, "/health?verbose=1 matches stats: " + hv0);

            // Step A: Initial /audio/focus?conn=168 blocked by OEM BT HFP (conn=104)
            String f168Block = httpBody(httpGetLocal(port, "/audio/focus?conn=168"));
            check(f168Block.indexOf("ERR: conn=168") == 0 && f168Block.indexOf("ev=pauseConn(168)") > 0
                && f168Block.indexOf("active=104") > 0, "initial 168 blocked by HFP 104: " + f168Block);

            // Step B: Escape hatch flag /tmp/hicar_no_hfp_yield disables yield safely with 0 BT calls
            writeText(noYieldFlag, "1\n");
            String yDis = httpBody(httpGetLocal(port, "/audio/hfp_yield"));
            check(yDis.indexOf("ERR: hfp_yield disabled_by_flag") == 0, "flag disables hfp_yield: " + yDis);
            check(bt.calls.indexOf("btDisc:AA:BB:CC:DD:EE:FF:16") < 0, "0 BT disconnect when disabled by flag");
            noYieldFlag.delete();

            // Step C: /audio/hfp_yield runs Tier 1 BT suspend + disconnectService (no pairing deletion!) -> clears 104
            String yOk = httpBody(httpGetLocal(port, "/audio/hfp_yield"));
            check(yOk.indexOf("OK: yielded=true") == 0 && yOk.indexOf("cleared=true") > 0
                && yOk.indexOf("method=bt") > 0 && yOk.indexOf("active=167") > 0,
                "Tier 1 BT hfp_yield clears 104: " + yOk);
            check(bt.calls.indexOf("btSuspend:true") >= 0, "requestReconnectSuspend(true) called");
            check(bt.calls.indexOf("btDisc:AA:BB:CC:DD:EE:FF:16") >= 0, "requestDisconnectService(mac, HFP) called");

            // Step D: Re-probe /audio/focus?conn=168 now succeeds cleanly with active=168 ent=167!
            String f168Ok = httpBody(httpGetLocal(port, "/audio/focus?conn=168"));
            check(f168Ok.indexOf("OK: conn=168") == 0 && f168Ok.indexOf("confirmed=true") > 0
                && f168Ok.indexOf("active=168") > 0 && f168Ok.indexOf("ent=167") > 0,
                "168 succeeds immediately after hfp_yield: " + f168Ok);
            check(srv.getHeldSpeechConn() == 168 && srv.getHeldConn() == -1, "only heldSpeechConn=168 owned");

            // Check /audio/stats counters & first-packet timestamps
            String st1 = httpBody(httpGetLocal(port, "/audio/stats"));
            check(st1.indexOf("req=2") > 0 && st1.indexOf("ok=1") > 0 && st1.indexOf("err=1") > 0
                && st1.indexOf("spReq=2") > 0 && st1.indexOf("spOk=1") > 0
                && st1.indexOf("yld=2") > 0 && st1.indexOf("yldOk=1") > 0
                && st1.indexOf("yldActive=true") > 0 && st1.indexOf("firstSpReqMs=-1") < 0
                && st1.indexOf("firstSpOkMs=-1") < 0, "v1.9 telemetry counters accurate: " + st1);

            // Step E: Release 168 & /audio/hfp_restore reconnects BT HFP cleanly
            String r168 = httpBody(httpGetLocal(port, "/audio/release?conn=168"));
            check(r168.indexOf("OK: released=168") == 0, "release 168 OK: " + r168);
            String rstOk = httpBody(httpGetLocal(port, "/audio/hfp_restore"));
            check(rstOk.indexOf("OK: restored=true") == 0, "hfp_restore OK: " + rstOk);
            check(bt.calls.indexOf("btSuspend:false") >= 0, "requestReconnectSuspend(false) called");
            check(bt.calls.indexOf("btConn:AA:BB:CC:DD:EE:FF:16") >= 0, "requestConnectService(mac, HFP) called");
            // Second restore is idempotent no-op
            String rstNoop = httpBody(httpGetLocal(port, "/audio/hfp_restore"));
            check(rstNoop.indexOf("OK: restored=false reason=not_yielded") == 0, "idempotent hfp_restore: " + rstNoop);

            // Step F: stop() automatically restores BT HFP if daemon exited mid-call without explicit /audio/hfp_restore
            am.hfpBlocked104 = true;
            am.listener.updateActiveConnection(104, 0, 1);
            String yAgain = httpBody(httpGetLocal(port, "/audio/hfp_yield"));
            check(yAgain.indexOf("cleared=true") > 0, "second hfp_yield OK");
            int btCallsBeforeStop = bt.calls.size();
            srv.stop();
            srv = null;
            List postStopBt = bt.calls.subList(btCallsBeforeStop, bt.calls.size());
            check(postStopBt.indexOf("btSuspend:false") >= 0 && postStopBt.indexOf("btConn:AA:BB:CC:DD:EE:FF:16") >= 0,
                "stop() MUST auto-restore yielded BT HFP, calls=" + postStopBt);
            check(bt.clearNotifCount == 1, "stop() unsubscribes DSIBluetooth listener");

            // 2. Tier 2 fallback: when DSIBluetooth is unavailable (null), in-JVM DSIAudioManagement releaseConnection clears 104!
            FakeAudioManagement am2 = new FakeAudioManagement();
            am2.initialEntConn = 167;
            am2.curEntConn = 167;
            am2.activeConnOverride = 104;
            am2.hfpBlocked104 = true;
            FakeAudioDsiProxy proxy2 = new FakeAudioDsiProxy(am2, null);

            srv2 = new AudioFocusServer(null, null, 0);
            srv2.focusReqWaitMs = 150L;
            srv2.focusFadeWaitMs = 150L;
            srv2.hfpYieldWaitMs = 100L;
            srv2.hfpDsiReleaseWaitMs = 150L;
            srv2.pollStepMs = 5L;
            srv2.noHfpYieldFlagPath = noYieldFlag.getPath();
            srv2.setTestHooks(proxy2, HicarBridgeTest.class.getClassLoader());
            srv2.start();
            int port2 = srv2.getBoundPort();

            String yTier2 = httpBody(httpGetLocal(port2, "/audio/hfp_yield"));
            check(yTier2.indexOf("OK: yielded=true") == 0 && yTier2.indexOf("cleared=true") > 0
                && yTier2.indexOf("method=dsi") > 0 && yTier2.indexOf("active=167") > 0,
                "Tier 2 in-JVM DSI release clears 104 when BT unavailable: " + yTier2);
            check(am2.calls.indexOf("rel:104,0") >= 0, "releaseConnection(104,0) invoked in Tier 2");
            String f168Tier2 = httpBody(httpGetLocal(port2, "/audio/focus?conn=168"));
            check(f168Tier2.indexOf("OK: conn=168") == 0 && f168Tier2.indexOf("active=168") > 0,
                "168 succeeds immediately after Tier 2 DSI yield: " + f168Tier2);
            srv2.stop();
            srv2 = null;
        } finally {
            if (srv != null) srv.stop();
            if (srv2 != null) srv2.stop();
            deleteTree(td);
        }
    }

    private static void testV191DualBtPmSessionYieldResubAndRestore() throws Exception {
        File td = makeTempDir("v191_btpm");
        AudioFocusServer srv = null;
        AudioFocusServer srvPm = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());

            // 1. Dual binding (DSIBluetooth + DSIPhoneManager simultaneously!), exact 1-attr subscribe,
            //    delayed prebind resubscribe recovery when early boot bind yields 0 callbacks!
            FakeAudioManagement am = new FakeAudioManagement();
            am.initialEntConn = 167;
            am.curEntConn = 167;
            FakeBluetooth bt = new FakeBluetooth(am);
            bt.deliverOnFirstSub = false; // simulates early +0.6s boot before BT daemon sends snapshot!
            bt.initialDevices = new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "11:22:33:44:55:66", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            };
            FakePhoneManager pm = new FakePhoneManager(am);
            pm.deliverOnFirstSub = false;
            pm.initialDevices = new Device[] {
                new Device("DEV-S26U", "11:22:33:44:55:66", DSIPhoneManager.SERVICESTATE_CONNECTED)
            };
            FakeAudioDsiProxy proxy = new FakeAudioDsiProxy(am, bt, pm);

            File noSessFlag = new File(td, "hicar_no_session_hfp_yield");
            File noAllFlag = new File(td, "hicar_no_hfp_yield");
            srv = new AudioFocusServer(null, null, 0);
            srv.prebindInitDelayMs = 5L;
            srv.prebindStepMs = 10L;
            srv.prebindResubDelayMs = 40L;
            srv.resubMinGapMs = 10L;
            srv.btSnapshotWaitMs = 50L;
            srv.pollStepMs = 5L;
            srv.noHfpYieldFlagPath = noAllFlag.getPath();
            srv.noSessionHfpYieldFlagPath = noSessFlag.getPath();
            srv.setTestHooks(proxy, HicarBridgeTest.class.getClassLoader());
            srv.start();
            srv.startPrebind();
            int port = srv.getBoundPort();

            // Wait for delayed prebind resubscribe to deliver BOTH snapshots!
            long dl = System.currentTimeMillis() + 2500L;
            while (System.currentTimeMillis() < dl && (srv.getBtListCbCount() < 1 || srv.getPmListCbCount() < 1)) {
                Thread.sleep(10L);
            }
            check(srv.isBound() && srv.isBtBound() && srv.isPmBound(),
                "BOTH DSIBluetooth and DSIPhoneManager MUST bind simultaneously!");
            check(bt.lastSubscribedAttrs != null && bt.lastSubscribedAttrs.length == 1
                && bt.lastSubscribedAttrs[0] == DSIBluetooth.ATTR_TRUSTEDDEVICES,
                "DSIBluetooth MUST subscribe ONLY ATTR_TRUSTEDDEVICES (never PIM/DISCOVERED)!");
            check(pm.lastSubscribedAttrs != null && pm.lastSubscribedAttrs.length == 1
                && pm.lastSubscribedAttrs[0] == DSIPhoneManager.ATTR_KNOWNDEVICES,
                "DSIPhoneManager MUST subscribe ONLY ATTR_KNOWNDEVICES!");
            check(bt.setNotifCount >= 2 && pm.setNotifCount >= 2,
                "Delayed prebind resubscribe MUST re-issue setNotification when early boot got 0 callbacks!");
            check(srv.getBtListCbCount() >= 1 && srv.getPmListCbCount() >= 1, "Both BT and PM callbacks delivered");

            // /tmp/hicar_no_session_hfp_yield disables ONLY mode=session
            writeText(noSessFlag, "1\n");
            String ySessDis = httpBody(httpGetLocal(port, "/audio/hfp_yield?mode=session"));
            check(ySessDis.indexOf("ERR: hfp_yield disabled_by_flag") == 0,
                "no_session flag blocks mode=session: " + ySessDis);
            noSessFlag.delete();

            // mode=session executes Tier 1 ONLY (NEVER calls DSIAudioManagement.releaseConnection!)
            int amCallsBefore = am.calls.size();
            String ySessOk = httpBody(httpGetLocal(port, "/audio/hfp_yield?mode=session"));
            check(ySessOk.indexOf("OK: yielded=true") == 0 && ySessOk.indexOf("mode=session") > 0
                && ySessOk.indexOf("method=bt") > 0, "mode=session Tier 1 OK: " + ySessOk);
            check(bt.calls.indexOf("btSuspend:true") >= 0 && bt.calls.indexOf("btDisc:11:22:33:44:55:66:16") >= 0,
                "mode=session called BT suspend + disconnectService");
            check(am.calls.size() == amCallsBefore,
                "mode=session MUST NEVER invoke DSIAudioManagement.releaseConnection! calls=" + am.calls);

            // Restore reconnects BT cleanly
            String rst1 = httpBody(httpGetLocal(port, "/audio/hfp_restore"));
            check(rst1.indexOf("OK: restored=true") == 0, "session restore OK: " + rst1);
            check(bt.calls.indexOf("btSuspend:false") >= 0 && bt.calls.indexOf("btConn:11:22:33:44:55:66:16") >= 0,
                "restore called BT suspend(false) + connectService");
            srv.stop();
            srv = null;
            check(bt.clearNotifCount == 1 && pm.clearNotifCount == 1, "stop() cleans up BOTH BT and PM listeners");

            // 2. DSIPhoneManager-only path (DSIBluetooth empty, DSIPhoneManager delivers active HFP Device!)
            FakeAudioManagement am2 = new FakeAudioManagement();
            am2.initialEntConn = 167;
            am2.curEntConn = 167;
            FakePhoneManager pm2 = new FakePhoneManager(am2);
            pm2.deliverOnFirstSub = false; // forces on-demand resubscribe inside /audio/hfp_yield!
            pm2.initialDevices = new Device[] {
                new Device("PM-S26U-ID", "77:88:99:AA:BB:CC", DSIPhoneManager.SERVICESTATE_CONNECTED)
            };
            FakeAudioDsiProxy proxy2 = new FakeAudioDsiProxy(am2, null, pm2);
            srvPm = new AudioFocusServer(null, null, 0);
            srvPm.resubMinGapMs = 5L;
            srvPm.btSnapshotWaitMs = 100L;
            srvPm.pollStepMs = 5L;
            srvPm.noHfpYieldFlagPath = noAllFlag.getPath();
            srvPm.noSessionHfpYieldFlagPath = noSessFlag.getPath();
            srvPm.setTestHooks(proxy2, HicarBridgeTest.class.getClassLoader());
            srvPm.start();
            int port2 = srvPm.getBoundPort();

            String yPm = httpBody(httpGetLocal(port2, "/audio/hfp_yield?mode=session"));
            check(yPm.indexOf("OK: yielded=true") == 0 && yPm.indexOf("method=pm") > 0,
                "DSIPhoneManager on-demand resubscribe + Tier 1b disconnect OK: " + yPm);
            check(pm2.calls.indexOf("pmSuspend:true") >= 0 && pm2.calls.indexOf("pmDisc:PM-S26U-ID:1") >= 0,
                "DSIPhoneManager disconnectService invoked, calls=" + pm2.calls);

            String stPm = httpBody(httpGetLocal(port2, "/audio/stats"));
            check(stPm.indexOf("pmBound=true") > 0 && stPm.indexOf("pmCb=1") > 0
                && stPm.indexOf("yldActive=true") > 0, "stats expose pmBound & pmCb: " + stPm);

            String rstPm = httpBody(httpGetLocal(port2, "/audio/hfp_restore"));
            check(rstPm.indexOf("OK: restored=true") == 0, "PM restore OK: " + rstPm);
            check(pm2.calls.indexOf("pmSuspend:false") >= 0 && pm2.calls.indexOf("pmConn:PM-S26U-ID:1") >= 0,
                "DSIPhoneManager connectService invoked on restore, calls=" + pm2.calls);
            srvPm.stop();
            srvPm = null;

            // 3. BOTH DSIBluetooth (no connected devices) + DSIPhoneManager (non-MAC uniqueDeviceID ONLY, mac==null)
            //    -> Tier 1a MUST NOT feed "DEV_UUID_123" to DSIBluetooth; MUST invoke Tier 1b DSIPhoneManager directly!
            FakeAudioManagement am3 = new FakeAudioManagement();
            am3.initialEntConn = 167;
            am3.curEntConn = 167;
            FakeBluetooth bt3 = new FakeBluetooth(am3);
            bt3.initialDevices = new TrustedDevice[0];
            FakePhoneManager pm3 = new FakePhoneManager(am3);
            pm3.initialDevices = new Device[] {
                new Device("DEV_UUID_123", null, DSIPhoneManager.SERVICESTATE_CONNECTED)
            };
            FakeAudioDsiProxy proxy3 = new FakeAudioDsiProxy(am3, bt3, pm3);
            srvPm = new AudioFocusServer(null, null, 0);
            srvPm.resubMinGapMs = 5L;
            srvPm.btSnapshotWaitMs = 50L;
            srvPm.pollStepMs = 5L;
            srvPm.noHfpYieldFlagPath = noAllFlag.getPath();
            srvPm.noSessionHfpYieldFlagPath = noSessFlag.getPath();
            srvPm.setTestHooks(proxy3, HicarBridgeTest.class.getClassLoader());
            srvPm.start();
            int port3 = srvPm.getBoundPort();

            String yUidOnly = httpBody(httpGetLocal(port3, "/audio/hfp_yield?mode=session"));
            check(yUidOnly.indexOf("OK: yielded=true") == 0 && yUidOnly.indexOf("method=pm") > 0,
                "Non-MAC uniqueDeviceID routes cleanly to Tier 1b PM: " + yUidOnly);
            check(pm3.calls.indexOf("pmSuspend:true") >= 0 && pm3.calls.indexOf("pmDisc:DEV_UUID_123:1") >= 0,
                "PM disconnectService called with DEV_UUID_123, calls=" + pm3.calls);
            for (int ci = 0; ci < bt3.calls.size(); ci++) {
                String c = (String) bt3.calls.get(ci);
                check(c.indexOf("btDisc:") < 0 && c.indexOf("DEV_UUID_123") < 0,
                    "DSIBluetooth MUST NOT receive non-MAC uniqueDeviceID! bt3.calls=" + bt3.calls);
            }

            String rstUidOnly = httpBody(httpGetLocal(port3, "/audio/hfp_restore"));
            check(rstUidOnly.indexOf("OK: restored=true") == 0, "PM-only restore OK: " + rstUidOnly);
            check(pm3.calls.indexOf("pmSuspend:false") >= 0 && pm3.calls.indexOf("pmConn:DEV_UUID_123:1") >= 0,
                "PM connectService restored DEV_UUID_123, calls=" + pm3.calls);
            for (int ci = 0; ci < bt3.calls.size(); ci++) {
                String c = (String) bt3.calls.get(ci);
                check(c.indexOf("btConn:") < 0 && c.indexOf("DEV_UUID_123") < 0,
                    "DSIBluetooth MUST NOT receive non-MAC restore! bt3.calls=" + bt3.calls);
            }
            srvPm.stop();
            srvPm = null;
        } finally {
            if (srv != null) srv.stop();
            if (srvPm != null) srvPm.stop();
            deleteTree(td);
        }
    }

    private static void testV192StuckConn112ForceReleaseWatchdogAndLateBtYield() throws Exception {
        File td = makeTempDir("v192_112_latebt");
        AudioFocusServer srv = null;
        AudioFocusServer srvLate = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            File noAnnFlag = new File(td, "hicar_no_ann_heal");
            File noSessFlag = new File(td, "hicar_no_session_hfp_yield");
            File noAllFlag = new File(td, "hicar_no_hfp_yield");

            // 1. Stuck conn=112: /audio/force_release + /audio/force-release + strict safety allowlist + /audio/status JSON
            FakeAudioManagement am = new FakeAudioManagement();
            am.initialEntConn = 167;
            am.curEntConn = 167;
            am.activeConnOverride = 112;
            am.stuckAnn112 = true;
            FakeAudioDsiProxy proxy = new FakeAudioDsiProxy(am, null, null);

            srv = new AudioFocusServer(null, null, 0);
            srv.forceReleaseWaitMs = 200L;
            srv.releaseSettleMs = 5L;
            srv.pollStepMs = 5L;
            srv.stuckAnnHealDelayMs = 80L;
            srv.stuckAnnRetryCooldownMs = 20L;
            srv.noAnnHealFlagPath = noAnnFlag.getPath();
            srv.setTestHooks(proxy, HicarBridgeTest.class.getClassLoader());
            srv.start();
            int port = srv.getBoundPort();

            // Bind via /audio/force_release?conn=112
            String fRel = httpBody(httpGetLocal(port, "/audio/force_release?conn=112"));
            check(fRel.indexOf("OK: force_released=112") == 0 && fRel.indexOf("cleared=true") > 0
                && fRel.indexOf("active=167") > 0 && fRel.indexOf("ent=167") > 0,
                "force_release(112) clears stuck 112 and restores active=167: " + fRel);
            check(am.calls.indexOf("rel:112,0") >= 0, "releaseConnection(112,0) invoked");

            // Strict safety allowlist MUST reject CarPlay(162), MUTE_USER(8), BT(21), ICCOA(167), HFP(104), and missing conn!
            int callsBeforeReject = am.calls.size();
            int[] forbidden = new int[] { 162, 8, 21, 20, 167, 156, 104 };
            for (int fi = 0; fi < forbidden.length; fi++) {
                String rej = httpBody(httpGetLocal(port, "/audio/force_release?conn=" + forbidden[fi]));
                check(rej.indexOf("ERR:") == 0 && rej.indexOf("not_allowed_for_force_release") > 0,
                    "force_release MUST reject conn=" + forbidden[fi] + ": " + rej);
            }
            String rejMissing = httpBody(httpGetLocal(port, "/audio/force-release"));
            check(rejMissing.indexOf("ERR: missing conn") == 0, "force-release without conn returns ERR: " + rejMissing);
            check(am.calls.size() == callsBeforeReject, "rejected force_release calls MUST invoke ZERO DSI methods");

            // Simulate stuck 112 dropping to idle (122) on release while BT (ent=21) is underlying ->
            // watchdog MUST wait >= stuckAnnHealDelayMs, respect /tmp/hicar_no_ann_heal, then auto-release & fadeTo(21)!
            am.curEntConn = 21;
            am.annReleaseDropsToIdle = true;
            am.stuckAnn112 = true;
            am.listener.updateActiveEntertainmentConnection(21, 1, 1);
            am.listener.updateActiveConnection(112, 0, 1);

            // Too early (< 80ms) -> MUST NOT heal normal short SDS TTS!
            check(!srv.checkStuckAnnOnce(), "watchdog MUST NOT fire before stuckAnnHealDelayMs");

            // Past threshold, but escape hatch flag exists -> MUST NOT heal!
            srv.setActiveConnSinceMsForTest(System.currentTimeMillis() - 500L);
            writeText(noAnnFlag, "1\n");
            check(!srv.checkStuckAnnOnce(), "watchdog MUST respect /tmp/hicar_no_ann_heal escape flag");
            noAnnFlag.delete();

            // Now allow watchdog -> auto-releases 112 AND nudges fadeToConnection(21, 1) so BT resumes!
            check(srv.checkStuckAnnOnce(), "watchdog MUST auto-heal stuck conn=112 past threshold");
            check(srv.getStuckAnnHealCount() == 1 && srv.getActiveConn() == 21,
                "watchdog healed 112 and restored BT activeConn=21 (got active=" + srv.getActiveConn() + ")");
            check(am.calls.indexOf("fade:21,1") >= 0, "nudge fadeToConnection(21,1) called when release dropped to 122: " + am.calls);

            // Verify /audio/status JSON & /audio/stats expose new v1.9.2 diagnostics
            String stJson = httpBody(httpGetLocal(port, "/audio/status"));
            check(stJson.indexOf("\"bound\":true") > 0 && stJson.indexOf("\"activeConn\":21") > 0
                && stJson.indexOf("\"forceRelOk\":2") > 0 && stJson.indexOf("\"stuckAnnHeals\":1") > 0,
                "/audio/status JSON valid: " + stJson);
            String statsTxt = httpBody(httpGetLocal(port, "/audio/stats"));
            check(statsTxt.indexOf("fRel=2/2") > 0 && statsTxt.indexOf("annHeal=1") > 0,
                "/audio/stats includes fRel & annHeal: " + statsTxt);
            srv.stop();
            srv = null;

            // 2. Late-arrival BT HFP guard (defeats +63s/+65.4s BT auto-connect stealing focus from ICCOA!)
            FakeAudioManagement am2 = new FakeAudioManagement();
            am2.initialEntConn = 167;
            am2.curEntConn = 167;
            FakeBluetooth bt2 = new FakeBluetooth(am2);
            bt2.initialDevices = new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "AA:BB:CC:DD:EE:01", 0) // NOT connected yet at session start!
            };
            FakeAudioDsiProxy proxy2 = new FakeAudioDsiProxy(am2, bt2, null);

            srvLate = new AudioFocusServer(null, null, 0);
            srvLate.btSnapshotWaitMs = 30L;
            srvLate.resubMinGapMs = 5L;
            srvLate.pollStepMs = 5L;
            srvLate.lateBtYieldCooldownMs = 10L;
            srvLate.noHfpYieldFlagPath = noAllFlag.getPath();
            srvLate.noSessionHfpYieldFlagPath = noSessFlag.getPath();
            srvLate.setTestHooks(proxy2, HicarBridgeTest.class.getClassLoader());
            srvLate.start();
            int port2 = srvLate.getBoundPort();

            // Session entry when BT not yet connected -> noop, BUT sessionHfpYieldArmed == true!
            String yNoop = httpBody(httpGetLocal(port2, "/audio/hfp_yield?mode=session"));
            check(yNoop.indexOf("OK: yielded=noop") == 0 && yNoop.indexOf("armed=true") > 0,
                "early session hfp_yield returns noop + armed=true: " + yNoop);
            check(srvLate.isSessionHfpYieldArmed(), "sessionHfpYieldArmed MUST be true after noop");

            // While CarPlay (conn=162) is active, late BT arrival MUST NOT disconnect BT!
            am2.listener.updateActiveConnection(162, 0, 1);
            am2.listener.updateActiveEntertainmentConnection(162, 0, 1);
            bt2.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "AA:BB:CC:DD:EE:01", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            }, 1);
            Thread.sleep(60L);
            check(srvLate.getLateBtYieldCount() == 0 && bt2.calls.indexOf("btDisc:AA:BB:CC:DD:EE:01:16") < 0,
                "late BT guard MUST NOT fire while CarPlay (162) is active!");

            // Once ICCOA (167) is active and BT HFP arrives -> automatically yields BT HFP off callback thread!
            am2.listener.updateActiveConnection(167, 0, 1);
            am2.listener.updateActiveEntertainmentConnection(167, 0, 1);
            bt2.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "AA:BB:CC:DD:EE:01", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            }, 1);
            long dl = System.currentTimeMillis() + 1500L;
            while (System.currentTimeMillis() < dl && bt2.calls.indexOf("btDisc:AA:BB:CC:DD:EE:01:16") < 0) {
                Thread.sleep(10L);
            }
            check(srvLate.getLateBtYieldCount() == 1, "late BT yield counter incremented");
            check(bt2.calls.indexOf("btSuspend:true") >= 0 && bt2.calls.indexOf("btDisc:AA:BB:CC:DD:EE:01:16") >= 0,
                "late-arrival BT HFP automatically disconnected before A2DP hijack: " + bt2.calls);

            // Session exit / restore disarms guard AND restores BT HFP!
            String rstLate = httpBody(httpGetLocal(port2, "/audio/hfp_restore"));
            check(rstLate.indexOf("OK: restored=true") == 0, "restoreHfp reconnects late-yielded BT: " + rstLate);
            check(!srvLate.isSessionHfpYieldArmed(), "restoreHfp disarms sessionHfpYieldArmed");
            check(bt2.calls.indexOf("btSuspend:false") >= 0 && bt2.calls.indexOf("btConn:AA:BB:CC:DD:EE:01:16") >= 0,
                "restoreHfp restored BT connection: " + bt2.calls);

            // Verify noop + restore disarms cleanly with backward-compatible prefix
            String yNoop2 = httpBody(httpGetLocal(port2, "/audio/hfp_yield?mode=session"));
            check(yNoop2.indexOf("OK: yielded=true") == 0, "re-yield OK");
            httpGetLocal(port2, "/audio/hfp_restore");
            bt2.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("S26Ultra", "AA:BB:CC:DD:EE:01", 0)
            }, 1);
            httpGetLocal(port2, "/audio/hfp_yield?mode=session");
            check(srvLate.isSessionHfpYieldArmed(), "re-armed on noop");
            String rstDisarm = httpBody(httpGetLocal(port2, "/audio/hfp_restore"));
            check(rstDisarm.indexOf("OK: restored=false reason=not_yielded") == 0
                && rstDisarm.indexOf("disarmed=true") > 0 && !srvLate.isSessionHfpYieldArmed(),
                "restoreHfp disarms armed-noop cleanly: " + rstDisarm);
            srvLate.stop();
            srvLate = null;
        } finally {
            if (srv != null) srv.stop();
            if (srvLate != null) srvLate.stop();
            deleteTree(td);
        }
    }


    private static void testClStatus0msCarPlayYieldAndVirtual9003Exclusion() throws Exception {
        File td = makeTempDir("cl_status_9003");
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());

            long now = System.currentTimeMillis();
            ASLCarPlayFactory.carPlayActive = false;
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState = 0;

            // 1. Virtual device 9003 (HiCar) excluded from real CarPlay detection
            SmartPhoneIntegrationGlobalProperyAccessor.currentConnectedDevice =
                new SmartPhoneIntegrationGlobalProperyAccessor.FakeDevice(9003, "Huawei HiCar", "VW_HICAR_VIRTUAL_59");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState =
                CarlifeNativeHost.DEVICECONNECTIONSTATE_STARTED;
            host.poll(now, false);
            check(!host.isRealDeviceBusy(), "virtual device 9003 (HiCar) MUST be excluded from real_carplay_busy");
            SmartPhoneIntegrationGlobalProperyAccessor.dsiConnectionState = 0;

            // 2. Fresh /tmp/cl_status with rx=1 triggers 0ms yield immediately!
            File clStatus = new File(td, "cl_status");
            writeText(clStatus, "mode=carplay rx=1 fps=60\n");
            clStatus.setLastModified(now + 200L);
            host.poll(now + 250L, false);
            check(host.isRealDeviceBusy(), "fresh cl_status rx=1 MUST report realDeviceBusy=true");
            check("cl_status".equals(host.getRealBusySource()),
                "realBusySource == cl_status, got " + host.getRealBusySource());

            // 3. Substring trx=1 or rx=10 or rx=0 MUST NOT trigger false CarPlay busy!
            writeText(clStatus, "trx=1 rx=10 rx=0\n");
            clStatus.setLastModified(now + 2500L);
            host.poll(now + 2600L, false);
            check(!host.isRealDeviceBusy(), "trx=1 / rx=10 / rx=0 MUST NOT trigger false CarPlay busy");

            // 4. Stale /tmp/cl_status (>6000ms old) with rx=1 MUST NOT trigger CarPlay busy!
            writeText(clStatus, "rx=1\n");
            clStatus.setLastModified(now - 10000L);
            host.poll(now + 5000L, false);
            check(!host.isRealDeviceBusy(), "stale cl_status (>6s old) MUST NOT trigger CarPlay busy");

            // 5. Active HiCar host yields immediately when fresh cl_status rx=1 arrives
            Field fActive = CarlifeNativeHost.class.getDeclaredField("active");
            fActive.setAccessible(true);
            fActive.set(host, Boolean.TRUE);
            writeText(new File(td, "hicar_native59_enable"), "1");
            clStatus.setLastModified(now + 7000L);
            host.poll(now + 7100L, false);
            check(!host.isActive(), "active HiCar host MUST immediately deactivate on cl_status rx=1");
            check("yield_real_carplay".equals(host.getStateSummary()),
                "state == yield_real_carplay, got " + host.getStateSummary());

            udp.close();
        } finally {
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void testIccoaPeerCoexistenceYield() throws Exception {
        File td = makeTempDir("iccoa_peer");
        DatagramSocket rx = new DatagramSocket(0);
        rx.setSoTimeout(100);
        ASLCarPlayFactory.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            udp.setPortForTest(rx.getLocalPort());
            CarlifeNativeHost host = new CarlifeNativeHost(null, null, udp, td.getPath());
            SteeringKeyBridge kb = new SteeringKeyBridge(null, null, host, filter, udp, 0L);
            TouchProbeManager mgr = new TouchProbeManager(
                null, filter, udp, null, host, kb, null, td.getPath(), 0L, 200L
            );

            Hashtable keys = new Hashtable();
            keys.put(new Integer(20), "KEY_NEXT");
            Hashtable ksts = new Hashtable();
            ksts.put(new Integer(1), "KST_PRESSED");
            ksts.put(new Integer(2), "KST_RELEASED");
            kb.setConstNamesForTest(keys, ksts);

            // Simulate HiCar armed + active on [16, 59]
            writeText(new File(td, "hicar_native59_enable"), "1");
            writeText(new File(td, "hicar_probe_intercept"), "1");
            Field fActive = CarlifeNativeHost.class.getDeclaredField("active");
            fActive.setAccessible(true);
            fActive.set(host, Boolean.TRUE);
            filter.refreshFlags();

            // Peer ICCOA creates /tmp/iccoa_video_active -> HiCar MUST yield [16, 59], touch, & steering keys!
            File iccoaActive = new File(td, "iccoa_video_active");
            writeText(iccoaActive, "1\n");
            mgr.pollRuntimeSwitches(System.currentTimeMillis());

            check(host.isIccoaPeerActive(), "isIccoaPeerActive() MUST be true when iccoa_video_active exists");
            check(!host.isActive(), "active HiCar MUST immediately release [16, 59] when iccoa_video_active exists");
            check("yield_iccoa_active".equals(host.getStateSummary()),
                "stateSummary MUST be yield_iccoa_active, got " + host.getStateSummary());
            check(!host.isRealDeviceBusy(), "ICCOA peer yield MUST NOT falsely set real_carplay_busy=true");
            check(mgr.isTouchSuspended() && "iccoa_peer_active".equals(filter.getOverlayReason()),
                "TouchProbeManager MUST suspend touch with reason iccoa_peer_active");

            long keysBefore = udp.getKeySentCount();
            kb.handleKey2(5, 20, 1, 0, 1, System.currentTimeMillis());
            check(udp.getKeySentCount() == keysBefore, "SteeringKeyBridge MUST NOT steal keys while ICCOA active");

            String snap = readText(stateFile);
            check(snap.indexOf("bundle=VWHicarBridge\n") >= 0, "state snapshot bundle=VWHicarBridge");
            check(snap.indexOf("iccoa_peer_busy=true\n") >= 0, "state snapshot exports iccoa_peer_busy=true");

            // Peer ICCOA ends and removes /tmp/iccoa_video_active -> HiCar recovers cleanly!
            iccoaActive.delete();
            mgr.pollRuntimeSwitches(System.currentTimeMillis() + 500L);
            check(!host.isIccoaPeerActive(), "isIccoaPeerActive() clears once iccoa_video_active removed");
            check(!mgr.isTouchSuspended(), "touch suspension clears once iccoa_video_active removed");

            udp.close();
        } finally {
            rx.close();
            ASLCarPlayFactory.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    public interface FakeTouchListener {
        void updateTouchInput(int type, int g1, int x, int y, int sw, int sh, int p1, int p2, int t);
    }

    private static final class FakeRecordingTouchListener implements FakeTouchListener {
        final String name;
        int calls = 0;
        FakeRecordingTouchListener(String name) { this.name = name; }
        public void updateTouchInput(int type, int g1, int x, int y, int sw, int sh, int p1, int p2, int t) {
            calls++;
        }
        public String toString() { return name; }
    }

    private static final class FakeTouchDevice {
        public final List listeners = new ArrayList();
        public float scaleX = 1.0f;
        public float scaleY = 1.0f;
        public boolean rawGestures = false;
        public void addInputDeviceListener(Object l) { listeners.add(l); }
        public void removeInputDeviceListener(Object l) { listeners.remove(l); }
        public void setRawGesturesActive(boolean en) { rawGestures = en; }
    }

    private static void testTouchListenerCoexistenceChaining() throws Exception {
        File td = makeTempDir("touch_chain");
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            FakeTouchDevice dev = new FakeTouchDevice();
            FakeRecordingTouchListener oemHdl = new FakeRecordingTouchListener("OEMHandler");
            FakeRecordingTouchListener iccoaProxy = new FakeRecordingTouchListener("vwiccoa.TouchListenerProxy");
            // Simulate VWICCOABridge already swapped OEMHandler out of dev.listeners for its proxy!
            dev.listeners.add(iccoaProxy);

            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            TouchProbeManager mgr = new TouchProbeManager(
                null, filter, udp, null, null, null, null, td.getPath(), 0L, 200L
            );

            boolean ok = mgr.installOnDevice(new Object(), dev, oemHdl, FakeTouchListener.class);
            check(ok && mgr.isHooked(), "VWHicarBridge installOnDevice succeeds when VWICCOABridge already hooked");
            check(dev.listeners.size() == 1, "dev.listeners MUST stay size 1 (chained, zero duplicate listeners!)");
            check(mgr.getChainedOriginalHandler() == iccoaProxy,
                "VWHicarBridge MUST chain onto VWICCOABridge proxy instead of OEMHandler");

            // In OBSERVE mode, touch passes ONCE through HiCar -> ICCOA proxy (zero double-delivery!)
            FakeTouchListener activeTop = (FakeTouchListener) dev.listeners.get(0);
            activeTop.updateTouchInput(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, 1920, 1020, 0, 0, 1);
            check(iccoaProxy.calls == 1 && oemHdl.calls == 0, "OBSERVE passes touch exactly once to chained ICCOA proxy");

            // In INTERCEPT mode, HiCar swallows touch and does NOT leak it to ICCOA proxy!
            writeText(new File(td, "hicar_probe_intercept"), "1");
            filter.refreshFlags();
            activeTop.updateTouchInput(TouchZoneFilter.GESTURE_PRESS, 1, 500, 300, 1920, 1020, 0, 0, 2);
            check(iccoaProxy.calls == 1, "INTERCEPT swallows touch without passing to chained ICCOA proxy");

            // Unhook restores ICCOA proxy cleanly intact!
            mgr.restoreOriginalListener();
            check(dev.listeners.size() == 1 && dev.listeners.get(0) == iccoaProxy,
                "restoreOriginalListener() MUST restore chained ICCOA proxy intact");
            udp.close();
        } finally {
            deleteTree(td);
        }
    }

    private static void testV110IconOnMirrorlinkAndEntryClickRouting() throws Throwable {
        File td = makeTempDir("v110_icon_click");
        ServiceManager.reset();
        Utils.reset();
        SmartPhoneIntegrationGlobalProperyAccessor.reset();
        try {
            File logFile = new File(td, "bridge.log");
            File stateFile = new File(td, "bridge.state");
            ProbeLog.setPathsForTest(logFile.getPath(), stateFile.getPath());

            check("/mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink".equals(
                MirrorLinkHider.ICON_ON_MIRRORLINK_FLAG),
                "ICON_ON_MIRRORLINK_FLAG path matches skin_pack / VWICCOABridge contract");

            FakeAslPropertyManager propMgr = new FakeAslPropertyManager();
            FakeConfigManagerDiag cfgMgr = new FakeConfigManagerDiag();
            FakeDsiProxy dsiProxy = new FakeDsiProxy();
            FakeBundleContext ctx = new FakeBundleContext();
            ctx.putService(MirrorLinkHider.ASL_PROP_MGR_SVC, propMgr);
            ctx.putService(MirrorLinkHider.CFG_MGR_DIAG_SVC, cfgMgr);
            ctx.putService(HmiReflect.DSI_PROXY_SVC, dsiProxy);

            // 1. Pre-existing icon_on_mirrorlink flag -> full bypass (CarPlay + ICCOA + HiCar 3 icons visible)
            File iconFlag = new File(td, "icon_on_mirrorlink");
            writeText(iconFlag, "hicar_v1.1\n");
            MirrorLinkHider hPre = new MirrorLinkHider(ctx, td.getPath(), iconFlag);
            hPre.install(HicarBridgeTest.class.getClassLoader());
            check(hPre.isBypassed(), "MirrorLinkHider MUST bypass when icon_on_mirrorlink exists");
            check("bypassed".equals(hPre.getStatusSummary()), "status == bypassed with icon_on_mirrorlink");
            check(hPre.getBypassSource().indexOf("icon_on_mirrorlink") >= 0,
                "bypassSource records icon_on_mirrorlink path");
            check(propMgr.callCount == 0 && cfgMgr.setCount == 0 && dsiProxy.addCount == 0,
                "icon_on_mirrorlink bypass leaves ASL/FF/DSI untouched");
            check(SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkDIAG
                && SmartPhoneIntegrationGlobalProperyAccessor.mirrorlinkSWaP,
                "icon_on_mirrorlink bypass leaves SPIAccessor MirrorLink flags enabled");

            // 2. Runtime creation of icon_on_mirrorlink -> stops rebound & SWaP bit 0 masking immediately
            iconFlag.delete();
            MirrorLinkHider hDyn = new MirrorLinkHider(ctx, td.getPath(), iconFlag);
            hDyn.install(HicarBridgeTest.class.getClassLoader());
            check(!hDyn.isBypassed() && hDyn.isSwapMaskInstalled(), "normal hide active before icon flag");

            writeText(iconFlag, "1");
            Object[] swapArgs = new Object[] { new Integer(0x0F), new Integer(1) };
            dsiProxy.dispatchListenerBefore(Utils.MID_UPDATE_SWAP_STATUS, swapArgs);
            check(((Integer) swapArgs[0]).intValue() == 0x0F && hDyn.getSwapMaskCount() == 0,
                "runtime icon_on_mirrorlink stops masking SWaP bit 0");
            hDyn.poll(System.currentTimeMillis() + 3000L);
            check("bypassed".equals(hDyn.getStatusSummary()), "runtime icon_on_mirrorlink updates status to bypassed");
            hDyn.stop();
            iconFlag.delete();

            // 3. Shared /tmp/iccoa_show_mirrorlink escape valve also bypasses VWHicarBridge
            File iccoaShow = new File(td, "iccoa_show_mirrorlink");
            writeText(iccoaShow, "1");
            MirrorLinkHider hIccoaFlag = new MirrorLinkHider(ctx, td.getPath(), iconFlag);
            hIccoaFlag.install(HicarBridgeTest.class.getClassLoader());
            check(hIccoaFlag.isBypassed(), "iccoa_show_mirrorlink also bypasses VWHicarBridge MirrorLinkHider");
            iccoaShow.delete();

            // 4. CarlifeNativeHost entry click routing (MirrorLink method=1 -> CARLIFE=32 & Mm_FD5A -> [16,59])
            HmiViewProbe hmiProbe = new HmiViewProbe(null, td.getPath(), 0L);
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            CarlifeNativeHost host = new CarlifeNativeHost(null, hmiProbe, udp, td.getPath());

            // 4a. Standby click / entering Mm_FD5A while idle -> logs click cleanly without error
            host.onStageViewChanged("Mm_FD5A");
            check(host.getEntryClickCount() == 1L, "standby Mm_FD5A view increments entryClickCount");

            // 4b. Active HiCar: entering Mm_FD5A redirects back to [16,59] CARLIFE_MAIN
            Field fActive = CarlifeNativeHost.class.getDeclaredField("active");
            fActive.setAccessible(true);
            fActive.set(host, Boolean.TRUE);
            host.onStageViewChanged("Mm_FD5A");
            check(host.getEntryClickCount() == 2L, "active Mm_FD5A view triggers redirect & increments count");

            // 4c. Active HiCar: DSISmartphoneIntegration.connectDevice(9003, MIRRORLINK=1) routes to CARLIFE(32)
            final int[] pushed = new int[] { -1, -1, -1 };
            Object fakeSpiNotif = new Object() {
                public void updateDeviceConnectionState(int devId, int st, int method, int valid) {
                    pushed[0] = devId;
                    pushed[1] = st;
                    pushed[2] = method;
                }
            };
            Field fSpiNotif = CarlifeNativeHost.class.getDeclaredField("spiNotifListener");
            fSpiNotif.setAccessible(true);
            fSpiNotif.set(host, fakeSpiNotif);
            Field fSpiMidConn = CarlifeNativeHost.class.getDeclaredField("spiMidConnect");
            fSpiMidConn.setAccessible(true);
            fSpiMidConn.set(host, new Integer(101));

            Class spiSvcInner = Class.forName("vwhicar.CarlifeNativeHost$SpiServiceInterceptor");
            Constructor ctor = spiSvcInner.getDeclaredConstructor(new Class[] { CarlifeNativeHost.class });
            ctor.setAccessible(true);
            InvocationHandler spiSvcHandler = (InvocationHandler) ctor.newInstance(new Object[] { host });
            Method mBefore = DSIProxyInterceptor.class.getMethod("before",
                new Class[] { String.class, Integer.TYPE, Integer.TYPE, Object[].class });

            Object[] connArgs = new Object[] {
                new Integer(CarlifeNativeHost.VIRTUAL_DEVICE_ID),
                new Integer(CarlifeNativeHost.CONNECTIONMETHOD_MIRRORLINK)
            };
            Object ret = spiSvcHandler.invoke(null, mBefore, new Object[] {
                CarlifeNativeHost.SPI_SVC_CLS, new Integer(0), new Integer(101), connArgs
            });
            check(Boolean.FALSE.equals(ret), "connectDevice(9003, MIRRORLINK=1) short-circuited (returns FALSE)");
            check(host.getEntryClickCount() == 3L, "connectDevice(9003, 1) increments entryClickCount");
            check(pushed[0] == CarlifeNativeHost.VIRTUAL_DEVICE_ID
                && pushed[1] == CarlifeNativeHost.DEVICECONNECTIONSTATE_CONNECTED
                && pushed[2] == CarlifeNativeHost.CONNECTIONMETHOD_CARLIFE,
                "connectDevice(9003, MIRRORLINK=1) MUST push CARLIFE(32) CONNECTED (never MirrorLink!)");

            String logTxt = readText(logFile);
            check(logTxt.indexOf("routing to CARLIFE(32) [16,59]") >= 0,
                "click routing logged clearly for real-car diagnostics");
            check(logTxt.indexOf("redirecting to [16,59] CARLIFE_MAIN") >= 0,
                "Mm_FD5A active redirect logged clearly");

            hmiProbe.stop();
            udp.close();
        } finally {
            ServiceManager.reset();
            Utils.reset();
            SmartPhoneIntegrationGlobalProperyAccessor.reset();
            deleteTree(td);
        }
    }

    private static void verifyQrStructure(QrCodeSvg qr, String label) {
        int sz = qr.getSize();
        check(sz == qr.getVersion() * 4 + 17, label + ": size == 4*ver + 17");
        check(qr.getMask() >= 0 && qr.getMask() <= 7, label + ": mask in 0..7");
        // Verify 3 finder pattern centers & outer rings + dark module at (8, sz-8)
        int[][] corners = new int[][] { { 0, 0 }, { sz - 7, 0 }, { 0, sz - 7 } };
        for (int c = 0; c < corners.length; c++) {
            int ox = corners[c][0];
            int oy = corners[c][1];
            for (int dy = 0; dy < 7; dy++) {
                for (int dx = 0; dx < 7; dx++) {
                    boolean want = (dx == 0 || dx == 6 || dy == 0 || dy == 6
                        || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4));
                    check(qr.getModule(ox + dx, oy + dy) == want,
                        label + ": finder[" + c + "] (" + dx + "," + dy + ")");
                }
            }
        }
        // Always-dark module at (8, sz - 8)
        check(qr.getModule(8, sz - 8), label + ": always-dark module (8, sz-8)");
        // Timing patterns along row 6 and col 6 between finders
        for (int i = 8; i < sz - 8; i++) {
            boolean want = ((i & 1) == 0);
            check(qr.getModule(i, 6) == want, label + ": horiz timing at x=" + i);
            check(qr.getModule(6, i) == want, label + ": vert timing at y=" + i);
        }
    }

    private static void testV20QrCodeEncoderAndSvg() throws Exception {
        // 1. Typical 115-byte HiCar pairing URL -> Version 6 Level L (41x41, within V4-6 / L-M)
        String hicarUrl115 =
            "hicar://car/connect?devicename=VW_Touareg&mac=00:E0:4C:87:71:01&moduleid=00040A&submoduleid=04&pin=839204&ability=6";
        QrCodeSvg qr115 = QrCodeSvg.encode(hicarUrl115);
        check(qr115.getVersion() == 6 && qr115.getEccLevel() == QrCodeSvg.ECC_L,
            "115B HiCar URL encodes as V6-L (got V" + qr115.getVersion() + " ecc=" + qr115.getEccLevel() + ")");
        verifyQrStructure(qr115, "hicar115");
        String svg115 = qr115.toSvg(4, 280);
        check(svg115.indexOf("<svg ") == 0 && svg115.indexOf("viewBox=\"0 0 49 49\"") > 0
            && svg115.indexOf("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>") > 0
            && svg115.indexOf("<path fill=\"#000000\" d=\"M") > 0
            && svg115.indexOf("</svg>") > 0, "SVG markup valid & compact");

        // 2. Shorter 96-byte HiCar URL -> Version 6 Level M (41x41)
        String hicarUrl96 =
            "hicar://car/connect?devicename=VW&mac=AA:BB:CC:DD:EE:FF&moduleid=00040A&submoduleid=04&pin=123456";
        QrCodeSvg qr96 = QrCodeSvg.encode(hicarUrl96);
        check(qr96.getVersion() == 6 && qr96.getEccLevel() == QrCodeSvg.ECC_M,
            "97B URL encodes as V6-M (got V" + qr96.getVersion() + " ecc=" + qr96.getEccLevel() + ")");
        verifyQrStructure(qr96, "hicar96");

        // 3. Version 4 Level M (60 bytes)
        String s60 = "hicar://car/connect?mac=AA:BB:CC:DD:EE:FF&pin=654321&ab=6000";
        QrCodeSvg qrV4 = QrCodeSvg.encode(s60);
        check(qrV4.getVersion() == 4 && qrV4.getEccLevel() == QrCodeSvg.ECC_M,
            "60B URL encodes as V4-M (got V" + qrV4.getVersion() + ")");
        verifyQrStructure(qrV4, "v4m");

        // 4. Version 7+ (165 bytes) exercises multi-block RS interleaving & Golay version bits
        StringBuffer sbLong = new StringBuffer(170);
        sbLong.append("hicar://car/connect?devicename=VW_Touareg_CR7_LongName&mac=AA:BB:CC:DD:EE:FF&moduleid=00040A&submoduleid=04&pin=998877&ability=6&extra=");
        while (sbLong.length() < 165) sbLong.append('X');
        QrCodeSvg qrLong = QrCodeSvg.encode(sbLong.toString());
        check(qrLong.getVersion() >= 7 && qrLong.getVersion() <= 9,
            "165B URL encodes cleanly in V7..V9 (got V" + qrLong.getVersion() + ")");
        verifyQrStructure(qrLong, "v9_long");
    }

    private static void testV20WirelessPairingHttpEndpoints() throws Exception {
        File td = makeTempDir("v20_qr_http");
        AudioFocusServer srv = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            File infoFile = new File(td, "hicar_wireless_info.json");

            srv = new AudioFocusServer(null, null, 0);
            srv.wirelessInfoPath = infoFile.getPath();
            srv.start();
            int port = srv.getBoundPort();
            check(port > 0, "v2.0 AudioFocusServer bound");

            // 1. Missing info file -> 200 OK graceful waiting page, no crash
            String rawWait = httpGetLocal(port, "/qr");
            check(rawWait.indexOf("200 OK") > 0, "/qr waiting returns 200 OK");
            check(rawWait.indexOf("Content-Type: text/html; charset=UTF-8") > 0, "/qr returns text/html UTF-8");
            check(rawWait.indexOf("http-equiv=\"refresh\"") > 0, "/qr waiting auto-refreshes");

            // 2. Valid JSON with injected secret Wi-Fi password fields -> MUST NEVER output any PSK!
            String jsonWithSecret =
                "{\n"
                + "  \"pin\": \"654321\",\n"
                + "  \"bt_mac\": \"00:E0:4C:87:71:01\",\n"
                + "  \"qr_url\": \"hicar://car/connect?devicename=VW_Touareg&mac=00:E0:4C:87:71:01&moduleid=00040A&submoduleid=04&pin=654321&ability=6\",\n"
                + "  \"bcm0_ip\": \"10.174.189.1\",\n"
                + "  \"bcm0_channel\": 36,\n"
                + "  \"state\": \"advertising\",\n"
                + "  \"wpa_passphrase\": \"SuperSecretWifiPass99\",\n"
                + "  \"psk\": \"NeverExposeThisPsk88\",\n"
                + "  \"password\": \"HiddenPwd77\"\n"
                + "}\n";
            writeText(infoFile, jsonWithSecret);

            String[] routes = new String[] { "/qr", "/wireless" };
            for (int i = 0; i < routes.length; i++) {
                String raw = httpGetLocal(port, routes[i]);
                String body = httpBody(raw);
                check(raw.indexOf("200 OK") > 0, routes[i] + " returns 200 OK");
                check(raw.indexOf("Content-Type: text/html; charset=UTF-8") > 0, routes[i] + " text/html UTF-8");
                check(body.indexOf("654321") >= 0, routes[i] + " displays 6-digit PIN");
                check(body.indexOf("00:E0:4C:87:71:01") >= 0, routes[i] + " displays BT MAC");
                check(body.indexOf("hicar://car/connect?devicename=VW_Touareg") >= 0, routes[i] + " displays hicar:// URI");
                check(body.indexOf("<svg ") >= 0 && body.indexOf("</svg>") >= 0, routes[i] + " embeds pure SVG QR");
                check(body.indexOf("10.174.189.1") >= 0 && body.indexOf("Ch 36") >= 0, routes[i] + " shows bcm0 IP/channel");
                // Zero Wi-Fi password leak & zero external http(s) resource dependencies!
                check(body.indexOf("SuperSecretWifiPass99") < 0, routes[i] + " MUST NOT leak wpa_passphrase");
                check(body.indexOf("NeverExposeThisPsk88") < 0, routes[i] + " MUST NOT leak psk");
                check(body.indexOf("HiddenPwd77") < 0, routes[i] + " MUST NOT leak password");
                String noXmlns = body.replace("http://www.w3.org/2000/svg", "");
                check(noXmlns.indexOf("http://") < 0 && noXmlns.indexOf("https://") < 0,
                    routes[i] + " MUST have zero external HTTP/HTTPS dependencies");
            }

            // 3. Fallback QR URL synthesis when qr_url omitted + XSS escaping + non-hicar scheme rejection
            writeText(infoFile,
                "{\"pin\":\"112233\",\"bt_mac\":\"AA:BB:CC:DD:EE:11\",\"qr_url\":\"javascript:alert(1)\",\"state\":\"<script>x</script>\"}");
            String bodyFb = httpBody(httpGetLocal(port, "/qr"));
            check(bodyFb.indexOf("javascript:alert") < 0, "javascript: qr_url rejected");
            check(bodyFb.indexOf("<script>") < 0 && bodyFb.indexOf("&lt;script&gt;") >= 0, "state HTML-escaped");
            check(bodyFb.indexOf("hicar://car/connect?devicename=VW_Touareg&amp;mac=AA:BB:CC:DD:EE:11") >= 0,
                "synthesized fallback hicar:// pairing URL");
            check(bodyFb.indexOf("<svg ") >= 0, "synthesized fallback URL still renders SVG QR");

            // 4. Loopback ACL: remote Wi-Fi clients allowed ONLY on /qr and /wireless; /audio/* locked to 127.0.0.1
            check(AudioFocusServer.isPathAllowedForClient("/qr", false), "remote allowed on /qr");
            check(AudioFocusServer.isPathAllowedForClient("/wireless", false), "remote allowed on /wireless");
            check(!AudioFocusServer.isPathAllowedForClient("/audio/focus", false), "remote blocked on /audio/focus");
            check(!AudioFocusServer.isPathAllowedForClient("/audio/hfp_yield", false), "remote blocked on /audio/hfp_yield");
            check(!AudioFocusServer.isPathAllowedForClient("/audio/force_release", false), "remote blocked on /audio/force_release");
            check(!AudioFocusServer.isPathAllowedForClient("/health", false), "remote blocked on /health");
            check(AudioFocusServer.isPathAllowedForClient("/audio/focus", true), "loopback allowed on /audio/focus");

            srv.stop();
            srv = null;
        } finally {
            if (srv != null) srv.stop();
            deleteTree(td);
        }
    }

    private static final class ThrowingDsiProxy {
        public Object getService(Object a, Class c) {
            throw new RuntimeException("simulated DSI unavailable");
        }
    }

    private static void testV20ReadOnlyDsiBluetoothWakeupUdp() throws Exception {
        File td = makeTempDir("v20_bt_wakeup");
        DatagramSocket rx = new DatagramSocket(0);
        rx.setSoTimeout(400);
        BtHfpWakeupListener wakeup = null;
        try {
            ProbeLog.setPathsForTest(new File(td, "bridge.log").getPath(), new File(td, "bridge.state").getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            udp.setPortForTest(rx.getLocalPort());

            // 1. Bind read-only DSIBluetoothListener with initially disconnected phone
            FakeAudioManagement am = new FakeAudioManagement();
            FakeBluetooth bt = new FakeBluetooth(am);
            bt.initialDevices = new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "aa-bb-cc-dd-ee-12", 0)
            };
            FakeAudioDsiProxy proxy = new FakeAudioDsiProxy(am, bt, null);

            wakeup = new BtHfpWakeupListener(null, null, udp);
            wakeup.notifyCooldownMs = 50L;
            wakeup.setTestHooks(proxy, HicarBridgeTest.class.getClassLoader());
            check(wakeup.tryBindOnce(), "BtHfpWakeupListener tryBindOnce succeeds");
            check(wakeup.isBound() && "bound".equals(wakeup.getStatus()), "BtHfpWakeupListener bound");
            check(bt.lastSubscribedAttrs != null && bt.lastSubscribedAttrs.length == 1
                && bt.lastSubscribedAttrs[0] == DSIBluetooth.ATTR_TRUSTEDDEVICES,
                "BtHfpWakeupListener subscribes ONLY ATTR_TRUSTEDDEVICES");
            check(wakeup.getNotifySentCount() == 0, "no wakeup sent while phone HFP disconnected");

            // 2. Non-HFP active service (e.g. bit 0x01) MUST NOT trigger HFP wakeup
            bt.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "aa-bb-cc-dd-ee-12", 0x00000001)
            }, 1);
            check(wakeup.getNotifySentCount() == 0, "non-HFP service bit MUST NOT trigger wakeup");

            // 3. Phone connects OEM HFP -> emits exact UDP "BT_HFP_CONNECTED:AA:BB:CC:DD:EE:12" to :50432
            bt.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "aa-bb-cc-dd-ee-12", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            }, 1);

            byte[] buf = new byte[128];
            DatagramPacket pkt = new DatagramPacket(buf, buf.length);
            rx.receive(pkt);
            String msg = new String(buf, 0, pkt.getLength(), "ISO-8859-1");
            check("BT_HFP_CONNECTED:AA:BB:CC:DD:EE:12".equals(msg),
                "expected BT_HFP_CONNECTED:AA:BB:CC:DD:EE:12, got: " + msg);
            check(wakeup.getNotifySentCount() == 1 && "AA:BB:CC:DD:EE:12".equals(wakeup.getLastNotifiedMac()),
                "notifySentCount == 1 & normalized MAC recorded");
            check(udp.getTextSentCount() == 1L, "UdpTouchForwarder textSentCount == 1");

            // 4. Duplicate callback while still connected MUST NOT re-send
            bt.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "AA:BB:CC:DD:EE:12", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            }, 1);
            check(wakeup.getNotifySentCount() == 1, "steady-state HFP callback deduplicated");

            // 5. Phone disconnects and later reconnects past cooldown -> sends wakeup again!
            bt.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "AA:BB:CC:DD:EE:12", 0)
            }, 1);
            Thread.sleep(70L);
            bt.listener.updateTrustedDevices(new TrustedDevice[] {
                new TrustedDevice("Huawei P20 Pro", "AA:BB:CC:DD:EE:12", DSIBluetooth.SERVICETYPE_TELEPHONY_HFP_HF)
            }, 1);
            rx.receive(pkt);
            String msg2 = new String(buf, 0, pkt.getLength(), "ISO-8859-1");
            check("BT_HFP_CONNECTED:AA:BB:CC:DD:EE:12".equals(msg2), "reconnect wakeup sent cleanly: " + msg2);
            check(wakeup.getNotifySentCount() == 2, "notifySentCount == 2 after disconnect+reconnect");

            // 6. Strictly READ-ONLY: ONLY setNotification invoked; ZERO disconnect/connect/suspend calls!
            for (int ci = 0; ci < bt.calls.size(); ci++) {
                String c = (String) bt.calls.get(ci);
                check(c.startsWith("btSetNotif:"), "BtHfpWakeupListener MUST remain 100% read-only! unexpected call=" + c);
            }

            wakeup.stop();
            wakeup = null;
            check(bt.clearNotifCount == 1, "stop() unsubscribes DSIBluetooth cleanly");

            // 7. Silent degrade on throwing DSIProxy (never propagates exception or blocks startup)
            BtHfpWakeupListener broken = new BtHfpWakeupListener(null, null, udp);
            broken.bootDelayMs = 0L;
            broken.retryStepMs = 5L;
            broken.maxBindWaitMs = 20L;
            broken.setTestHooks(new ThrowingDsiProxy(), HicarBridgeTest.class.getClassLoader());
            check(!broken.tryBindOnce(), "throwing DSIProxy returns false cleanly");
            broken.run();
            check(!broken.isBound() && "degraded".equals(broken.getStatus()),
                "throwing DSIProxy degrades silently after retry budget, got=" + broken.getStatus());
            broken.stop();

            udp.close();
        } finally {
            if (wakeup != null) wakeup.stop();
            rx.close();
            deleteTree(td);
        }
    }

    private static void testIssue3BigTileInteractiveAndPromote() throws Throwable {
        File td = makeTempDir("issue3_bigtile");
        DatagramSocket rx = new DatagramSocket(0);
        rx.setSoTimeout(300);
        try {
            int port = rx.getLocalPort();
            writeText(new File(td, "hicar_udp_port"), Integer.toString(port));
            writeText(new File(td, "hicar_probe_intercept"), "1\n");
            writeText(new File(td, "hicar_native59_enable"), "1\n");

            ProbeLog.setPathsForTest(new File(td, "probe.log").getPath(), new File(td, "probe.state").getPath());
            TouchZoneFilter filter = new TouchZoneFilter(td.getPath());
            UdpTouchForwarder udp = new UdpTouchForwarder(td.getPath());
            udp.setPortForTest(port);
            HmiViewProbe hmiProbe = new HmiViewProbe(null, td.getPath(), 0L);
            CarlifeNativeHost host = new CarlifeNativeHost(null, hmiProbe, udp, td.getPath());
            TouchProbeManager mgr = new TouchProbeManager(
                null, filter, udp, hmiProbe, host, null, null, td.getPath(), 0L, 50L);

            Field fAct = CarlifeNativeHost.class.getDeclaredField("active");
            fAct.setAccessible(true);
            fAct.setBoolean(host, true);
            Field fConf = CarlifeNativeHost.class.getDeclaredField("display59Confirmed");
            fConf.setAccessible(true);
            fConf.setBoolean(host, true);
            Field fGranted = CarlifeNativeHost.class.getDeclaredField("setModeVideoGranted");
            fGranted.setAccessible(true);
            fGranted.setBoolean(host, true);
            Field fStartSvc = CarlifeNativeHost.class.getDeclaredField("startServiceReceived");
            fStartSvc.setAccessible(true);
            fStartSvc.setBoolean(host, true);
            long t0 = System.currentTimeMillis();
            Field fStartAt = CarlifeNativeHost.class.getDeclaredField("startServiceAtMs");
            fStartAt.setAccessible(true);
            fStartAt.setLong(host, t0);

            // Simulate P2878 Cm_429C BigTile crop (423,173,1276x570, viewState=2)
            hmiProbe.handleSetCropping59(423, 173, 1276, 570, t0);
            hmiProbe.handleShowDisplayables(new int[] { 16, 59 });
            check(hmiProbe.getViewState59() == UdpTouchForwarder.VIEW_STATE_BIGTILE,
                "423,173,1276x570 MUST classify as VIEW_STATE_BIGTILE");

            // 1. Default (NO hicar_bigtile_passthrough flag): BigTile MUST be interactive (not blocked!)
            mgr.pollRuntimeSwitches(t0 + 500L);
            check(!filter.isOverlaySuspended(),
                "default BigTile MUST NOT be suspended by bigtile_passthrough");
            check(filter.evaluateMode(t0 + 500L) == TouchZoneFilter.MODE_INTERCEPT,
                "default BigTile with intercept flag MUST enter MODE_INTERCEPT (blockedBy="
                + filter.describeBlockReason(t0 + 500L) + ")");
            TouchZoneFilter.Decision inDec = filter.decide(
                TouchZoneFilter.GESTURE_TAP, 0, 800, 400, t0 + 510L);
            check(inDec.swallow && inDec.inZone && inDec.relX == 377 && inDec.relY == 227,
                "BigTile tap inside (423,173,1276x570) swallowed with mapped rel=(377,227)");
            TouchZoneFilter.Decision outDec = filter.decide(
                TouchZoneFilter.GESTURE_TAP, 0, 100, 400, t0 + 520L);
            check(!outDec.swallow && !outDec.inZone,
                "BigTile tap outside crop rect passes through to OEM");
            TouchZoneFilter.Decision barDec = filter.decide(
                TouchZoneFilter.GESTURE_TAP, 0, 800, 900, t0 + 530L);
            check(!barDec.swallow,
                "bottom climate bar y>=830 ALWAYS passes through in BigTile");

            // 2. Escape hatch (/tmp/hicar_bigtile_passthrough) reverts to passthrough OBS mode
            File flagPass = new File(td, "hicar_bigtile_passthrough");
            writeText(flagPass, "1\n");
            mgr.pollRuntimeSwitches(t0 + 600L);
            check(filter.isOverlaySuspended() && "bigtile_passthrough".equals(filter.getOverlayReason()),
                "hicar_bigtile_passthrough flag restores bigtile_passthrough suspension");
            check(filter.evaluateMode(t0 + 600L) == TouchZoneFilter.MODE_OBSERVE,
                "hicar_bigtile_passthrough drops mode to OBSERVE");

            // Removing escape hatch restores interactive touch
            flagPass.delete();
            mgr.pollRuntimeSwitches(t0 + 700L);
            check(!filter.isOverlaySuspended()
                && filter.evaluateMode(t0 + 700L) == TouchZoneFilter.MODE_INTERCEPT,
                "removing hicar_bigtile_passthrough restores BigTile INTERCEPT");

            // 3. setCropping(0, 59) normalization (Issue #1/#3 centered small + Issue #4 shifted full)
            // 3a. Must NOT touch OEM CarPlay/ICCOA when virtualHiCarActive=false
            Object[] centeredArgs = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1276), new Integer(570),
                new Integer(423), new Integer(173), new Integer(1276), new Integer(570)
            };
            check(!hmiProbe.maybeFixSetCropping59Args(centeredArgs),
                "crop fix MUST NOT touch setCropping when virtualHiCarActive=false");
            check(((Integer) centeredArgs[6]).intValue() == 423
                && ((Integer) centeredArgs[8]).intValue() == 1276,
                "inactive crop fix leaves args unchanged");

            // 3b. Active virtual HiCar normalizes Issue #1/#3 (423,173,1276x570) + clipped src
            hmiProbe.setVirtualHiCarActive(true);
            check(hmiProbe.maybeFixSetCropping59Args(centeredArgs),
                "centered small (423,173,1276x570) MUST be corrected while virtualHiCarActive=true");
            check(((Integer) centeredArgs[2]).intValue() == 0
                && ((Integer) centeredArgs[3]).intValue() == 0
                && ((Integer) centeredArgs[4]).intValue() == 1672
                && ((Integer) centeredArgs[5]).intValue() == 748,
                "clipped src=(0,0,1276x570) expanded to (0,0,1672x748)");
            check(((Integer) centeredArgs[6]).intValue() == 240
                && ((Integer) centeredArgs[7]).intValue() == 80
                && ((Integer) centeredArgs[8]).intValue() == 1672
                && ((Integer) centeredArgs[9]).intValue() == 748,
                "dst normalized to standard fullscreen (240,80,1672x748)");
            hmiProbe.handleSetCropping59(
                ((Integer) centeredArgs[6]).intValue(),
                ((Integer) centeredArgs[7]).intValue(),
                ((Integer) centeredArgs[8]).intValue(),
                ((Integer) centeredArgs[9]).intValue(), t0 + 800L);
            check(hmiProbe.getViewState59() == UdpTouchForwarder.VIEW_STATE_FULLSCREEN,
                "normalized (240,80,1672x748) classifies as VIEW_STATE_FULLSCREEN");

            // 3c. Issue #4 shifted fullscreen (395,80,1525x720) -> (240,80,1672x748)
            Object[] shiftedArgs = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(395), new Integer(80), new Integer(1525), new Integer(720)
            };
            check(hmiProbe.maybeFixSetCropping59Args(shiftedArgs),
                "Issue #4 shifted fullscreen (395,80,1525x720) MUST be corrected");
            check(((Integer) shiftedArgs[6]).intValue() == 240
                && ((Integer) shiftedArgs[7]).intValue() == 80
                && ((Integer) shiftedArgs[8]).intValue() == 1672
                && ((Integer) shiftedArgs[9]).intValue() == 748,
                "Issue #4 dst normalized to (240,80,1672x748)");

            // 3d. Issue #2 normal fullscreen (240,84,1680x751) MUST NOT be altered
            Object[] normalArgs = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(240), new Integer(84), new Integer(1680), new Integer(751)
            };
            check(!hmiProbe.maybeFixSetCropping59Args(normalArgs),
                "Issue #2 normal fullscreen (240,84,1680x751) MUST be left untouched");

            // 3e. Tiny thumbnail/widget (e.g. 640x360) MUST NOT be altered
            Object[] tinyArgs = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(640), new Integer(360),
                new Integer(100), new Integer(100), new Integer(640), new Integer(360)
            };
            check(!hmiProbe.maybeFixSetCropping59Args(tinyArgs),
                "small thumbnail (640x360) MUST be left untouched");

            // 3f. Escape hatch (/tmp/hicar_no_crop_fix) disables normalization cleanly
            File flagNoCrop = new File(td, "hicar_no_crop_fix");
            writeText(flagNoCrop, "1\n");
            Object[] optOutArgs = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1276), new Integer(570),
                new Integer(423), new Integer(173), new Integer(1276), new Integer(570)
            };
            check(!hmiProbe.isCropFixEnabled() && !hmiProbe.maybeFixSetCropping59Args(optOutArgs),
                "hicar_no_crop_fix disables setCropping normalization");
            flagNoCrop.delete();
            check(hmiProbe.isCropFixEnabled(), "removing hicar_no_crop_fix re-enables normalization");

            // 4. [59, 16] front-order promotion for stock unpatched Cm_429C (r4 fix for r3 peephole clip)
            final int[] dmCalls = new int[2]; // [0]=show, [1]=crop
            final int[] lastShowOrder = new int[2];
            final int[] lastCropDst = new int[4];
            final class FakeDmSvc {
                public void showDisplayables(int d, int[] ids, int sid) {
                    dmCalls[0]++;
                    if (ids != null && ids.length >= 2) {
                        lastShowOrder[0] = ids[0];
                        lastShowOrder[1] = ids[1];
                    } else if (ids != null && ids.length == 1) {
                        lastShowOrder[0] = ids[0];
                        lastShowOrder[1] = -1;
                    }
                }
                public void setCropping(int d, int cid, int sx, int sy, int sw, int sh,
                                        int dx, int dy, int dw, int dh) {
                    dmCalls[1]++;
                    lastCropDst[0] = dx;
                    lastCropDst[1] = dy;
                    lastCropDst[2] = dw;
                    lastCropDst[3] = dh;
                }
            }
            FakeDmSvc fakeDm = new FakeDmSvc();
            Method mFakeShow = FakeDmSvc.class.getMethod("showDisplayables",
                new Class[] { Integer.TYPE, int[].class, Integer.TYPE });
            Method mFakeCrop = FakeDmSvc.class.getMethod("setCropping",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE,
                              Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE, Integer.TYPE });
            hmiProbe.setDmServiceForTest(fakeDm, mFakeShow, mFakeCrop);

            // 4a. Centered small arms [59,16], then showDisplayables([16,59]) promotes cleanly
            hmiProbe.setVirtualHiCarActive(true);
            Object[] r4Centered = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(423), new Integer(173), new Integer(1276), new Integer(570)
            };
            check(hmiProbe.maybeFixSetCropping59Args(r4Centered) && hmiProbe.isCenteredCropPromoted(),
                "r4 centered-small MUST arm centeredCropPromoted");
            int[] origShow = new int[] { 16, 59 };
            Object[] showArgs = new Object[] { new Integer(0), origShow, new Integer(7) };
            check(hmiProbe.maybePromoteShowDisplayablesArgs(showArgs, t0 + 1000L),
                "r4 MUST promote [16,59] -> [59,16] for stock unpatched Cm_429C");
            int[] promoted = (int[]) showArgs[1];
            check(promoted[0] == 59 && promoted[1] == 16 && origShow[0] == 16 && origShow[1] == 59,
                "promoted array is [59,16] without mutating caller's original array");
            check(hmiProbe.isDmFrontActive(), "dmFrontActive MUST be true after promotion");
            hmiProbe.handleShowDisplayables(promoted);

            // 4b. Post-show reassert locks [59,16] + (240,80,1672x748) after 80ms
            hmiProbe.syncDmFrontState(t0 + 1050L);
            check(dmCalls[0] == 0 && dmCalls[1] == 0, "reassert waits 80ms before invoking dmSvc");
            hmiProbe.syncDmFrontState(t0 + 1100L);
            check(dmCalls[0] == 1 && lastShowOrder[0] == 59 && lastShowOrder[1] == 16
                && dmCalls[1] == 1 && lastCropDst[0] == 240 && lastCropDst[1] == 80
                && lastCropDst[2] == 1672 && lastCropDst[3] == 748,
                "reassert invokes showDisplayables([59,16]) + setCropping(240,80,1672x748)");

            // 4c. Popup / power-off yields [16,59] immediately, then restores [59,16] when cleared
            hmiProbe.updateBacklightOff(true, "test_bl_off");
            check(!hmiProbe.isDmFrontActive() && lastShowOrder[0] == 16 && lastShowOrder[1] == 59,
                "overlay/backlight-off immediately yields back to [16,59]");
            Object[] blockedShowArgs = new Object[] { new Integer(0), new int[] { 16, 59 }, new Integer(8) };
            check(!hmiProbe.maybePromoteShowDisplayablesArgs(blockedShowArgs, t0 + 1200L),
                "incoming [16,59] MUST stay behind HMI while overlay/backlight-off is active");
            hmiProbe.updateBacklightOff(false, "test_bl_on");
            check(hmiProbe.isDmFrontActive() && lastShowOrder[0] == 59 && lastShowOrder[1] == 16,
                "clearing overlay/backlight-off restores [59,16] unclipped fullscreen");

            // 4d. RVC [16,17] MUST NEVER be reordered
            Object[] rvcArgs = new Object[] { new Integer(0), new int[] { 16, 17 }, new Integer(9) };
            check(!hmiProbe.maybePromoteShowDisplayablesArgs(rvcArgs, t0 + 1300L),
                "RVC [16,17] MUST never be reordered");
            check(!hmiProbe.isDmFrontActive(), "RVC [16,17] clears dmFrontActive");

            // 4e. Issue #4 shifted fullscreen MUST keep [16,59] (no Z-order flip)
            Object[] r4Shifted = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(395), new Integer(80), new Integer(1525), new Integer(720)
            };
            check(hmiProbe.maybeFixSetCropping59Args(r4Shifted) && !hmiProbe.isCenteredCropPromoted(),
                "Issue #4 shifted-full MUST fix dst without arming [59,16]");
            Object[] showShiftArgs = new Object[] { new Integer(0), new int[] { 16, 59 }, new Integer(10) };
            check(!hmiProbe.maybePromoteShowDisplayablesArgs(showShiftArgs, t0 + 1400L),
                "Issue #4 shifted-full keeps OEM [16,59] Z-order");

            // 4f. Issue #2 normal fullscreen MUST keep [16,59] untouched
            Object[] r4Normal = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(240), new Integer(84), new Integer(1680), new Integer(751)
            };
            check(!hmiProbe.maybeFixSetCropping59Args(r4Normal) && !hmiProbe.isCenteredCropPromoted(),
                "Issue #2 normal fullscreen leaves args and Z-order untouched");

            // 4g. Escape hatch (/tmp/hicar_no_dm_front) falls back to UNCLIPPED centered-small (423,173,1276x570)
            File flagNoFront = new File(td, "hicar_no_dm_front");
            writeText(flagNoFront, "1\n");
            Object[] noFrontCentered = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(423), new Integer(173), new Integer(1276), new Integer(570)
            };
            check(!hmiProbe.isDmFrontEnabled() && !hmiProbe.maybeFixSetCropping59Args(noFrontCentered)
                && ((Integer) noFrontCentered[6]).intValue() == 423
                && ((Integer) noFrontCentered[8]).intValue() == 1276,
                "hicar_no_dm_front MUST keep centered-small unclipped at (423,173,1276x570)");
            flagNoFront.delete();

            // 4h. Session end restores [16,59] cleanly, AND preserves unitHasCenteredCarlifeBox!
            Object[] r4EndCentered = new Object[] {
                new Integer(0), new Integer(59),
                new Integer(0), new Integer(0), new Integer(1672), new Integer(748),
                new Integer(423), new Integer(173), new Integer(1276), new Integer(570)
            };
            check(hmiProbe.maybeFixSetCropping59Args(r4EndCentered), "re-arm centered-small");
            Object[] showEndArgs = new Object[] { new Integer(0), new int[] { 16, 59 }, new Integer(11) };
            check(hmiProbe.maybePromoteShowDisplayablesArgs(showEndArgs, t0 + 1500L), "re-promote [59,16]");
            hmiProbe.setVirtualHiCarActive(false);
            check(!hmiProbe.isDmFrontActive() && !hmiProbe.isCenteredCropPromoted()
                && hmiProbe.isUnitCenteredCarlifeBox()
                && lastShowOrder[0] == 16 && lastShowOrder[1] == 59,
                "setVirtualHiCarActive(false) restores [16,59] while preserving unitHasCenteredCarlifeBox");

            // 4i. r5 REGRESSION: Reconnect where CachingDisplayManager SKIPS setCropping(0,59)
            // MUST still re-arm centeredCropPromoted and promote [16,59] -> [59,16]!
            hmiProbe.handleShowDisplayables(new int[] { 16 });
            int callsShowBefore = dmCalls[0];
            int callsCropBefore = dmCalls[1];
            hmiProbe.setVirtualHiCarActive(true);
            check(hmiProbe.isCenteredCropPromoted() && hmiProbe.isUnitCenteredCarlifeBox(),
                "r5 reconnect MUST re-arm centeredCropPromoted even without new setCropping");
            Object[] reconnShowArgs = new Object[] { new Integer(0), new int[] { 16, 59 }, new Integer(12) };
            check(hmiProbe.maybePromoteShowDisplayablesArgs(reconnShowArgs, t0 + 2000L),
                "r5 reconnect showDisplayables([16,59]) MUST promote -> [59,16] without setCropping");
            int[] reconnPromoted = (int[]) reconnShowArgs[1];
            check(reconnPromoted[0] == 59 && reconnPromoted[1] == 16 && hmiProbe.isDmFrontActive(),
                "r5 reconnect promoted array is [59,16] and dmFrontActive=true");
            hmiProbe.handleShowDisplayables(reconnPromoted);
            hmiProbe.syncDmFrontState(t0 + 2100L);
            check(dmCalls[0] == callsShowBefore + 1 && lastShowOrder[0] == 59 && lastShowOrder[1] == 16
                && dmCalls[1] == callsCropBefore + 1 && lastCropDst[0] == 240 && lastCropDst[1] == 80
                && lastCropDst[2] == 1672 && lastCropDst[3] == 748,
                "r5 reconnect reassert locks [59,16] + (240,80,1672x748)");

            // 4j. Opt-out /tmp/hicar_no_dm_front mid-boot restores raw unclipped (423,173,1276x570)
            writeText(flagNoFront, "1\n");
            hmiProbe.syncDmFrontState(t0 + 2200L);
            check(!hmiProbe.isDmFrontActive() && lastShowOrder[0] == 16 && lastShowOrder[1] == 59
                && lastCropDst[0] == 423 && lastCropDst[1] == 173
                && lastCropDst[2] == 1276 && lastCropDst[3] == 570,
                "r5 opt-out hicar_no_dm_front restores [16,59] AND raw centered rect (423,173,1276x570)");
            flagNoFront.delete();
            hmiProbe.setVirtualHiCarActive(false);
            hmiProbe.setVirtualHiCarActive(true);
            check(hmiProbe.isCenteredCropPromoted(), "removing hicar_no_dm_front re-arms on next reconnect");
            hmiProbe.setVirtualHiCarActive(false);

            hmiProbe.stop();
            udp.close();
        } finally {
            rx.close();
            deleteTree(td);
        }
    }

    private static void testIssue3MicRouteController() throws Exception {
        AudioFocusServer srv = null;
        try {
            FakeAudioManagement fakeAm = new FakeAudioManagement();
            FakeAudioDsiProxy fakeProxy = new FakeAudioDsiProxy(fakeAm);
            srv = new AudioFocusServer(null, null, 0);
            srv.micRouteWaitMs = 150L;
            srv.micRouteFuseTimeoutMs = 60L;
            srv.pollStepMs = 5L;
            srv.setTestHooks(fakeProxy, HicarBridgeTest.class.getClassLoader());
            srv.start();
            int port = srv.getBoundPort();

            // 1. Strict whitelist: reject 167/112/120 with HTTP 403 before touching DSIAudioManagement
            String bad167 = httpGetLocal(port, "/mic/route?op=start&conn=167");
            check(bad167.indexOf("403 Forbidden") >= 0, "conn=167 must be rejected 403, got " + bad167);
            String bad112 = httpGetLocal(port, "/mic/route?op=start&conn=112");
            check(bad112.indexOf("403 Forbidden") >= 0, "conn=112 must be rejected 403, got " + bad112);
            String bad120 = httpGetLocal(port, "/mic/route?op=start&conn=120");
            check(bad120.indexOf("403 Forbidden") >= 0, "conn=120 must be rejected 403, got " + bad120);
            check(fakeProxy.getServiceCount == 0 && srv.getMicRouteRejectCount() == 3L,
                "forbidden mic conns must not bind DSIAudioManagement");

            // 2. start(169) calls requestConnection(169,0,0) and NEVER fadeToConnection!
            String ok169 = httpGetLocal(port, "/mic/route?op=start&conn=169");
            check(ok169.indexOf("200 OK") >= 0 && httpBody(ok169).indexOf("OK: mic_route active conn=169 confirmed=true") == 0,
                "start 169 must confirm, got " + ok169);
            check(srv.isMicRouteHeld() && srv.getMicRouteConn() == 169, "micRoute held=169");
            check(fakeAm.calls.contains("req:169,0,0"), "must invoke req:169,0,0");
            check(!fakeAm.calls.contains("fade:169,0"), "PURE uplink MUST NEVER call fadeToConnection(169)!");

            // 3. Idempotent reuse
            int reqCountBefore = fakeAm.calls.size();
            String reuse = httpBody(httpGetLocal(port, "/mic/route?op=start&conn=169"));
            check(reuse.indexOf("OK: mic_route reused conn=169") == 0, "reuse 169, got " + reuse);
            check(fakeAm.calls.size() == reqCountBefore, "reuse must not send duplicate DSI req");

            // 4. Switching 169 -> 159 releases old 169 first
            String sw159 = httpBody(httpGetLocal(port, "/mic/route?op=start&conn=159"));
            check(sw159.indexOf("OK: mic_route active conn=159 confirmed=true") == 0, "switch 159, got " + sw159);
            check(fakeAm.calls.contains("rel:169,0") && fakeAm.calls.contains("req:159,0,0"),
                "switch must release 169 before requesting 159, calls=" + fakeAm.calls);
            check(srv.getMicRouteConn() == 159, "held conn must now be 159");

            // 5. stop(159) releases cleanly
            String st159 = httpBody(httpGetLocal(port, "/mic/route?op=stop&conn=159"));
            check(st159.indexOf("OK: mic_route released=159") == 0, "stop 159, got " + st159);
            check(!srv.isMicRouteHeld() && srv.getMicRouteConn() == -1, "cleared after stop");

            // 6. errorConnection on 113 MUST NOT trigger releaseConnection(113)
            fakeAm.calls.clear();
            fakeAm.failMicConn = 113;
            String err113 = httpBody(httpGetLocal(port, "/mic/route?op=start&conn=113"));
            check(err113.indexOf("ERR: mic_route errConn=113 code=2") == 0, "err 113 reported, got " + err113);
            check(!srv.isMicRouteHeld(), "failed mic route must not stay held");
            check(!fakeAm.calls.contains("rel:113,0"), "failed req must NEVER call releaseConnection(113)");

            // 7. 50s safety fuse (tuned to 60ms) releases stuck mic route automatically
            fakeAm.calls.clear();
            String ok113 = httpBody(httpGetLocal(port, "/mic/route?op=start&conn=113"));
            check(ok113.indexOf("OK: mic_route active conn=113") == 0, "start 113 ok, got " + ok113);
            srv.setMicRouteSinceMsForTest(System.currentTimeMillis() - 100L);
            check(srv.checkMicRouteFuseOnce(), "fuse must fire when held >= limit");
            check(!srv.isMicRouteHeld() && srv.getMicRouteFuseCount() == 1L && fakeAm.calls.contains("rel:113,0"),
                "fuse must release conn=113 cleanly");

            // 8. Status JSON includes micRoute fields
            String stJson = httpBody(httpGetLocal(port, "/audio/status"));
            check(stJson.indexOf("\"micRouteHeld\":false") >= 0 && stJson.indexOf("\"micRouteFuse\":1") >= 0,
                "status json must report micRoute counters, got " + stJson);

            // 9. Yield (409) during active call conn=162
            fakeAm.listener.updateActiveConnection(162, 0, 1);
            String yld = httpGetLocal(port, "/mic/route?op=start&conn=169");
            check(yld.indexOf("409 Conflict") >= 0, "must yield during active call 162, got " + yld);
        } finally {
            if (srv != null) srv.stop();
        }
    }

    public interface MockNavService {
        void activateAutozoom();
        void deactivateAutozoom();
        void incrementZoomIndex();
        void decrementZoomIndex();
        String echo(String v);
    }

    private static void testDoubleOkClusterSwitchController() throws Exception {
        File tmpDir = makeTempDir("clsw_tmp");
        File persistDir = makeTempDir("clsw_persist");
        File appDir = makeTempDir("clsw_app");
        HmiViewProbe probe = new HmiViewProbe(null, tmpDir.getPath(), 0L);
        CarlifeNativeHost host = new CarlifeNativeHost(null, probe, null, tmpDir.getPath());
        ClusterSwitchController ctrl = new ClusterSwitchController(
            null, probe, host,
            tmpDir.getPath(), persistDir.getPath(), appDir.getPath(),
            0L, 0L, 100L, 5000L
        );

        // Transparent proxy pass-through check
        final int[] calls = new int[] { 0, 0, 0, 0 };
        MockNavService delegate = new MockNavService() {
            public void activateAutozoom() { calls[0]++; }
            public void deactivateAutozoom() { calls[1]++; }
            public void incrementZoomIndex() { calls[2]++; }
            public void decrementZoomIndex() { calls[3]++; }
            public String echo(String v) { return "ok:" + v; }
        };
        MockNavService wrapped = (MockNavService) ctrl.wrapDelegateForTest(delegate, MockNavService.class);
        check("ok:hi".equals(wrapped.echo("hi")), "proxy must pass through return values unmodified");

        // Default cluster_map.conf enabled=0 -> stock
        File conf = new File(appDir, "cluster_map.conf");
        writeText(conf, "enabled=0\nkeep_video_in_bg=0\n");
        check("stock".equals(ctrl.getCurrentMode()), "initial mode defaults to stock when conf enabled=0");

        long t0 = System.currentTimeMillis();
        // 1. HiCar NOT connected -> double tap ignored
        probe.setVirtualHiCarActive(false);
        probe.handleDisplay4ShowDisplayables(new int[] { 33 });
        ctrl.onNavMethodObserved("activateAutozoom", t0);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 250L);
        check("stock".equals(ctrl.getCurrentMode()), "must NOT switch when HiCar is not connected");

        // 2. HiCar connected + Display 4 [33] -> double tap switches stock -> hicar
        probe.setVirtualHiCarActive(true);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 1000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 1250L);
        check("hicar".equals(ctrl.getCurrentMode()), "double-tap OK must switch stock -> hicar");
        File modeTmp = new File(tmpDir, "hicar_cluster_mode");
        File modePersist = new File(persistDir, "cluster_mode.state");
        check(modeTmp.exists() && "hicar".equals(ClusterSwitchController.readModeFromFile(modeTmp)),
            "tmp mode file must record hicar");
        check(modePersist.exists() && "hicar".equals(ClusterSwitchController.readModeFromFile(modePersist)),
            "writable persist mode file must record hicar");

        // 3. Cooldown filters immediate extra double-tap
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 2000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 2250L);
        check("hicar".equals(ctrl.getCurrentMode()), "cooldown must suppress bounce double-tap");

        // 4. Up/Down trailing deactivateAutozoom must NOT count as OK tap
        ctrl.onNavMethodObserved("deactivateAutozoom", t0 + 4000L);
        ctrl.onNavMethodObserved("incrementZoomIndex", t0 + 4050L);
        ctrl.step(t0 + 4300L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 4400L);
        check("hicar".equals(ctrl.getCurrentMode()), "zoom-trailing deactivate must not trigger double-tap");

        // 5. Same-direction 600ms BAP retry must NOT count as double-tap (reset via >2s wait)
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 8000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 8600L);
        check("hicar".equals(ctrl.getCurrentMode()), "600ms same-direction BAP retry must be ignored");

        // 6. Display 4 not containing layer 33 -> ignored
        probe.handleDisplay4ShowDisplayables(new int[] { 12 });
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 12000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 12250L);
        check("hicar".equals(ctrl.getCurrentMode()), "non-map Display 4 must ignore OK double-tap");

        // 7. Back on [58, 33] with live cluster_source.state active=1 -> double tap switches hicar -> stock
        File srcState = new File(tmpDir, "cluster_source.state");
        writeText(srcState, "source=hicar\nactive=1\n");
        srcState.setLastModified(t0 + 15000L);
        probe.handleDisplay4ShowDisplayables(new int[] { 58, 33 });
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 15000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 15250L);
        check("stock".equals(ctrl.getCurrentMode()), "double-tap OK must switch hicar -> stock when src active=1");
        File rebindFile = new File(tmpDir, "vwcn_rebind");
        check(rebindFile.exists(), "switching to stock must emit immediate vwcn_rebind hint");

        // 7b. Custom skin [58] only (without 33) with saved mode=hicar but src active=0 -> re-assert hicar & clear vwcn_user_native
        File modeTmpFile2 = new File(tmpDir, "hicar_cluster_mode");
        writeText(modeTmpFile2, "mode=hicar\nseq=5\nupdated_ms=1\nsrc=conf\n");
        writeText(srcState, "source=none\nactive=0\n");
        srcState.setLastModified(t0 + 19000L);
        File userNat = new File(tmpDir, "vwcn_user_native");
        writeText(userNat, "1\n");
        probe.handleDisplay4ShowDisplayables(new int[] { 58 });
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 19000L);
        ctrl.onNavMethodObserved("activateAutozoom", t0 + 19250L);
        check("hicar".equals(ctrl.getCurrentMode()),
            "custom skin [58] with inactive source must re-assert hicar instead of flipping to stock");
        check(!userNat.exists(), "switching to hicar must clear stale /tmp/vwcn_user_native");
        srcState.delete();

        // 7c. NavZoom bypass in HiCar mode vs unmodified pass-through in CarPlay mode
        final int[] nzCalls = new int[] { 0 };
        final int[] oemCalls = new int[] { 0 };
        MockNavService oemNav = new MockNavService() {
            public void activateAutozoom() { oemCalls[0]++; }
            public void deactivateAutozoom() {}
            public void incrementZoomIndex() {}
            public void decrementZoomIndex() {}
            public String echo(String v) { return "oem:" + v; }
        };
        MockNavService fakeNavZoom = new MockNavService() {
            public void activateAutozoom() { nzCalls[0]++; oemNav.activateAutozoom(); }
            public void deactivateAutozoom() {}
            public void incrementZoomIndex() {}
            public void decrementZoomIndex() {}
            public String echo(String v) { return "nz:" + v; }
        };
        MockNavService chained = (MockNavService) ctrl.wrapNavZoomProxyForTest(
            fakeNavZoom, oemNav, MockNavService.class);
        // HiCar active + no CarPlay -> MUST bypass NavZoom and hit OEM delegate directly!
        probe.setVirtualHiCarActive(true);
        chained.activateAutozoom();
        check(nzCalls[0] == 0 && oemCalls[0] == 1,
            "HiCar mode must bypass vwcn.NavZoom OK state machine and forward ACK to OEM delegate");
        // CarPlay active -> MUST call vwcn.NavZoom unmodified!
        File clStBypass = new File(tmpDir, "cl_status");
        writeText(clStBypass, "rx=1 fps=30\n");
        clStBypass.setLastModified(System.currentTimeMillis());
        chained.activateAutozoom();
        check(nzCalls[0] == 1 && oemCalls[0] == 2,
            "CarPlay mode must pass through to vwcn.NavZoom unmodified");
        clStBypass.delete();
        // Reset back to stock for step 8
        ctrl.applyModeSwitch("stock", "test_reset", t0 + 21000L);
        wrapped = (MockNavService) ctrl.wrapDelegateForTest(delegate, MockNavService.class);

        // 8. OEM CarPlay active (/tmp/cl_status rx=1) -> NEVER execute or steal keys; delegate still called
        File clStatus = new File(tmpDir, "cl_status");
        writeText(clStatus, "rx=1 fps=30\n");
        clStatus.setLastModified(System.currentTimeMillis());
        int prevAct = calls[0];
        wrapped.activateAutozoom();
        wrapped.activateAutozoom();
        check(calls[0] == prevAct + 2, "CarPlay mode must forward all OK calls unmodified to delegate");
        check("stock".equals(ctrl.getCurrentMode()), "CarPlay mode must NEVER toggle HiCar cluster");
        StringBuffer cpJson = new StringBuffer();
        int cpHttpCode = ctrl.handleHttpSetMode("toggle", System.currentTimeMillis(), cpJson);
        check(cpHttpCode == 409, "HTTP toggle during CarPlay must return 409, got " + cpHttpCode + " " + cpJson);
        clStatus.delete();

        // 9. Offroad popup blocks toggle
        File offroad = new File(tmpDir, "v23_offroad_shown");
        writeText(offroad, "1\n");
        check("offroad_shown".equals(ctrl.evaluateTriggerGate(System.currentTimeMillis(), true)),
            "offroad popup must block HiCar OK double-tap");
        offroad.delete();

        // 10. HTTP loopback endpoints (/cluster/status & /cluster/mode)
        AudioFocusServer srv = new AudioFocusServer(null, probe, 0);
        srv.setClusterSwitchController(ctrl);
        try {
            srv.start();
            int port = srv.getBoundPort();
            String stResp = httpGetLocal(port, "/cluster/status");
            check(stResp.indexOf("200 OK") >= 0 && stResp.indexOf("\"keySource\":\"BAP.NavigationService\"") >= 0,
                "cluster/status must report BAP.NavigationService, got " + stResp);
            String mResp = httpGetLocal(port, "/cluster/mode?set=hicar");
            check(mResp.indexOf("200 OK") >= 0 && "hicar".equals(ctrl.getCurrentMode()),
                "cluster/mode?set=hicar must switch immediately, got " + mResp);
            String sResp = httpGetLocal(port, "/cluster/mode?set=stock");
            check(sResp.indexOf("200 OK") >= 0 && "stock".equals(ctrl.getCurrentMode()),
                "cluster/mode?set=stock must switch back immediately, got " + sResp);
        } finally {
            srv.stop();
        }
    }

    public static void main(String[] args) throws Throwable {
        testTouchZoneAndBottomBar();
        testCrossUserEmergencyPanicFallback();
        testUdpAndSteeringKeys();
        testNativeHostIdentityAndFlags();
        testIdleRealCarPlayProbeAndDisconnectRecovery();
        testVirtualDevices9001And9002Excluded();
        testAslCarPlayExceptionFallbackNoSpam();
        testPopupOverlayDecoupledFromViewOccluded();
        testSupervisorWatchdogAndRateLimit();
        testSupervisorRootManagedNoDoubleLaunch();
        testMirrorLinkHiderFourPointAndGuards();
        testMirrorLinkHiderServiceManagerFallbackAndNativeHostCoop();
        testMirrorLinkHiderBypassValveAndExceptionResilience();
        testV17DsiCarplayProbeAndHicarBrand();
        testAudioFocusServerLazyBindFocusReleaseAndHealth();
        testV18AudioFocusServerSpeech168AndCarPlayFix();
        testV19AudioFocusHfpYieldRestorePrebindAndStats();
        testV191DualBtPmSessionYieldResubAndRestore();
        testV192StuckConn112ForceReleaseWatchdogAndLateBtYield();
        testClStatus0msCarPlayYieldAndVirtual9003Exclusion();
        testIccoaPeerCoexistenceYield();
        testTouchListenerCoexistenceChaining();
        testV110IconOnMirrorlinkAndEntryClickRouting();
        testV20QrCodeEncoderAndSvg();
        testV20WirelessPairingHttpEndpoints();
        testV20ReadOnlyDsiBluetoothWakeupUdp();
        testIssue3BigTileInteractiveAndPromote();
        testIssue3MicRouteController();
        testDoubleOkClusterSwitchController();
        System.out.println("ALL HicarBridgeTest CHECKS PASSED (" + passed + " assertions)!");
    }
}
