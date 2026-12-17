package vwhicar;

import java.io.File;
import java.io.FileInputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;

/**
 * Zero-blocking loopback UDP touch, view-rect, power & steering-wheel key forwarder (Java 1.4 / -jcl:foun11).
 * Sends exact 24-byte little-endian vw_touch_udp_pkt_t to touareg_hicard (127.0.0.1:50432; strictly
 * isolated from ICCOA CarLink's 50431):
 *   offset  0..3  : uint32 magic = 0x56575450 ('VWTP')
 *   offset  4..7  : int32  type  (1=TAP, 3=RELEASE, 4=PRESS, 5=DRAG, 6=FLICK, 14=RAW2,
 *                                 -100=DOCK_HIDE, -101=RELEASE_ALL,
 *                                 -102=POWER_OFF, -103=VIEW_RECT, -104=POWER_ON,
 *                                 -105=KEY_EVENT)
 *   offset  8..11 : int32  g1    (active fingers 0/1/2, ctrl reason/viewState, or key action 0=DOWN/1=UP/2=CLICK)
 *   offset 12..15 : int32  relX  (0..zoneW-1, canvasX / rawPowerState, or HiCar/Android keycode)
 *   offset 16..19 : int32  relY  (0..zoneH-1, canvasY, or key source 1=DSIKeyPanel/2=DSICarlife)
 *   offset 20..21 : int16  p1    (RAW2 distance, canvasW for VIEW_RECT, or press_ms / raw buttonId)
 *   offset 22..23 : int16  p2    (RAW2 angle deg, canvasH for VIEW_RECT, or raw key/button state)
 */
final class UdpTouchForwarder {
    static final int MAGIC = 0x56575450;
    static final int DEFAULT_PORT = 50432;

    static final int TYPE_CTRL_DOCK_HIDE = -100;
    static final int TYPE_CTRL_RELEASE_ALL = -101;
    static final int TYPE_CTRL_POWER_OFF = -102;
    static final int TYPE_CTRL_VIEW_RECT = -103;
    static final int TYPE_CTRL_POWER_ON = -104;
    static final int TYPE_CTRL_KEY_EVENT = -105;

    static final int POWER_REASON_GENERIC = 0;
    static final int POWER_REASON_DISPLAY = 1;
    static final int POWER_REASON_POWER_STATE = 2;
    static final int POWER_REASON_CLAMP = 3;

    static final int VIEW_STATE_HIDDEN_OR_OCCLUDED = 0;
    static final int VIEW_STATE_FULLSCREEN = 1;
    static final int VIEW_STATE_BIGTILE = 2;
    static final int VIEW_STATE_CUSTOM_VISIBLE = 3;

    // Aligned with src/hicar_vehicle.h (-105 KEY_EVENT contract)
    static final int KEY_ACTION_DOWN = 0;
    static final int KEY_ACTION_UP = 1;
    static final int KEY_ACTION_CLICK = 2;

    static final int KEY_SOURCE_DSIKEYPANEL = 1;
    static final int KEY_SOURCE_DSICARLIFE = 2;

    static final int KEYCODE_HOME = 3;
    static final int KEYCODE_BACK = 4;
    static final int KEYCODE_CALL = 5;
    static final int KEYCODE_ENDCALL = 6;
    static final int KEYCODE_DPAD_UP = 19;
    static final int KEYCODE_DPAD_DOWN = 20;
    static final int KEYCODE_DPAD_LEFT = 21;
    static final int KEYCODE_DPAD_RIGHT = 22;
    static final int KEYCODE_DPAD_CENTER = 23;
    static final int KEYCODE_MEDIA_PLAY_PAUSE = 85;
    static final int KEYCODE_MEDIA_NEXT = 87;
    static final int KEYCODE_MEDIA_PREVIOUS = 88;
    static final int KEYCODE_VOLUME_MUTE = 91;
    static final int KEYCODE_VOICE_ASSIST = 231;
    static final int KEYCODE_HICAR_MAIN = 0x1FA7;
    static final int KEYCODE_HICAR_VR_START = 0x1FAB;
    static final int KEYCODE_HICAR_VR_STOP = 0x1FAC;

    private final File portFile;
    private final byte[] buf = new byte[24];
    private DatagramSocket sock = null;
    private InetAddress loopback = null;
    private DatagramPacket pkt = null;
    private int targetPort = DEFAULT_PORT;
    private long lastPortMod = -1L;
    private long sentCount = 0L;
    private long keySentCount = 0L;
    private long textSentCount = 0L;
    private long errCount = 0L;

    UdpTouchForwarder(String tmpDir) {
        this.portFile = new File(tmpDir, "hicar_udp_port");
    }

    synchronized void setPortForTest(int port) {
        this.targetPort = port;
        if (this.pkt != null && port > 0) {
            this.pkt.setPort(port);
        }
    }

    synchronized void reloadPortIfChanged() {
        if (!portFile.exists()) {
            if (lastPortMod != -1L) {
                targetPort = DEFAULT_PORT;
                lastPortMod = -1L;
                if (pkt != null) pkt.setPort(targetPort);
            }
            return;
        }
        long mod = portFile.lastModified();
        if (mod == lastPortMod) return;
        lastPortMod = mod;

        FileInputStream fis = null;
        try {
            fis = new FileInputStream(portFile);
            byte[] b = new byte[32];
            int n = fis.read(b);
            if (n > 0) {
                String s = new String(b, 0, n, "UTF-8").trim();
                int p = Integer.parseInt(s);
                if (p == 0 || (p >= 1024 && p <= 65535)) {
                    targetPort = p;
                    if (pkt != null && p > 0) pkt.setPort(p);
                    ProbeLog.log("UDP forwarder port updated -> " + targetPort);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private boolean ensureSocket() {
        if (targetPort <= 0) return false;
        if (sock != null && pkt != null) return true;
        try {
            loopback = InetAddress.getByName("127.0.0.1");
            sock = new DatagramSocket();
            pkt = new DatagramPacket(buf, 24, loopback, targetPort);
            return true;
        } catch (Throwable t) {
            errCount++;
            return false;
        }
    }

    synchronized void send(int type, int g1, int relX, int relY, int p1, int p2) {
        if (targetPort <= 0) return;
        if (!ensureSocket()) return;

        putLe32(buf, 0, MAGIC);
        putLe32(buf, 4, type);
        putLe32(buf, 8, g1);
        putLe32(buf, 12, relX);
        putLe32(buf, 16, relY);
        putLe16(buf, 20, p1);
        putLe16(buf, 22, p2);

        try {
            pkt.setPort(targetPort);
            sock.send(pkt);
            sentCount++;
            if (type == TYPE_CTRL_KEY_EVENT) {
                keySentCount++;
            }
        } catch (Throwable t) {
            errCount++;
        }
    }

    void sendPowerOff(int reason, int rawState) {
        send(TYPE_CTRL_POWER_OFF, reason, rawState, 0, 0, 0);
    }

    void sendPowerOn(int reason, int rawState) {
        send(TYPE_CTRL_POWER_ON, reason, rawState, 0, 0, 0);
    }

    void sendViewRect(int viewState, int x, int y, int w, int h) {
        if (viewState == VIEW_STATE_HIDDEN_OR_OCCLUDED) {
            send(TYPE_CTRL_VIEW_RECT, VIEW_STATE_HIDDEN_OR_OCCLUDED, 0, 0, 0, 0);
        } else {
            send(TYPE_CTRL_VIEW_RECT, viewState, x, y, w, h);
        }
    }

    void sendKeyEvent(int action, int keycode, int source, int p1, int p2) {
        int cp1 = p1;
        if (cp1 > 32767) cp1 = 32767;
        else if (cp1 < -32768) cp1 = -32768;
        int cp2 = p2;
        if (cp2 > 32767) cp2 = 32767;
        else if (cp2 < -32768) cp2 = -32768;
        send(TYPE_CTRL_KEY_EVENT, action, keycode, source, cp1, cp2);
    }

    synchronized boolean sendRawText(String text) {
        if (text == null || text.length() == 0) return false;
        if (targetPort <= 0) return false;
        if (!ensureSocket()) return false;
        try {
            byte[] payload = text.getBytes("ISO-8859-1");
            DatagramPacket tp = new DatagramPacket(payload, payload.length, loopback, targetPort);
            sock.send(tp);
            textSentCount++;
            return true;
        } catch (Throwable t) {
            errCount++;
            return false;
        }
    }

    boolean sendBtHfpConnected(String mac) {
        if (mac == null || mac.length() == 0) return false;
        return sendRawText("BT_HFP_CONNECTED:" + mac);
    }

    synchronized void close() {
        if (sock != null) {
            try { sock.close(); } catch (Throwable ignored) {}
            sock = null;
            pkt = null;
        }
    }

    synchronized int getTargetPort() { return targetPort; }
    synchronized long getSentCount() { return sentCount; }
    synchronized long getKeySentCount() { return keySentCount; }
    synchronized long getTextSentCount() { return textSentCount; }
    synchronized long getErrCount() { return errCount; }

    private static void putLe32(byte[] a, int off, int v) {
        a[off]     = (byte)(v & 0xFF);
        a[off + 1] = (byte)((v >>> 8) & 0xFF);
        a[off + 2] = (byte)((v >>> 16) & 0xFF);
        a[off + 3] = (byte)((v >>> 24) & 0xFF);
    }

    private static void putLe16(byte[] a, int off, int v) {
        a[off]     = (byte)(v & 0xFF);
        a[off + 1] = (byte)((v >>> 8) & 0xFF);
    }
}
