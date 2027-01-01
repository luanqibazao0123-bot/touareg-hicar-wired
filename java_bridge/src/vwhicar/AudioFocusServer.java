package vwhicar;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Vector;
import org.osgi.framework.BundleContext;

/**
 * Built-in local HTTP Audio Focus Server on 127.0.0.1:6036 (Java 1.4 / IBM J9 -jcl:foun11).
 * Strictly isolated from VWTouaregPlus (:6030) and VWICCOABridge (:6035).
 *
 * Inherits all live-verified P2878 v1.9.2 audio focus fixes:
 *   - Strictly lazy-binds DSIAudioManagement on first request (or via boot prebind in Activator).
 *   - Stuck conn=112 (CL_ANN_AMP_TTS_SDS) 45s safety-net auto-heal watchdog (/tmp/hicar_no_ann_heal)
 *     + allowlisted GET /audio/force_release?conn=112 & GET /audio/status JSON.
 *   - Dual DSIBluetooth (ATTR_TRUSTEDDEVICES) + DSIPhoneManager (ATTR_KNOWNDEVICES) session-level
 *     HFP temporary yield/restore + late-arrival BT HFP session guard (never fires during CarPlay
 *     162/154 or while peer ICCOA /tmp/iccoa_video_active is active).
 *   - Endpoints (100% text-compatible with :6030 / :6035):
 *       GET /audio/focus?conn=<167|156|168>
 *       GET /audio/release[?conn=168]
 *       GET /audio/force_release?conn=112  (alias /audio/force-release)
 *       GET /mic/route?op=<start|stop>&conn=<169|159|113>  (pure uplink MS_PH_UL, never fades)
 *       GET /audio/hfp_yield[?mode=session|call]
 *       GET /audio/hfp_restore
 *       GET /audio/status                  (JSON diagnostics)
 *       GET /audio/stats                   (verbose counters)
 *       GET /health[?verbose=1]
 *       GET /qr                            (v2.0 offline HTML + pure Java 1.4 SVG QR wireless pairing page)
 *       GET /wireless                      (alias of /qr)
 */
final class AudioFocusServer implements Runnable, InvocationHandler {
    static final int DEFAULT_PORT = 6036;
    static final int DEFAULT_CONN = 167;
    static final int SPEECH_CONN = 168;
    static final int STUCK_ANN_SDS_CONN = 112;
    /* Pure uplink MS_PH_UL speech input channels verified in P2878 AudioTableCreatorVW */
    static final int MIC_CONN_MIC6 = 169;
    static final int MIC_CONN_MIC3 = 159;
    static final int MIC_CONN_SDS_UL = 113;
    static final long DEFAULT_MIC_FUSE_TIMEOUT_MS = 50000L;

    private static final String SVC_AM = "org.dsi.ifc.audio.DSIAudioManagement";
    private static final String LSN_AM = "org.dsi.ifc.audio.DSIAudioManagementListener";
    private static final String SVC_BT = "org.dsi.ifc.bluetooth.DSIBluetooth";
    private static final String LSN_BT = "org.dsi.ifc.bluetooth.DSIBluetoothListener";
    private static final String SVC_PM = "org.dsi.ifc.phonemanager.DSIPhoneManager";
    private static final String LSN_PM = "org.dsi.ifc.phonemanager.DSIPhoneManagerListener";
    private static final String NO_HFP_YIELD_FLAG = "/tmp/hicar_no_hfp_yield";
    private static final String NO_SESSION_HFP_YIELD_FLAG = "/tmp/hicar_no_session_hfp_yield";
    private static final String NO_ANN_HEAL_FLAG = "/tmp/hicar_no_ann_heal";
    private static final String ICCOA_VIDEO_ACTIVE_FLAG = "/tmp/iccoa_video_active";

    private final BundleContext ctx;
    private final HmiViewProbe hmiProbe;
    private final int listenPort;
    private final Object lock = new Object();

    private volatile boolean stopFlag = false;
    private ServerSocket serverSock = null;
    private Thread acceptThread = null;
    private Thread prebindThread = null;
    private Thread annWatchdogThread = null;
    private int boundPort = -1;

    private Object dsiProxyObj = null;
    private Class amCls = null;
    private Class amLsnCls = null;
    private Object amSvc = null;
    private Object amLsn = null;
    private int[] amAttrs = null;

    /* Optional read-only DSIBluetooth + DSIPhoneManager dual binding for P0 call HFP yield & restore */
    private Class btCls = null;
    private Class btLsnCls = null;
    private Object btSvc = null;
    private Object btLsn = null;
    private int[] btAttrs = null;
    private Method mBtDisconnectSvc = null;
    private Method mBtConnectSvc = null;
    private Method mBtConnectSvcInst = null;
    private Method mBtReconnectSuspend = null;
    private volatile boolean btBound = false;
    private volatile int btHfpMaskConst = 0;
    private volatile String activeBtHfpMac = null;
    private volatile int activeBtHfpSvcMask = 0;
    private volatile int btListCbCount = 0;
    private volatile String lastBtListSummary = "";

    private Class pmCls = null;
    private Class pmLsnCls = null;
    private Object pmSvc = null;
    private Object pmLsn = null;
    private int[] pmAttrs = null;
    private Method mPmDisconnectSvc2 = null;
    private Method mPmDisconnectSvc3 = null;
    private Method mPmConnectSvc3 = null;
    private Method mPmConnectSvc2 = null;
    private Method mPmReconnectSuspend = null;
    private volatile boolean pmBound = false;
    private volatile int pmHfpSvcConst = 0;
    private volatile int pmStateConnected = -1;
    private volatile int pmStateConnecting = -1;
    private volatile String activePmHfpId = null;
    private volatile String activePmHfpMac = null;
    private volatile int pmListCbCount = 0;
    private volatile String lastPmListSummary = "";
    private volatile long lastBtResubMs = 0L;

    private volatile String yieldedBtMac = null;
    private volatile int yieldedBtSvcMask = 0;
    private volatile String yieldedPmId = null;
    private volatile int yieldedPmSvcType = 0;

    private Method mFadeTo = null;
    private Method mReqConn = null;
    private int reqConnArity = 3;
    private Method mRelConn = null;
    private Method mGetAct = null;
    private Method mGetActEnt = null;

    private volatile boolean bound = false;
    private volatile int activeConn = -1;
    private volatile int activeEntConn = -1;
    private volatile int activeEntTerm = 1;
    private volatile int amAvailable = -1;
    private volatile int heldConn = -1;
    private volatile int heldSpeechConn = -1;
    private volatile int pendingConn = -1;
    private volatile int prevEntConn = -1;
    private volatile int prevEntTerm = 0;
    private volatile int lastNativeEntConn = -1;
    private volatile int lastNativeEntTerm = 0;

    private volatile String lastEvent = "init";
    private volatile int lastErrCode = 0;
    private volatile int lastFadedConn = -1;
    private volatile int lastStartConn = -1;
    private volatile int lastStopConn = -1;
    private volatile int lastPausedConn = -1;
    private volatile int cbCount = 0;

    /* Stuck-announcement (conn=112) tracking & late-arrival BT HFP session guard */
    private volatile long activeConnSinceMs = 0L;
    private volatile int forceReleaseCount = 0;
    private volatile int forceReleaseOkCount = 0;
    private volatile int stuckAnnHealCount = 0;
    private volatile int stuckAnnHealAttempts = 0;
    private volatile long stuckAnnLastHealMs = 0L;
    private volatile boolean sessionHfpYieldArmed = false;
    private volatile long lastLateBtYieldMs = 0L;
    private volatile int lateBtYieldCount = 0;

    /* Pure uplink MIC route tracking (conn=169 MIC6 / 159 MIC3 / 113 SDS_UL -> MS_PH_UL) */
    private volatile boolean micRouteHeld = false;
    private volatile int micRouteConn = -1;
    private volatile long micRouteSinceMs = 0L;
    private volatile int lastMicStartConn = -1;
    private volatile int lastMicErrConn = -1;
    private volatile int lastMicErrCode = 0;
    private volatile long micRouteStartCount = 0L;
    private volatile long micRouteStopCount = 0L;
    private volatile long micRouteRejectCount = 0L;
    private volatile long micRouteFuseCount = 0L;

    /* :6036 channel diagnostics & first-packet timestamps */
    private final long startTimeMs = System.currentTimeMillis();
    private volatile int reqCount = 0;
    private volatile int okCount = 0;
    private volatile int errCount = 0;
    private volatile ClusterSwitchController clusterSwitch = null;

    void setClusterSwitchController(ClusterSwitchController ctrl) {
        this.clusterSwitch = ctrl;
    }
    private volatile int speechReqCount = 0;
    private volatile int speechOkCount = 0;
    private volatile int hfpYieldCount = 0;
    private volatile int hfpYieldOkCount = 0;
    private volatile int hfpRestoreCount = 0;
    private volatile long firstReqRelMs = -1L;
    private volatile long firstOkRelMs = -1L;
    private volatile long firstSpeechReqRelMs = -1L;
    private volatile long firstSpeechOkRelMs = -1L;

    /* Package-private wait budgets (1200ms total focus budget in prod; tunable for fast unit tests) */
    long focusReqWaitMs = 650L;
    long focusFadeWaitMs = 550L;
    long releaseWaitMs = 1200L;
    long releaseSettleMs = 40L;
    long restoreWaitMs = 400L;
    long hfpYieldWaitMs = 600L;
    long hfpDsiReleaseWaitMs = 450L;
    long btSnapshotWaitMs = 300L;
    long prebindInitDelayMs = 400L;
    long prebindStepMs = 400L;
    long prebindMaxMs = 60000L;
    long prebindResubDelayMs = 15000L;
    long resubMinGapMs = 2000L;
    long pollStepMs = 25L;
    long forceReleaseWaitMs = 600L;
    long stuckAnnHealDelayMs = 45000L;
    long stuckAnnWatchPollMs = 3000L;
    long stuckAnnRetryCooldownMs = 15000L;
    int stuckAnnMaxRetries = 2;
    long lateBtYieldCooldownMs = 3000L;
    long micRouteWaitMs = 450L;
    long micRouteFuseTimeoutMs = DEFAULT_MIC_FUSE_TIMEOUT_MS;
    String noHfpYieldFlagPath = NO_HFP_YIELD_FLAG;
    String noSessionHfpYieldFlagPath = NO_SESSION_HFP_YIELD_FLAG;
    String noAnnHealFlagPath = NO_ANN_HEAL_FLAG;
    String iccoaVideoActiveFlagPath = ICCOA_VIDEO_ACTIVE_FLAG;
    String wirelessInfoPath = WirelessPairingPage.DEFAULT_INFO_PATH;

    /* Optional unit-test ClassLoader / DSIProxy override */
    private Object testDsiProxy = null;
    private ClassLoader testClassLoader = null;

    AudioFocusServer(BundleContext ctx, HmiViewProbe hmiProbe) {
        this(ctx, hmiProbe, DEFAULT_PORT);
    }

    AudioFocusServer(BundleContext ctx, HmiViewProbe hmiProbe, int port) {
        this.ctx = ctx;
        this.hmiProbe = hmiProbe;
        this.listenPort = (port >= 0) ? port : DEFAULT_PORT;
    }

    void setTestHooks(Object dsiProxy, ClassLoader cl) {
        synchronized (lock) {
            this.testDsiProxy = dsiProxy;
            this.testClassLoader = cl;
        }
    }

    int getBoundPort() {
        return boundPort;
    }

    boolean isBound() {
        return bound;
    }

    int getHeldConn() {
        return heldConn;
    }

    int getHeldSpeechConn() {
        return heldSpeechConn;
    }

    int getActiveConn() {
        return activeConn;
    }

    int getActiveEntConn() {
        return activeEntConn;
    }

    synchronized void start() {
        if (acceptThread != null) return;
        stopFlag = false;
        try {
            String bindLabel;
            if (listenPort == DEFAULT_PORT) {
                // Production :6036 listens on wildcard so phones on car Wi-Fi can open /qr & /wireless,
                // while /audio/* and /health remain strictly locked to 127.0.0.1 loopback clients.
                try {
                    serverSock = new ServerSocket(listenPort, 8);
                    bindLabel = "0.0.0.0";
                } catch (Throwable bindAnyErr) {
                    InetAddress lo = InetAddress.getByName("127.0.0.1");
                    serverSock = new ServerSocket(listenPort, 8, lo);
                    bindLabel = "127.0.0.1";
                }
            } else {
                InetAddress lo = InetAddress.getByName("127.0.0.1");
                serverSock = new ServerSocket(listenPort, 8, lo);
                bindLabel = "127.0.0.1";
            }
            boundPort = serverSock.getLocalPort();
            acceptThread = new Thread(this, "vwhicar-audiofocus");
            acceptThread.setDaemon(true);
            acceptThread.start();
            ProbeLog.log("[AF6036] AudioFocusServer listening on " + bindLabel + ":" + boundPort
                + " (lazy DSIAudioManagement bind + /qr wireless pairing)");
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] AudioFocusServer bind :" + listenPort + " err: " + HmiReflect.describeErr(t));
            closeQuiet(serverSock);
            serverSock = null;
            boundPort = -1;
        }
    }

    boolean isBtBound() {
        return btBound || pmBound;
    }

    boolean isPmBound() {
        return pmBound;
    }

    int getBtListCbCount() {
        return btListCbCount;
    }

    int getPmListCbCount() {
        return pmListCbCount;
    }

    String getActiveBtHfpMac() {
        if (activeBtHfpMac != null) return activeBtHfpMac;
        if (activePmHfpMac != null) return activePmHfpMac;
        return activePmHfpId;
    }

    String getYieldedBtMac() {
        return (yieldedBtMac != null) ? yieldedBtMac : yieldedPmId;
    }

    boolean isSessionHfpYieldArmed() {
        return sessionHfpYieldArmed;
    }

    int getForceReleaseOkCount() {
        return forceReleaseOkCount;
    }

    int getStuckAnnHealCount() {
        return stuckAnnHealCount;
    }

    int getLateBtYieldCount() {
        return lateBtYieldCount;
    }

    void setActiveConnSinceMsForTest(long ts) {
        this.activeConnSinceMs = ts;
    }

    synchronized void startPrebind() {
        if (stopFlag) return;
        if (prebindThread == null) {
            prebindThread = new Thread(new PrebindRunner(), "vwhicar-af-prebind");
            prebindThread.setDaemon(true);
            prebindThread.start();
        }
        if (annWatchdogThread == null) {
            annWatchdogThread = new Thread(new AnnWatchdogRunner(), "vwhicar-ann-wd");
            annWatchdogThread.setDaemon(true);
            annWatchdogThread.start();
        }
    }

    private final class AnnWatchdogRunner implements Runnable {
        public void run() {
            while (!stopFlag) {
                long step = (stuckAnnWatchPollMs >= 20L) ? stuckAnnWatchPollMs : 1000L;
                try {
                    Thread.sleep(step);
                } catch (InterruptedException e) {
                    return;
                }
                if (stopFlag) return;
                try {
                    checkStuckAnnOnce();
                } catch (Throwable ignored) {}
                try {
                    checkMicRouteFuseOnce();
                } catch (Throwable ignored) {}
            }
        }
    }

    private final class LateBtYieldRunner implements Runnable {
        public void run() {
            if (stopFlag || !sessionHfpYieldArmed) return;
            if (activeConn == 162 || activeEntConn == 162 || activeConn == 154) return;
            if (flagFileExists(iccoaVideoActiveFlagPath)) return;
            if (flagFileExists(noHfpYieldFlagPath) || flagFileExists(noSessionHfpYieldFlagPath)) return;
            lateBtYieldCount++;
            ProbeLog.log("[AF6036] late-arrival BT HFP detected while HiCar session armed -> triggering Tier1 session yield");
            try {
                yieldHfpForCall("session");
            } catch (Throwable t) {
                ProbeLog.log("[AF6036] late-arrival BT HFP yield err: " + HmiReflect.describeErr(t));
            }
        }
    }

    private final class PrebindRunner implements Runnable {
        public void run() {
            if (prebindInitDelayMs > 0L) {
                try { Thread.sleep(prebindInitDelayMs); } catch (InterruptedException e) { return; }
            }
            long deadline = System.currentTimeMillis() + prebindMaxMs;
            int attempt = 0;
            boolean readyLogged = false;
            while (!stopFlag && System.currentTimeMillis() < deadline) {
                attempt++;
                boolean amOk = false;
                boolean btOk = false;
                synchronized (lock) {
                    if (!stopFlag) {
                        amOk = ensureBoundLocked();
                        if (amOk) {
                            btOk = ensureBtBoundLocked();
                        }
                    }
                }
                if (amOk && (btOk || attempt >= 15)) {
                    ProbeLog.log("[AF6036] prebind ready (am=true bt=" + btBound
                        + " pm=" + pmBound + " attempt=" + attempt
                        + " elapsedMs=" + (System.currentTimeMillis() - startTimeMs) + ")");
                    readyLogged = true;
                    break;
                }
                try {
                    Thread.sleep(prebindStepMs);
                } catch (InterruptedException e) {
                    return;
                }
            }
            if (readyLogged && !stopFlag && prebindResubDelayMs > 0L
                    && btListCbCount == 0 && pmListCbCount == 0) {
                try {
                    Thread.sleep(prebindResubDelayMs);
                } catch (InterruptedException e) {
                    return;
                }
                if (!stopFlag && btListCbCount == 0 && pmListCbCount == 0) {
                    synchronized (lock) {
                        if (!stopFlag) {
                            ensureBtBoundLocked();
                            resubscribeBtPmLocked("prebind_delayed");
                        }
                    }
                }
            }
        }
    }

    synchronized void stop() {
        stopFlag = true;
        sessionHfpYieldArmed = false;
        if (annWatchdogThread != null) {
            try { annWatchdogThread.interrupt(); } catch (Throwable ignored) {}
            annWatchdogThread = null;
        }
        if (prebindThread != null) {
            try { prebindThread.interrupt(); } catch (Throwable ignored) {}
            prebindThread = null;
        }
        closeQuiet(serverSock);
        serverSock = null;
        try {
            if (yieldedBtMac != null || yieldedPmId != null) {
                restoreHfp();
            }
        } catch (Throwable ignored) {}
        try {
            if (bound) {
                if (micRouteHeld && micRouteConn > 0) {
                    stopMicRoute(micRouteConn, "stop");
                }
                if (heldConn > 0) {
                    releaseFocus();
                } else if (heldSpeechConn > 0) {
                    releaseFocusConn(heldSpeechConn);
                }
            }
        } catch (Throwable ignored) {}
        unsubscribe();
        if (acceptThread != null) {
            try { acceptThread.interrupt(); } catch (Throwable ignored) {}
            acceptThread = null;
        }
    }

    public void run() {
        while (!stopFlag) {
            ServerSocket ss = serverSock;
            if (ss == null) break;
            Socket client = null;
            try {
                client = ss.accept();
                if (stopFlag) {
                    closeQuiet(client);
                    break;
                }
                handleClient(client);
            } catch (Throwable t) {
                if (!stopFlag) {
                    ProbeLog.log("[AF6036] accept err: " + HmiReflect.describeErr(t));
                    try { Thread.sleep(200L); } catch (InterruptedException ignored) {}
                }
            } finally {
                closeQuiet(client);
            }
        }
    }

    private void handleClient(Socket sock) {
        try {
            sock.setSoTimeout(2000);
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            String reqLine = readRequestLine(in);
            if (reqLine == null || reqLine.length() == 0) {
                return;
            }

            int sp1 = reqLine.indexOf(' ');
            if (sp1 <= 0) {
                sendText(out, "400 Bad Request", "ERR: bad request");
                return;
            }
            int sp2 = reqLine.indexOf(' ', sp1 + 1);
            String target = (sp2 > sp1) ? reqLine.substring(sp1 + 1, sp2) : reqLine.substring(sp1 + 1);
            String path = target;
            String query = "";
            int qIdx = target.indexOf('?');
            if (qIdx >= 0) {
                path = target.substring(0, qIdx);
                query = target.substring(qIdx + 1);
            }

            boolean loopback = isLoopbackSocket(sock);
            if (!isPathAllowedForClient(path, loopback)) {
                sendText(out, "403 Forbidden", "ERR: loopback only");
                return;
            }

            if ("/qr".equals(path) || "/qr/".equals(path)
                    || "/wireless".equals(path) || "/wireless/".equals(path)) {
                sendHtml(out, "200 OK", WirelessPairingPage.renderHtml(wirelessInfoPath));
            } else if ("/health".equals(path)) {
                int verbose = parseQueryInt(query, "verbose", 0);
                sendText(out, "200 OK", (verbose != 0) ? formatStats() : formatHealth());
            } else if ("/audio/stats".equals(path)) {
                sendText(out, "200 OK", formatStats());
            } else if ("/audio/status".equals(path)) {
                sendText(out, "200 OK", formatStatusJson());
            } else if ("/audio/focus".equals(path)) {
                int conn = parseQueryInt(query, "conn", DEFAULT_CONN);
                String body = requestFocus(conn);
                sendText(out, "200 OK", body);
            } else if ("/audio/release".equals(path)) {
                int relConn = parseQueryInt(query, "conn", -1);
                String body = (relConn > 0) ? releaseFocusConn(relConn) : releaseFocus();
                sendText(out, "200 OK", body);
            } else if ("/audio/force_release".equals(path) || "/audio/force-release".equals(path)) {
                int relConn = parseQueryInt(query, "conn", -1);
                String reason = parseQueryString(query, "reason", "http");
                String body = forceReleaseConn(relConn, reason);
                sendText(out, "200 OK", body);
            } else if ("/mic/route".equals(path)) {
                String op = parseQueryString(query, "op", "start");
                int micConn = parseQueryInt(query, "conn", -1);
                if (!isAllowedMicConn(micConn) && ("start".equals(op) || micConn > 0)) {
                    micRouteRejectCount++;
                    ProbeLog.log("[AF6036] REJECTED forbidden /mic/route conn=" + micConn + " op=" + op);
                    sendText(out, "403 Forbidden", "ERR: mic_conn_forbidden conn=" + micConn + " allowed=169,159,113");
                } else if ("stop".equals(op)) {
                    sendText(out, "200 OK", stopMicRoute(micConn, "http"));
                } else if ("start".equals(op)) {
                    int[] statusOut = new int[] { 200 };
                    String body = startMicRoute(micConn, statusOut);
                    String statusLine = (statusOut[0] == 409) ? "409 Conflict"
                        : ((statusOut[0] == 503) ? "503 Service Unavailable" : "200 OK");
                    sendText(out, statusLine, body);
                } else {
                    sendText(out, "400 Bad Request", "ERR: unknown /mic/route op=" + op);
                }
            } else if ("/audio/hfp_yield".equals(path)) {
                String mode = parseQueryString(query, "mode", "call");
                String body = yieldHfpForCall(mode);
                sendText(out, "200 OK", body);
            } else if ("/audio/hfp_restore".equals(path)) {
                String body = restoreHfp();
                sendText(out, "200 OK", body);
            } else if ("/cluster/status".equals(path)) {
                ClusterSwitchController cs = clusterSwitch;
                if (cs == null) {
                    sendJson(out, "503 Service Unavailable", "{\"ok\":false,\"error\":\"cluster_switch_unavailable\"}");
                } else {
                    sendJson(out, "200 OK", cs.formatStatusJson(System.currentTimeMillis()));
                }
            } else if ("/cluster/mode".equals(path)) {
                ClusterSwitchController cs = clusterSwitch;
                if (cs == null) {
                    sendJson(out, "503 Service Unavailable", "{\"ok\":false,\"error\":\"cluster_switch_unavailable\"}");
                } else {
                    String setVal = parseQueryString(query, "set", "");
                    StringBuffer json = new StringBuffer(256);
                    int code = cs.handleHttpSetMode(setVal, System.currentTimeMillis(), json);
                    String statusLine = (code == 200) ? "200 OK"
                        : ((code == 400) ? "400 Bad Request"
                        : ((code == 409) ? "409 Conflict" : "500 Internal Server Error"));
                    sendJson(out, statusLine, json.toString());
                }
            } else {
                sendText(out, "404 Not Found", "ERR: unknown path " + path);
            }
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] client err: " + HmiReflect.describeErr(t));
        }
    }

    private static String readRequestLine(InputStream in) throws IOException {
        byte[] buf = new byte[1024];
        int pos = 0;
        int crlfState = 0;
        int lineEnd = -1;
        while (pos < buf.length) {
            int b = in.read();
            if (b < 0) break;
            buf[pos++] = (byte) b;
            if (lineEnd < 0 && b == '\n') {
                lineEnd = pos - 1;
            }
            if (b == '\r') {
                if (crlfState == 0 || crlfState == 2) crlfState++;
                else crlfState = 1;
            } else if (b == '\n') {
                if (crlfState == 1 || crlfState == 3) crlfState++;
                else crlfState = 2;
                if (crlfState >= 4 || (lineEnd >= 0 && pos >= lineEnd + 2 && buf[pos - 2] == '\n')) {
                    break;
                }
            } else {
                crlfState = 0;
            }
            if (lineEnd >= 0 && in.available() == 0 && crlfState >= 2) {
                break;
            }
        }
        if (pos == 0) return null;
        int end = (lineEnd >= 0) ? lineEnd : pos;
        while (end > 0 && (buf[end - 1] == '\r' || buf[end - 1] == '\n')) {
            end--;
        }
        return new String(buf, 0, end, "ISO-8859-1");
    }

    private static boolean isLoopbackSocket(Socket sock) {
        if (sock == null) return false;
        try {
            InetAddress addr = sock.getInetAddress();
            if (addr == null) return false;
            String host = addr.getHostAddress();
            if (host == null) return false;
            return "127.0.0.1".equals(host) || host.startsWith("127.")
                || "::1".equals(host) || "0:0:0:0:0:0:0:1".equals(host);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean isPathAllowedForClient(String path, boolean isLoopback) {
        if (isLoopback) return true;
        return "/qr".equals(path) || "/qr/".equals(path)
            || "/wireless".equals(path) || "/wireless/".equals(path);
    }

    private static void sendHtml(OutputStream out, String status, String body) throws IOException {
        byte[] bodyBytes = (body != null ? body : "").getBytes("UTF-8");
        StringBuffer hdr = new StringBuffer(192);
        hdr.append("HTTP/1.0 ");
        hdr.append(status);
        hdr.append("\r\nContent-Type: text/html; charset=UTF-8\r\nCache-Control: no-store\r\nContent-Length: ");
        hdr.append(bodyBytes.length);
        hdr.append("\r\nConnection: close\r\n\r\n");
        out.write(hdr.toString().getBytes("ISO-8859-1"));
        out.write(bodyBytes);
        out.flush();
    }

    private static void sendJson(OutputStream out, String status, String body) throws IOException {
        byte[] b = (body != null ? body : "{}").getBytes("UTF-8");
        String hdr = "HTTP/1.1 " + status + "\r\n"
            + "Content-Type: application/json; charset=utf-8\r\n"
            + "Content-Length: " + b.length + "\r\n"
            + "Cache-Control: no-store\r\n"
            + "Connection: close\r\n\r\n";
        out.write(hdr.getBytes("US-ASCII"));
        out.write(b);
        out.flush();
    }

    private static void sendText(OutputStream out, String status, String body) throws IOException {
        byte[] bodyBytes = (body != null ? body : "").getBytes("UTF-8");
        StringBuffer hdr = new StringBuffer(160);
        hdr.append("HTTP/1.0 ");
        hdr.append(status);
        hdr.append("\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: ");
        hdr.append(bodyBytes.length);
        hdr.append("\r\nConnection: close\r\n\r\n");
        out.write(hdr.toString().getBytes("ISO-8859-1"));
        out.write(bodyBytes);
        out.flush();
    }

    static int parseQueryInt(String query, String key, int defVal) {
        if (query == null || query.length() == 0 || key == null) return defVal;
        String needle = key + "=";
        int start = 0;
        int qlen = query.length();
        while (start < qlen) {
            int amp = query.indexOf('&', start);
            int end = (amp >= 0) ? amp : qlen;
            String part = query.substring(start, end);
            if (part.startsWith(needle)) {
                String valStr = part.substring(needle.length()).trim();
                try {
                    return Integer.parseInt(valStr);
                } catch (NumberFormatException ignored) {
                    return defVal;
                }
            }
            start = end + 1;
        }
        return defVal;
    }

    static String parseQueryString(String query, String key, String defVal) {
        if (query == null || query.length() == 0 || key == null) return defVal;
        String needle = key + "=";
        int start = 0;
        int qlen = query.length();
        while (start < qlen) {
            int amp = query.indexOf('&', start);
            int end = (amp >= 0) ? amp : qlen;
            String part = query.substring(start, end);
            if (part.startsWith(needle)) {
                String valStr = part.substring(needle.length()).trim();
                if (valStr.length() > 0) return valStr;
                return defVal;
            }
            start = end + 1;
        }
        return defVal;
    }

    String formatHealth() {
        StringBuffer sb = new StringBuffer(112);
        sb.append("OK: bound=").append(bound);
        sb.append(" active=").append(activeConn);
        sb.append(" ent=").append(activeEntConn);
        sb.append(" held=").append(heldConn);
        if (heldSpeechConn > 0) {
            sb.append(" speech=").append(heldSpeechConn);
        }
        return sb.toString();
    }

    String formatStats() {
        StringBuffer sb = new StringBuffer(256);
        sb.append("OK: bound=").append(bound);
        sb.append(" active=").append(activeConn);
        sb.append(" ent=").append(activeEntConn);
        sb.append(" held=").append(heldConn);
        sb.append(" speech=").append(heldSpeechConn);
        sb.append(" req=").append(reqCount);
        sb.append(" ok=").append(okCount);
        sb.append(" err=").append(errCount);
        sb.append(" spReq=").append(speechReqCount);
        sb.append(" spOk=").append(speechOkCount);
        sb.append(" yld=").append(hfpYieldCount);
        sb.append(" yldOk=").append(hfpYieldOkCount);
        sb.append(" rst=").append(hfpRestoreCount);
        sb.append(" firstReqMs=").append(firstReqRelMs);
        sb.append(" firstOkMs=").append(firstOkRelMs);
        sb.append(" firstSpReqMs=").append(firstSpeechReqRelMs);
        sb.append(" firstSpOkMs=").append(firstSpeechOkRelMs);
        sb.append(" cb=").append(cbCount);
        sb.append(" btBound=").append(btBound);
        sb.append(" pmBound=").append(pmBound);
        sb.append(" btCb=").append(btListCbCount);
        sb.append(" pmCb=").append(pmListCbCount);
        sb.append(" btHfp=").append((activeBtHfpMac != null || activePmHfpId != null || activePmHfpMac != null) ? "present" : "none");
        sb.append(" yldActive=").append(yieldedBtMac != null || yieldedPmId != null);
        sb.append(" sessHfpArm=").append(sessionHfpYieldArmed);
        sb.append(" lateBtYld=").append(lateBtYieldCount);
        sb.append(" actHeldMs=").append(getActiveConnHeldMs());
        sb.append(" fRel=").append(forceReleaseOkCount).append('/').append(forceReleaseCount);
        sb.append(" annHeal=").append(stuckAnnHealCount);
        return sb.toString();
    }

    private long getActiveConnHeldMs() {
        long since = activeConnSinceMs;
        if (since <= 0L || activeConn < 0) return 0L;
        long d = System.currentTimeMillis() - since;
        return (d > 0L) ? d : 0L;
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuffer sb = new StringBuffer(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c >= 32) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    String formatStatusJson() {
        StringBuffer sb = new StringBuffer(256);
        sb.append("{\"bound\":").append(bound);
        sb.append(",\"activeConn\":").append(activeConn);
        sb.append(",\"activeEntConn\":").append(activeEntConn);
        sb.append(",\"heldConn\":").append(heldConn);
        sb.append(",\"heldSpeechConn\":").append(heldSpeechConn);
        sb.append(",\"activeConnHeldMs\":").append(getActiveConnHeldMs());
        sb.append(",\"amAvailable\":").append(amAvailable);
        sb.append(",\"btHfp\":\"").append((activeBtHfpMac != null || activePmHfpId != null || activePmHfpMac != null) ? "present" : "none").append('"');
        sb.append(",\"sessionHfpArmed\":").append(sessionHfpYieldArmed);
        sb.append(",\"yieldedActive\":").append(yieldedBtMac != null || yieldedPmId != null);
        sb.append(",\"lateBtYields\":").append(lateBtYieldCount);
        sb.append(",\"forceRelCount\":").append(forceReleaseCount);
        sb.append(",\"forceRelOk\":").append(forceReleaseOkCount);
        sb.append(",\"stuckAnnHeals\":").append(stuckAnnHealCount);
        sb.append(",\"micRouteHeld\":").append(micRouteHeld);
        sb.append(",\"micRouteConn\":").append(micRouteConn);
        sb.append(",\"micRouteStart\":").append(micRouteStartCount);
        sb.append(",\"micRouteStop\":").append(micRouteStopCount);
        sb.append(",\"micRouteFuse\":").append(micRouteFuseCount);
        sb.append(",\"lastEvent\":\"").append(escapeJson(lastEvent)).append("\"}");
        return sb.toString();
    }

    /* ---- Lazy DSIAudioManagement Binding ---- */

    private boolean ensureBoundLocked() {
        if (bound && amSvc != null) return true;
        try {
            ClassLoader cl = testClassLoader;
            if (cl == null) {
                cl = (hmiProbe != null) ? hmiProbe.getHmiClassLoader() : HmiReflect.resolveHmiClassLoader(ctx);
            }
            Object dsiProxy = (testDsiProxy != null) ? testDsiProxy : HmiReflect.resolveDsiProxy(ctx, cl);
            if (dsiProxy == null) {
                ProbeLog.log("[AF6036] lazy bind: DSIProxy unavailable");
                return false;
            }

            Class svcCls = HmiReflect.loadClass(cl, SVC_AM);
            Class lsnCls = HmiReflect.loadClass(cl, LSN_AM);
            if (svcCls == null || lsnCls == null) {
                ProbeLog.log("[AF6036] lazy bind: DSIAudioManagement classes absent");
                return false;
            }

            Object svc = invokeGetService(dsiProxy, svcCls);
            if (svc == null) {
                ProbeLog.log("[AF6036] lazy bind: getService(DSIAudioManagement) returned null");
                return false;
            }

            int[] attrs = discoverAttrs(svcCls);

            Method fadeTo = findPublicMethod(svcCls, "fadeToConnection", new Class[] { Integer.TYPE, Integer.TYPE });
            Method reqConn = findPublicMethod(svcCls, "requestConnection",
                new Class[] { Integer.TYPE, Integer.TYPE, Integer.TYPE });
            int reqArity = 3;
            if (reqConn == null) {
                reqConn = findPublicMethod(svcCls, "requestConnection", new Class[] { Integer.TYPE, Integer.TYPE });
                reqArity = 2;
            }
            Method relConn = findPublicMethod(svcCls, "releaseConnection", new Class[] { Integer.TYPE, Integer.TYPE });
            Method getAct = findPublicMethod(svcCls, "getActiveConnection", new Class[] { Integer.TYPE });
            Method getActEnt = findPublicMethod(svcCls, "getActiveEntertainmentConnection", new Class[] { Integer.TYPE });

            ClassLoader proxyCl = lsnCls.getClassLoader();
            if (proxyCl == null) proxyCl = Thread.currentThread().getContextClassLoader();
            if (proxyCl == null) proxyCl = ClassLoader.getSystemClassLoader();

            Object lsnProxy = Proxy.newProxyInstance(proxyCl, new Class[] { lsnCls }, this);
            boolean respAdded = invokeAddResponseListener(dsiProxy, lsnCls, lsnProxy);
            invokeSetNotification(svc, svcCls, attrs, lsnProxy);

            this.dsiProxyObj = dsiProxy;
            this.amCls = svcCls;
            this.amLsnCls = lsnCls;
            this.amSvc = svc;
            this.amLsn = lsnProxy;
            this.amAttrs = attrs;
            this.mFadeTo = fadeTo;
            this.mReqConn = reqConn;
            this.reqConnArity = reqArity;
            this.mRelConn = relConn;
            this.mGetAct = getAct;
            this.mGetActEnt = getActEnt;
            this.bound = true;
            this.lastEvent = "bound";

            ProbeLog.log("[AF6036] lazy-bound DSIAudioManagement (attrs=" + attrs.length
                + " respLsn=" + respAdded
                + " fade=" + (fadeTo != null)
                + " req=" + (reqConn != null) + "/" + reqArity
                + " rel=" + (relConn != null) + ")");

            if (getAct != null) {
                try { getAct.invoke(svc, new Object[] { new Integer(0) }); } catch (Throwable ignored) {}
            }
            if (getActEnt != null) {
                try { getActEnt.invoke(svc, new Object[] { new Integer(0) }); } catch (Throwable ignored) {}
            }
            return true;
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] lazy bind err: " + HmiReflect.describeErr(t));
            return false;
        }
    }

    private static int[] discoverAttrs(Class svcCls) {
        Vector v = new Vector();
        Field[] fs = svcCls.getFields();
        for (int i = 0; i < fs.length; i++) {
            Field f = fs[i];
            int mods = f.getModifiers();
            if (!Modifier.isStatic(mods)) continue;
            if (f.getType() != Integer.TYPE) continue;
            String n = f.getName();
            if (!n.startsWith("ATTR_")) continue;
            try {
                int val = f.getInt(null);
                if (val > 0) {
                    Integer obj = new Integer(val);
                    if (!v.contains(obj)) v.addElement(obj);
                }
            } catch (Throwable ignored) {}
        }
        if (v.size() == 0) {
            return new int[] { 1, 2, 3 };
        }
        int[] out = new int[v.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = ((Integer) v.elementAt(i)).intValue();
        }
        return out;
    }

    private static Method findPublicMethod(Class cls, String name, Class[] sig) {
        try {
            return cls.getMethod(name, sig);
        } catch (Throwable ignored) {
            return null;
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

    private static boolean invokeAddResponseListener(Object dsiProxy, Class lsnCls, Object lsnObj) {
        try {
            Method[] ms = dsiProxy.getClass().getMethods();
            for (int i = 0; i < ms.length; i++) {
                if (!"addResponseListener".equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 3 && pt[1] == Class.class) {
                    ms[i].invoke(dsiProxy, new Object[] { null, lsnCls, lsnObj });
                    return true;
                }
            }
            for (int i = 0; i < ms.length; i++) {
                if (!"addResponseListener".equals(ms[i].getName())) continue;
                Class[] pt = ms[i].getParameterTypes();
                if (pt.length == 4 && pt[1] == Class.class && pt[2] == Integer.TYPE) {
                    ms[i].invoke(dsiProxy, new Object[] { null, lsnCls, new Integer(0), lsnObj });
                    return true;
                }
            }
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] addResponseListener warn: " + HmiReflect.describeErr(t));
        }
        return false;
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

    /* ---- Optional Read-Only DSIBluetooth + DSIPhoneManager Dual Binding ---- */

    private boolean ensureBtBoundLocked() {
        try {
            ClassLoader cl = testClassLoader;
            if (cl == null) {
                cl = (hmiProbe != null) ? hmiProbe.getHmiClassLoader() : HmiReflect.resolveHmiClassLoader(ctx);
            }
            Object dsiProxy = (dsiProxyObj != null) ? dsiProxyObj
                : ((testDsiProxy != null) ? testDsiProxy : HmiReflect.resolveDsiProxy(ctx, cl));
            if (dsiProxy == null) return (btBound || pmBound);

            if (!btBound || btSvc == null) {
                tryBindBtLocked(dsiProxy, cl);
            }
            if (!pmBound || pmSvc == null) {
                tryBindPmLocked(dsiProxy, cl);
            }
            return (btBound || pmBound);
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] bt/pm bind warn: " + HmiReflect.describeErr(t));
            return (btBound || pmBound);
        }
    }

    private boolean tryBindBtLocked(Object dsiProxy, ClassLoader cl) {
        try {
            Class svcCls = HmiReflect.loadClass(cl, SVC_BT);
            Class lsnCls = HmiReflect.loadClass(cl, LSN_BT);
            if (svcCls == null || lsnCls == null) return false;

            Object svc = invokeGetService(dsiProxy, svcCls);
            if (svc == null) return false;

            Method disc = findPublicMethod(svcCls, "requestDisconnectService",
                new Class[] { String.class, Integer.TYPE });
            Method conn = findPublicMethod(svcCls, "requestConnectService",
                new Class[] { String.class, Integer.TYPE, String.class });
            Method connInst = findPublicMethod(svcCls, "requestConnectServiceToInstance",
                new Class[] { String.class, Integer.TYPE, Integer.TYPE });
            Method susp = findPublicMethod(svcCls, "requestReconnectSuspend",
                new Class[] { Boolean.TYPE });

            int hfpMask = discoverBtHfpServiceMask(svcCls);
            int[] attrs = discoverExactOrMatchedAttrs(svcCls, "ATTR_TRUSTEDDEVICES", "TRUSTED", "LE");

            ClassLoader proxyCl = lsnCls.getClassLoader();
            if (proxyCl == null) proxyCl = Thread.currentThread().getContextClassLoader();
            if (proxyCl == null) proxyCl = ClassLoader.getSystemClassLoader();

            Object lsnProxy = Proxy.newProxyInstance(proxyCl, new Class[] { lsnCls }, this);
            boolean respAdded = invokeAddResponseListener(dsiProxy, lsnCls, lsnProxy);
            String subResult = "none";
            if (attrs.length > 0) {
                try {
                    invokeSetNotification(svc, svcCls, attrs, lsnProxy);
                    subResult = "ok";
                } catch (Throwable st) {
                    subResult = "err:" + HmiReflect.describeErr(st);
                    ProbeLog.log("[AF6036] DSIBluetooth setNotification err attrs=" + formatIntArray(attrs)
                        + " -> " + subResult);
                }
            }

            if (this.dsiProxyObj == null) this.dsiProxyObj = dsiProxy;
            this.btCls = svcCls;
            this.btLsnCls = lsnCls;
            this.btSvc = svc;
            this.btLsn = lsnProxy;
            this.btAttrs = attrs;
            this.mBtDisconnectSvc = disc;
            this.mBtConnectSvc = conn;
            this.mBtConnectSvcInst = connInst;
            this.mBtReconnectSuspend = susp;
            this.btHfpMaskConst = hfpMask;
            this.btBound = true;

            ProbeLog.log("[AF6036] bound " + SVC_BT + " (attrs=" + formatIntArray(attrs)
                + " sub=" + subResult + " respLsn=" + respAdded
                + " disc=" + (disc != null)
                + " conn=" + (conn != null || connInst != null)
                + " susp=" + (susp != null)
                + " hfpMask=0x" + Integer.toHexString(hfpMask) + ")");
            return true;
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] bind " + SVC_BT + " warn: " + HmiReflect.describeErr(t));
            return false;
        }
    }

    private boolean tryBindPmLocked(Object dsiProxy, ClassLoader cl) {
        try {
            Class svcCls = HmiReflect.loadClass(cl, SVC_PM);
            Class lsnCls = HmiReflect.loadClass(cl, LSN_PM);
            if (svcCls == null || lsnCls == null) return false;

            Object svc = invokeGetService(dsiProxy, svcCls);
            if (svc == null) return false;

            Method disc2 = findPublicMethod(svcCls, "requestDisconnectService",
                new Class[] { String.class, Integer.TYPE });
            Method disc3 = findPublicMethod(svcCls, "requestDisconnectService",
                new Class[] { String.class, Integer.TYPE, String.class });
            Method conn3 = findPublicMethod(svcCls, "requestConnectService",
                new Class[] { String.class, Integer.TYPE, String.class });
            Method conn2 = findPublicMethod(svcCls, "requestConnectService",
                new Class[] { String.class, Integer.TYPE });
            Method susp = findPublicMethod(svcCls, "requestReconnectSuspend",
                new Class[] { Boolean.TYPE });

            int hfpSvc = discoverStaticInt(svcCls, "SERVICETYPE_TELEPHONY_HFP", 0);
            if (hfpSvc == 0) {
                hfpSvc = discoverBtHfpServiceMask(svcCls);
            }
            int stConn = discoverStaticInt(svcCls, "SERVICESTATE_CONNECTED", -1);
            int stConning = discoverStaticInt(svcCls, "SERVICESTATE_CONNECTING", -1);

            int[] attrs = discoverExactOrMatchedAttrs(svcCls, "ATTR_KNOWNDEVICES", "KNOWN", null);

            ClassLoader proxyCl = lsnCls.getClassLoader();
            if (proxyCl == null) proxyCl = Thread.currentThread().getContextClassLoader();
            if (proxyCl == null) proxyCl = ClassLoader.getSystemClassLoader();

            Object lsnProxy = Proxy.newProxyInstance(proxyCl, new Class[] { lsnCls }, this);
            boolean respAdded = invokeAddResponseListener(dsiProxy, lsnCls, lsnProxy);
            String subResult = "none";
            if (attrs.length > 0) {
                try {
                    invokeSetNotification(svc, svcCls, attrs, lsnProxy);
                    subResult = "ok";
                } catch (Throwable st) {
                    subResult = "err:" + HmiReflect.describeErr(st);
                    ProbeLog.log("[AF6036] DSIPhoneManager setNotification err attrs=" + formatIntArray(attrs)
                        + " -> " + subResult);
                }
            }

            if (this.dsiProxyObj == null) this.dsiProxyObj = dsiProxy;
            this.pmCls = svcCls;
            this.pmLsnCls = lsnCls;
            this.pmSvc = svc;
            this.pmLsn = lsnProxy;
            this.pmAttrs = attrs;
            this.mPmDisconnectSvc2 = disc2;
            this.mPmDisconnectSvc3 = disc3;
            this.mPmConnectSvc3 = conn3;
            this.mPmConnectSvc2 = conn2;
            this.mPmReconnectSuspend = susp;
            this.pmHfpSvcConst = hfpSvc;
            this.pmStateConnected = stConn;
            this.pmStateConnecting = stConning;
            this.pmBound = true;

            ProbeLog.log("[AF6036] bound " + SVC_PM + " (attrs=" + formatIntArray(attrs)
                + " sub=" + subResult + " respLsn=" + respAdded
                + " disc=" + (disc2 != null || disc3 != null)
                + " conn=" + (conn3 != null || conn2 != null)
                + " susp=" + (susp != null)
                + " hfpSvc=0x" + Integer.toHexString(hfpSvc)
                + " stConn=" + stConn + "/" + stConning + ")");
            return true;
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] bind " + SVC_PM + " warn: " + HmiReflect.describeErr(t));
            return false;
        }
    }

    private void resubscribeBtPmLocked(String reason) {
        long now = System.currentTimeMillis();
        if (lastBtResubMs > 0L && (now - lastBtResubMs) < resubMinGapMs) {
            return;
        }
        lastBtResubMs = now;
        String btRes = "skip";
        String pmRes = "skip";
        if (btBound && btSvc != null && btCls != null && btLsn != null && btAttrs != null && btAttrs.length > 0) {
            try {
                invokeSetNotification(btSvc, btCls, btAttrs, btLsn);
                btRes = "ok";
            } catch (Throwable t) {
                btRes = "err:" + HmiReflect.describeErr(t);
            }
        }
        if (pmBound && pmSvc != null && pmCls != null && pmLsn != null && pmAttrs != null && pmAttrs.length > 0) {
            try {
                invokeSetNotification(pmSvc, pmCls, pmAttrs, pmLsn);
                pmRes = "ok";
            } catch (Throwable t) {
                pmRes = "err:" + HmiReflect.describeErr(t);
            }
        }
        ProbeLog.log("[AF6036] resubscribe BT/PM reason=" + reason
            + " bt=" + btRes + " pm=" + pmRes
            + " btCb=" + btListCbCount + " pmCb=" + pmListCbCount);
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

    private static int[] discoverExactOrMatchedAttrs(Class svcCls, String exactName,
                                                     String includeSub, String excludeSub) {
        int exactVal = discoverStaticInt(svcCls, exactName, -1);
        if (exactVal > 0) {
            return new int[] { exactVal };
        }
        Vector v = new Vector();
        try {
            Field[] fs = svcCls.getFields();
            for (int i = 0; i < fs.length; i++) {
                Field f = fs[i];
                if (!Modifier.isStatic(f.getModifiers()) || f.getType() != Integer.TYPE) continue;
                String n = f.getName();
                if (!n.startsWith("ATTR_")) continue;
                if (includeSub != null && n.indexOf(includeSub) < 0) continue;
                if (excludeSub != null && n.indexOf(excludeSub) >= 0) continue;
                try {
                    int val = f.getInt(null);
                    if (val > 0) {
                        Integer obj = new Integer(val);
                        if (!v.contains(obj)) v.addElement(obj);
                    }
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        int[] out = new int[v.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = ((Integer) v.elementAt(i)).intValue();
        }
        return out;
    }

    private static String formatIntArray(int[] arr) {
        if (arr == null || arr.length == 0) return "[]";
        StringBuffer sb = new StringBuffer(32);
        sb.append('[');
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(arr[i]);
        }
        sb.append(']');
        return sb.toString();
    }

    private static String maskMac(String mac) {
        if (mac == null || mac.length() == 0) return "none";
        if (mac.length() <= 5) return "***";
        return "***" + mac.substring(mac.length() - 5);
    }

    private static boolean isHfpConn(int conn) {
        return conn == 103 || conn == 104 || conn == 106 || conn == 174;
    }

    private void unsubscribeServiceLocked(Object svc, Class svcCls, int[] attrs, Class lsnCls, Object lsn) {
        if (svc != null && svcCls != null && attrs != null && lsn != null) {
            try {
                Method[] ms = svcCls.getMethods();
                for (int i = 0; i < ms.length; i++) {
                    if (!"clearNotification".equals(ms[i].getName())) continue;
                    Class[] pt = ms[i].getParameterTypes();
                    if (pt.length == 2 && pt[0] == int[].class) {
                        ms[i].invoke(svc, new Object[] { attrs, lsn });
                        break;
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (dsiProxyObj != null && lsnCls != null && lsn != null) {
            try {
                Method[] ms = dsiProxyObj.getClass().getMethods();
                for (int i = 0; i < ms.length; i++) {
                    if (!"removeResponseListener".equals(ms[i].getName())) continue;
                    Class[] pt = ms[i].getParameterTypes();
                    if (pt.length == 3 && pt[1] == Class.class) {
                        ms[i].invoke(dsiProxyObj, new Object[] { null, lsnCls, lsn });
                        break;
                    }
                }
            } catch (Throwable ignored) {}
        }
    }

    private void unsubscribe() {
        synchronized (lock) {
            unsubscribeServiceLocked(pmSvc, pmCls, pmAttrs, pmLsnCls, pmLsn);
            pmBound = false;
            pmSvc = null;
            pmLsn = null;

            unsubscribeServiceLocked(btSvc, btCls, btAttrs, btLsnCls, btLsn);
            btBound = false;
            btSvc = null;
            btLsn = null;

            unsubscribeServiceLocked(amSvc, amCls, amAttrs, amLsnCls, amLsn);
            bound = false;
            amSvc = null;
            amLsn = null;
        }
    }

    /* ---- DSIAudioManagementListener Dynamic Proxy Callbacks ---- */

    private static boolean isCastTempConn(int conn) {
        return conn == 156 || conn == 167 || conn == 162;
    }

    private static boolean isSpeechAnnConn(int conn) {
        return conn == SPEECH_CONN || conn == 170;
    }

    /**
     * Strict allowlist for /audio/force_release?conn=<N>: ONLY non-entertainment announcement/tone/speech
     * channels that can wedge activeConn and mute cabin entertainment.
     * HARD BLOCKED forever: CarPlay (162), MUTE_USER (8), HFP (103/104/106/174), native media (20/21).
     */
    static boolean isForceReleasableAnnConn(int conn) {
        return conn == STUCK_ANN_SDS_CONN
            || conn == 117
            || conn == 120
            || conn == 122
            || conn == 154
            || conn == 160
            || conn == SPEECH_CONN
            || conn == 170;
    }

    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String name = (method != null) ? method.getName() : "";
        if ("toString".equals(name)) {
            return "vwhicar.AudioFocusServer-DSIListener";
        }
        if ("hashCode".equals(name)) {
            return new Integer(System.identityHashCode(this));
        }
        if ("equals".equals(name)) {
            return (args != null && args.length == 1 && args[0] == proxy) ? Boolean.TRUE : Boolean.FALSE;
        }

        cbCount++;
        try {
            if ("updateActiveConnection".equals(name) && args != null && args.length >= 2) {
                int c = HmiReflect.toInt(args[0], -1);
                int prev = activeConn;
                long now = System.currentTimeMillis();
                if (c != prev) {
                    if (prev == STUCK_ANN_SDS_CONN && activeConnSinceMs > 0L) {
                        long heldMs = now - activeConnSinceMs;
                        if (heldMs >= 5000L) {
                            ProbeLog.log("[AF6036] activeConn left 112 after " + heldMs + "ms -> new=" + c);
                        }
                    }
                    activeConn = c;
                    activeConnSinceMs = now;
                    if (c != STUCK_ANN_SDS_CONN) {
                        stuckAnnHealAttempts = 0;
                    }
                } else if (activeConnSinceMs <= 0L) {
                    activeConnSinceMs = now;
                }
                lastEvent = "activeConn=" + c;
                ProbeLog.log("[AF6036] CB updateActiveConnection conn=" + c);
            } else if ("updateActiveEntertainmentConnection".equals(name) && args != null && args.length >= 2) {
                int c = HmiReflect.toInt(args[0], -1);
                int term = HmiReflect.toInt(args[1], 0);
                activeEntConn = c;
                lastEvent = "activeEnt=" + c;
                if (c > 0) {
                    if (term >= 0) activeEntTerm = term;
                    if (!isCastTempConn(c)) {
                        lastNativeEntConn = c;
                        lastNativeEntTerm = (term >= 0) ? term : 0;
                    }
                }
                ProbeLog.log("[AF6036] CB updateActiveEntertainmentConnection conn=" + c + " term=" + term);
            } else if ("updateAMAvailable".equals(name) && args != null && args.length >= 1) {
                amAvailable = HmiReflect.toInt(args[0], -1);
            } else if ("fadedIn".equals(name) && args != null && args.length >= 1) {
                int c = HmiReflect.toInt(args[0], -1);
                lastFadedConn = c;
                lastEvent = "fadedIn(" + c + ")";
                if (c > 0 && c == pendingConn && !isSpeechAnnConn(c) && heldConn <= 0) {
                    heldConn = c;
                }
                ProbeLog.log("[AF6036] CB fadedIn conn=" + c);
            } else if ("startConnection".equals(name) && args != null && args.length >= 1) {
                int c = HmiReflect.toInt(args[0], -1);
                lastStartConn = c;
                if (isAllowedMicConn(c)) {
                    lastMicStartConn = c;
                }
                lastEvent = "startConn(" + c + ")";
                if (c > 0 && c == pendingConn && !isSpeechAnnConn(c) && heldConn <= 0) {
                    heldConn = c;
                }
                ProbeLog.log("[AF6036] CB startConnection conn=" + c);
            } else if ("stopConnection".equals(name) && args != null && args.length >= 1) {
                int c = HmiReflect.toInt(args[0], -1);
                lastStopConn = c;
                if (micRouteHeld && c == micRouteConn) {
                    micRouteHeld = false;
                    micRouteConn = -1;
                    micRouteSinceMs = 0L;
                }
                lastEvent = "stopConn(" + c + ")";
                ProbeLog.log("[AF6036] CB stopConnection conn=" + c);
            } else if ("pauseConnection".equals(name) && args != null && args.length >= 1) {
                int c = HmiReflect.toInt(args[0], -1);
                lastPausedConn = c;
                lastEvent = "pauseConn(" + c + ")";
                ProbeLog.log("[AF6036] CB pauseConnection conn=" + c);
            } else if ("errorConnection".equals(name) && args != null && args.length >= 3) {
                int c = HmiReflect.toInt(args[0], -1);
                int err = HmiReflect.toInt(args[2], -1);
                lastErrCode = err;
                if (isAllowedMicConn(c)) {
                    lastMicErrConn = c;
                    lastMicErrCode = err;
                }
                lastEvent = "errConn(" + c + ",code=" + err + ")";
                ProbeLog.log("[AF6036] CB errorConnection conn=" + c + " err=" + err);
            } else if ("updateTrustedDevices".equals(name) && args != null && args.length >= 1 && args[0] != null) {
                updateBtHfpDeviceFromArray(args[0]);
            } else if ("updateKnownDevices".equals(name) && args != null && args.length >= 1 && args[0] != null) {
                updatePmHfpDeviceFromArray(args[0]);
            }
        } catch (Throwable ignored) {}

        if (method != null) {
            Class rt = method.getReturnType();
            if (rt == Boolean.TYPE) return Boolean.FALSE;
            if (rt == Integer.TYPE) return new Integer(0);
            if (rt == Long.TYPE) return new Long(0L);
        }
        return null;
    }

    private static String extractDeviceString(Object dev, String[] getters, String[] fields) {
        if (dev == null) return null;
        for (int i = 0; i < getters.length; i++) {
            Object v = HmiReflect.invokeZeroArg(dev, getters[i]);
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (s.length() > 0) return s;
            }
        }
        for (int i = 0; i < fields.length; i++) {
            Object v = HmiReflect.readField(dev, fields[i]);
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (s.length() > 0) return s;
            }
        }
        return null;
    }

    private static boolean isHexChar(char c) {
        return (c >= '0' && c <= '9')
            || (c >= 'a' && c <= 'f')
            || (c >= 'A' && c <= 'F');
    }

    private static boolean isValidBtMac(String s) {
        if (s == null) return false;
        String t = s.trim();
        int n = t.length();
        if (n == 17) {
            char sep = t.charAt(2);
            if (sep != ':' && sep != '-') return false;
            for (int i = 0; i < 17; i++) {
                char c = t.charAt(i);
                if (i == 2 || i == 5 || i == 8 || i == 11 || i == 14) {
                    if (c != sep) return false;
                } else if (!isHexChar(c)) {
                    return false;
                }
            }
            return true;
        }
        if (n == 12) {
            for (int i = 0; i < 12; i++) {
                if (!isHexChar(t.charAt(i))) return false;
            }
            return true;
        }
        return false;
    }

    private static String extractDeviceAddress(Object dev) {
        return extractDeviceString(
            dev,
            new String[] { "getDeviceAddress", "getBtDeviceAddress", "getMacAddress", "getAddress" },
            new String[] { "deviceAddress", "btDeviceAddress", "macAddress", "address" }
        );
    }

    private void updateBtHfpDeviceFromArray(Object arrObj) {
        try {
            if (!arrObj.getClass().isArray()) return;
            btListCbCount++;
            int len = java.lang.reflect.Array.getLength(arrObj);
            String foundMac = null;
            int foundMask = 0;
            int hfpFilter = btHfpMaskConst;
            StringBuffer sum = new StringBuffer(128);
            sum.append("devs=").append(len);
            for (int i = 0; i < len; i++) {
                Object dev = java.lang.reflect.Array.get(arrObj, i);
                if (dev == null) continue;
                String addr = extractDeviceAddress(dev);
                Object actObj = HmiReflect.invokeZeroArg(dev, "getActiveServiceTypes");
                if (actObj == null) actObj = HmiReflect.readField(dev, "activeServiceTypes");
                int actSvc = HmiReflect.toInt(actObj, 0);
                if (i < 4) {
                    sum.append(" [").append(i).append(':').append(maskMac(addr))
                       .append(" act=0x").append(Integer.toHexString(actSvc)).append(']');
                }
                if (addr == null || actSvc == 0) continue;

                int matched = (hfpFilter != 0) ? (actSvc & hfpFilter) : actSvc;
                if (matched != 0 && foundMac == null) {
                    foundMac = addr;
                    foundMask = matched;
                }
            }
            activeBtHfpMac = foundMac;
            activeBtHfpSvcMask = foundMask;
            sum.append(" -> hfp=").append(maskMac(foundMac)).append("(0x").append(Integer.toHexString(foundMask)).append(')');
            String summaryStr = sum.toString();
            if (btListCbCount == 1 || !summaryStr.equals(lastBtListSummary)) {
                lastBtListSummary = summaryStr;
                ProbeLog.log("[AF6036] CB updateTrustedDevices " + summaryStr);
            }
            if (foundMac != null) {
                maybeScheduleLateBtYield();
            }
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] CB updateTrustedDevices err: " + HmiReflect.describeErr(t));
        }
    }

    private void maybeScheduleLateBtYield() {
        if (stopFlag || !sessionHfpYieldArmed) return;
        if (yieldedBtMac != null || yieldedPmId != null) return;
        if (activeConn == 162 || activeEntConn == 162 || activeConn == 154) return;
        if (flagFileExists(iccoaVideoActiveFlagPath)) return;
        if (flagFileExists(noHfpYieldFlagPath) || flagFileExists(noSessionHfpYieldFlagPath)) return;
        long now = System.currentTimeMillis();
        long prev = lastLateBtYieldMs;
        if (prev > 0L && now >= prev && (now - prev) < lateBtYieldCooldownMs) {
            return;
        }
        lastLateBtYieldMs = now;
        Thread t = new Thread(new LateBtYieldRunner(), "vwhicar-late-hfp");
        t.setDaemon(true);
        t.start();
    }

    private boolean isPmHfpStateActive(int st) {
        if (pmStateConnected >= 0 || pmStateConnecting >= 0) {
            return (pmStateConnected >= 0 && st == pmStateConnected)
                || (pmStateConnecting >= 0 && st == pmStateConnecting);
        }
        return st > 0;
    }

    private void updatePmHfpDeviceFromArray(Object arrObj) {
        try {
            if (!arrObj.getClass().isArray()) return;
            pmListCbCount++;
            int len = java.lang.reflect.Array.getLength(arrObj);
            String foundId = null;
            String foundMac = null;
            StringBuffer sum = new StringBuffer(128);
            sum.append("devs=").append(len);
            for (int i = 0; i < len; i++) {
                Object dev = java.lang.reflect.Array.get(arrObj, i);
                if (dev == null) continue;
                String uid = extractDeviceString(dev,
                    new String[] { "getUniqueDeviceID" },
                    new String[] { "uniqueDeviceID" });
                String mac = extractDeviceAddress(dev);
                if (mac != null && !isValidBtMac(mac)) {
                    mac = null;
                }
                if (uid == null) uid = mac;

                Object hfpObj = HmiReflect.invokeZeroArg(dev, "getServiceStateHFP");
                if (hfpObj == null) hfpObj = HmiReflect.readField(dev, "serviceStateHFP");
                int hfpSt = HmiReflect.toInt(hfpObj, -1);

                Object actObj = HmiReflect.invokeZeroArg(dev, "getActiveServiceTypes");
                if (actObj == null) actObj = HmiReflect.readField(dev, "activeServiceTypes");
                int actSvc = HmiReflect.toInt(actObj, 0);

                if (i < 4) {
                    sum.append(" [").append(i).append(":id=").append(maskMac(uid))
                       .append(" mac=").append(maskMac(mac))
                       .append(" hfpSt=").append(hfpSt);
                    if (actSvc != 0) {
                        sum.append(" act=0x").append(Integer.toHexString(actSvc));
                    }
                    sum.append(']');
                }

                boolean active = (hfpSt >= 0 && isPmHfpStateActive(hfpSt))
                    || (actSvc != 0 && (pmHfpSvcConst == 0 || (actSvc & pmHfpSvcConst) != 0));
                if (active && foundId == null && (uid != null || mac != null)) {
                    foundId = (uid != null) ? uid : mac;
                    foundMac = mac;
                }
            }
            activePmHfpId = foundId;
            activePmHfpMac = foundMac;
            sum.append(" -> hfp=").append(maskMac(foundId));
            String summaryStr = sum.toString();
            if (pmListCbCount == 1 || !summaryStr.equals(lastPmListSummary)) {
                lastPmListSummary = summaryStr;
                ProbeLog.log("[AF6036] CB updateKnownDevices " + summaryStr);
            }
            if (foundId != null || foundMac != null) {
                maybeScheduleLateBtYield();
            }
        } catch (Throwable t) {
            ProbeLog.log("[AF6036] CB updateKnownDevices err: " + HmiReflect.describeErr(t));
        }
    }

    /* ---- Focus Acquire & Release ---- */

    private void invokeReqConnLocked(int conn, int term, int chan) throws Exception {
        if (mReqConn == null) return;
        if (reqConnArity == 3) {
            mReqConn.invoke(amSvc, new Object[] { new Integer(conn), new Integer(term), new Integer(chan) });
        } else {
            mReqConn.invoke(amSvc, new Object[] { new Integer(conn), new Integer(term) });
        }
    }

    String requestFocus(int reqConn) {
        int conn = (reqConn > 0 && reqConn <= 512) ? reqConn : DEFAULT_CONN;
        boolean isSpeech = isSpeechAnnConn(conn);
        long reqStartMs = System.currentTimeMillis();
        long relNow = reqStartMs - startTimeMs;
        reqCount++;
        if (firstReqRelMs < 0L) firstReqRelMs = relNow;
        if (isSpeech) {
            speechReqCount++;
            if (firstSpeechReqRelMs < 0L) firstSpeechReqRelMs = relNow;
        }
        synchronized (lock) {
            if (!ensureBoundLocked()) {
                errCount++;
                return "ERR: DSIAudioManagement not bound yet";
            }

            if (!isSpeech && prevEntConn <= 0) {
                if (activeEntConn > 0 && activeEntConn != conn && !isCastTempConn(activeEntConn)) {
                    prevEntConn = activeEntConn;
                    prevEntTerm = activeEntTerm;
                } else if (lastNativeEntConn > 0 && lastNativeEntConn != conn) {
                    prevEntConn = lastNativeEntConn;
                    prevEntTerm = lastNativeEntTerm;
                }
            }

            lastErrCode = 0;
            lastFadedConn = -1;
            lastStartConn = -1;
            lastStopConn = -1;
            lastPausedConn = -1;
            pendingConn = conn;

            boolean reqSent = false;
            try {
                if (mReqConn != null) {
                    invokeReqConnLocked(conn, 0, 0);
                    reqSent = true;
                    lastEvent = "req(" + conn + ")";
                    long deadline1 = System.currentTimeMillis() + focusReqWaitMs;
                    while (System.currentTimeMillis() < deadline1) {
                        if (lastErrCode != 0 || lastPausedConn == conn
                                || lastStartConn == conn || lastFadedConn == conn
                                || activeConn == conn || (!isSpeech && activeEntConn == conn)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }

                if (lastErrCode == 0 && lastFadedConn != conn && lastPausedConn != conn && mFadeTo != null) {
                    mFadeTo.invoke(amSvc, new Object[] { new Integer(conn), new Integer(0) });
                    long deadline2 = System.currentTimeMillis() + focusFadeWaitMs;
                    while (System.currentTimeMillis() < deadline2) {
                        if (lastErrCode != 0 || lastPausedConn == conn
                                || lastFadedConn == conn || lastStopConn == conn
                                || (isSpeech ? (activeConn == conn) : (activeEntConn == conn))) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }

                boolean confirmed;
                String respEv = lastEvent;
                int respActive = activeConn;
                int respEnt = activeEntConn;
                if (isSpeech) {
                    confirmed = (lastErrCode == 0)
                        && (lastPausedConn != conn)
                        && (activeConn == conn
                            || (lastFadedConn == conn && (activeConn < 0 || activeConn == conn)));
                    if (lastStopConn == conn && lastFadedConn != conn) {
                        confirmed = false;
                    }
                    if (confirmed) {
                        heldSpeechConn = conn;
                        pendingConn = -1;
                    } else {
                        if (lastPausedConn == conn) {
                            respEv = "pauseConn(" + conn + ")";
                        }
                        if (reqSent && mRelConn != null) {
                            try {
                                mRelConn.invoke(amSvc, new Object[] { new Integer(conn), new Integer(0) });
                            } catch (Throwable ignored) {}
                        }
                        if (heldSpeechConn == conn) heldSpeechConn = -1;
                        pendingConn = -1;
                    }
                } else {
                    confirmed = (lastErrCode == 0)
                        && (lastFadedConn == conn || lastStartConn == conn
                            || activeConn == conn || activeEntConn == conn);
                    if (lastStopConn == conn && lastFadedConn != conn && lastStartConn != conn) {
                        confirmed = false;
                    }
                    if (confirmed) {
                        heldConn = conn;
                        pendingConn = -1;
                    }
                }

                long elapsed = System.currentTimeMillis() - reqStartMs;
                if (lastErrCode == 0 && confirmed) {
                    okCount++;
                    if (firstOkRelMs < 0L) firstOkRelMs = System.currentTimeMillis() - startTimeMs;
                    if (isSpeech) {
                        speechOkCount++;
                        if (firstSpeechOkRelMs < 0L) firstSpeechOkRelMs = System.currentTimeMillis() - startTimeMs;
                    }
                } else {
                    errCount++;
                }

                ProbeLog.log("[AF6036] focus conn=" + conn + " ok=" + confirmed
                    + " ev=" + respEv + " err=" + lastErrCode
                    + " active=" + respActive + " ent=" + respEnt
                    + " ms=" + elapsed + " req#" + reqCount
                    + (isSpeech ? " speech=true" : ""));

                StringBuffer sb = new StringBuffer(160);
                if (lastErrCode != 0 || !confirmed) {
                    sb.append("ERR: conn=").append(conn);
                    sb.append(" ev=").append(respEv);
                    sb.append(" err=").append(lastErrCode);
                    sb.append(" confirmed=").append(confirmed);
                    sb.append(" active=").append(respActive);
                    sb.append(" ent=").append(respEnt);
                    sb.append(" amAvail=").append(amAvailable);
                    return sb.toString();
                }
                sb.append("OK: conn=").append(conn);
                sb.append(" ev=").append(respEv);
                sb.append(" err=0 confirmed=true prevEnt=").append(prevEntConn);
                sb.append(" active=").append(respActive);
                sb.append(" ent=").append(respEnt);
                sb.append(" amAvail=").append(amAvailable);
                return sb.toString();
            } catch (Throwable t) {
                errCount++;
                lastEvent = "focusErr:" + HmiReflect.describeErr(t);
                ProbeLog.log("[AF6036] focus err: " + lastEvent);
                return "ERR: " + lastEvent;
            }
        }
    }

    private static boolean flagFileExists(String path) {
        if (path == null || path.length() == 0) return false;
        try {
            return new File(path).exists();
        } catch (Throwable ignored) {
            return false;
        }
    }

    String yieldHfpForCall() {
        return yieldHfpForCall("call");
    }

    String yieldHfpForCall(String mode) {
        boolean sessionMode = "session".equals(mode);
        hfpYieldCount++;
        if (flagFileExists(noHfpYieldFlagPath)
                || (sessionMode && flagFileExists(noSessionHfpYieldFlagPath))) {
            ProbeLog.log("[AF6036] hfp_yield(" + mode + ") skipped: disabled by flag");
            return "ERR: hfp_yield disabled_by_flag";
        }

        synchronized (lock) {
            if (!ensureBoundLocked()) {
                return "ERR: DSIAudioManagement not bound yet";
            }
            ensureBtBoundLocked();

            if (activeBtHfpMac == null && activePmHfpId == null && activePmHfpMac == null) {
                resubscribeBtPmLocked("yield_" + mode);
                if (btSnapshotWaitMs > 0L) {
                    long snapDl = System.currentTimeMillis() + btSnapshotWaitMs;
                    while (System.currentTimeMillis() < snapDl) {
                        if (activeBtHfpMac != null || activePmHfpId != null || activePmHfpMac != null) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }
            }

            String methodUsed = "none";
            boolean btAttempted = false;
            boolean pmAttempted = false;
            boolean dsiAttempted = false;

            String targetBtMac = isValidBtMac(activeBtHfpMac) ? activeBtHfpMac : null;
            if (targetBtMac == null && isValidBtMac(activePmHfpMac)) {
                targetBtMac = activePmHfpMac;
            }
            int targetBtMask = (activeBtHfpSvcMask != 0) ? activeBtHfpSvcMask : btHfpMaskConst;
            if (btBound && btSvc != null && targetBtMac != null && targetBtMask != 0) {
                try {
                    if (mBtReconnectSuspend != null) {
                        mBtReconnectSuspend.invoke(btSvc, new Object[] { Boolean.TRUE });
                    }
                    if (mBtDisconnectSvc != null) {
                        mBtDisconnectSvc.invoke(btSvc, new Object[] { targetBtMac, new Integer(targetBtMask) });
                        btAttempted = true;
                        yieldedBtMac = targetBtMac;
                        yieldedBtSvcMask = targetBtMask;
                        methodUsed = "bt";
                        ProbeLog.log("[AF6036] hfp_yield(" + mode + ") Tier1a DSIBluetooth disconnectService mac="
                            + maskMac(targetBtMac) + " mask=0x" + Integer.toHexString(targetBtMask));
                    }
                } catch (Throwable t) {
                    ProbeLog.log("[AF6036] hfp_yield Tier1a BT warn: " + HmiReflect.describeErr(t));
                }

                if (btAttempted && !sessionMode) {
                    long dl1 = System.currentTimeMillis() + hfpYieldWaitMs;
                    while (System.currentTimeMillis() < dl1) {
                        if (!isHfpConn(activeConn)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }
            }

            String targetPmId = (activePmHfpId != null) ? activePmHfpId
                : ((activePmHfpMac != null) ? activePmHfpMac : activeBtHfpMac);
            int targetPmSvc = (pmHfpSvcConst != 0) ? pmHfpSvcConst : targetBtMask;
            boolean needPm = pmBound && pmSvc != null && targetPmId != null && targetPmId.length() > 0
                && targetPmSvc != 0 && (!btAttempted || (!sessionMode && isHfpConn(activeConn)));
            if (needPm) {
                try {
                    if (mPmReconnectSuspend != null) {
                        mPmReconnectSuspend.invoke(pmSvc, new Object[] { Boolean.TRUE });
                    }
                    if (mPmDisconnectSvc2 != null) {
                        mPmDisconnectSvc2.invoke(pmSvc, new Object[] { targetPmId, new Integer(targetPmSvc) });
                        pmAttempted = true;
                    } else if (mPmDisconnectSvc3 != null) {
                        mPmDisconnectSvc3.invoke(pmSvc, new Object[] { targetPmId, new Integer(targetPmSvc), "" });
                        pmAttempted = true;
                    }
                    if (pmAttempted) {
                        yieldedPmId = targetPmId;
                        yieldedPmSvcType = targetPmSvc;
                        methodUsed = btAttempted ? "bt+pm" : "pm";
                        ProbeLog.log("[AF6036] hfp_yield(" + mode + ") Tier1b DSIPhoneManager disconnectService id="
                            + maskMac(targetPmId) + " svc=0x" + Integer.toHexString(targetPmSvc));
                    }
                } catch (Throwable t) {
                    ProbeLog.log("[AF6036] hfp_yield Tier1b PM warn: " + HmiReflect.describeErr(t));
                }

                if (pmAttempted && !sessionMode) {
                    long dlPm = System.currentTimeMillis() + hfpYieldWaitMs;
                    while (System.currentTimeMillis() < dlPm) {
                        if (!isHfpConn(activeConn)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }
            }

            if (sessionMode) {
                sessionHfpYieldArmed = true;
                boolean anyTier1 = (btAttempted || pmAttempted);
                if (anyTier1) {
                    hfpYieldOkCount++;
                    lastEvent = "hfpYieldSession(" + methodUsed + ")";
                    ProbeLog.log("[AF6036] hfp_yield(session) done method=" + methodUsed
                        + " btMac=" + maskMac(yieldedBtMac) + " pmId=" + maskMac(yieldedPmId)
                        + " active=" + activeConn + " ent=" + activeEntConn);
                    return "OK: yielded=true cleared=true mode=session method=" + methodUsed
                        + " armed=true active=" + activeConn + " ent=" + activeEntConn;
                }
                if (yieldedBtMac != null || yieldedPmId != null) {
                    return "OK: yielded=true cleared=true mode=session method=already armed=true active="
                        + activeConn + " ent=" + activeEntConn;
                }
                ProbeLog.log("[AF6036] hfp_yield(session) noop(armed=true): no active BT HFP device yet (btCb="
                    + btListCbCount + " pmCb=" + pmListCbCount + ")");
                return "OK: yielded=noop cleared=" + (!isHfpConn(activeConn))
                    + " mode=session method=none armed=true active=" + activeConn + " ent=" + activeEntConn;
            }

            if (mRelConn != null && isHfpConn(activeConn)) {
                int[] hfpConns = new int[] { 174, 104, 106, 103 };
                for (int i = 0; i < hfpConns.length; i++) {
                    try {
                        mRelConn.invoke(amSvc, new Object[] { new Integer(hfpConns[i]), new Integer(0) });
                        dsiAttempted = true;
                    } catch (Throwable ignored) {}
                }
                if (dsiAttempted) {
                    methodUsed = (btAttempted || pmAttempted) ? (methodUsed + "+dsi") : "dsi";
                    long dl2 = System.currentTimeMillis() + hfpDsiReleaseWaitMs;
                    while (System.currentTimeMillis() < dl2) {
                        if (!isHfpConn(activeConn)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                }
            }

            boolean cleared = !isHfpConn(activeConn);
            if (cleared || btAttempted || pmAttempted || dsiAttempted) {
                if (cleared) hfpYieldOkCount++;
                lastEvent = "hfpYield(" + methodUsed + ")";
                ProbeLog.log("[AF6036] hfp_yield done cleared=" + cleared
                    + " method=" + methodUsed
                    + " btMac=" + maskMac(yieldedBtMac)
                    + " pmId=" + maskMac(yieldedPmId)
                    + " active=" + activeConn + " ent=" + activeEntConn);
                StringBuffer sb = new StringBuffer(160);
                sb.append(cleared ? "OK: yielded=true" : "OK: yielded=partial");
                sb.append(" cleared=").append(cleared);
                sb.append(" method=").append(methodUsed);
                sb.append(" active=").append(activeConn);
                sb.append(" ent=").append(activeEntConn);
                return sb.toString();
            }

            ProbeLog.log("[AF6036] hfp_yield failed active=" + activeConn + " ent=" + activeEntConn);
            return "ERR: hfp_yield no_action active=" + activeConn + " ent=" + activeEntConn;
        }
    }

    String restoreHfp() {
        synchronized (lock) {
            boolean wasArmed = sessionHfpYieldArmed;
            sessionHfpYieldArmed = false;
            String btMac = yieldedBtMac;
            int btMask = yieldedBtSvcMask;
            String pmId = yieldedPmId;
            int pmSvcType = yieldedPmSvcType;
            yieldedBtMac = null;
            yieldedBtSvcMask = 0;
            yieldedPmId = null;
            yieldedPmSvcType = 0;

            boolean hasBt = (btMac != null && btMac.length() > 0 && btMask != 0);
            boolean hasPm = (pmId != null && pmId.length() > 0 && pmSvcType != 0);
            if (!hasBt && !hasPm) {
                return "OK: restored=false reason=not_yielded disarmed=" + wasArmed
                    + " active=" + activeConn + " ent=" + activeEntConn;
            }
            hfpRestoreCount++;
            boolean reconnected = false;
            if (hasBt && btBound && btSvc != null) {
                try {
                    if (mBtReconnectSuspend != null) {
                        mBtReconnectSuspend.invoke(btSvc, new Object[] { Boolean.FALSE });
                    }
                } catch (Throwable ignored) {}
                try {
                    if (mBtConnectSvc != null) {
                        mBtConnectSvc.invoke(btSvc, new Object[] { btMac, new Integer(btMask), "" });
                        reconnected = true;
                    } else if (mBtConnectSvcInst != null) {
                        mBtConnectSvcInst.invoke(btSvc, new Object[] { btMac, new Integer(btMask), new Integer(0) });
                        reconnected = true;
                    }
                } catch (Throwable t) {
                    ProbeLog.log("[AF6036] hfp_restore BT connect warn: " + HmiReflect.describeErr(t));
                }
            }
            if (hasPm && pmBound && pmSvc != null) {
                try {
                    if (mPmReconnectSuspend != null) {
                        mPmReconnectSuspend.invoke(pmSvc, new Object[] { Boolean.FALSE });
                    }
                } catch (Throwable ignored) {}
                try {
                    if (mPmConnectSvc3 != null) {
                        mPmConnectSvc3.invoke(pmSvc, new Object[] { pmId, new Integer(pmSvcType), "" });
                        reconnected = true;
                    } else if (mPmConnectSvc2 != null) {
                        mPmConnectSvc2.invoke(pmSvc, new Object[] { pmId, new Integer(pmSvcType) });
                        reconnected = true;
                    }
                } catch (Throwable t) {
                    ProbeLog.log("[AF6036] hfp_restore PM connect warn: " + HmiReflect.describeErr(t));
                }
            }
            lastEvent = "hfpRestore(" + reconnected + ")";
            ProbeLog.log("[AF6036] hfp_restore btMac=" + maskMac(btMac)
                + " pmId=" + maskMac(pmId) + " ok=" + reconnected);
            return "OK: restored=" + reconnected + " active=" + activeConn + " ent=" + activeEntConn;
        }
    }

    String forceReleaseConn(int targetConn, String reason) {
        if (targetConn <= 0) {
            return "ERR: missing conn parameter (e.g. /audio/force_release?conn=112)";
        }
        if (!isForceReleasableAnnConn(targetConn)) {
            ProbeLog.log("[AF6036] force_release REJECTED conn=" + targetConn + " reason=" + reason);
            return "ERR: conn=" + targetConn + " not_allowed_for_force_release active=" + activeConn + " ent=" + activeEntConn;
        }
        forceReleaseCount++;
        synchronized (lock) {
            if (!ensureBoundLocked()) {
                return "ERR: DSIAudioManagement not bound yet";
            }
            if (mRelConn == null) {
                return "ERR: releaseConnection unavailable";
            }
            int prevActive = activeConn;
            long heldMs = (activeConn == targetConn) ? getActiveConnHeldMs() : 0L;
            if (heldSpeechConn == targetConn) heldSpeechConn = -1;
            if (pendingConn == targetConn) pendingConn = -1;

            try {
                lastStopConn = -1;
                mRelConn.invoke(amSvc, new Object[] { new Integer(targetConn), new Integer(0) });
                long deadline = System.currentTimeMillis() + forceReleaseWaitMs;
                while (System.currentTimeMillis() < deadline) {
                    if (lastStopConn == targetConn || (activeConn >= 0 && activeConn != targetConn)) {
                        break;
                    }
                    try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                }
                if (releaseSettleMs > 0L) {
                    try { Thread.sleep(releaseSettleMs); } catch (InterruptedException ignored) {}
                }

                boolean cleared = (lastStopConn == targetConn) || (activeConn >= 0 && activeConn != targetConn);
                if (cleared) {
                    forceReleaseOkCount++;
                    if (activeEntConn > 0 && activeEntConn != 162 && activeEntConn != targetConn
                            && (activeConn <= 0 || activeConn == 122)
                            && mFadeTo != null) {
                        try {
                            int term = (activeEntTerm == 1) ? 1 : 0;
                            mFadeTo.invoke(amSvc, new Object[] { new Integer(activeEntConn), new Integer(term) });
                        } catch (Throwable ignored) {}
                    }
                }
                lastEvent = "forceRel(" + targetConn + "," + cleared + ")";
                ProbeLog.log("[AF6036] force_release conn=" + targetConn
                    + " reason=" + (reason != null ? reason : "http")
                    + " cleared=" + cleared + " prevActive=" + prevActive
                    + " active=" + activeConn + " ent=" + activeEntConn
                    + " heldMs=" + heldMs);
                return "OK: force_released=" + targetConn
                    + " cleared=" + cleared
                    + " prevActive=" + prevActive
                    + " active=" + activeConn
                    + " ent=" + activeEntConn
                    + " heldMs=" + heldMs;
            } catch (Throwable t) {
                lastEvent = "forceRelErr:" + HmiReflect.describeErr(t);
                ProbeLog.log("[AF6036] force_release conn=" + targetConn + " err: " + lastEvent);
                return "ERR: force_release " + lastEvent;
            }
        }
    }

    boolean checkStuckAnnOnce() {
        if (stopFlag || !bound || amSvc == null || mRelConn == null) return false;
        if (activeConn != STUCK_ANN_SDS_CONN) return false;
        if (flagFileExists(noAnnHealFlagPath)) return false;

        long since = activeConnSinceMs;
        long now = System.currentTimeMillis();
        if (since <= 0L || now < since || (now - since) < stuckAnnHealDelayMs) return false;
        if (stuckAnnHealAttempts >= stuckAnnMaxRetries) return false;
        if (stuckAnnLastHealMs > 0L && now >= stuckAnnLastHealMs
                && (now - stuckAnnLastHealMs) < stuckAnnRetryCooldownMs) {
            return false;
        }

        stuckAnnHealAttempts++;
        stuckAnnLastHealMs = now;
        stuckAnnHealCount++;
        ProbeLog.log("[AF6036] WARN stuck conn=112 held activeConn continuously for " + (now - since)
            + "ms (attempt " + stuckAnnHealAttempts + "/" + stuckAnnMaxRetries
            + ", ent=" + activeEntConn + ") -> auto force-releasing");
        forceReleaseConn(STUCK_ANN_SDS_CONN, "watchdog");
        return true;
    }

    static boolean isAllowedMicConn(int conn) {
        return conn == MIC_CONN_MIC6 || conn == MIC_CONN_MIC3 || conn == MIC_CONN_SDS_UL;
    }

    boolean isMicRouteHeld() { return micRouteHeld; }
    int getMicRouteConn() { return micRouteConn; }
    long getMicRouteStartCount() { return micRouteStartCount; }
    long getMicRouteStopCount() { return micRouteStopCount; }
    long getMicRouteRejectCount() { return micRouteRejectCount; }
    long getMicRouteFuseCount() { return micRouteFuseCount; }
    void setMicRouteSinceMsForTest(long ts) { this.micRouteSinceMs = ts; }

    String startMicRoute(int conn) {
        return startMicRoute(conn, null);
    }

    String startMicRoute(int conn, int[] httpStatusOut) {
        if (!isAllowedMicConn(conn)) {
            micRouteRejectCount++;
            if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 403;
            return "ERR: mic_conn_forbidden conn=" + conn + " allowed=169,159,113";
        }
        synchronized (lock) {
            if (!ensureBoundLocked() || mReqConn == null) {
                if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 503;
                return "ERR: DSIAudioManagement not bound yet";
            }
            int curAct = activeConn;
            boolean extMicBusy = isAllowedMicConn(curAct) && !(micRouteHeld && micRouteConn == curAct);
            if (curAct == 162 || curAct == 154 || curAct == 168 || extMicBusy) {
                micRouteRejectCount++;
                if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 409;
                ProbeLog.log("[AF6036] mic_route conn=" + conn + " YIELDED to activeConn=" + curAct);
                return "ERR: mic_route yield activeConn=" + curAct;
            }
            if (micRouteHeld && micRouteConn == conn) {
                micRouteSinceMs = System.currentTimeMillis();
                if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 200;
                return "OK: mic_route reused conn=" + conn;
            }
            if (micRouteHeld && micRouteConn > 0 && micRouteConn != conn && mRelConn != null) {
                int oldC = micRouteConn;
                micRouteHeld = false;
                micRouteConn = -1;
                micRouteSinceMs = 0L;
                try {
                    mRelConn.invoke(amSvc, new Object[] { new Integer(oldC), new Integer(0) });
                } catch (Throwable ignored) {}
                ProbeLog.log("[AF6036] mic_route released prev conn=" + oldC + " before conn=" + conn);
            }
            lastMicStartConn = -1;
            lastMicErrConn = -1;
            lastMicErrCode = 0;
            micRouteStartCount++;
            try {
                // Pure uplink MS_PH_UL route: requestConnection ONLY, NEVER fadeToConnection!
                if (reqConnArity == 3) {
                    mReqConn.invoke(amSvc, new Object[] { new Integer(conn), new Integer(0), new Integer(0) });
                } else {
                    mReqConn.invoke(amSvc, new Object[] { new Integer(conn), new Integer(0) });
                }
            } catch (Throwable t) {
                if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 500;
                ProbeLog.log("[AF6036] mic_route req conn=" + conn + " err: " + HmiReflect.describeErr(t));
                return "ERR: mic_route invoke " + HmiReflect.describeErr(t);
            }
            long deadline = System.currentTimeMillis() + micRouteWaitMs;
            while (System.currentTimeMillis() < deadline) {
                if (lastMicErrConn == conn && lastMicErrCode != 0) break;
                if (lastMicStartConn == conn) break;
                try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
            }
            if (lastMicErrConn == conn && lastMicErrCode != 0) {
                // NEVER call releaseConnection when requestConnection failed with errCode != 0
                lastEvent = "micErr(" + conn + "," + lastMicErrCode + ")";
                ProbeLog.log("[AF6036] mic_route conn=" + conn + " errorConnection err=" + lastMicErrCode);
                if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 200;
                return "ERR: mic_route errConn=" + conn + " code=" + lastMicErrCode;
            }
            boolean confirmed = (lastMicStartConn == conn);
            micRouteHeld = true;
            micRouteConn = conn;
            micRouteSinceMs = System.currentTimeMillis();
            lastEvent = "micRoute(" + conn + ")";
            ProbeLog.log("[AF6036] mic_route active conn=" + conn + " confirmed=" + confirmed);
            if (httpStatusOut != null && httpStatusOut.length > 0) httpStatusOut[0] = 200;
            return "OK: mic_route active conn=" + conn + " confirmed=" + confirmed;
        }
    }

    String stopMicRoute(int conn, String reason) {
        synchronized (lock) {
            if (!micRouteHeld || micRouteConn <= 0) {
                return "OK: mic_route noop";
            }
            if (conn > 0 && conn != micRouteConn) {
                return "OK: mic_route noop held=" + micRouteConn;
            }
            int rel = micRouteConn;
            micRouteHeld = false;
            micRouteConn = -1;
            micRouteSinceMs = 0L;
            if (!bound || amSvc == null || mRelConn == null) {
                return "OK: mic_route cleared=" + rel + " unbound";
            }
            try {
                mRelConn.invoke(amSvc, new Object[] { new Integer(rel), new Integer(0) });
                micRouteStopCount++;
                lastEvent = "micStop(" + rel + ")";
                ProbeLog.log("[AF6036] mic_route released conn=" + rel + " reason=" + reason);
                return "OK: mic_route released=" + rel + " reason=" + reason;
            } catch (Throwable t) {
                ProbeLog.log("[AF6036] mic_route release err conn=" + rel + ": " + HmiReflect.describeErr(t));
                return "ERR: mic_route release " + HmiReflect.describeErr(t);
            }
        }
    }

    boolean checkMicRouteFuseOnce() {
        if (!micRouteHeld || micRouteConn <= 0 || micRouteSinceMs <= 0L) return false;
        long now = System.currentTimeMillis();
        long limit = (micRouteFuseTimeoutMs >= 50L) ? micRouteFuseTimeoutMs : DEFAULT_MIC_FUSE_TIMEOUT_MS;
        if (now >= micRouteSinceMs && (now - micRouteSinceMs) >= limit) {
            long stuckMs = now - micRouteSinceMs;
            int c = micRouteConn;
            micRouteFuseCount++;
            ProbeLog.log("[AF6036] WARN mic_route conn=" + c + " held " + stuckMs + "ms >= fuse " + limit + "ms -> auto releasing");
            stopMicRoute(c, "fuse");
            return true;
        }
        return false;
    }

    String releaseFocusConn(int targetConn) {
        if (!bound || amSvc == null) {
            return "OK: released=0 unbound";
        }
        if (!isSpeechAnnConn(targetConn)) {
            return releaseFocus();
        }
        synchronized (lock) {
            int rel = targetConn;
            if (heldSpeechConn == rel) heldSpeechConn = -1;
            if (pendingConn == rel) pendingConn = -1;
            try {
                if (mRelConn != null) {
                    lastStopConn = -1;
                    try {
                        mRelConn.invoke(amSvc, new Object[] { new Integer(rel), new Integer(0) });
                    } catch (Throwable ignored) {}
                    long deadline = System.currentTimeMillis() + releaseWaitMs;
                    while (System.currentTimeMillis() < deadline) {
                        if (lastStopConn == rel || (activeConn >= 0 && activeConn != rel)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                    if (releaseSettleMs > 0L) {
                        try { Thread.sleep(releaseSettleMs); } catch (InterruptedException ignored) {}
                    }
                }
                lastEvent = "rel(" + rel + ")";
                ProbeLog.log("[AF6036] release speech conn=" + rel
                    + " (kept heldConn=" + heldConn + ") active=" + activeConn + " ent=" + activeEntConn);
                return "OK: released=" + rel + " active=" + activeConn + " ent=" + activeEntConn;
            } catch (Throwable t) {
                return "ERR: release " + HmiReflect.describeErr(t);
            }
        }
    }

    String releaseFocus() {
        if (!bound || amSvc == null) {
            return "OK: released=0 unbound";
        }
        synchronized (lock) {
            if (heldSpeechConn > 0 && mRelConn != null) {
                int spRel = heldSpeechConn;
                heldSpeechConn = -1;
                try {
                    mRelConn.invoke(amSvc, new Object[] { new Integer(spRel), new Integer(0) });
                } catch (Throwable ignored) {}
            } else {
                heldSpeechConn = -1;
            }

            int rel = heldConn;
            if (rel <= 0 && pendingConn > 0 && (activeEntConn == pendingConn || activeConn == pendingConn)) {
                rel = pendingConn;
            }
            if (rel <= 0 && isCastTempConn(activeEntConn)) {
                rel = activeEntConn;
            }
            int restoreConn = (prevEntConn > 0) ? prevEntConn : lastNativeEntConn;
            int restoreTerm = (prevEntConn > 0) ? prevEntTerm : lastNativeEntTerm;

            heldConn = -1;
            pendingConn = -1;
            prevEntConn = -1;

            if (rel <= 0 && restoreConn <= 0) {
                return "OK: released=0 active=" + activeConn + " ent=" + activeEntConn;
            }

            try {
                if (rel > 0 && mRelConn != null) {
                    lastStopConn = -1;
                    try {
                        mRelConn.invoke(amSvc, new Object[] { new Integer(rel), new Integer(0) });
                    } catch (Throwable ignored) {}
                    long deadline = System.currentTimeMillis() + releaseWaitMs;
                    while (System.currentTimeMillis() < deadline) {
                        if (lastStopConn == rel || (activeEntConn >= 0 && activeEntConn != rel)) {
                            break;
                        }
                        try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
                    }
                    if (releaseSettleMs > 0L) {
                        try { Thread.sleep(releaseSettleMs); } catch (InterruptedException ignored) {}
                    }
                }

                if (restoreConn > 0 && restoreConn != rel && mReqConn != null) {
                    restoreNativeEntLocked(restoreConn, restoreTerm);
                }

                lastEvent = "rel(" + rel + ")";
                ProbeLog.log("[AF6036] release -> released=" + (rel > 0 ? rel : 0)
                    + " active=" + activeConn + " ent=" + activeEntConn);
                return "OK: released=" + (rel > 0 ? rel : 0)
                    + " active=" + activeConn + " ent=" + activeEntConn;
            } catch (Throwable t) {
                return "ERR: release " + HmiReflect.describeErr(t);
            }
        }
    }

    private void restoreNativeEntLocked(int conn, int termHint) {
        int term = (termHint == 1) ? 1 : 0;
        try {
            lastErrCode = 0;
            lastStartConn = -1;
            lastFadedConn = -1;
            invokeReqConnLocked(conn, term, 0);
            long deadline = System.currentTimeMillis() + restoreWaitMs;
            while (System.currentTimeMillis() < deadline) {
                if (lastErrCode != 0 || lastStartConn == conn || lastFadedConn == conn || activeEntConn == conn) {
                    break;
                }
                try { Thread.sleep(pollStepMs); } catch (InterruptedException e) { break; }
            }
            if (lastErrCode == 0 && lastFadedConn != conn && mFadeTo != null) {
                mFadeTo.invoke(amSvc, new Object[] { new Integer(conn), new Integer(term) });
            }
        } catch (Throwable ignored) {}
    }

    private static void closeQuiet(ServerSocket ss) {
        if (ss != null) {
            try { ss.close(); } catch (Throwable ignored) {}
        }
    }

    private static void closeQuiet(Socket s) {
        if (s != null) {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }
}
