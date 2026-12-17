package vwhicar;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Boot & crash-recovery watchdog for touareg_hicard (VW Touareg CR7 / MH2p P2878 / Java 1.4).
 *
 * Features:
 *   - ModKit Root Persist awareness: when /tmp/hicar_root_sup.pid is alive OR
 *     /mnt/ota/modkit/Mods/VW_HiCar/Persist/install.sh exists, NEVER forks
 *     touareg_hicard as the unprivileged 'java' user; switches to read-only status
 *     monitoring of /tmp/hicar_daemon.pid + /proc/<pid>, reporting root_managed(pid=...)
 *     or root_managed(waiting).
 *   - Fallback watchdog (only when ModKit Persist is absent): launches touareg_hicard
 *     asynchronously after a boot delay with crash rate-limited restart (5/300s + 5s->60s
 *     exponential backoff) and graceful stop via /tmp/hicar_stop.
 *   - Respects /mnt/app/eso/bin/apps/touareg_hicar/disable kill-switch.
 *   - Zero FD leaks & zero zombie accumulation.
 */
final class HicarSupervisor implements Runnable {
    interface ProcessRunner {
        Process exec(String[] cmd) throws Exception;
    }

    static final String DEFAULT_DAEMON_BIN = "/mnt/app/eso/bin/apps/touareg_hicar/touareg_hicard";
    static final String DEFAULT_START_SCRIPT = "/mnt/app/eso/bin/apps/touareg_hicar/start_hicard.sh";
    static final String DEFAULT_DISABLE_FILE = "/mnt/app/eso/bin/apps/touareg_hicar/disable";
    static final String DEFAULT_STOP_FLAG = "/tmp/hicar_stop";
    static final String DEFAULT_PID_FILE = "/tmp/hicar_daemon.pid";
    static final String DEFAULT_ROOT_SUP_PID_FILE = "/tmp/hicar_root_sup.pid";
    static final String DEFAULT_MODKIT_PERSIST_SCRIPT =
        "/mnt/ota/modkit/Mods/VW_HiCar/Persist/install.sh";
    static final String DEFAULT_LAUNCH_LOG = "/tmp/hicar_sup_launch.log";
    static final String DEFAULT_PROC_DIR = "/proc";
    static final String DEFAULT_SHELL = "/bin/ksh";
    static final String DEFAULT_LD_LIB_PATH =
        "/mnt/app/eso/lib:/eso/lib:/mnt/app/usr/lib:/mnt/app/armle/lib:/mnt/app/armle/graphics:"
        + "/mnt/app/armle/lib/dll:/mnt/app/armle/usr/lib:/mnt/app/root/lib-target:/lib:/usr/lib";

    static final long DEFAULT_BOOT_DELAY_MS = 15000L;
    static final long DEFAULT_WATCH_INTERVAL_MS = 5000L;
    static final long DEFAULT_REAP_TIMEOUT_MS = 5000L;

    static final int MAX_RESTARTS_IN_WINDOW = 5;
    static final long RESTART_WINDOW_MS = 300000L;
    static final long BASE_COOLDOWN_MS = 5000L;
    static final long MAX_COOLDOWN_MS = 60000L;
    static final long STABLE_UPTIME_RESET_MS = 60000L;

    private static final ProcessRunner RUNTIME_RUNNER = new ProcessRunner() {
        public Process exec(String[] cmd) throws Exception {
            return Runtime.getRuntime().exec(cmd);
        }
    };

    private final File daemonBin;
    private final File startScript;
    private final File disableFile;
    private final File stopFlagFile;
    private final File pidFile;
    private final File rootSupPidFile;
    private final File modkitPersistScript;
    private final File procDir;
    private final String shellPath;
    private final String launchLogPath;
    private final long bootDelayMs;
    private final long watchIntervalMs;
    private final long reapTimeoutMs;
    private final ProcessRunner runner;

    private volatile boolean stopRequested = false;
    private volatile String status = "pending";
    private Thread worker = null;

    // Rate-limit & crash backoff tracking
    private final long[] launchTimes = new long[MAX_RESTARTS_IN_WINDOW];
    private int launchWindowCount = 0;
    private int totalLaunches = 0;
    private int consecutiveCrashes = 0;
    private long lastLaunchAtMs = 0L;
    private long nextAllowedLaunchMs = 0L;
    private long seenRunningSinceMs = 0L;
    private boolean stopSignalSent = false;
    private boolean rateLimitLogged = false;
    private boolean rootManagedLogged = false;

    HicarSupervisor() {
        this(
            new File(DEFAULT_DAEMON_BIN),
            new File(DEFAULT_START_SCRIPT),
            new File(DEFAULT_DISABLE_FILE),
            new File(DEFAULT_STOP_FLAG),
            new File(DEFAULT_PID_FILE),
            new File(DEFAULT_ROOT_SUP_PID_FILE),
            new File(DEFAULT_MODKIT_PERSIST_SCRIPT),
            new File(DEFAULT_PROC_DIR),
            DEFAULT_SHELL,
            DEFAULT_LAUNCH_LOG,
            DEFAULT_BOOT_DELAY_MS,
            DEFAULT_WATCH_INTERVAL_MS,
            DEFAULT_REAP_TIMEOUT_MS,
            RUNTIME_RUNNER
        );
    }

    HicarSupervisor(File daemonBin, File startScript, File disableFile, File stopFlagFile,
                    File pidFile, File procDir, String shellPath, String launchLogPath,
                    long bootDelayMs, long watchIntervalMs, long reapTimeoutMs,
                    ProcessRunner runner) {
        this(
            daemonBin, startScript, disableFile, stopFlagFile, pidFile,
            null, null,
            procDir, shellPath, launchLogPath,
            bootDelayMs, watchIntervalMs, reapTimeoutMs, runner
        );
    }

    HicarSupervisor(File daemonBin, File startScript, File disableFile, File stopFlagFile,
                    File pidFile, File rootSupPidFile, File modkitPersistScript,
                    File procDir, String shellPath, String launchLogPath,
                    long bootDelayMs, long watchIntervalMs, long reapTimeoutMs,
                    ProcessRunner runner) {
        this.daemonBin = daemonBin;
        this.startScript = startScript;
        this.disableFile = disableFile;
        this.stopFlagFile = stopFlagFile;
        this.pidFile = pidFile;
        this.rootSupPidFile = rootSupPidFile;
        this.modkitPersistScript = modkitPersistScript;
        this.procDir = procDir;
        this.shellPath = (shellPath != null && shellPath.length() > 0) ? shellPath : DEFAULT_SHELL;
        this.launchLogPath = (launchLogPath != null && launchLogPath.length() > 0) ? launchLogPath : DEFAULT_LAUNCH_LOG;
        this.bootDelayMs = (bootDelayMs >= 0L) ? bootDelayMs : 0L;
        this.watchIntervalMs = (watchIntervalMs >= 100L) ? watchIntervalMs : 100L;
        this.reapTimeoutMs = (reapTimeoutMs >= 0L) ? reapTimeoutMs : DEFAULT_REAP_TIMEOUT_MS;
        this.runner = (runner != null) ? runner : RUNTIME_RUNNER;
    }

    synchronized void start() {
        if (worker != null) return;
        stopRequested = false;
        worker = new Thread(this, "vwhicar-sup");
        worker.setDaemon(true);
        worker.start();
    }

    synchronized void stop() {
        stopRequested = true;
        if (worker != null) {
            try { worker.interrupt(); } catch (Throwable ignored) {}
            worker = null;
        }
        status = "stopped";
    }

    String getStatus() { return status; }
    synchronized int getTotalLaunches() { return totalLaunches; }
    synchronized int getConsecutiveCrashes() { return consecutiveCrashes; }

    public void run() {
        if (bootDelayMs > 0L) {
            try {
                Thread.sleep(bootDelayMs);
            } catch (InterruptedException e) {
                if (stopRequested) {
                    status = "stopped";
                    return;
                }
            }
        }
        while (!stopRequested) {
            try {
                tick(System.currentTimeMillis());
            } catch (Throwable t) {
                ProbeLog.log("[HICAR_SUP] tick err: " + HmiReflect.describeErr(t));
            }
            if (stopRequested) break;
            try {
                Thread.sleep(watchIntervalMs);
            } catch (InterruptedException e) {
                if (stopRequested) break;
            }
        }
        status = "stopped";
    }

    /**
     * Single deterministic supervisor poll step (also callable directly from unit tests).
     * Returns true if a launch was executed during this tick.
     */
    synchronized boolean tick(long nowMs) {
        if (stopRequested) {
            status = "stopped";
            return false;
        }

        // 1. Permanent disable kill-switch
        if (disableFile != null && disableFile.exists()) {
            status = "disabled";
            seenRunningSinceMs = 0L;
            return false;
        }

        int runningPid = findRunningDaemonPid();

        // 1.5. ModKit Root Persist handoff: read-only monitoring, NEVER fork as 'java' user!
        if (isRootManaged()) {
            seenRunningSinceMs = 0L;
            stopSignalSent = false;
            String nextStatus = (runningPid > 1)
                ? ("root_managed(pid=" + runningPid + ")")
                : "root_managed(waiting)";
            if (!rootManagedLogged || !nextStatus.equals(status)) {
                rootManagedLogged = true;
                ProbeLog.log("[HICAR_SUP] root Persist active -> read-only observe (" + nextStatus + ")");
            }
            status = nextStatus;
            return false;
        }
        rootManagedLogged = false;

        // 2. Graceful stop via /tmp/hicar_stop (fallback mode only)
        if (stopFlagFile != null && stopFlagFile.exists()) {
            seenRunningSinceMs = 0L;
            if (runningPid > 1 && !stopSignalSent) {
                stopSignalSent = true;
                sendTermSignal(runningPid);
            }
            if (!"stopped_by_flag".equals(status)) {
                ProbeLog.log("[HICAR_SUP] /tmp/hicar_stop present -> graceful stop (pid=" + runningPid + ")");
            }
            status = "stopped_by_flag";
            return false;
        }
        stopSignalSent = false;

        // 3. Check if daemon is already alive
        if (runningPid > 1) {
            if (seenRunningSinceMs <= 0L) {
                seenRunningSinceMs = nowMs;
            } else if ((nowMs - seenRunningSinceMs) >= STABLE_UPTIME_RESET_MS && consecutiveCrashes > 0) {
                consecutiveCrashes = 0;
                rateLimitLogged = false;
                ProbeLog.log("[HICAR_SUP] daemon stable >=60s (pid=" + runningPid + ") -> crash backoff reset");
            }
            status = "running(pid=" + runningPid + ")";
            return false;
        }

        // Daemon not running: if we had previously launched or seen it running, record crash backoff
        if (seenRunningSinceMs > 0L) {
            long livedMs = nowMs - seenRunningSinceMs;
            seenRunningSinceMs = 0L;
            if (livedMs < STABLE_UPTIME_RESET_MS) {
                consecutiveCrashes++;
                long cooldown = computeCooldownMs(consecutiveCrashes);
                nextAllowedLaunchMs = nowMs + cooldown;
                ProbeLog.log("[HICAR_SUP] daemon exited after " + livedMs + "ms (crash#"
                    + consecutiveCrashes + ") -> cooldown " + cooldown + "ms");
            } else {
                consecutiveCrashes = 0;
                nextAllowedLaunchMs = nowMs + BASE_COOLDOWN_MS;
            }
        } else if (lastLaunchAtMs > 0L && nowMs >= lastLaunchAtMs && nextAllowedLaunchMs <= lastLaunchAtMs) {
            consecutiveCrashes++;
            long cooldown = computeCooldownMs(consecutiveCrashes);
            nextAllowedLaunchMs = nowMs + cooldown;
            ProbeLog.log("[HICAR_SUP] daemon failed to stay up (crash#"
                + consecutiveCrashes + ") -> cooldown " + cooldown + "ms");
        }

        // 4. Verify launch target exists
        boolean hasScript = (startScript != null && startScript.exists());
        boolean hasBin = (daemonBin != null && daemonBin.exists());
        if (!hasScript && !hasBin) {
            status = "binary_missing";
            return false;
        }

        // 5. Enforce cooldown backoff
        if (nextAllowedLaunchMs > 0L && nowMs < nextAllowedLaunchMs) {
            long remSec = (nextAllowedLaunchMs - nowMs + 999L) / 1000L;
            status = "cooldown(" + remSec + "s)";
            return false;
        }

        // 6. Enforce sliding-window crash rate limit (max 5 launches per 300s)
        pruneLaunchWindow(nowMs);
        if (launchWindowCount >= MAX_RESTARTS_IN_WINDOW) {
            if (!rateLimitLogged) {
                rateLimitLogged = true;
                ProbeLog.log("[HICAR_SUP] crash rate limit reached (" + MAX_RESTARTS_IN_WINDOW
                    + "/" + (RESTART_WINDOW_MS / 1000L) + "s) -> pausing restart");
            }
            status = "rate_limited";
            return false;
        }
        rateLimitLogged = false;

        // 7. Launch daemon cleanly
        return launchDaemon(nowMs, hasScript);
    }

    private long computeCooldownMs(int crashes) {
        if (crashes <= 1) return BASE_COOLDOWN_MS;
        long cd = BASE_COOLDOWN_MS;
        for (int i = 1; i < crashes && cd < MAX_COOLDOWN_MS; i++) {
            cd = cd * 2L;
        }
        return (cd > MAX_COOLDOWN_MS) ? MAX_COOLDOWN_MS : cd;
    }

    private void pruneLaunchWindow(long nowMs) {
        int keep = 0;
        for (int i = 0; i < launchWindowCount; i++) {
            long ts = launchTimes[i];
            if (ts > 0L && nowMs >= ts && (nowMs - ts) < RESTART_WINDOW_MS) {
                launchTimes[keep++] = ts;
            }
        }
        launchWindowCount = keep;
    }

    private void recordLaunchTimestamp(long nowMs) {
        pruneLaunchWindow(nowMs);
        if (launchWindowCount < MAX_RESTARTS_IN_WINDOW) {
            launchTimes[launchWindowCount++] = nowMs;
        }
        lastLaunchAtMs = nowMs;
        totalLaunches++;
    }

    private boolean launchDaemon(long nowMs, boolean useScript) {
        String targetPath = useScript ? startScript.getPath() : daemonBin.getPath();
        String pidPath = (pidFile != null) ? pidFile.getPath() : DEFAULT_PID_FILE;
        if (!isSafeShellPath(targetPath) || !isSafeShellPath(launchLogPath) || !isSafeShellPath(pidPath)) {
            status = "err:unsafe_path";
            ProbeLog.log("[HICAR_SUP] refused unsafe path: " + targetPath);
            return false;
        }

        String cmdLine;
        if (useScript) {
            cmdLine = "exec " + shellPath + " \"" + targetPath
                + "\" </dev/null >>\"" + launchLogPath + "\" 2>&1";
        } else {
            cmdLine = "LD_LIBRARY_PATH=\"" + DEFAULT_LD_LIB_PATH + "\" \"" + targetPath
                + "\" </dev/null >>\"" + launchLogPath + "\" 2>&1 & echo $! > \"" + pidPath + "\"";
        }

        recordLaunchTimestamp(nowMs);
        int rc = execAndReap(new String[] { shellPath, "-c", cmdLine });
        if (rc == Integer.MIN_VALUE) {
            status = "err:exec_failed";
            return false;
        }
        if (rc == Integer.MAX_VALUE) {
            status = "launched(detached)";
            ProbeLog.log("[HICAR_SUP] launched #" + totalLaunches + " " + targetPath + " (detached)");
        } else {
            status = "launched(rc=" + rc + ")";
            ProbeLog.log("[HICAR_SUP] launched #" + totalLaunches + " " + targetPath + " (rc=" + rc + ")");
        }
        return true;
    }

    private void sendTermSignal(int pid) {
        if (pid <= 1) return;
        String cmd = "kill -TERM " + pid + " 2>/dev/null || true";
        int rc = execAndReap(new String[] { shellPath, "-c", cmd });
        ProbeLog.log("[HICAR_SUP] sent SIGTERM to pid=" + pid + " (rc=" + rc + ")");
    }

    private int execAndReap(String[] argv) {
        Process proc = null;
        try {
            proc = runner.exec(argv);
            if (proc == null) return Integer.MIN_VALUE;
            closeAllStreams(proc);
            long deadline = System.currentTimeMillis() + reapTimeoutMs;
            while (!stopRequested) {
                try {
                    return proc.exitValue();
                } catch (IllegalThreadStateException stillRunning) {
                    if (System.currentTimeMillis() >= deadline) {
                        return Integer.MAX_VALUE;
                    }
                    try {
                        Thread.sleep(50L);
                    } catch (InterruptedException ie) {
                        return Integer.MAX_VALUE;
                    }
                }
            }
            return Integer.MAX_VALUE;
        } catch (Throwable t) {
            closeAllStreams(proc);
            ProbeLog.log("[HICAR_SUP] exec err: " + HmiReflect.describeErr(t));
            return Integer.MIN_VALUE;
        }
    }

    synchronized boolean isRootManaged() {
        if (modkitPersistScript != null && modkitPersistScript.exists()) {
            return true;
        }
        if (findAlivePid(rootSupPidFile) > 1) {
            return true;
        }
        return false;
    }

    private int findRunningDaemonPid() {
        return findAlivePid(pidFile);
    }

    private int findAlivePid(File targetPidFile) {
        if (procDir == null || !procDir.exists() || targetPidFile == null || !targetPidFile.exists()) {
            return -1;
        }
        int pid = readPidFile(targetPidFile);
        if (pid > 1) {
            File procEntry = new File(procDir, String.valueOf(pid));
            if (procEntry.exists()) {
                return pid;
            }
        }
        return -1;
    }

    private static int readPidFile(File f) {
        FileInputStream fis = null;
        try {
            fis = new FileInputStream(f);
            byte[] buf = new byte[32];
            int n = fis.read(buf);
            if (n <= 0) return -1;
            String s = new String(buf, 0, n, "UTF-8").trim();
            if (s.length() == 0) return -1;
            int end = 0;
            while (end < s.length()) {
                char c = s.charAt(end);
                if (c < '0' || c > '9') break;
                end++;
            }
            if (end == 0) return -1;
            return Integer.parseInt(s.substring(0, end));
        } catch (Throwable ignored) {
            return -1;
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static boolean isSafeShellPath(String p) {
        if (p == null || p.length() == 0) return false;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c == '"' || c == '\'' || c == '`' || c == '$' || c == ';'
                    || c == '|' || c == '&' || c == '\n' || c == '\r') {
                return false;
            }
        }
        return true;
    }

    private static void closeAllStreams(Process proc) {
        if (proc == null) return;
        try {
            OutputStream os = proc.getOutputStream();
            if (os != null) os.close();
        } catch (Throwable ignored) {}
        try {
            InputStream is = proc.getInputStream();
            if (is != null) is.close();
        } catch (Throwable ignored) {}
        try {
            InputStream es = proc.getErrorStream();
            if (es != null) es.close();
        } catch (Throwable ignored) {}
    }
}
