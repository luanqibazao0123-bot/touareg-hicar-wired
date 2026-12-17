package vwhicar;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * Thread-safe logger for IBM J9 -jcl:foun11 (Java 1.4) in VWHicarBridge.
 * Writes runtime logs to /tmp/hicar_touch_probe.log and state snapshots to /tmp/hicar_touch_probe.state.
 * QNX /tmp RAMFS safe: falls back to delete/recreate if renameTo() is unsupported on /tmp.
 */
final class ProbeLog {
    private static final long MAX_LOG_BYTES = 524288L;

    private static String logPath = "/tmp/hicar_touch_probe.log";
    private static String statePath = "/tmp/hicar_touch_probe.state";
    private static long bootMs = System.currentTimeMillis();
    private static final Object LOCK = new Object();

    static void setPathsForTest(String logP, String stateP) {
        synchronized (LOCK) {
            logPath = logP;
            statePath = stateP;
            bootMs = System.currentTimeMillis();
        }
    }

    static String getLogPath() {
        return logPath;
    }

    static String getStatePath() {
        return statePath;
    }

    static void log(String msg) {
        if (msg == null) return;
        synchronized (LOCK) {
            long now = System.currentTimeMillis();
            long delta = now - bootMs;
            if (delta < 0L) {
                bootMs = now;
                delta = 0L;
            }
            long sec = delta / 1000L;
            long ms = delta % 1000L;

            StringBuffer sb = new StringBuffer(msg.length() + 32);
            sb.append("[+");
            sb.append(sec);
            sb.append('.');
            if (ms < 100L) sb.append('0');
            if (ms < 10L) sb.append('0');
            sb.append(ms);
            sb.append("s] ");
            sb.append(msg);
            sb.append('\n');

            File f = new File(logPath);
            if (f.exists() && f.length() >= MAX_LOG_BYTES) {
                File rot = new File(logPath + ".1");
                if (rot.exists()) {
                    rot.delete();
                }
                if (!f.renameTo(rot)) {
                    f.delete();
                }
            }

            FileOutputStream fos = null;
            try {
                fos = new FileOutputStream(f, true);
                fos.write(sb.toString().getBytes("UTF-8"));
                fos.flush();
            } catch (Throwable ignored) {
            } finally {
                if (fos != null) {
                    try { fos.close(); } catch (IOException ignored) {}
                }
            }
        }
    }

    static void writeState(String content) {
        if (content == null) return;
        synchronized (LOCK) {
            FileOutputStream fos = null;
            try {
                fos = new FileOutputStream(new File(statePath), false);
                fos.write(content.getBytes("UTF-8"));
                fos.flush();
            } catch (Throwable ignored) {
            } finally {
                if (fos != null) {
                    try { fos.close(); } catch (IOException ignored) {}
                }
            }
        }
    }
}
