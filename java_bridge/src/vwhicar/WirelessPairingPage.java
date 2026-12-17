package vwhicar;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;

/**
 * Offline HTTP :6036 wireless pairing HTML page renderer (/qr & /wireless, pure Java 1.4).
 *
 * Security & privacy guarantees:
 *   - Reads ONLY /tmp/hicar_wireless_info.json (up to 4096 bytes, zero subprocesses, zero writes).
 *   - Strictly allowlists safe public pairing fields: pin, qr_url, bt_mac, bcm0_ip, bcm0_channel,
 *     state, device_name. NEVER reads, retains, or outputs any Wi-Fi password / wpa_passphrase / psk!
 *   - Zero external network dependencies (inline CSS + pure Java 1.4 QrCodeSvg SVG).
 */
final class WirelessPairingPage {
    static final String DEFAULT_INFO_PATH = "/tmp/hicar_wireless_info.json";
    private static final int MAX_JSON_BYTES = 4096;

    static final class WirelessInfo {
        boolean filePresent = false;
        String pin = "";
        String qrUrl = "";
        String btMac = "";
        String bcm0Ip = "";
        String bcm0Channel = "";
        String state = "waiting";
        String deviceName = "VW_Touareg";
    }

    private WirelessPairingPage() {}

    static WirelessInfo readInfo(String path) {
        WirelessInfo info = new WirelessInfo();
        if (path == null || path.length() == 0) return info;
        File f = new File(path);
        if (!f.exists() || !f.isFile()) return info;

        FileInputStream fis = null;
        try {
            fis = new FileInputStream(f);
            ByteArrayOutputStream bos = new ByteArrayOutputStream(512);
            byte[] buf = new byte[512];
            int total = 0;
            int n;
            while (total < MAX_JSON_BYTES && (n = fis.read(buf, 0, Math.min(buf.length, MAX_JSON_BYTES - total))) > 0) {
                bos.write(buf, 0, n);
                total += n;
            }
            String json = new String(bos.toByteArray(), "UTF-8");
            parseSafeFields(json, info);
            info.filePresent = true;
        } catch (Throwable ignored) {
            info.filePresent = false;
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
        return info;
    }

    /**
     * Parses ONLY allowlisted safe fields from flat JSON. Any passphrase/psk/password key is
     * completely ignored and never extracted.
     */
    static void parseSafeFields(String json, WirelessInfo out) {
        if (json == null || out == null) return;
        String pin = sanitizePin(extractJsonScalar(json, "pin"));
        String qrUrl = sanitizeQrUrl(extractJsonScalar(json, "qr_url"));
        String btMac = sanitizeSimple(extractJsonScalar(json, "bt_mac"), 32);
        String bcm0Ip = sanitizeSimple(extractJsonScalar(json, "bcm0_ip"), 40);
        String bcm0Ch = sanitizeSimple(extractJsonScalar(json, "bcm0_channel"), 16);
        String state = sanitizeSimple(extractJsonScalar(json, "state"), 32);
        String devName = sanitizeSimple(extractJsonScalar(json, "device_name"), 48);

        if (pin.length() > 0) out.pin = pin;
        if (btMac.length() > 0) out.btMac = btMac;
        if (bcm0Ip.length() > 0) out.bcm0Ip = bcm0Ip;
        if (bcm0Ch.length() > 0) out.bcm0Channel = bcm0Ch;
        if (state.length() > 0) out.state = state;
        if (devName.length() > 0) out.deviceName = devName;

        if (qrUrl.length() > 0) {
            out.qrUrl = qrUrl;
        } else if (out.btMac.length() > 0 && out.pin.length() > 0) {
            StringBuffer u = new StringBuffer(128);
            u.append("hicar://car/connect?devicename=").append(out.deviceName);
            u.append("&mac=").append(out.btMac);
            u.append("&moduleid=00040A&submoduleid=04&pin=").append(out.pin);
            u.append("&ability=6");
            out.qrUrl = u.toString();
        }
    }

    private static String extractJsonScalar(String json, String key) {
        String needle = "\"" + key + "\"";
        int len = json.length();
        int searchFrom = 0;
        while (searchFrom < len) {
            int kPos = json.indexOf(needle, searchFrom);
            if (kPos < 0) return "";
            int p = kPos + needle.length();
            while (p < len && isWs(json.charAt(p))) p++;
            if (p >= len || json.charAt(p) != ':') {
                searchFrom = kPos + needle.length();
                continue;
            }
            p++;
            while (p < len && isWs(json.charAt(p))) p++;
            if (p >= len) return "";

            char first = json.charAt(p);
            if (first == '"') {
                p++;
                StringBuffer sb = new StringBuffer(64);
                while (p < len) {
                    char c = json.charAt(p++);
                    if (c == '"') {
                        return sb.toString();
                    }
                    if (c == '\\' && p < len) {
                        char esc = json.charAt(p++);
                        if (esc == '"' || esc == '\\' || esc == '/') sb.append(esc);
                        else if (esc == 'n') sb.append('\n');
                        else if (esc == 'r') sb.append('\r');
                        else if (esc == 't') sb.append('\t');
                        else if (esc == 'u' && p + 4 <= len) {
                            int cp = parseHex4(json, p);
                            if (cp >= 0) {
                                sb.append((char) cp);
                                p += 4;
                            }
                        } else {
                            sb.append(esc);
                        }
                    } else {
                        sb.append(c);
                    }
                }
                return sb.toString();
            }

            // Number / boolean / bare token
            int start = p;
            while (p < len) {
                char c = json.charAt(p);
                if (c == ',' || c == '}' || c == ']' || isWs(c)) break;
                p++;
            }
            String tok = json.substring(start, p);
            if ("null".equals(tok)) return "";
            return tok;
        }
        return "";
    }

    private static int parseHex4(String s, int off) {
        int val = 0;
        for (int i = 0; i < 4; i++) {
            char c = s.charAt(off + i);
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return -1;
            val = (val << 4) | d;
        }
        return val;
    }

    private static boolean isWs(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static String sanitizePin(String s) {
        if (s == null) return "";
        StringBuffer sb = new StringBuffer(8);
        for (int i = 0; i < s.length() && sb.length() < 12; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') sb.append(c);
        }
        return sb.toString();
    }

    private static String sanitizeSimple(String s, int maxLen) {
        if (s == null) return "";
        StringBuffer sb = new StringBuffer(maxLen);
        for (int i = 0; i < s.length() && sb.length() < maxLen; i++) {
            char c = s.charAt(i);
            if (c >= 32 && c < 127) sb.append(c);
        }
        return sb.toString().trim();
    }

    private static String sanitizeQrUrl(String s) {
        if (s == null) return "";
        String t = s.trim();
        if (t.length() == 0) return "";
        // Only allow hicar:// pairing URIs (never javascript: or arbitrary schemes, and strip control chars)
        if (!t.startsWith("hicar://")) return "";
        StringBuffer sb = new StringBuffer(t.length());
        for (int i = 0; i < t.length() && sb.length() < 230; i++) {
            char c = t.charAt(i);
            if (c > 32 && c < 127) sb.append(c);
        }
        return sb.toString();
    }

    static String escapeHtml(String s) {
        if (s == null || s.length() == 0) return "";
        StringBuffer sb = new StringBuffer(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '&') sb.append("&amp;");
            else if (c == '<') sb.append("&lt;");
            else if (c == '>') sb.append("&gt;");
            else if (c == '"') sb.append("&quot;");
            else if (c == '\'') sb.append("&#39;");
            else sb.append(c);
        }
        return sb.toString();
    }

    static String renderHtml(String infoPath) {
        WirelessInfo info = readInfo(infoPath);
        String qrSvg = null;
        String qrMeta = "";
        if (info.qrUrl.length() > 0) {
            try {
                QrCodeSvg qr = QrCodeSvg.encode(info.qrUrl);
                qrSvg = qr.toSvg(4, 280);
                qrMeta = "QR V" + qr.getVersion() + "-" + ((qr.getEccLevel() == QrCodeSvg.ECC_M) ? "M" : "L")
                    + " (" + qr.getSize() + "x" + qr.getSize() + ")";
            } catch (Throwable t) {
                qrSvg = null;
                qrMeta = "QR encode err";
            }
        }

        boolean autoRefresh = !"connected".equals(info.state);
        StringBuffer sb = new StringBuffer(6144);
        sb.append("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">");
        sb.append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        if (autoRefresh) {
            sb.append("<meta http-equiv=\"refresh\" content=\"").append(info.filePresent ? "10" : "5").append("\">");
        }
        sb.append("<title>Touareg Huawei HiCar v2.0 无线配对</title>");
        sb.append("<style>");
        sb.append("body{margin:0;padding:18px;background:#0b1220;color:#e8eef8;font-family:sans-serif;text-align:center}");
        sb.append(".card{max-width:460px;margin:0 auto;background:#141e33;border:1px solid #263554;border-radius:16px;padding:22px 18px;box-shadow:0 8px 24px rgba(0,0,0,.4)}");
        sb.append("h1{margin:0 0 6px;font-size:20px;color:#ffffff}");
        sb.append(".sub{font-size:13px;color:#93a6c8;margin-bottom:16px}");
        sb.append(".pin-box{background:#0c1527;border:1px solid #2f4b7c;border-radius:12px;padding:12px;margin:12px 0}");
        sb.append(".pin-lbl{font-size:12px;color:#8fa6cc;letter-spacing:1px}");
        sb.append(".pin-val{font-size:38px;font-weight:700;letter-spacing:8px;color:#4fd1c5;font-family:monospace;margin-top:4px}");
        sb.append(".qr-wrap{display:inline-block;background:#ffffff;padding:10px;border-radius:12px;margin:12px 0}");
        sb.append(".meta{text-align:left;background:#0e172a;border-radius:10px;padding:12px;margin-top:12px;font-size:13px;line-height:1.7;word-break:break-all}");
        sb.append(".k{color:#8fa6cc;display:inline-block;min-width:84px}");
        sb.append(".v{color:#eef4ff;font-family:monospace}");
        sb.append("a.uri{color:#63b3ed;text-decoration:none;word-break:break-all}");
        sb.append(".badge{display:inline-block;padding:2px 10px;border-radius:999px;background:#1e3a5f;color:#90cdf4;font-size:12px}");
        sb.append(".foot{margin-top:14px;font-size:12px;color:#7488aa}");
        sb.append("</style></head><body><div class=\"card\">");
        sb.append("<h1>VW Touareg Huawei HiCar v2.0</h1>");
        sb.append("<div class=\"sub\">无线配对码与离线扫码连接 <span class=\"badge\">");
        sb.append(escapeHtml(info.state)).append("</span></div>");

        if (!info.filePresent || (info.pin.length() == 0 && info.qrUrl.length() == 0)) {
            sb.append("<div class=\"pin-box\"><div class=\"pin-lbl\">状态</div>");
            sb.append("<div class=\"pin-val\" style=\"font-size:20px;letter-spacing:1px\">等待无线服务就绪</div></div>");
            sb.append("<div class=\"meta\">");
            sb.append("<div>未检测到有效无线配对信息 (<code>").append(escapeHtml(DEFAULT_INFO_PATH)).append("</code>)。</div>");
            sb.append("<div>请确认扶手箱 <code>0BDA:8771</code> 双模蓝牙棒已插稳且 <code>touareg_hicard v2.0</code> 正在运行，页面每 5 秒自动刷新。</div>");
            sb.append("</div>");
        } else {
            sb.append("<div class=\"pin-box\"><div class=\"pin-lbl\">6 位无线配对码 (PIN)</div>");
            sb.append("<div class=\"pin-val\">").append(escapeHtml(info.pin.length() > 0 ? info.pin : "------")).append("</div></div>");

            if (qrSvg != null) {
                sb.append("<div class=\"qr-wrap\">").append(qrSvg).append("</div>");
                sb.append("<div class=\"sub\" style=\"margin:4px 0 8px\">使用华为手机 HiCar 扫码直接配对 · ")
                  .append(escapeHtml(qrMeta)).append("</div>");
            }

            sb.append("<div class=\"meta\">");
            sb.append("<div><span class=\"k\">蓝牙 MAC:</span> <span class=\"v\">")
              .append(escapeHtml(info.btMac.length() > 0 ? info.btMac : "N/A")).append("</span></div>");
            if (info.bcm0Ip.length() > 0 || info.bcm0Channel.length() > 0) {
                sb.append("<div><span class=\"k\">5GHz SoftAP:</span> <span class=\"v\">")
                  .append(escapeHtml(info.bcm0Ip.length() > 0 ? info.bcm0Ip : "10.174.189.1"));
                if (info.bcm0Channel.length() > 0) {
                    sb.append(" (Ch ").append(escapeHtml(info.bcm0Channel)).append(')');
                }
                sb.append("</span></div>");
            }
            if (info.qrUrl.length() > 0) {
                String escUrl = escapeHtml(info.qrUrl);
                sb.append("<div><span class=\"k\">配对链接:</span> <a class=\"uri\" href=\"")
                  .append(escUrl).append("\">").append(escUrl).append("</a></div>");
            }
            sb.append("</div>");
        }

        sb.append("<div class=\"foot\">VWHicarBridge v2.0.0 · 纯离线本地生成 · 绝不输出任何 Wi-Fi 密码</div>");
        sb.append("</div></body></html>");
        return sb.toString();
    }
}
