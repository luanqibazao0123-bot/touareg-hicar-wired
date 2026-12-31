Issue #3 & #1 combined EXPERIMENTAL test package (v2.0.12-issue3-r11). Not a formal release. Do not merge into main.
Base: test/issue3 (f06f411, v2.0.12-issue3-r10).

CHANGES in v2.0.12-issue3-r11 (NOT yet real-car verified; built for LittonPeng r10 retest):
  1. Enable OEM BT HFP passthrough by default (src/hicar_audio.c):
     - Log evidence (hicar_logs_20261231_01.zip, r10):
       * /mnt/persist_new/vw_hicar/ only contained code17_rotated_id, trust.json, and
         trust.json.bak_code17 (NO no_session_hfp_yield flag).
       * Both sessions ran "hfp_yield(session) Tier1a DSIBluetooth disconnectService mac=***7A:A3
         mask=0x2" -> act=0x10022 -> 0x10000 (hfp=none), disconnecting OEM BT HFP.
       * During the cellular call (00:05:38~00:07:17, callState=2, ~99s), phone sent zero USB call
         downlink (tel=0, tel_KB=0, call_rx=0, tpeak=0) and tore down mic1 after ~7.4s (00:05:47),
         forcing call audio onto the phone mic and speaker.
     - au_hfp_passthrough_enabled() now defaults to true (keeps OEM BT HFP connected across HiCar
       sessions and skips call-edge hfp_yield when call_voice_rx_frames < HICAR_AUDIO_CALL_TEL_MIN_FRAMES).
     - Escape hatch to restore legacy session-level HFP yield:
       touch /tmp/hicar_force_session_hfp_yield (or /mnt/persist_new/vw_hicar/force_session_hfp_yield).
     - Does NOT touch already-verified fixes: XiaoYi :6036/mic/route (peak up to 30000 in r10),
       touch anti-double-tap state machine, WeChat/VoIP unmute, STS code=17 rotation, fullscreen [59,16].
     - Note on missing phone icon: DMSDP DeviceInfo (101, 377 B), ServiceReq (104, mask=0x0000031F),
       ServiceInfo (102: display1/speaker1/mic1), and virtualModem (type=523) are unchanged from r4..r10.
       No icon/service declaration was removed in r9/r10. Keeping OEM BT HFP connected addresses the
       OEM BT phone side; if the phone icon is still missing inside HiCar UI, further photo/info is needed.

CHANGES retained from v2.0.12-issue3-r10 (real-car verified by LittonPeng on r10):
  1. Built-in :6036/mic/route endpoint & daemon port fix (fixes XiaoYi peak=0 when no :6039 service is installed):
     - Log evidence (hicar_logs_20261230_01.zip, r9): all 5 XiaoYi activations logged
       "MIC route start dev=/dev/snd/MIC6 conn=169 via :6039 -> http=-1 ok=0 resp=<empty>",
       "MIC capture ready dev=/dev/snd/MIC6 route_conn=0", and "MIC uplink stats: blocks=50 peak=0".
       Only VWHicarBridge AudioFocusServer (:6036) was listening; port :6039 was absent.
     - Added pure-uplink GET /mic/route?op=<start|stop>&conn=<169|159|113> to VWHicarBridge (:6036)
       (requestConnection only, NEVER fadeToConnection; 403 allowlist, 409 yield during call/speech,
       50s safety fuse, clean release on stop/errorConnection guards, status JSON micRoute fields).
     - Switched src/hicar_audio.c mic route control from :6039/action=* to :6036/op=* with a 30ms
       settle delay after route activation (escape valve retained: /tmp/hicar_no_mic_route).
  2. Touch anti-double-tap state machine (src/main.c on_veh_touch):
     - Note: quiet_log=true prevented raw PRESS/TAP sequence capture in hicar_logs_20261230_01.zip,
       but logs confirmed listeners=1->1, events_two_finger=0, udp_err=0.
     - Source code audit found a deterministic bug vs. the proven P2878 touch contract (same platform
       fix verified in touareg-iccoa): P2878 sends PRESS(4,g1=1) -> TAP(1,g1=0) for single taps, and
       on_veh_touch previously emitted TOUCH_DOWN + TOUCH_UP unconditionally on TAP even when
       prev_fingers == 1 (causing a double TOUCH_DOWN per tap on soft keyboards).
     - Fixed to handle terminal packets (g1<=0 or type in {1,2,3,12,17,19,20,21}): send only TOUCH_UP
       when a finger is already down, synthesize DOWN+UP only for isolated TAP with prev_fingers==0,
       safely unwind two-finger state, and never leak orphan TOUCH_UP.

CHANGES retained from v2.0.12-issue3-r7 .. v2.0.12-issue3-r9:
  1. [r7] Wired ncm0 PF-whitelist port reservation (src/hicar_dmsdp.c):
     - Stock ncm0 PF permits TCP 7200:7202 + 25010 and UDP 7203:7205.
     - When OEM EXLAP occupies bind_ip:25010, speaker1 automatically switches to UDP 7204
       (verified 200 OK in 9 ms on HiCar 15.2.0.255), reserving TCP 7202 exclusively for mic1
       so mic1 no longer falls back to blocked ephemeral ports (e.g. 49468/49466).
     - Adds dmsdp_tcp_port_available() probe, ephemeral-port WARN log in dmsdp_start_mic(),
       and escape valve: touch /tmp/hicar_wired_spk_tcp_always
  2. [r7] MIC6 / MIC3 uplink DSP route coordination (src/hicar_audio.c):
     - mic_capture_worker_main() requests 127.0.0.1:6039/mic/route?action=start&conn=169
       (conn=159 for MIC3 fallback) before opening ALSA capture, and always sends action=stop
       in cleanup: on every exit path.
     - Fixes all-zero mic1 uplink capture (real-car peak: 0 -> 24500~30000).
     - Escape valve: touch /tmp/hicar_no_mic_route
  3. [r8] WeChat / VoIP call downlink unmute + RTP routing diagnostics (src/hicar_audio.c, src/hicar_dmsdp.c):
     - Real-car RTP trace on HiCar 15.2.0.255 revealed interleaved trailer-bus streams:
         ssrc=0x001003F0 usage=16 bus_id=1008 trailer=8 norm=8 (media / WeChat downlink)
         ssrc=0x000203E9 usage=2  bus_id=1001 trailer=1 norm=1 (call control / silence frame)
     - Because has_trailer_bus bypassed SSRC usage routing into music_bus, call_duplex mode
       previously hard-muted music_gain_q8=0 (peak=0).
     - Fix: keep music_bus audible at 204/256 (-2 dB) during call_duplex whenever voice_bus
       and ring_bus are empty; immediately mute music_bus to 0 once voice_bus/ring_bus carries
       call audio (zero echo regression on phones that separate call audio properly).
     - Real-car downlink peak during WeChat call: 0 -> 15985~21480 (err=0, write_err=0).
     - Adds rate-limited RTP trailer/SSRC route change logs (max 24 entries each).
  4. [r9] Persistent OEM BT HFP passthrough for cellular calls (src/hicar_audio.c):
     - Added au_hfp_passthrough_enabled() checking both /tmp/hicar_no_session_hfp_yield and
       persistent /mnt/persist_new/vw_hicar/no_session_hfp_yield (survives reboot).
     - When enabled, skips BOTH session-entry hfp_yield?mode=session AND call-edge
       hfp_yield?mode=call (when call_voice_rx_frames < HICAR_AUDIO_CALL_TEL_MIN_FRAMES),
       preventing VWHicarBridge (:6036) from disconnecting OEM BT HFP (conn=106).
     - Real-car verified after soft reboot: "Session BT HFP yield skipped (HFP passthrough enabled)",
       OEM BT HFP stays connected, cellular calls play over car speakers/mic when Bluetooth is selected.

Real-car verification summary (HUAWEI Pura X Max, HiCar 15.2.0.255, no 0BDA:8771 dongle):
  - STS passwordless reconnect & 60fps H.264 display: PASS (code=17 recovered by r6 identity rotation).
  - Music playback (speaker1 UDP 7204): PASS (aac_dec advancing, err=0, write_err=0).
  - Voice assistant / mic1 uplink (TCP 7202 + MIC6 conn=169): PASS (peak=24500~30000).
  - WeChat VoIP call (bidirectional): PASS (downlink peak=15985~21480, uplink peak=3906~30000).
  - Cellular call (callState=2): OEM BT HFP stays connected when HFP passthrough flag is present;
    user currently needs to tap Bluetooth once on the car/phone dialer because DMSDP DeviceInfo (101)
    still advertises the rotated BT MAC rather than the OEM BT MAC (planned follow-up).

Retained from v2.0.12-issue3-r6:
  - Experimental wired STS code=17 identity rotation & targeted trust prune (disable via
    touch /tmp/hicar_no_code17_id_rotate).
  - Sticky unitHasCenteredCarlifeBox reconnect fullscreen [59,16] fix in VWHicarBridge.jar.

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - Real-car verified on wired HUAWEI Pura X Max (15.2.0.255); NOT yet regression-tested on wireless
    0BDA:8771 or other phone models / HarmonyOS 3.x-4.x.
