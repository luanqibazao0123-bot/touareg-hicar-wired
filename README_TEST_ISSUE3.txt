Issue #3 temporary test package (v2.0.12-issue3). Not a formal release. Do not merge into main.
Base: v2.0.11 (222efec).
Changes:
  1. Wired-only STS inform_error code=17 self-healing (enabled by default; disable via /tmp/hicar_no_sts_code17_repair).
     When a wired HiCar peer (e.g., HarmonyOS 7 / HiCar 15.2.0.255) replies 0x8080 code=17 during STS_WAIT_M18,
     the next wired oper_type=1 from the same peer answers has_pin=true + 6-digit pin_code to trigger PAKE re-pair.
     Strictly isolated from wireless mode, capped at 3 consecutive attempts per peer, and never writes trust.json
     from unauthenticated STS M17.
  2. Privacy-safe diagnostics for PAKE M1, PAKE M3, STS M17, 0x8080 inform_error, and HiSight UIBC capability negotiation.
  3. Live USB log export (system_snapshot.txt) now records /mnt/system/img_ver.txt and /mnt/persist_new/img_ver.txt.
Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - Does NOT disable bigtile_passthrough.
  - Host tests (7/7 C11 suites + 1334 Java 1.4 assertions), QNX 6.6 ARMv7 cross-compile (153/153 symbols),
    and USB ModKit audit (SWDL SHA-1, POSIX, LF, Java 1.4, privacy) all passed.
  - NOT yet tested on a real vehicle.
