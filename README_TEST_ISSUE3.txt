Issue #3 & #1 combined temporary test package (v2.0.12-issue3-r3). Not a formal release. Do not merge into main.
Base: test/issue3 (ec68f4e, v2.0.12-issue3-r2).

Changes in v2.0.12-issue3-r3:
  1. Fullscreen viewport fix (VWHicarBridge.jar, restoring/extending test/issue4 proven path):
     - Regression audit across main v2.0.11, test/issue1, test/issue2, test/issue4, and test/issue3 r1/r2
       confirmed r2's one-shot CIO promote did NOT break fullscreen; rather, P2878 Cm_429C gives
       different setCropping(0, 59) viewports on different cars:
         * Issue #2 (Mate 70 Pro+): dst=(240,84,1680x751) fullscreen natively
         * Issue #4 (Pura X View):  dst=(395,80,1525x720) shifted fullscreen (fixed in test/issue4)
         * Issue #1 (Mate X8) & Issue #3 (Mate 60 Pro): dst=(423,173,1276x570) centered small frame
     - Removed r2's ineffective one-shot CIO ShowContent promote (which only blinked screenOwner 2->1->2
       without resizing Cm_429C) and restored the clean main activation flow.
     - Brought in test/issue4's proven setCropping(0, 59) normalization (active ONLY when our virtual
       HiCar session is active; never touches OEM CarPlay / ICCOA) and extended it to also normalize
       centered small CarLife frames (423,173,1276x570 -> 240,80,1672x748, expanding clipped src=(0,0,<1672x<748)
       to (0,0,1672x748) so edges like the safety disclaimer text are no longer cut off).
     - Logs full raw src=(...) dst=(...) on every setCropping(0, 59) call.
     - Escape hatch: create /tmp/hicar_no_crop_fix to restore raw OEM cropping.
  2. Touch in BigTile preserved (VWHicarBridge.jar):
     - Keeps r2's verified BigTile interactive touch fix (default ON inside crop rect; escape hatch
       /tmp/hicar_bigtile_passthrough) so both Issue #3 (already confirmed working) and Issue #1
       (safety disclaimer checkbox/confirm button) work cleanly even if crop fix is opted out.
  3. Unified wired STS code=17 self-heal & diagnostics (touareg_hicard):
     - Unified on test/issue3 default-ON wired self-heal (escape hatch /tmp/hicar_no_sts_code17_repair,
       3-attempt cap; Issue #1's older v2.0.12-test had it OFF by default).
     - Verified byte-level: serviceType=SFXTEST does NOT enter the Ed25519 signing transcript
       SHA-256(selfX25519Pub||selfId||peerX25519Pub||peerId). With selfVerify=1 and peer returning
       code=17 (not code=26 decrypt error), X25519/HKDF/AES-GCM all match; failure is on phone-side
       HiCar 15.2.0.255 signature verification (whereas Issue #2 HiCar 14.2.0.400 uses CarDevice
       with m17Sid==defSid and succeeds).
     - Does NOT rotate deviceId or wipe trust.json (avoiding duplicate phone entries and breaking older
       phones that auto-reconnect cleanly).
     - Adds privacy-safe digestFp, authForm, and rootKeys diagnostics to STS M17 logs (zero wire changes).

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - NOT yet tested on a real vehicle.
