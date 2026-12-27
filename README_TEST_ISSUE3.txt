Issue #3 & #1 combined temporary test package (v2.0.12-issue3-r4). Not a formal release. Do not merge into main.
Base: test/issue3 (402d620, v2.0.12-issue3-r3).

Changes in v2.0.12-issue3-r4:
  1. Unclipped fullscreen fix for stock unpatched Cm_429C.jxe (VWHicarBridge.jar):
     - Root cause proven by r3 photo + logs (hicar_logs_20261227_03.zip) & P2878 firmware analysis:
       * r3's setCropping(0, 59) rewrite DID expand Displayable 59 to (240,80,1672x748)
         (src was already 0,0,1672x748).
       * However, on units with stock unpatched skin3/viewhandler.zip Cm_429C.jxe (Issue #3 & #1),
         Displayable 16 (HMI layer) sits ON TOP of Displayable 59 in showDisplayables(0, [16,59])
         and only punches a 1276x656 transparent cutout (with the visible thin grey border frame
         cropping the 1672:748 image to 1276x570 at (423,173)).
       * As a result, expanding 59 behind 16 caused all 4 edges to be clipped by 16's peephole:
         left 183px, top 93px, right 213px, bottom 85px.
       * By contrast, Issue #2 (240,84,1680x751) and Issue #4 (395,80,1525x720) already had
         fullscreen cutouts on Displayable 16 with no grey border frame.
     - Pure in-memory fix (zero flash/skin3 modification!):
       * When centered-small (423,173,1276x570) is rewritten to (240,80,1672x748), HmiViewProbe
         also promotes showDisplayables(0, [16,59], sid) -> [59,16] (placing video Displayable 59
         in front of HMI 16 strictly inside 240,80,1672x748, leaving OEM left dock, top bar, and
         bottom climate bar 100% uncovered) and reasserts showDisplayables + setCropping 80ms later
         (matching the proven P2878 DisplayBridge.java sequence).
       * Instant 0ms yield back to [16,59] on ANY popup / speech / parking/RVC / climate panel /
         seat pushup / GridMenu / backlight-off / power-off / disconnect / CarPlay or ICCOA yield,
         and automatic restore to [59,16] when overlays clear.
       * Never alters [16,17] (RVC) or non-{16,59} displayable arrays.
       * Never alters Z-order on Issue #2 normal fullscreen or Issue #4 shifted fullscreen cars.
     - Escape hatches:
       * /tmp/hicar_no_dm_front: disable [59,16] front promotion AND leave centered-small unclipped
         at (423,173,1276x570) (safe r2 fallback; never regresses into r3 peephole crop).
       * /tmp/hicar_no_crop_fix: disable both setCropping normalization and [59,16] promotion.
       * /tmp/hicar_bigtile_passthrough: revert BigTile touch back to passthrough.
     - Added dm_front_enabled, dm_front_active, centered_crop_promoted to hicar_touch_probe.state.
  2. BigTile / fullscreen touch preserved (VWHicarBridge.jar):
     - Keeps r2/r3 verified interactive touch inside the active crop rect (0 regression).
  3. Wired STS code=17 diagnostics & self-heal (touareg_hicard, bumped to v2.0.12-issue3-r4):
     - r3 diagnostics (hicar_logs_20261227_03.zip) confirmed:
       authForm=0, op=2, ver=1.0.0/1.0.0, keyLenType=str, peerUtType=str,
       rootKeys=[authForm,message,payload],
       keys=[challenge,epk,operationCode,version,pkgName,serviceType,peerAuthId,peerUserType,keyLength],
       selfVerify=1, selfPubFp/peerPubFp/paidMatch=1 unchanged before & after PAKE M3.
     - Phone (HarmonyOS 7.0 / HiCar 15.2.0.255) still returns inform_error code=17 (not code=26)
       and ignores forced has_pin=true + pin_code as long as its local pairing record exists.
     - Root cause remains HiCar 15.2.0.255 phone-side proof verification (unfixed in r4);
       intentionally does NOT rotate deviceId or wipe trust.json.

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - NOT yet tested on a real vehicle.
