Issue #3 temporary test package (v2.0.12-issue3-r2). Not a formal release. Do not merge into main.
Base: test/issue3 (ce6b911, v2.0.12-issue3).

Changes in v2.0.12-issue3-r2:
  1. Touch unresponsive in BigTile fixed (VWHicarBridge.jar):
     - Logs from Mate 60 Pro (HarmonyOS 7.0 / P2878) confirmed [16,59] landed in Cm_429C BigTile
       rect=(423,173,1276x570) viewState=2, causing TouchProbeManager to block all touch in OBS mode
       (blockedBy=overlay:bigtile_passthrough, events_total=128, events_swallowed=0, events_passed=128).
     - Touch inside the [16,59] crop rect is now interactive by default in BigTile mode.
       Outside the crop rect, top bar, bottom climate bar (y>=830), popups, reverse camera, and ESAM
       overlays still pass through untouched.
     - Escape hatch: create /tmp/hicar_bigtile_passthrough to revert to passthrough OBS mode.
  2. One-shot BigTile -> Fullscreen auto-promotion (VWHicarBridge.jar):
     - On initial connect (within 1.2s..8.0s after startService), if [16,59] confirms active while
       still stuck in VIEW_STATE_BIGTILE (viewState=2) with no overlay, CarlifeNativeHost issues a
       one-shot CIO ShowContent(HMI_SMARTPHONEINTEGRATION) promote request.
     - Never hijacks the user later if they manually switch back to BigTile.
     - Adds stage/vs/rect logging to setMode/responseModeChange and bigtile_promote_sent to state snapshot.
  3. Wired STS code=17 diagnostics & repair observation (touareg_hicard):
     - Logs from v2.0.12-issue3 proved self-heal DID trigger (3/3 forced has_pin=true + pin_code=123456),
       but Mate 60 Pro (HiCar 15.2.0.255) ignored has_pin=true and insisted on STS M17.
     - After fresh PAKE re-pair (deleting car pairing on phone), selfId/selfPubFp/peerId/peerPubFp
       matched 100% on reconnect, yet STS M17 (pkg='com.huawei.hicar' st='SFXTEST') still received
       0x8080 inform_error code=17 within 24..84ms (not code=26 decrypt error).
     - Added privacy-safe local Ed25519 self-verification (selfVerify=1/0, carSigFp) and M17/M1/oper1
       JSON schema diagnostics (keys, value types, authForm, version) plus explicit warning when the
       phone ignores forced has_pin=true and still sends STS M17.
     - Keeps /tmp/hicar_no_sts_code17_repair escape hatch, 3-attempt cap, and zero unverified trust writes.

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - NOT yet tested on a real vehicle.
