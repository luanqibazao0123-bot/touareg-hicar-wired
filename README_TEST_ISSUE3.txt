Issue #3 & #1 combined temporary test package (v2.0.12-issue3-r5). Not a formal release. Do not merge into main.
Base: test/issue3 (e4706d0, v2.0.12-issue3-r4).

Changes in v2.0.12-issue3-r5:
  1. Reconnect fullscreen [59,16] persistence fix (VWHicarBridge.jar):
     - Root cause proven by r4 logs (hicar_logs_20261227_04.zip):
       * Connection #1 (+150.853s) received setCropping(0,59) dst=(423,173,1276x570),
         armed centeredCropPromoted=true, promoted showDisplayables(0,[16,59]) -> [59,16],
         and reasserted [59,16] + (240,80,1672x748). Real-car test confirmed TRUE FULLSCREEN!
       * On disconnect #1 (+524.691s), setVirtualHiCarActive(false) restored [16,59] AND
         cleared centeredCropPromoted=false.
       * On Connection #2 (+702.385s) and #3 (+793.894s), VW HMI's CachingDisplayManager
         cached displayable 59's crop from Connection #1 and SKIPPED calling setCropping(0,59),
         calling only showDisplayables(0,[16,59]). Because centeredCropPromoted had been wiped,
         r4 did NOT promote [16,59] -> [59,16] while displaymanager kept dst=(240,80,1672x748),
         reproducing the r3 4-side peephole clip!
     - Fix:
       * Added sticky per-boot unitHasCenteredCarlifeBox (and saved rawCenteredDstX/Y/W/H),
         cleared ONLY if a real non-centered fullscreen setCropping arrives (never cleared on
         session disconnect).
       * On every reconnect (setVirtualHiCarActive(true)), re-arms centeredCropPromoted=true
         automatically so showDisplayables(0,[16,59]) promotes -> [59,16] even when HMI skips
         setCropping(0,59), followed by 80ms reassert of [59,16] + (240,80,1672x748).
       * If /tmp/hicar_no_dm_front or /tmp/hicar_no_crop_fix is enabled after first connect,
         restores [16,59] AND raw centered dst (423,173,1276x570) so it never stays stuck in r3 clip.
       * Added unit_centered_carlife_box to hicar_touch_probe.state.
       * Preserves instant 0ms overlay/popup/climate/RVC/power-off yield back to [16,59],
         and keeps #2 / #4 fullscreen cars strictly on OEM [16,59] Z-order.
  2. Unchanged / honest status on open items (touareg_hicard bumped to v2.0.12-issue3-r5):
     - Wired STS code=17 (HarmonyOS 7.0 / HiCar 15.2.0.255): still returns code=17 and ignores
       forced has_pin=true + pin_code while the phone retains its old record. No deviceId rotation
       or trust.json wipe applied.
     - Call audio / mic1 observation from r4 logs (not modified in r5; needs dedicated capture
       route diagnostics): on conn #1 during calls mic1 SETUP returned ephemeral server_port and
       no TCP client connected (while call_rx=344 arrived on MPL8 conn=167 with tel=0); on conn
       #2/#3 mic1 connected on port 7202 and opened /dev/snd/MIC6 but logged peak=0 on every block.
       Also hfp_yield(session) disconnects OEM BT HFP during active projection.

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - NOT yet tested on a real vehicle.
