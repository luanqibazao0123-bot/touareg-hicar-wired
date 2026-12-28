Issue #3 & #1 combined EXPERIMENTAL temporary test package (v2.0.12-issue3-r6). Not a formal release. Do not merge into main.
Base: test/issue3 (4c8e2d4, v2.0.12-issue3-r5).

EXPERIMENTAL CHANGE in v2.0.12-issue3-r6 (user-approved):
  - Wired STS code=17 identity rotation + targeted trust prune:
    * Trigger is conservative: ONLY in wired mode, ONLY AFTER the phone ignores r5's
      forced has_pin=true + pin_code re-pair response AND returns 0x8080 inform_error
      code=17 again while waiting for STS M18. Never fires on the first code=17 or
      in wireless mode.
    * Action:
      1. Saves a one-time backup of trust.json to trust.json.bak_code17 (if not present).
      2. Prunes ONLY the failing peer's record and the old self identity record from
         trust.json (leaves other paired phones untouched) and saves atomically.
      3. Rotates to a fresh locally-administered unicast BT MAC (02:xx:xx:xx:xx:xx,
         avoiding 00:00:00:00:00:00 / 02:00:00:00:00:00 / current MAC) and derives a
         new HiCar deviceId, persisted separately in /mnt/persist_new/vw_hicar/code17_rotated_id
         (never overwrites user identity.conf).
      4. Pushes the new identity into usb_ncm (carInfo rebuilt dynamically before each
         send), dmsdp, nearby, and auth engines, and tears down the failed session so
         the next reconnect presents the new identity as a fresh head unit.
    * Safeguards & escape valve:
      - Capped at 3 rotations per boot for the same peer with a 20s cooldown.
      - Resets counters and logs "[EXP-R6] code=17 identity rotation RECOVERED" upon
        successful reconnect.
      - Disable immediately (without reflashing) via: touch /tmp/hicar_no_code17_id_rotate
      - Reflashing r5 ignores code17_rotated_id and automatically reverts to base identity.
  - Known risks:
    * EXPERIMENTAL: may accumulate duplicate car entries on the phone or disturb first-time
      pairing / other phones if triggered repeatedly. NOT yet verified on a real vehicle.

Retained from v2.0.12-issue3-r5:
  - Sticky unitHasCenteredCarlifeBox reconnect fullscreen [59,16] fix in VWHicarBridge.jar
    (confirmed fixed on real car in Issue #3 comment 8141263098).
  - Unchanged: call audio / mic1 observation (not modified in r6).

Notes:
  - Does NOT bundle skin_pack/icon_on_mirrorlink (App-Connect HiCar icon is a separate skin patch).
  - NOT yet tested on a real vehicle.
