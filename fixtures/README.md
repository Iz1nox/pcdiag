# Fixtures

Test data for check logic (PLAN.md sections 2 and 11). Each JSON file
describes one fake machine for `pcdiag_core::mock::MockMachine`.

Rules:

- Domain fixtures come only from the AD lab (fictitious names from the
  mockups: `firma.local`, `DC01`, `fs01`, `PC-KSIEGOWA-07`, `a.nowak`).
- Fixtures captured on a real computer go through
  `cargo xtask redact-fixture <file>` and are reviewed before commit.
- The `fixtures_are_redacted` test must pass.

## Sources

| File | Source |
|---|---|
| `storage/healthy.json` | synthetic: two drives with plenty of free space |
| `storage/low_space.json` | synthetic: system C: 8.4 GB of 237 GB (fail), data D: 28 GB of 931 GB (warning, under the 50 GB cap), E: 40% |
| `storage/thresholds.json` | synthetic: exact percent edges on data drives (10%, 9.9%, 5%, 4.9%) plus drives without size; system drive Z: is not listed |
| `storage/large_drives.json` | synthetic: system 2 TB with 180 GB free (ok), data 4 TB with 300 GB (ok), 1 TB with 40 GB (warning), 1 TB with 9 GB (fail) |
| `storage/small_system_drive.json` | synthetic: system 64 GB with 7 GB free (warning from the 15 GB floor) |
| `storage/wmi_broken.json` | synthetic: WMI unavailable |
| `system/info.json` | synthetic: Windows 11 24H2 build 26100.2605, fictitious "Contoso Computers Model 5000", 16 GiB RAM, 6-core CPU, booted 2 d 2 h 30 min 15 s before "now"; registry ProductName left at the misleading "Windows 10 Pro" |
| `system/info_minimal.json` | synthetic: only Win32_OperatingSystem without boot time; computer system denied, no CPU rows, no registry |
| `system/wmi_broken.json` | synthetic: Win32_OperatingSystem unavailable |
| `domain/membership_ok.json` | synthetic, mockup names: PC-KSIEGOWA-07 in firma.local, OU Komputery/Ksiegowosc (to be replaced by lab captures before M3) |
| `domain/membership_no_dc.json` | synthetic, mockup names: same computer, no domain controller answers the OU lookup |
| `net/healthy.json` | synthetic: Ethernet 192.0.2.10, gateway answers, NCSI DNS and HTTP as expected |
| `net/vpn_and_wifi.json` | synthetic: VPN tunnel listed first with on-link gateway 0.0.0.0, then a working Wi-Fi |
| `net/apipa.json` | synthetic: Ethernet down, Wi-Fi up with only an APIPA address |
| `net/no_link.json` | synthetic: every adapter down |
| `net/gateway_silent.json` | synthetic: gateway does not answer ping, the rest works |
| `net/dns_failed.json` | synthetic: DNS query times out (no HTTP entry: the check must not try it) |
| `net/portal.json` | synthetic: NCSI HTTP answered with a redirect to a login page |
| `net/no_internet.json` | synthetic: NCSI HTTP cannot connect, no proxy configured |
| `net/proxy_only.json` | synthetic: as above, but the user has a proxy configured |
| `system/uptime_3_days.json` | synthetic: booted 3 days before "now" (both times from WMI) |
| `system/uptime_40_days.json` | synthetic: booted 40 days before "now" |
| `system/reboot_none.json` | synthetic: three delete-only boot file operations (like the 13 seen on the developer PC), same computer name |
| `system/reboot_pending.json` | synthetic: Windows Update and CBS flags, one file replacement, computer renamed from PC-OLD |
| `memory/healthy.json` | developer PC, memory sizes only (no identifying data): 32 GB RAM half used, 13.5 GB page file |
| `drivers/problems.json` | first row from the developer PC (XBOX Synthetic Gamepad Bus, code 10; the device id names no machine), the rest synthetic: disabled camera (22), missing driver (28), disconnected USB drive (45) |
| `security/firewall_on.json` | developer PC as returned by the WMI probe: all three profiles on, no other firewall |
| `security/defender_on.json` | developer PC as returned by the WMI probe: Defender on, real-time protection on, definitions 0 days old |
| `storage/disks_healthy.json` | developer PC as returned by the WMI probe, serial numbers not queried: two healthy NVMe SSDs; SMART query not supported (0x8004100C) |
| `power/no_battery.json` | developer PC (desktop): Win32_Battery empty |
| `power/battery_worn.json` | synthetic laptop: 57 Wh design, 29.64 Wh full charge (52%), 64% charged; to be checked against a real laptop |
| `updates/recent.json` | developer PC as returned by the WMI probe: five hotfixes, newest 2026-12-15, service Manual/Running |
| `updates/cbs_rollup.json` | synthetic, modelled on the lab client (PC-KSIEGOWA-07): CBS cumulative update 26100.9457 installed 2026-09-13 (as measured there), plus a superseded and a not-installed one; the WMI hotfix row is never read |
| `stability/crashes_none.json` | developer PC: the one Kernel-Power 41 / EventLog 6008 pair in the log (2026-10-18), older than 30 days; data values other than BugcheckCode replaced; time zone rules (Central Europe) as WMI reports them; empty Minidump folder |
| `stability/crashes_mixed.json` | synthetic, in the event shapes seen on the developer PC: a power loss on 2026-12-02 and a 0x9F blue screen on 2026-12-10 (Kernel-Power 41 + 6008 + BugCheck 1001), its minidump and an older one |
| `stability/app_crashes.json` | synthetic, in the event shapes seen on the developer PC (Application Error 1000, Application Hang 1002, plus the foreign HidHideWatchdog 1000 and Winlogon 1002 found there) |
| `integrity/cbs_clean.json` | developer PC: the TrustedInstaller start and stop lines of CBS.log, no SFC/DISM entries |
| `integrity/cbs_corrupt.json` | synthetic, in the line formats sfc /scannow and DISM write: two files SFC could not repair, one it repaired, store damage DISM could not fix |
| `startup/programs.json` | synthetic, in the shapes seen on the developer PC: Run, WOW6432Node Run, RunOnce, both Startup folders with desktop.ini, StartupApproved flags 01/02/03/06 and a leftover approval without a program |
| `time/ntp_38s_ahead.json` | developer PC: W32Time NTP with time.windows.com,0x9, service stopped/manual, SNTP answer measured by the probe (clock 38.1 s ahead, matches w32tm /stripchart); the server address replaced with 203.0.113.9 |
| `net/wifi_disconnected.json` | developer PC as returned by the probe: one Wi-Fi 6E adapter, not connected (the PC uses Ethernet) |
| `net/wifi_strong.json` | synthetic: the same adapter connected on 5 GHz channel 36 at -56 dBm; the connected path is not yet checked on real hardware |
| `domain/dc_ok.json` | synthetic healthy lab, mockup names on 192.0.2.0/24: PC-KSIEGOWA-07 (192.0.2.50) in firma.local, DC01 at 192.0.2.10 in site Warszawa answering DNS (SRV), SNTP, LDAP (LDAPS unavailable) and every DC port; secure channel working (queried; verification refused without admin rights); a.nowak logged on with a TGT and two service tickets; domain network profile; SYSVOL and NETLOGON readable; clock 2026-12-18 09:00 UTC+1. Every domain check is OK on it (to be replaced by lab captures) |
| `gpo/lab_ok.json` | AD lab, client PC-KSIEGOWA-07 logged on as a.nowak, 2026-12-19 after `gpupdate` (checkpoint "sprawny-gpo"): the `Group Policy\State` keys of the computer and of a.nowak and `Group Policy\Status\...\GPExtensions` from `reg export`, and every System (GroupPolicy) and `Microsoft-Windows-GroupPolicy/Operational` event since 18:50 local time (manual runs, the blocked port 389 scenario with 1129/7017/7326, the three test GPOs), built from the dumps by a script. Changes: a.nowak's lab SID replaced with `S-1-5-21-1000-1000-1000-1101`; events of the accounts used to install the VM dropped. Set by hand: the clock (2026-12-19 19:20 UTC+1, a few minutes after the dumps), the boot time (18:40; the lab did not record it) and the `gpt.ini` of the three applied GPOs in SYSVOL (only `Version=`, the values the lab client read on 2026-12-21: 1, 4 and 131072; the files were not captured), and the names of the three client side extensions under `Winlogon\GPExtensions`, as Windows 11 registers them (Registry has no name there; not captured). The dumps were read as an administrator: a user who is not one cannot read the Operational log, which tests simulate with `event_errors`. The Application log had no Group Policy Preferences events (they log only failures) |
| `gpo/lab_no_fs01.json` | AD lab, the same client and dumps, 2026-12-21: the DNS alias `fs01` removed on DC01, Z: disconnected, a.nowak logged off and on again. Group Policy Drive Maps failed to map Z: to `\\fs01\dane` (Application 4098 and 4117, 0x80070040) while the Operational log (5016) and the registry `Status` called the run a success. Holds the `Group Policy\State` and `Status` keys, the System and Operational Group Policy events and the Application `Group Policy *` events since 17:00 local time, built by the same script with the same SID replacement. Set by hand as in `lab_ok.json`: the clock (17:30, the time of the dumps), the boot time (unchanged from `lab_ok.json`: the VM was resumed from a running checkpoint, Operational 4115 shows no boot), `gpt.ini` and the extension names |
| `gpo/lab_no_gpt.json` | AD lab, 2026-12-21, from the checkpoint "sprawny-gpo": "Authenticated Users" taken off the SYSVOL folder of "Ksiegowosc - dyski" (inheritance turned off first), then `gpupdate /force` as a.nowak. System 1058 (ErrorCode 5, its `FilePath`) and Operational 7017 (`%%4132`, the same file); the registry `Status` and 8005 still say 0. Same dumps, script and SID replacement as above, events since 18:00 local time. Set by hand: the clock (18:16), the boot time (as above), the extension names, and `gpt.ini`, readable for two GPOs and `access_denied` for "Ksiegowosc - dyski", as pcdiag read them in the lab |
| `gpo/lab_no_dc.json` | AD lab, 2026-12-21, from the checkpoint "sprawny-gpo": a.nowak's `gpupdate /force` at 18:21, then DC01 turned off and a.nowak logged off and on at 18:25. After 96 s Windows wrote System 1053 (ErrorCode 1355) and Operational 7017 (`%%4118`, the account lookup) and 7320; 8001 and the registry `Status` still say 0. Same dumps, script and SID replacement as above, taken at 18:30, events since 18:00 local time. Set by hand: the clock (18:30), the boot time (as above), the extension names, and `gpt.ini`, a timeout for all three GPOs, as pcdiag read them in the lab with DC01 off |
