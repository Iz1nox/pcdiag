# Fixtures

Test data for check logic (PLAN.md sections 2 and 11). Each JSON file
describes one fake machine for `pcdiag_core::mock::MockMachine`.

Rules:

- Domain fixtures come only from the AD lab (fictitious names from the
  mockups: `firma.local`, `DC01`, `fs01`, `PC-KSIEGOWOSC-07`, `a.nowak`).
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
