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
| `storage/low_space.json` | synthetic: C: 3.5% free (fail), D: 8% (warning), E: 40% |
| `storage/thresholds.json` | synthetic: exact threshold edges (10%, 9.9%, 5%, 4.9%) plus drives without size |
| `storage/wmi_broken.json` | synthetic: WMI unavailable |
