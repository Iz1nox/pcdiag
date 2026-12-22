//! `integrity.hint`: traces of damaged system files in the end of
//! `%windir%\Logs\CBS\CBS.log` (PLAN.md section 4). Reading only; the
//! repair (`sfc /scannow`, DISM `/RestoreHealth`) is a fix action.
//!
//! The servicing stack rotates the log into `CbsPersist_*` archives, so
//! only what happened recently is there; no trace means "nothing
//! recent", not "verified healthy". Lines that matter, as `sfc` and DISM
//! write them:
//! - `[SR] Cannot repair member file ...`: SFC found a damaged file and
//!   could not repair it (warning, DISM first, then SFC again);
//! - `CSI Payload Corrupt ...` / `Repair failed`: DISM found damage in
//!   the component store it could not fix (warning);
//! - `[SR] Repairing corrupted file` / `Repaired file`: damage SFC fixed
//!   (detail only).

use async_trait::async_trait;
use pcdiag_core::ProbeError;
use pcdiag_core::probe::Folder;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, FixId, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::probe_failed;

/// CBS.log can grow past 100 MB; the newest 8 MB hold weeks of entries.
pub(crate) const TAIL_BYTES: u64 = 8 * 1024 * 1024;

pub struct IntegrityHint;

fn key(suffix: &str) -> Text {
    Text::new(format!("integrity.hint.{suffix}"))
}

pub(crate) fn log_path(windows: &str) -> String {
    format!(r"{}\Logs\CBS\CBS.log", windows.trim_end_matches('\\'))
}

/// What one line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trace {
    SfcUnrepaired,
    StoreCorrupt,
    SfcRepaired,
}

pub(crate) fn classify(line: &str) -> Option<Trace> {
    if line.contains("[SR] Cannot repair member file") {
        Some(Trace::SfcUnrepaired)
    } else if line.contains("CSI Payload Corrupt") || line.contains("Repair failed") {
        Some(Trace::StoreCorrupt)
    } else if line.contains("[SR] Repairing corrupted file") || line.contains("Repaired file") {
        Some(Trace::SfcRepaired)
    } else {
        None
    }
}

#[derive(Debug, Default)]
struct Found {
    count: usize,
    /// `YYYY-MM-DD hh:mm` of the newest line (the log's own local time).
    latest: Option<String>,
    sample: Option<String>,
}

impl Found {
    fn add(&mut self, line: &str) {
        self.count += 1;
        let stamp = line
            .get(..16)
            .filter(|s| s.as_bytes().get(4) == Some(&b'-'));
        if let Some(stamp) = stamp {
            self.latest = Some(stamp.to_owned());
        }
        // Keep the newest line, trimmed of the timestamp prefix and
        // limited, as a technical sample.
        let text = line
            .split_once("[SR]")
            .map_or(line, |(_, rest)| rest)
            .trim();
        self.sample = Some(text.chars().take(200).collect());
    }
}

#[async_trait]
impl Check for IntegrityHint {
    fn id(&self) -> CheckId {
        CheckId::new("integrity.hint")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::System
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let fs = &ctx.probes.fs;
        let windows = match fs.folder(Folder::Windows).await {
            Ok(path) => path,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let path = log_path(&windows);
        let bytes = match fs.read_tail(&path, TAIL_BYTES).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return CheckResult::skipped(self.id(), self.category(), key("skip.no_log"));
            }
            // Readable for standard users on Windows 10/11; locked-down
            // systems may need administrator rights.
            Err(ProbeError::AccessDenied) => {
                return CheckResult::skipped(
                    self.id(),
                    self.category(),
                    Text::new("skip.requires_admin"),
                );
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let text = String::from_utf8_lossy(&bytes);
        let (mut unrepaired, mut store, mut repaired) =
            (Found::default(), Found::default(), Found::default());
        // The first line may be cut by the tail: it never matches fully
        // enough to matter, so it is read like the others.
        for line in text.lines() {
            match classify(line) {
                Some(Trace::SfcUnrepaired) => unrepaired.add(line),
                Some(Trace::StoreCorrupt) => store.add(line),
                Some(Trace::SfcRepaired) => repaired.add(line),
                None => {}
            }
        }

        let mut findings = Vec::new();
        for (found, what) in [(&unrepaired, "sfc"), (&store, "store")] {
            if found.count == 0 {
                continue;
            }
            let mut finding = Finding::new(
                Severity::Warning,
                key(&format!("{what}.title")),
                key(&format!("{what}.what"))
                    .arg("count", found.count)
                    .arg("latest", found.latest.clone().unwrap_or_default()),
            )
            .cause(key("cause"))
            .step(key("step.dism"))
            .step(key("step.sfc"))
            .step(key("step.restart"))
            .fix(FixId::new("integrity.dism"))
            .fix(FixId::new("integrity.sfc"));
            if let Some(sample) = &found.sample {
                finding = finding.tech(key("tech.line"), sample.clone());
            }
            findings.push(finding);
        }

        let summary = if findings.is_empty() {
            key("summary_ok")
        } else {
            key("summary_bad")
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        if repaired.count > 0 {
            result = result.detail(
                key("detail.repaired")
                    .arg("count", repaired.count)
                    .arg("latest", repaired.latest.clone().unwrap_or_default()),
                repaired.count.to_string(),
            );
        }
        result.detail(key("detail.log").arg("size_bytes", bytes.len()), path)
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn machine(log: &str) -> String {
        format!(
            r#"{{"fs": {{"folders": {{"windows": "C:\\Windows"}},
                "files": {{"C:\\Windows\\Logs\\CBS\\CBS.log": {log}}}}}}}"#
        )
    }

    #[tokio::test]
    async fn clean_log() {
        let r = run_on(
            &IntegrityHint,
            include_str!("../../../../fixtures/integrity/cbs_clean.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.details().len(), 1);
    }

    #[tokio::test]
    async fn sfc_could_not_repair_and_store_damage() {
        let r = run_on(
            &IntegrityHint,
            include_str!("../../../../fixtures/integrity/cbs_corrupt.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let titles: Vec<&str> = r.findings().iter().map(|f| f.title.key.as_str()).collect();
        assert_eq!(
            titles,
            ["integrity.hint.sfc.title", "integrity.hint.store.title"]
        );
        let sfc = &r.findings()[0];
        assert_eq!(sfc.what.get("count"), Some("2"));
        assert_eq!(sfc.what.get("latest"), Some("2026-12-10 10:15"));
        assert!(
            sfc.tech[0].value.starts_with("Cannot repair member file"),
            "{}",
            sfc.tech[0].value
        );
        assert_eq!(
            sfc.fixes,
            [FixId::new("integrity.dism"), FixId::new("integrity.sfc")]
        );
        assert_eq!(r.details()[0].label.get("count"), Some("1"));
    }

    #[tokio::test]
    async fn only_repaired_files() {
        let log = r#"{"text": "2026-12-10 10:15:22, Info  CSI  00000013 [SR] Repairing corrupted file \\??\\C:\\Windows\\x.dll\n"}"#;
        let r = run_on(&IntegrityHint, &machine(log)).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.details()[0].label.key, "integrity.hint.detail.repaired");
    }

    #[tokio::test]
    async fn missing_or_unreadable_log() {
        let r = run_on(&IntegrityHint, &machine("null")).await;
        assert_eq!(r.status(), Status::Skipped);
        let r = run_on(
            &IntegrityHint,
            &machine(r#"{"error": {"kind": "access_denied"}}"#),
        )
        .await;
        assert_eq!(r.status(), Status::Skipped);
    }
}
