//! `gpo.gpt_access`: can `gpt.ini` of every applied domain GPO be read
//! from SYSVOL (PLAN.md section 5.2). Group Policy reads it first to
//! learn the GPO's version; when it cannot, processing fails (1058).
//!
//! The GPOs come from `gpo.applied`'s list (only applied domain GPOs:
//! the filtered ones may be unreadable on purpose, security filtering
//! takes away the read right). Path:
//! `\\<domain>\SysVol\<domain>\Policies\{GUID}\gpt.ini`, as the
//! `FileSysPath` values under `Group Policy\History` show (lab). Each is
//! read as the user running pcdiag; the computer reads them as itself,
//! so a GPO readable here may still be unreadable for the computer.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::applied::{Gpo, State, gpo_list};
use super::{Scope, state_key};
use crate::common::probe_failed;
use crate::domain::joined_domain;

/// gpt.ini is a few lines; this is plenty.
const MAX_BYTES: u64 = 4096;

pub struct GptAccess;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.gpt_access.{suffix}"))
}

/// `Version=` of a gpt.ini.
fn version(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("Version")
            .then(|| value.trim().parse().ok())?
    })
}

#[async_trait]
impl Check for GptAccess {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.gpt_access")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Gpo
    }

    fn modes(&self) -> &'static [Mode] {
        DESK_ONLY
    }

    fn requires_domain(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let domain = match joined_domain(ctx, self.id(), self.category()).await {
            Ok(domain) => domain,
            Err(result) => return *result,
        };
        let mut gpos: Vec<Gpo> = Vec::new();
        for scope in [Scope::Computer, Scope::User] {
            let Ok(name) = state_key(ctx, scope).await else {
                continue;
            };
            match gpo_list(ctx, scope, &name).await {
                Ok(list) => {
                    for gpo in list {
                        if gpo.is_domain()
                            && gpo.state == State::Applied
                            && !gpos.iter().any(|g| g.id.eq_ignore_ascii_case(&gpo.id))
                        {
                            gpos.push(gpo);
                        }
                    }
                }
                Err(err) if scope == Scope::Computer => {
                    return probe_failed(self.id(), self.category(), &err);
                }
                Err(_) => {}
            }
        }

        let paths: Vec<String> = gpos
            .iter()
            .map(|g| format!(r"\\{domain}\SysVol\{domain}\Policies\{}\gpt.ini", g.id))
            .collect();
        let reads = read_all(ctx, &paths).await;

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        for ((gpo, path), read) in gpos.iter().zip(&paths).zip(reads) {
            let problem = match read {
                Ok(Some(bytes)) => {
                    let text = String::from_utf8_lossy(&bytes);
                    result_details.push((
                        key("detail.ok").arg("name", &gpo.name).arg(
                            "version",
                            version(&text).map_or_else(|| "?".to_owned(), |v| v.to_string()),
                        ),
                        path.clone(),
                    ));
                    continue;
                }
                Ok(None) => ("missing", None),
                Err(ProbeError::AccessDenied) => ("denied", None),
                Err(ProbeError::Timeout) => ("timeout", None),
                Err(err) => ("error", Some(err.to_string())),
            };
            let (kind, error) = problem;
            result_details.push((key("detail.failed").arg("name", &gpo.name), path.clone()));
            let mut finding = Finding::new(
                Severity::Fail,
                key(&format!("{kind}.title")).arg("name", &gpo.name),
                key(&format!("{kind}.what"))
                    .arg("name", &gpo.name)
                    .arg("path", path),
            )
            .cause(key(&format!("{kind}.cause")))
            .tech(key("tech.path"), path.clone())
            .tech(key("tech.gpo"), gpo.id.clone());
            finding = match kind {
                "denied" | "missing" => finding.step(key("step.admin")),
                _ => finding
                    .step(Text::new("domain.step.network"))
                    .step(key("step.sysvol_test"))
                    .step(key("step.admin")),
            };
            if let Some(error) = error {
                finding = finding.tech(Text::new("tech.error"), error);
            }
            findings.push(finding);
        }

        let summary = if !findings.is_empty() {
            key("summary_failed").arg("count", findings.len())
        } else if gpos.is_empty() {
            key("summary_none")
        } else {
            key("summary").arg("count", gpos.len())
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in result_details {
            result = result.detail(label, value);
        }
        result
    }
}

/// Reads every path at once: SYSVOL over a slow link takes a while per
/// file, and the check has one timeout for all of them.
async fn read_all(ctx: &Ctx, paths: &[String]) -> Vec<pcdiag_core::ProbeResult<Option<Vec<u8>>>> {
    let mut set = tokio::task::JoinSet::new();
    for (i, path) in paths.iter().enumerate() {
        let fs = ctx.probes.fs.clone();
        let path = path.clone();
        set.spawn(async move { (i, fs.read_tail(&path, MAX_BYTES).await) });
    }
    let mut results: Vec<Option<pcdiag_core::ProbeResult<Option<Vec<u8>>>>> =
        (0..paths.len()).map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((i, read)) = joined {
            results[i] = Some(read);
        }
    }
    results
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(ProbeError::Other("read task failed".into()))))
        .collect()
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{LAB_OK, in_domain, lab_with};

    const KOMPUTERY: &str =
        r"\\firma.local\SysVol\firma.local\Policies\{CBD96347-5046-4D17-9DA7-35F3ABA6124D}\gpt.ini";

    #[test]
    fn gpt_ini_version() {
        assert_eq!(
            version("[General]\r\nVersion=65537\r\ndisplayName=Nowy\r\n"),
            Some(65537)
        );
        assert_eq!(version("[General]\r\n"), None);
    }

    #[tokio::test]
    async fn lab_gpos_are_readable() {
        let r = run_with(&GptAccess, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        // Applied: komputery and Default Domain Policy for the computer,
        // dyski for a.nowak. The filtered GPO is not read.
        let names: Vec<(&str, &str)> = r
            .details()
            .iter()
            .map(|d| {
                (
                    d.label.get("name").unwrap(),
                    d.label.get("version").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("Ksiegowosc - komputery", "65537"),
                ("Default Domain Policy", "262148"),
                ("Ksiegowosc - dyski", "131074"),
            ]
        );
    }

    #[tokio::test]
    async fn denied_and_missing_gpt_ini() {
        let fixture = lab_with(|json| {
            let files = json["fs"]["files"].as_object_mut().unwrap();
            files.insert(
                KOMPUTERY.into(),
                serde_json::json!({"error": {"kind": "access_denied"}}),
            );
            let ddp = r"\\firma.local\SysVol\firma.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\gpt.ini";
            files.insert(ddp.into(), serde_json::Value::Null);
        });
        let r = run_with(&GptAccess, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        let titles: Vec<&str> = r.findings().iter().map(|f| f.title.key.as_str()).collect();
        assert_eq!(
            titles,
            [
                "gpo.gpt_access.denied.title",
                "gpo.gpt_access.missing.title"
            ]
        );
        assert_eq!(r.summary().get("count"), Some("2"));
    }
}
