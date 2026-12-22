//! `pcdiag-cli.exe`: command-line interface for scripts, Intune, PsExec
//! and RMM (PLAN.md section 7). Commands `run`, `list` and `fix`.

mod args;
mod console;
mod fix;
mod output;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::Parser;
use pcdiag_core::locale::Catalog;
use pcdiag_core::redact::scan::{COMPUTER, redact_scan};
use pcdiag_core::report::{Facts, Report, rfc3339};
use pcdiag_core::{
    CancelToken, CheckResult, Ctx, Environment, Mode, Probes, Registry, RunOptions, Text,
};
use pcdiag_scan::SHUTDOWN_GRACE;

use crate::args::{Cli, Command, JsonTarget, ModeArg, RunArgs};
use pcdiag_core::exit::{self, INTERNAL, USAGE};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            // Help and version are not errors; everything else is 64,
            // not clap's default 2, which means "Fail" here.
            let _ = err.print();
            return if err.use_stderr() {
                ExitCode::from(USAGE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    let catalog = Catalog::polish();
    let mut registry = Registry::new();
    if let Err(err) = pcdiag_checks::register_all(&mut registry) {
        eprintln!("internal error: {err}");
        return ExitCode::from(INTERNAL);
    }
    match cli.command {
        Command::List => {
            console::out(&output::list(&registry, catalog));
            console::out(&output::fixes(catalog));
            ExitCode::SUCCESS
        }
        Command::Run(args) => run(&args, &registry, catalog),
        Command::Fix(args) => ExitCode::from(fix::command(&args, catalog)),
        Command::Worker(args) => {
            let args = pcdiag_scan::WorkerArgs {
                checks: args.checks,
                timeout: args.timeout,
                offline: args.offline,
            };
            ExitCode::from(pcdiag_scan::serve(&args, &registry, probes()))
        }
    }
}

fn say(catalog: &Catalog, text: &Text) {
    console::err_line(&catalog.render(text));
}

fn run(args: &RunArgs, registry: &Registry, catalog: &Catalog) -> ExitCode {
    ExitCode::from(run_with(
        args,
        registry,
        catalog,
        probes(),
        Isolation::Worker,
    ))
}

/// Where the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Isolation {
    /// In a worker process, so a native crash costs one result (normal).
    Worker,
    /// Here: tests on mock probes.
    #[cfg_attr(not(test), allow(dead_code))]
    InProcess,
}

/// Runtime lifecycle of `run`: scan, then shut down without waiting for
/// probe threads stuck in the system (their checks are already reported
/// as timeouts), so the process ends at once.
fn run_with(
    args: &RunArgs,
    registry: &Registry,
    catalog: &Catalog,
    probes: Probes,
    isolation: Isolation,
) -> u8 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("internal error: cannot start the runtime: {err}");
            return INTERNAL;
        }
    };
    let code = runtime.block_on(scan(args, registry, catalog, probes, isolation));
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    code
}

#[cfg(windows)]
fn probes() -> Probes {
    pcdiag_probes::windows_probes()
}

#[cfg(not(windows))]
fn probes() -> Probes {
    unimplemented!("pcdiag runs on Windows only")
}

/// The whole `run` command on given probes; returns the exit code.
async fn scan(
    args: &RunArgs,
    registry: &Registry,
    catalog: &Catalog,
    probes: Probes,
    isolation: Isolation,
) -> u8 {
    let env = Environment::detect(probes.system.as_ref(), args.offline).await;
    let mode = match args.mode {
        Some(ModeArg::Home) => Mode::Home,
        Some(ModeArg::Desk) => Mode::ServiceDesk,
        None if env.is_domain_joined() => Mode::ServiceDesk,
        None => Mode::Home,
    };
    let mode_text = Text::new(match mode {
        Mode::Home => "mode.home",
        Mode::ServiceDesk => "mode.desk",
    });
    let checks = match registry.select(mode, args.only.as_deref()) {
        Ok(checks) if checks.is_empty() => {
            say(
                catalog,
                &Text::new("cli.no_checks").arg("mode", catalog.render(&mode_text)),
            );
            return USAGE;
        }
        Ok(checks) => checks,
        Err(unknown) => {
            say(
                catalog,
                &Text::new("cli.unknown_selector").arg("names", unknown.0.join(", ")),
            );
            return USAGE;
        }
    };
    let computer = probes.system.computer_name().await.unwrap_or_default();
    let user = probes.system.account_name().await.unwrap_or_default();
    let json_to_stdout = matches!(args.json, Some(JsonTarget::Stdout));
    if !json_to_stdout {
        let header = catalog.render(
            &Text::new("cli.header")
                .arg("version", pcdiag_core::VERSION)
                .arg("mode", catalog.render(&mode_text))
                .arg("computer", if args.redact { COMPUTER } else { &computer }),
        );
        console::out(&format!("{header}\n"));
    }
    let options = RunOptions {
        timeout: Duration::from_secs(args.timeout),
        ..RunOptions::default()
    };
    say(
        catalog,
        &Text::new("cli.scanning")
            .arg("count", checks.len())
            .arg("seconds", args.timeout),
    );

    let cancel = CancelToken::new();
    let on_ctrl_c = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                say(Catalog::polish(), &Text::new("cli.cancelling"));
                cancel.cancel();
            }
        })
    };
    let results: Vec<CheckResult> = match isolation {
        Isolation::Worker => {
            let launcher = pcdiag_scan::ProcessLauncher::new(args.timeout, args.offline);
            pcdiag_scan::supervise(&checks, &launcher, &cancel, options.timeout, &|_| {}).await
        }
        Isolation::InProcess => {
            let launcher = pcdiag_scan::InProcess {
                checks: checks.clone(),
                ctx: Arc::new(Ctx::new(env.clone(), probes)),
                options,
            };
            pcdiag_scan::supervise(&checks, &launcher, &cancel, options.timeout, &|_| {}).await
        }
    };
    on_ctrl_c.abort();

    let code = exit::code(&results);
    let now = rfc3339(SystemTime::now());
    let mut facts = Facts {
        computer: &computer,
        system: "",
        user: &user,
        domain: env.domain.as_deref(),
        notice: "",
        mode,
        time: &pcdiag_scan::local_time(&now).unwrap_or(now),
        planned: results.len(),
        redacted: false,
    };
    let redacted = args.redact.then(|| {
        let results: Vec<&CheckResult> = results.iter().collect();
        redact_scan(&facts, &results)
    });
    let mut env = env.clone();
    let results = match &redacted {
        Some(redacted) => {
            facts.computer = &redacted.computer;
            facts.user = &redacted.user;
            facts.domain = redacted.domain.as_deref();
            facts.redacted = true;
            env.domain.clone_from(&redacted.domain);
            &redacted.results
        }
        None => &results,
    };
    if !json_to_stdout {
        console::out(&output::results(results, registry, catalog));
    }
    if let Some(target) = &args.json {
        let mut report = Report::new(results, registry, catalog, mode, &env, facts.computer, code);
        report.redacted = args.redact;
        let json = match serde_json::to_string_pretty(&report) {
            Ok(json) => json,
            Err(err) => {
                say(
                    catalog,
                    &Text::new("cli.report_build_failed").arg("error", err.to_string()),
                );
                return INTERNAL;
            }
        };
        match target {
            JsonTarget::Stdout => {
                let mut out = std::io::stdout().lock();
                if writeln!(out, "{json}").is_err() {
                    return INTERNAL;
                }
            }
            JsonTarget::File(path) => {
                if !save(path, &(json + "\n"), catalog) {
                    return INTERNAL;
                }
            }
        }
    }
    if let Some(path) = &args.html {
        let results: Vec<&CheckResult> = results.iter().collect();
        let html = pcdiag_core::html::page(&facts, &results, registry, catalog);
        if !save(path, &html, catalog) {
            return INTERNAL;
        }
    }
    code
}

/// Writes a report and says where it is, or why it is not.
fn save(path: &Path, content: &str, catalog: &Catalog) -> bool {
    let written = std::fs::write(path, content);
    let text = match &written {
        Ok(()) => Text::new("cli.report_saved"),
        Err(err) => Text::new("cli.report_write_failed").arg("error", err.to_string()),
    };
    say(catalog, &text.arg("path", path.display()));
    written.is_ok()
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;

    use super::*;

    fn args(list: &[&str]) -> RunArgs {
        let mut argv = vec!["pcdiag-cli", "run"];
        argv.extend_from_slice(list);
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Run(args) => args,
            Command::List | Command::Fix(_) | Command::Worker(_) => unreachable!(),
        }
    }

    fn registry() -> Registry {
        let mut registry = Registry::new();
        pcdiag_checks::register_all(&mut registry).unwrap();
        registry
    }

    const HEALTHY_HOME: &str = r#"{
        "system": {"computer_name": "PC-DOM-01", "elevated": false,
                   "join": {"status": "workgroup", "name": "WORKGROUP"},
                   "domain_dns_name": null},
        "net": {"wifi": []}
    }"#;

    /// WMI that never answers and keeps a blocking thread forever, like a
    /// broken WMI service without the pool's own timeout.
    struct HangingWmi;

    #[async_trait::async_trait]
    impl pcdiag_core::probe::WmiProbe for HangingWmi {
        async fn query(
            &self,
            _: &str,
            _: &str,
        ) -> pcdiag_core::ProbeResult<Vec<pcdiag_core::probe::WmiRow>> {
            let _ = tokio::task::spawn_blocking(|| {
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            })
            .await;
            unreachable!("the blocking task never ends")
        }
    }

    /// PLAN.md section 10, M1: a probe that hangs forever. The scan ends
    /// in about the timeout per wave of checks (the runner runs
    /// `DEFAULT_CONCURRENCY` at a time, and every WMI check waits out its
    /// timeout), the other checks give results, and the program closes at
    /// once (runtime shutdown does not wait for the stuck thread).
    #[test]
    fn hanging_probe_does_not_hold_the_scan_or_the_exit() {
        let fixture = include_str!("../../../fixtures/net/healthy.json").replacen(
            '{',
            r#"{"system": {"computer_name": "PC-DOM-01", "elevated": false, "domain_dns_name": null},"#,
            1,
        );
        let machine = MockMachine::from_json(&fixture).unwrap();
        let mut probes = machine.probes();
        probes.wmi = Arc::new(HangingWmi);

        let dir = std::env::temp_dir().join(format!("pcdiag-cli-hang-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let started = std::time::Instant::now();
        let code = run_with(
            &args(&[
                "--mode",
                "home",
                "--timeout",
                "1",
                "--json",
                path.to_str().unwrap(),
            ]),
            &registry(),
            Catalog::polish(),
            probes,
            Isolation::InProcess,
        );
        let elapsed = started.elapsed();

        // 1 s timeout per wave + 1 s shutdown grace at most, with room for
        // a slow CI.
        let checks = registry().for_mode(Mode::Home).count();
        let waves =
            u32::try_from(checks.div_ceil(pcdiag_core::runner::DEFAULT_CONCURRENCY)).unwrap();
        let limit = Duration::from_secs(1) * waves + Duration::from_millis(1_800);
        assert!(
            elapsed < limit,
            "took {elapsed:?}, limit {limit:?} for {checks} checks"
        );
        assert_eq!(code, exit::INCOMPLETE);
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let status = |id: &str| {
            report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .map(|r| {
                    (
                        r["status"].as_str().unwrap().to_owned(),
                        r["summary"]["key"].as_str().unwrap().to_owned(),
                    )
                })
                .unwrap()
        };
        assert_eq!(status("sys.info"), ("error".into(), "error.timeout".into()));
        assert_eq!(
            status("storage.free_space"),
            ("error".into(), "error.timeout".into())
        );
        assert_eq!(
            status("net.basics"),
            ("ok".into(), "net.basics.summary".into())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unknown_selector_is_a_usage_error() {
        let machine = MockMachine::from_json(HEALTHY_HOME).unwrap();
        let code = scan(
            &args(&["--only", "nope"]),
            &registry(),
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, USAGE);
    }

    #[tokio::test]
    async fn a_redacted_report_has_no_names() {
        let fixture = HEALTHY_HOME
            .replace("PC-DOM-01", "PC-KSIEGOWA-07")
            .replacen(
                "\"elevated\"",
                "\"account_name\": \"PC-KSIEGOWA-07\\\\a.nowak\", \"elevated\"",
                1,
            );
        let machine = MockMachine::from_json(&fixture).unwrap();
        let dir = std::env::temp_dir().join(format!("pcdiag-cli-redact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (json, html) = (dir.join("r.json"), dir.join("r.html"));
        let code = scan(
            &args(&[
                "--redact",
                "--only",
                "net",
                "--offline",
                "--json",
                json.to_str().unwrap(),
                "--html",
                html.to_str().unwrap(),
            ]),
            &registry(),
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, 0);
        for file in [&json, &html] {
            let text = std::fs::read_to_string(file).unwrap();
            assert!(text.contains("PC-DOM-01"), "{text}");
            assert!(
                !text.contains("KSIEGOWA") && !text.contains("nowak"),
                "{text}"
            );
        }
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
        assert_eq!(report["redacted"], true);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Everything the lab domain has recorded, with its names in every
    /// place that checks and Windows put them.
    #[tokio::test]
    async fn redacted_domain_scans_have_no_names() {
        const NAMES: [&str; 5] = ["ksiegowa-07", "nowak", "firma", "dc01", "fs01"];
        let dir = std::env::temp_dir().join(format!("pcdiag-cli-lab-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("r.json");
        let mut seen = std::collections::BTreeSet::new();
        for fixture in [
            include_str!("../../../fixtures/gpo/lab_ok.json"),
            include_str!("../../../fixtures/gpo/lab_no_fs01.json"),
            include_str!("../../../fixtures/gpo/lab_no_dc.json"),
            include_str!("../../../fixtures/gpo/lab_no_gpt.json"),
            include_str!("../../../fixtures/domain/dc_ok.json"),
            include_str!("../../../fixtures/domain/membership_ok.json"),
        ] {
            let mut fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
            let system = &mut fixture["system"];
            system["computer_name"] = "PC-KSIEGOWA-07".into();
            system["account_name"] = "FIRMA\\a.nowak".into();
            system["domain_dns_name"] = "firma.local".into();
            for redact in [false, true] {
                let machine = MockMachine::from_json(&fixture.to_string()).unwrap();
                let mut list = vec!["--mode", "desk", "--json", file.to_str().unwrap()];
                if redact {
                    list.push("--redact");
                }
                scan(
                    &args(&list),
                    &registry(),
                    Catalog::polish(),
                    machine.probes(),
                    Isolation::InProcess,
                )
                .await;
                let text = std::fs::read_to_string(&file).unwrap().to_lowercase();
                let found = NAMES.into_iter().filter(|name| text.contains(name));
                if redact {
                    assert_eq!(found.collect::<Vec<_>>(), [""; 0], "{text}");
                } else {
                    seen.extend(found);
                }
            }
        }
        assert_eq!(seen.len(), NAMES.len(), "the fixtures have only {seen:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_report_that_cannot_be_written_is_an_error() {
        let machine = MockMachine::from_json(HEALTHY_HOME).unwrap();
        let folder = std::env::temp_dir();
        let code = scan(
            &args(&[
                "--only",
                "net",
                "--offline",
                "--html",
                folder.to_str().unwrap(),
            ]),
            &registry(),
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, INTERNAL);
    }

    #[tokio::test]
    async fn domain_checks_need_desk_mode() {
        let machine = MockMachine::from_json(HEALTHY_HOME).unwrap();
        let reg = registry();
        let code = scan(
            &args(&["--only", "domain"]),
            &reg,
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, USAGE);
        // In desk mode the check is selected, and skipped outside a domain.
        let code = scan(
            &args(&["--only", "domain", "--mode", "desk", "--json", "-"]),
            &reg,
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn offline_run_sends_nothing_outside() {
        let machine = MockMachine::from_json(HEALTHY_HOME).unwrap();
        let dir = std::env::temp_dir().join(format!("pcdiag-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let path_arg = path.to_str().unwrap();
        let code = scan(
            &args(&[
                "--only",
                "net",
                "--offline",
                "--json",
                path_arg,
                "--html",
                dir.join("raport.html").to_str().unwrap(),
            ]),
            &registry(),
            Catalog::polish(),
            machine.probes(),
            Isolation::InProcess,
        )
        .await;
        assert_eq!(code, 0);
        // Reading local Wi-Fi state is fine; nothing may be sent.
        assert!(
            machine
                .calls()
                .iter()
                .all(|c| !c.starts_with("net.") || c == "net.wifi"),
            "{:?}",
            machine.calls()
        );
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["environment"]["offline"], true);
        assert_eq!(report["results"][0]["status"], "skipped");
        assert_eq!(
            report["results"][0]["text"]["summary"],
            "Pominięty w trybie offline"
        );
        let html = std::fs::read_to_string(dir.join("raport.html")).unwrap();
        assert!(html.contains("PC-DOM-01"));
        assert!(html.contains("Pominięty w trybie offline"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
