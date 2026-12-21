//! `pcdiag-cli.exe`: command-line interface for scripts, Intune, PsExec
//! and RMM (PLAN.md section 7). Commands `run` and `list`; `fix` and
//! `--html` arrive in M6.

mod args;
mod console;
mod exit;
mod output;
mod report;
mod worker;

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use pcdiag_core::locale::Catalog;
use pcdiag_core::{
    CancelToken, CheckResult, Ctx, Environment, Mode, Probes, Registry, RunOptions, Text,
    run_checks,
};

use crate::args::{Cli, Command, JsonTarget, ModeArg, RunArgs, WorkerArgs};
use crate::exit::{INTERNAL, USAGE};

/// After a run, tasks still stuck in probes get this long before the
/// process ends anyway (PLAN.md section 3.2: the program closes at once).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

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
            ExitCode::SUCCESS
        }
        Command::Run(args) => run(&args, &registry, catalog),
        Command::Worker(args) => ExitCode::from(serve(&args, &registry, probes())),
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
    let json_to_stdout = matches!(args.json, Some(JsonTarget::Stdout));
    if !json_to_stdout {
        let header = catalog.render(
            &Text::new("cli.header")
                .arg("version", pcdiag_core::VERSION)
                .arg("mode", catalog.render(&mode_text))
                .arg("computer", &computer),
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
            let launcher = worker::ProcessLauncher::new(args.timeout, args.offline);
            worker::supervise(&checks, &launcher, &cancel, options.timeout).await
        }
        Isolation::InProcess => {
            let launcher = worker::InProcess {
                checks: checks.clone(),
                ctx: Arc::new(Ctx::new(env.clone(), probes)),
                options,
            };
            worker::supervise(&checks, &launcher, &cancel, options.timeout).await
        }
    };
    on_ctrl_c.abort();

    let code = exit::code(&results);
    if !json_to_stdout {
        console::out(&output::results(&results, registry, catalog));
    }
    if let Some(target) = &args.json {
        let report = report::Report::new(&results, registry, catalog, mode, &env, &computer, code);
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
                if let Err(err) = std::fs::write(path, json + "\n") {
                    say(
                        catalog,
                        &Text::new("cli.report_write_failed")
                            .arg("path", path.display())
                            .arg("error", err.to_string()),
                    );
                    return INTERNAL;
                }
                say(
                    catalog,
                    &Text::new("cli.report_saved").arg("path", path.display()),
                );
            }
        }
    }
    code
}

/// The hidden `worker` command: runs the checks `run` chose and writes
/// every event as one JSON line on stdout, flushed at once, so `run`
/// knows which checks were running if this process dies.
fn serve(args: &WorkerArgs, registry: &Registry, probes: Probes) -> u8 {
    let checks: Vec<Arc<dyn pcdiag_core::Check>> = registry
        .all()
        .iter()
        .filter(|c| args.checks.iter().any(|id| id == c.id().as_str()))
        .cloned()
        .collect();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return INTERNAL,
    };
    runtime.block_on(async {
        let env = Environment::detect(probes.system.as_ref(), args.offline).await;
        let ctx = Arc::new(Ctx::new(env, probes));
        let options = RunOptions {
            timeout: Duration::from_secs(args.timeout),
            ..RunOptions::default()
        };
        // Ctrl+C reaches every process of the console: `run` kills this
        // one, nothing to do here but not to die before it does.
        let cancel = CancelToken::new();
        let on_ctrl_c = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    cancel.cancel();
                }
            })
        };
        let (events, received) = tokio::sync::mpsc::unbounded_channel();
        let writer = tokio::spawn(write_events(received));
        run_checks(checks, ctx, options, cancel, events).await;
        let _ = writer.await;
        on_ctrl_c.abort();
    });
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    0
}

async fn write_events(mut events: tokio::sync::mpsc::UnboundedReceiver<pcdiag_core::RunEvent>) {
    let crash_on = test_hook("PCDIAG_TEST_CRASH");
    let hang_on = test_hook("PCDIAG_TEST_HANG");
    while let Some(event) = events.recv().await {
        let started = match &event {
            pcdiag_core::RunEvent::Started(id) => Some(id.as_str().to_owned()),
            pcdiag_core::RunEvent::Finished(_) => None,
        };
        let message = worker::Message::from(event);
        if let Ok(line) = serde_json::to_string(&message) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}").and_then(|()| out.flush());
        }
        if started.is_some() && started == crash_on {
            std::process::abort();
        }
        if started.is_some() && started == hang_on {
            // Nothing more reaches `run`, as if the whole process hung.
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
    }
}

/// Debug builds only, for tests of the worker; release builds ignore
/// both variables. When the check they name starts:
/// - `PCDIAG_TEST_CRASH`: the worker ends the way a native fault in a
///   probe ends it (`abort` is a fail fast, 0xC0000409): no unwinding, no
///   results;
/// - `PCDIAG_TEST_HANG`: the worker goes silent for good.
fn test_hook(variable: &str) -> Option<String> {
    if cfg!(debug_assertions) {
        std::env::var(variable).ok()
    } else {
        None
    }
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
            Command::List | Command::Worker(_) => unreachable!(),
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
            &args(&["--only", "net", "--offline", "--json", path_arg]),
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
        std::fs::remove_dir_all(dir).unwrap();
    }
}
