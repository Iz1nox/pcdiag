//! `fix <id>`: one fix of the registry (PLAN.md sections 6 and 7), after
//! a description and a yes.
//!
//! Made for scripts too: without `--yes` and a console to answer in it
//! refuses instead of waiting, it never opens a UAC window, and where the
//! effect can be seen within seconds the exit code counts it.

use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pcdiag_checks::followup::{self, Verdict};
use pcdiag_core::exit::{INTERNAL, NOT_RUN, OK, USAGE, WARNING as FAILED};
use pcdiag_core::fix::{Action, End, Fix, LogEntry, Outcome};
use pcdiag_core::locale::Catalog;
use pcdiag_core::report::rfc3339;
use pcdiag_core::{Ctx, DataDir, Environment, Text};
use pcdiag_scan::{Control, SHUTDOWN_GRACE};

use crate::args::FixArgs;
use crate::{console, probes};

/// A script waits this long to know whether the fix has worked. A
/// registration in DNS takes longer.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// What the command touches, so tests can put something else there.
struct World {
    ctx: Ctx,
    log: Option<PathBuf>,
    /// Asks the user; `None` when there is nobody to ask.
    ask: Option<fn() -> bool>,
    run: fn(&'static Fix, &AtomicBool) -> Outcome,
}

pub fn command(args: &FixArgs, catalog: &'static Catalog) -> u8 {
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return INTERNAL;
    };
    let code = runtime.block_on(async {
        let probes = probes();
        let env = Environment::detect(probes.system.as_ref(), args.offline).await;
        let world = World {
            ctx: Ctx::new(env, probes),
            log: DataDir::find().map(|dir| dir.fixes_log()),
            ask: std::io::stdin().is_terminal().then_some(ask),
            run: apply,
        };
        fix(args, &world, catalog).await
    });
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    code
}

fn ask() -> bool {
    console::err_part(&question());
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).is_ok() && is_yes(&answer)
}

fn question() -> String {
    let question = Catalog::polish().render(&Text::new("cli.fix.ask"));
    format!("{question} ")
}

/// Anything else, Enter alone too, is a no.
fn is_yes(answer: &str) -> bool {
    matches!(
        answer.trim().to_lowercase().as_str(),
        "t" | "tak" | "y" | "yes"
    )
}

fn apply(fix: &'static Fix, stop: &AtomicBool) -> Outcome {
    let outcome = pcdiag_scan::apply(
        fix,
        &mut Control {
            progress: &mut |percent| console::err_progress(&format!("{percent}%")),
            stopped: &|| stop.load(Ordering::Relaxed),
        },
    );
    if fix.long() {
        console::err_progress("");
    }
    outcome
}

async fn fix(args: &FixArgs, world: &World, catalog: &'static Catalog) -> u8 {
    let say = |text: &Text| console::err_line(&catalog.render(text));
    let Some(fix) = Fix::find(&args.id) else {
        say(&Text::new("cli.fix.unknown").arg("id", &args.id));
        return USAGE;
    };
    let env = &world.ctx.env;
    let in_domain = env.is_domain_joined();
    let obstacle = if fix.needs_domain() && !in_domain {
        Some("cli.fix.no_domain")
    } else if env.offline && fix.uses_internet(in_domain) {
        Some("cli.fix.offline")
    } else if fix.requires_admin && !env.is_admin {
        Some("cli.fix.no_admin")
    } else {
        None
    };
    if let Some(key) = obstacle {
        say(&Text::new(key).arg("title", catalog.render(&fix.title())));
        return NOT_RUN;
    }
    let user = world
        .ctx
        .probes
        .system
        .account_name()
        .await
        .unwrap_or_default();
    console::out(&description(fix, &user, catalog));
    if !args.yes {
        let Some(ask) = world.ask else {
            say(&Text::new("cli.fix.nobody"));
            return NOT_RUN;
        };
        if !ask() {
            say(&Text::new("cli.fix.no"));
            return NOT_RUN;
        }
    }

    say(&Text::new("cli.fix.running"));
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| i64::try_from(time.as_secs()).unwrap_or(0));
    let outcome = run(fix, world, &say).await;
    let logged = world
        .log
        .as_deref()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        .and_then(|log| {
            LogEntry::new(rfc3339(SystemTime::now()), &user, fix, &outcome).append(log)
        });
    console::out(&ending(fix, &outcome, catalog));
    if logged.is_err() {
        say(&Text::new("cli.fix.log_failed"));
    }
    if outcome.end == End::Cancelled {
        return NOT_RUN;
    }

    // As in the window: the code of sfc alone says little.
    let look = outcome.success() || (fix.long() && matches!(outcome.end, End::Exited(_)));
    let plan = followup::plan(fix, in_domain).filter(|plan| look && plan.limit <= LONGEST_WAIT);
    let failed = !outcome.success();
    let Some(plan) = plan else {
        return if failed { FAILED } else { OK };
    };
    say(&Text::new("cli.fix.checking"));
    let verdict = tokio::select! {
        verdict = followup::wait(fix, plan, &world.ctx, since) => verdict,
        // The fix itself is done.
        _ = tokio::signal::ctrl_c() => return if failed { FAILED } else { OK },
    };
    let (state, text, code) = match &verdict {
        Verdict::Good(text) => ("ok", text, OK),
        Verdict::Bad(text) => ("failed", text, FAILED),
        Verdict::Note(text) => ("note", text, if failed { FAILED } else { OK }),
        Verdict::Waiting => return if failed { FAILED } else { OK },
    };
    let text = catalog.render(text);
    if let Some(log) = &world.log {
        let _ = LogEntry::checked(rfc3339(SystemTime::now()), &user, fix, state, &text).append(log);
    }
    console::out(&format!("{text}\n"));
    code
}

/// Ctrl+C stops a long fix. A short one goes on to its end: a service
/// stopped half-way through its restart would stay stopped.
async fn run(fix: &'static Fix, world: &World, say: &impl Fn(&Text)) -> Outcome {
    let stop = Arc::new(AtomicBool::new(false));
    let mut task = {
        let (stop, run) = (stop.clone(), world.run);
        tokio::task::spawn_blocking(move || run(fix, &stop))
    };
    loop {
        tokio::select! {
            ended = &mut task => {
                return ended.unwrap_or_else(|err| Outcome {
                    end: End::Failed(err.to_string()),
                    output: String::new(),
                });
            }
            _ = tokio::signal::ctrl_c() => {
                stop.store(true, Ordering::Relaxed);
                say(&Text::new(if fix.long() {
                    "cli.fix.stopping"
                } else {
                    "cli.fix.short"
                }));
            }
        }
    }
}

fn description(fix: &Fix, user: &str, catalog: &Catalog) -> String {
    let t = |key: &str| catalog.render(&Text::new(key));
    let mut out = format!(
        "{} ({})\n\n{}\n\n",
        catalog.render(&fix.title()),
        fix.id,
        catalog.render(&fix.effect())
    );
    let label = if matches!(fix.action, Action::RestartService(_)) {
        "cli.fix.command.same"
    } else {
        "cli.fix.command"
    };
    let _ = writeln!(out, "{}:", t(label));
    for line in fix.command_line().lines() {
        let _ = writeln!(out, "    {line}");
    }
    let _ = writeln!(
        out,
        "{}: {}",
        t("cli.fix.time"),
        catalog.render(&fix.time())
    );
    let _ = writeln!(
        out,
        "{}: {}",
        t("cli.fix.undo"),
        catalog.render(&fix.undo())
    );
    if fix.id == "domain.klist_purge" {
        // Tickets belong to a logon session: under PsExec or as another
        // account it is not the one with the problem.
        let whose = Text::new("cli.fix.klist").arg("account", user);
        let _ = writeln!(out, "\n{}", catalog.render(&whose));
    }
    out.push('\n');
    out
}

fn ending(fix: &Fix, outcome: &Outcome, catalog: &Catalog) -> String {
    let mut out = String::new();
    for line in outcome.output.lines().filter(|l| !l.trim().is_empty()) {
        let _ = writeln!(out, "    {}", line.trim());
    }
    let _ = writeln!(out, "{}", catalog.render(&outcome.result(fix)));
    if outcome.wants_restart() {
        let _ = writeln!(out, "{}", catalog.render(&Text::new("cli.fix.restart")));
    } else if outcome.success() {
        let _ = writeln!(out, "{}", catalog.render(&fix.done()));
    }
    out
}

/// Nothing here runs a real fix.
#[cfg(test)]
mod tests {
    use std::path::Path;

    use pcdiag_core::mock::MockMachine;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let id = std::process::id();
            let dir = std::env::temp_dir().join(format!("pcdiag-cli-fix-{id}-{name}"));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn log(&self) -> PathBuf {
            self.0.join("fixes.log")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn never(_: &'static Fix, _: &AtomicBool) -> Outcome {
        panic!("nothing may run")
    }

    fn good(_: &'static Fix, _: &AtomicBool) -> Outcome {
        Outcome {
            end: End::Exited(0),
            output: "x".into(),
        }
    }

    fn bad(_: &'static Fix, _: &AtomicBool) -> Outcome {
        Outcome {
            end: End::Exited(5),
            output: String::new(),
        }
    }

    fn stopped(_: &'static Fix, _: &AtomicBool) -> Outcome {
        Outcome {
            end: End::Cancelled,
            output: String::new(),
        }
    }

    fn world(admin: bool, log: &Path) -> World {
        let machine = MockMachine::from_json(
            r#"{"system": {"account_name": "FIRMA\\a.nowak"},
                "wmi": [{"namespace": "root\\cimv2",
                    "query": "SELECT State FROM Win32_Service WHERE Name = 'Spooler'",
                    "rows": [{"State": "Stopped"}]}]}"#,
        )
        .unwrap();
        let env = Environment {
            is_admin: admin,
            ..Environment::default()
        };
        World {
            ctx: Ctx::new(env, machine.probes()),
            log: Some(log.to_owned()),
            ask: None,
            run: never,
        }
    }

    async fn code(id: &str, yes: bool, world: &World) -> u8 {
        let args = FixArgs {
            id: id.into(),
            yes,
            offline: false,
        };
        fix(&args, world, Catalog::polish()).await
    }

    #[tokio::test]
    async fn nothing_runs_without_consent_or_rights() {
        let dir = TestDir::new("no");
        let mut world = world(false, &dir.log());
        assert_eq!(code("cmd", true, &world).await, USAGE);
        assert_eq!(code("net.flush_dns", true, &world).await, NOT_RUN);
        assert_eq!(code("domain.klist_purge", false, &world).await, NOT_RUN);
        world.ask = Some(|| false);
        assert_eq!(code("domain.klist_purge", false, &world).await, NOT_RUN);
        world.ctx.env.is_admin = true;
        assert_eq!(code("service.netlogon", true, &world).await, NOT_RUN);
        world.ctx.env.offline = true;
        assert_eq!(code("integrity.dism", true, &world).await, NOT_RUN);
        assert!(!dir.log().exists());
    }

    #[tokio::test]
    async fn a_fix_runs_after_a_yes_and_goes_to_the_log() {
        let dir = TestDir::new("yes");
        let mut world = world(false, &dir.log());
        world.ask = Some(|| true);
        world.run = good;
        assert_eq!(code("domain.klist_purge", false, &world).await, OK);
        world.ask = None;
        world.run = bad;
        assert_eq!(code("domain.klist_purge", true, &world).await, FAILED);
        world.run = stopped;
        assert_eq!(code("domain.klist_purge", true, &world).await, NOT_RUN);
        let log = std::fs::read_to_string(dir.log()).unwrap();
        let results: Vec<_> = log
            .lines()
            .map(|line| LogEntry::parse(line).unwrap())
            .map(|entry| (entry.user, entry.result))
            .collect();
        let user = || "FIRMA\\a.nowak".to_owned();
        assert_eq!(
            results,
            [
                (user(), "0".into()),
                (user(), "5".into()),
                (user(), "cancelled".into())
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_that_does_not_stay_up_is_a_failure() {
        let dir = TestDir::new("effect");
        let mut world = world(true, &dir.log());
        world.run = good;
        assert_eq!(code("service.print_spooler", true, &world).await, FAILED);
        let log = std::fs::read_to_string(dir.log()).unwrap();
        assert!(log.contains("checked: failed"), "{log}");
    }

    #[test]
    fn answers() {
        // Square brackets would vanish: in the catalog they mean something.
        assert_eq!(question(), "Wykonać? (t/n) ");
        for yes in ["t\r\n", "Tak", "Y", "yes"] {
            assert!(is_yes(yes), "{yes}");
        }
        for no in ["", "\r\n", "n", "nie", "ta"] {
            assert!(!is_yes(no), "{no}");
        }
    }

    #[test]
    fn the_description_says_what_will_happen() {
        let catalog = Catalog::polish();
        let clock = Fix::find("time.resync").unwrap();
        let text = description(clock, "FIRMA\\a.nowak", catalog);
        assert!(text.starts_with("Zsynchronizuj zegar (time.resync)\n"));
        assert!(
            text.contains("    net start w32time\n    w32tm /resync\n"),
            "{text}"
        );
        assert!(!text.contains("cli.fix"), "{text}");
        let klist = Fix::find("domain.klist_purge").unwrap();
        assert!(description(klist, "FIRMA\\a.nowak", catalog).contains("a.nowak"));
    }
}
