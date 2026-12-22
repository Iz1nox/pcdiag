//! The registry of fixes (PLAN.md section 6): what the program can do,
//! with which command and with what effect, and the lines of `fixes.log`.
//! `pcdiag_scan::apply` runs them.

use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A program of Windows with its arguments, started without a shell.
    Run(&'static str, &'static [&'static str]),
    /// The same, after starting a service that the program talks to.
    RunWithService(&'static str, &'static str, &'static [&'static str]),
    /// Opens a window of Windows, where the user decides.
    Open(&'static str),
    RestartService(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Fix {
    pub id: &'static str,
    pub action: Action,
    pub requires_admin: bool,
}

/// How a fix ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Exited(i32),
    /// The window of Windows is open; what happens there is up to the
    /// user.
    Opened,
    /// Killed after [`Fix::limit`].
    TimedOut,
    /// Killed because the user wanted it.
    Cancelled,
    /// It did not start.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub end: End,
    /// What the command wrote, for people.
    pub output: String,
}

impl Outcome {
    /// The command asked about logging off or restarting: "(Y/N)", in
    /// Polish "(T/N)", or ended with the code for it.
    #[must_use]
    pub fn wants_restart(&self) -> bool {
        self.output.contains("/N)") || self.end == End::Exited(RESTART_REQUIRED)
    }

    /// The end in one sentence.
    #[must_use]
    pub fn result(&self, fix: &Fix) -> Text {
        match &self.end {
            End::Opened => Text::new("fix.result.opened"),
            End::Cancelled => Text::new("fix.result.cancelled"),
            _ if self.success() => Text::new("fix.result.done"),
            End::Exited(code) => Text::new("fix.result.code").arg("code", readable(*code)),
            End::TimedOut if fix.long() => {
                Text::new("fix.result.timeout_long").arg("hours", fix.limit().as_secs() / 3600)
            }
            End::TimedOut => Text::new("fix.result.timeout").arg("seconds", fix.limit().as_secs()),
            End::Failed(why) => Text::new("fix.result.error").arg("error", why),
        }
    }

    #[must_use]
    pub fn success(&self) -> bool {
        matches!(self.end, End::Exited(0 | RESTART_REQUIRED) | End::Opened)
    }
}

/// Windows errors as everybody writes them: 0x80070426, not a negative
/// number.
#[must_use]
pub fn readable(code: i32) -> String {
    if code < 0 {
        format!("0x{:08X}", code.cast_unsigned())
    } else {
        code.to_string()
    }
}

/// `ERROR_SUCCESS_REBOOT_REQUIRED`, from DISM.
const RESTART_REQUIRED: i32 = 3010;

impl Fix {
    #[must_use]
    pub fn find(id: &str) -> Option<&'static Self> {
        FIXES.iter().find(|fix| fix.id == id)
    }

    /// Takes minutes or more: shows its progress and can be stopped.
    #[must_use]
    pub fn long(&self) -> bool {
        matches!(self.id, "integrity.dism" | "integrity.sfc")
    }

    /// Windows goes beyond the local network and the domain for it: to
    /// Windows Update, or to a time server.
    #[must_use]
    pub fn uses_internet(&self, in_domain: bool) -> bool {
        self.id == "integrity.dism" || (self.id == "time.resync" && !in_domain)
    }

    /// The longest time that the command may take.
    #[must_use]
    pub fn limit(&self) -> Duration {
        Duration::from_secs(match self.id {
            // `/wait:120` counts from the start of the processing.
            "gpo.gpupdate_force" => 180,
            // Renews every DHCP lease first.
            "net.register_dns" => 120,
            _ if self.long() => 2 * 60 * 60,
            _ => 60,
        })
    }

    /// What the program answers when the command asks. `gpupdate` asks
    /// whether to log off or restart: never without the user.
    #[must_use]
    pub fn input(&self) -> &'static str {
        match self.id {
            "gpo.gpupdate_force" => "N\r\nN\r\n",
            _ => "",
        }
    }

    /// Makes sense only on a computer of a domain.
    #[must_use]
    pub fn needs_domain(&self) -> bool {
        self.id == "service.netlogon"
    }

    /// About how long it takes.
    #[must_use]
    pub fn time(&self) -> Text {
        Text::new(format!("fix.{}.time", self.id))
    }

    /// Whether and how it can be undone.
    #[must_use]
    pub fn undo(&self) -> Text {
        Text::new(format!("fix.{}.undo", self.id))
    }

    /// What to do after a success.
    #[must_use]
    pub fn done(&self) -> Text {
        Text::new(format!("fix.{}.done", self.id))
    }

    #[must_use]
    pub fn title(&self) -> Text {
        Text::new(format!("fix.{}.title", self.id))
    }

    /// What changes in the computer and what to expect.
    #[must_use]
    pub fn effect(&self) -> Text {
        Text::new(format!("fix.{}.effect", self.id))
    }

    /// The same for a person to type, in cmd or PowerShell.
    #[must_use]
    pub fn command_line(&self) -> String {
        match self.action {
            Action::Run(exe, args) => std::iter::once(exe)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" "),
            // One command per line: cmd and PowerShell join them in
            // different ways.
            Action::RunWithService(service, exe, args) => {
                format!("net start {service}\n{exe} {}", args.join(" "))
            }
            Action::Open(what) => what.to_owned(),
            // The program does the same through the service manager.
            Action::RestartService(name) => {
                format!("powershell -Command Restart-Service {name} -Force")
            }
        }
    }
}

const fn fix(id: &'static str, action: Action, requires_admin: bool) -> Fix {
    Fix {
        id,
        action,
        requires_admin,
    }
}

pub const FIXES: [Fix; 13] = [
    // Exit code 1 and "requires elevation" without it (Windows 11 26H2).
    fix(
        "net.flush_dns",
        Action::Run("ipconfig", &["/flushdns"]),
        true,
    ),
    fix(
        "net.register_dns",
        Action::Run("ipconfig", &["/registerdns"]),
        true,
    ),
    // Outside a domain the service is usually stopped, and w32tm then
    // ends with 0x80070426.
    fix(
        "time.resync",
        Action::RunWithService("w32time", "w32tm", &["/resync"]),
        true,
    ),
    // Never /logoff or /boot: the program does not log anybody off.
    fix(
        "gpo.gpupdate_force",
        Action::Run("gpupdate", &["/force", "/wait:120"]),
        false,
    ),
    fix(
        "domain.klist_purge",
        Action::Run("klist", &["purge"]),
        false,
    ),
    fix("storage.open_disk_cleanup", Action::Open("cleanmgr"), false),
    fix(
        "sys.open_device_manager",
        Action::Open("devmgmt.msc"),
        false,
    ),
    fix(
        "service.windows_update",
        Action::RestartService("wuauserv"),
        true,
    ),
    fix(
        "service.print_spooler",
        Action::RestartService("Spooler"),
        true,
    ),
    fix("service.netlogon", Action::RestartService("Netlogon"), true),
    fix("service.time", Action::RestartService("W32Time"), true),
    fix(
        "integrity.dism",
        Action::Run("DISM", &["/Online", "/Cleanup-Image", "/RestoreHealth"]),
        true,
    ),
    fix("integrity.sfc", Action::Run("sfc", &["/scannow"]), true),
];

/// Characters of the output kept in the log.
const SUMMARY: usize = 200;

/// One line of `fixes.log`: fields separated by tabs, so it can be read
/// in Notepad and opened in a spreadsheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// UTC, as in reports.
    pub time: String,
    pub user: String,
    pub id: String,
    pub command: String,
    /// The exit code, `opened`, `timeout`, `cancelled`, `error: ...` or, for a later
    /// look at the effect, `checked: ...`.
    pub result: String,
    pub summary: String,
}

impl LogEntry {
    #[must_use]
    pub fn new(time: String, user: &str, fix: &Fix, outcome: &Outcome) -> Self {
        Self {
            time,
            user: one_line(user),
            id: fix.id.into(),
            command: fix.command_line().replace('\n', " & "),
            result: match &outcome.end {
                End::Exited(code) => code.to_string(),
                End::Opened => "opened".into(),
                End::TimedOut => "timeout".into(),
                End::Cancelled => "cancelled".into(),
                End::Failed(why) => format!("error: {}", one_line(why)),
            },
            summary: one_line(&outcome.output).chars().take(SUMMARY).collect(),
        }
    }

    /// What was seen some time after the fix: `state` is `ok`, `note` or
    /// `failed`.
    #[must_use]
    pub fn checked(time: String, user: &str, fix: &Fix, state: &str, text: &str) -> Self {
        Self {
            time,
            user: one_line(user),
            id: fix.id.into(),
            command: String::new(),
            result: format!("checked: {state}"),
            summary: one_line(text).chars().take(SUMMARY).collect(),
        }
    }

    /// Adds the line at the end of the log.
    pub fn append(&self, log: &Path) -> io::Result<()> {
        if let Some(dir) = log.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)?;
        file.write_all(format!("{}\r\n", self.line()).as_bytes())
    }

    #[must_use]
    pub fn line(&self) -> String {
        [
            &self.time,
            &self.user,
            &self.id,
            &self.command,
            &self.result,
            &self.summary,
        ]
        .map(String::as_str)
        .join("\t")
    }

    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let mut fields = line
            .trim_end_matches(['\r', '\n'])
            .split('\t')
            .map(str::to_owned);
        let entry = Self {
            time: fields.next()?,
            user: fields.next()?,
            id: fields.next()?,
            command: fields.next()?,
            result: fields.next()?,
            summary: fields.next()?,
        };
        fields.next().is_none().then_some(entry)
    }

    #[must_use]
    pub fn success(&self) -> bool {
        matches!(self.result.as_str(), "0" | "3010" | "opened")
    }
}

/// Any run of white space becomes one space.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FixId;
    use crate::locale::Catalog;

    #[test]
    fn every_fix_has_a_valid_id_and_its_texts() {
        let mut ids = std::collections::BTreeSet::new();
        for fix in &FIXES {
            // Panics on a bad one.
            assert!(ids.insert(FixId::new(fix.id)), "{} twice", fix.id);
            for text in [
                fix.title(),
                fix.effect(),
                fix.time(),
                fix.undo(),
                fix.done(),
            ] {
                assert_ne!(Catalog::polish().render(&text), text.key);
            }
        }
        assert_eq!(FIXES.iter().filter(|fix| fix.long()).count(), 2);
    }

    #[test]
    fn ends_in_words() {
        let sfc = Fix::find("integrity.sfc").unwrap();
        let klist = Fix::find("domain.klist_purge").unwrap();
        for (end, key) in [
            (End::Exited(0), "done"),
            (End::Exited(3010), "done"),
            (End::Exited(5), "code"),
            (End::Opened, "opened"),
            (End::Cancelled, "cancelled"),
            (End::Failed("x".into()), "error"),
            (End::TimedOut, "timeout"),
        ] {
            let outcome = Outcome {
                end,
                output: String::new(),
            };
            for (fix, long) in [(klist, false), (sfc, true)] {
                let text = outcome.result(fix);
                let suffix = if long && key == "timeout" {
                    "_long"
                } else {
                    ""
                };
                assert_eq!(text.key, format!("fix.result.{key}{suffix}"));
                assert_ne!(Catalog::polish().render(&text), text.key);
            }
        }
        assert_eq!(readable(1), "1");
        assert_eq!(readable(-2_147_023_834), "0x80070426");
    }

    #[test]
    fn lines_of_the_log() {
        let entry = LogEntry::new(
            "2026-12-22T20:15:00Z".into(),
            "FIRMA\\a.nowak",
            Fix::find("domain.klist_purge").unwrap(),
            &Outcome {
                end: End::Exited(0),
                output: "\r\n\tDeleting all tickets:\r\n\tTicket(s) purged!\r\n".into(),
            },
        );
        let line = entry.line();
        assert_eq!(
            line,
            "2026-12-22T20:15:00Z\tFIRMA\\a.nowak\tdomain.klist_purge\tklist purge\t0\t\
             Deleting all tickets: Ticket(s) purged!"
        );
        assert_eq!(LogEntry::parse(&line), Some(entry));
        assert_eq!(LogEntry::parse("half a line\tof a full disk"), None);
        assert!(LogEntry::parse(&line).unwrap().success());
        assert!(
            !LogEntry::parse(&line.replace("\t0\t", "\t1\t"))
                .unwrap()
                .success()
        );

        let later = LogEntry::checked("t".into(), "u", &FIXES[1], "note", "a\nb");
        assert_eq!(later.line(), "t\tu\tnet.register_dns\t\tchecked: note\ta b");
        assert_eq!(LogEntry::parse(&later.line()), Some(later));

        // Two commands stay on one line.
        let clock = LogEntry::new(
            "t".into(),
            "u",
            Fix::find("time.resync").unwrap(),
            &Outcome {
                end: End::Exited(0),
                output: String::new(),
            },
        );
        assert_eq!(clock.command, "net start w32time & w32tm /resync");
        assert_eq!(LogEntry::parse(&clock.line()), Some(clock));

        let long = Outcome {
            end: End::Failed("a\tb\nc".into()),
            output: "ż".repeat(1000),
        };
        let entry = LogEntry::new("t".into(), "u", &FIXES[0], &long);
        assert_eq!(entry.result, "error: a b c");
        assert_eq!(entry.summary.chars().count(), SUMMARY);
    }

    #[test]
    fn commands_to_type() {
        let line = |id| {
            FIXES
                .iter()
                .find(|f| f.id == id)
                .map(Fix::command_line)
                .unwrap()
        };
        assert_eq!(line("gpo.gpupdate_force"), "gpupdate /force /wait:120");
        assert_eq!(line("storage.open_disk_cleanup"), "cleanmgr");
        assert_eq!(
            line("service.print_spooler"),
            "powershell -Command Restart-Service Spooler -Force"
        );
    }

    /// Fixes that checks propose exist.
    #[test]
    fn checks_propose_only_known_fixes() {
        fn collect(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, found);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    for part in source.split("FixId::new(\"").skip(1) {
                        found.push(part.split('"').next().unwrap().to_owned());
                    }
                }
            }
        }
        let checks = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../pcdiag-checks/src");
        let mut found = Vec::new();
        collect(&checks, &mut found);
        assert!(found.len() > 5, "{found:?}");
        for id in found {
            assert!(FIXES.iter().any(|f| f.id == id), "{id}");
        }
    }
}
