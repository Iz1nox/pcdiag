//! The registry of fixes (PLAN.md section 6): what the program could do,
//! with which command and with what effect. Nothing runs from here yet;
//! that comes in M6 together with the confirmation card.

use crate::Text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A program of Windows with its arguments, started without a shell.
    Run(&'static str, &'static [&'static str]),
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

impl Fix {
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
            Action::Open(what) => what.to_owned(),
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
    fix("time.resync", Action::Run("w32tm", &["/resync"]), true),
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
            for text in [fix.title(), fix.effect()] {
                assert_ne!(Catalog::polish().render(&text), text.key);
            }
        }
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
