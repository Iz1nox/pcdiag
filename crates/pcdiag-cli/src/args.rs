//! Command-line arguments (PLAN.md section 7, "CLI").

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

const RUN_EXIT_CODES: &str = "\
Kody wyjścia (wygrywa pierwszy pasujący warunek):
  2   co najmniej jeden problem (Fail)
  3   brak problemów, ale co najmniej jeden test się nie wykonał (Error,
      także timeout): diagnoza niepełna
  1   tylko ostrzeżenia
  0   wszystko OK (testy pominięte się nie liczą)
  64  złe argumenty
  70  błąd wewnętrzny programu (np. nie da się zapisać raportu)";

#[derive(Debug, Parser)]
#[command(
    name = "pcdiag-cli",
    version,
    about = "Diagnostyka komputera z Windows: tylko odczyt, bez telemetrii",
    after_help = RUN_EXIT_CODES
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Uruchamia testy i wypisuje wyniki
    #[command(after_help = RUN_EXIT_CODES)]
    Run(RunArgs),
    /// Wypisuje listę testów
    List,
    /// Internal: runs the given checks for `run` and reports them as JSON
    /// lines (layer 4 of PLAN.md section 3.2).
    #[command(hide = true)]
    Worker(WorkerArgs),
}

#[derive(Debug, Args)]
pub struct WorkerArgs {
    /// Check ids, as `run` selected them
    #[arg(long, value_delimiter = ',', required = true)]
    pub checks: Vec<String>,

    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Testy domowe (sekcja 4 planu)
    Home,
    /// Testy domowe i domenowe; domyślny, gdy komputer jest w domenie
    Desk,
}

/// Where `--json` writes the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonTarget {
    Stdout,
    File(PathBuf),
}

fn json_target(value: &str) -> Result<JsonTarget, String> {
    Ok(if value == "-" {
        JsonTarget::Stdout
    } else {
        JsonTarget::File(PathBuf::from(value))
    })
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Tryb: home albo desk (domyślnie desk w domenie, w innym razie home)
    #[arg(long, value_enum)]
    pub mode: Option<ModeArg>,

    /// Tylko te testy: identyfikatory albo grupy, np. net,storage.free_space
    #[arg(long, value_delimiter = ',', value_name = "TESTY")]
    pub only: Option<Vec<String>>,

    /// Raport JSON: do pliku albo, bez ścieżki lub z "-", na standardowe
    /// wyjście (wtedy bez tekstu dla ludzi)
    #[arg(
        long,
        value_name = "PLIK",
        num_args = 0..=1,
        default_missing_value = "-",
        value_parser = json_target
    )]
    pub json: Option<JsonTarget>,

    /// Limit czasu jednego testu w sekundach
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub timeout: u64,

    /// Bez ruchu sieciowego poza siecią lokalną i domeną
    #[arg(long)]
    pub offline: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn run(argv: &[&str]) -> Result<RunArgs, clap::Error> {
        let mut full = vec!["pcdiag-cli", "run"];
        full.extend_from_slice(argv);
        Cli::try_parse_from(full).map(|cli| match cli.command {
            Command::Run(args) => args,
            Command::List | Command::Worker(_) => unreachable!(),
        })
    }

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn defaults() {
        let a = run(&[]).unwrap();
        assert_eq!(
            (a.mode, a.only, a.json, a.timeout, a.offline),
            (None, None, None, 10, false)
        );
    }

    #[test]
    fn all_options() {
        let a = run(&[
            "--mode",
            "desk",
            "--only",
            "net,domain",
            "--json",
            "r.json",
            "--timeout",
            "30",
            "--offline",
        ])
        .unwrap();
        assert_eq!(a.mode, Some(ModeArg::Desk));
        assert_eq!(a.only, Some(vec!["net".to_owned(), "domain".to_owned()]));
        assert_eq!(a.json, Some(JsonTarget::File("r.json".into())));
        assert_eq!((a.timeout, a.offline), (30, true));
    }

    #[test]
    fn json_without_path_goes_to_stdout() {
        assert_eq!(run(&["--json"]).unwrap().json, Some(JsonTarget::Stdout));
        assert_eq!(
            run(&["--json", "-"]).unwrap().json,
            Some(JsonTarget::Stdout)
        );
        assert_eq!(
            run(&["--json", "--offline"]).unwrap().json,
            Some(JsonTarget::Stdout)
        );
    }

    #[test]
    fn bad_arguments_are_rejected() {
        for bad in [
            &["--mode", "office"][..],
            &["--timeout", "0"],
            &["--timeout", "x"],
            &["--bogus"],
        ] {
            let err = run(bad).unwrap_err();
            assert!(err.use_stderr(), "{bad:?}");
        }
    }

    #[test]
    fn help_lists_exit_codes() {
        let help = Cli::command()
            .find_subcommand_mut("run")
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains("70  błąd wewnętrzny"), "{help}");
    }
}
