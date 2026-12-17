//! Integration tests for `WindowsFs` against what the environment and a
//! temporary directory say.

#![cfg(windows)]

use std::io::Write;

use pcdiag_core::probe::{Folder, FsProbe};
use pcdiag_probes::fs::WindowsFs;

#[tokio::test]
async fn known_folders_agree_with_the_environment() {
    let windows = WindowsFs.folder(Folder::Windows).await.unwrap();
    assert!(
        windows.eq_ignore_ascii_case(&std::env::var("SystemRoot").unwrap()),
        "{windows}"
    );
    let appdata = std::env::var("APPDATA").unwrap();
    let startup = WindowsFs.folder(Folder::Startup).await.unwrap();
    assert!(
        startup.eq_ignore_ascii_case(&format!(
            r"{appdata}\Microsoft\Windows\Start Menu\Programs\Startup"
        )),
        "{startup}"
    );
    let common = WindowsFs.folder(Folder::CommonStartup).await.unwrap();
    let program_data = std::env::var("ProgramData").unwrap();
    assert!(
        common.eq_ignore_ascii_case(&format!(
            r"{program_data}\Microsoft\Windows\Start Menu\Programs\Startup"
        )),
        "{common}"
    );
}

#[tokio::test]
async fn lists_and_reads_a_held_open_file() {
    let dir = std::env::temp_dir().join(format!("pcdiag-fs-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let path = dir.join("log.txt");
    // Held open for writing, like CBS.log by the servicing stack.
    let mut writer = std::fs::File::create(&path).unwrap();
    writer.write_all(b"first line\nsecond line\n").unwrap();
    writer.flush().unwrap();

    let entries = WindowsFs
        .list_dir(dir.to_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    let names: Vec<(&str, bool, u64)> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.is_dir, e.size))
        .collect();
    assert_eq!(names, [("log.txt", false, 23), ("sub", true, 0)]);
    assert!(entries[0].modified > 1_700_000_000);

    let tail = WindowsFs
        .read_tail(path.to_str().unwrap(), 12)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tail, b"second line\n");
    let all = WindowsFs
        .read_tail(path.to_str().unwrap(), 1000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(all.len(), 23);
    drop(writer);

    let missing = dir.join("none");
    assert_eq!(
        WindowsFs.list_dir(missing.to_str().unwrap()).await.unwrap(),
        None
    );
    assert_eq!(
        WindowsFs
            .read_tail(missing.to_str().unwrap(), 10)
            .await
            .unwrap(),
        None
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
