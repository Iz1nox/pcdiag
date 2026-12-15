//! Integration tests against the real WMI service of the machine running
//! the tests (developer PC or the windows-latest CI runner).

#![cfg(windows)]

use std::sync::Arc;
use std::time::Duration;

use pcdiag_core::ProbeError;
use pcdiag_core::probe::{WmiProbe, WmiValue};
use pcdiag_probes::wmi::WindowsWmi;

const CIMV2: &str = r"root\cimv2";

fn wmi() -> WindowsWmi {
    WindowsWmi::new(Duration::from_secs(8))
}

#[tokio::test]
async fn operating_system_has_expected_types() {
    let rows = wmi()
        .query(
            CIMV2,
            "SELECT Caption, BuildNumber, Primary, NumberOfProcesses, TotalVisibleMemorySize, MUILanguages FROM Win32_OperatingSystem",
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let os = &rows[0];
    assert!(
        os["Caption"].as_str().unwrap().contains("Windows"),
        "{os:?}"
    );
    // String property with digits.
    assert!(os["BuildNumber"].as_str().unwrap().parse::<u32>().unwrap() >= 10240);
    assert_eq!(os["Primary"], WmiValue::Bool(true));
    // uint32 comes as a number, uint64 as a string; both read as u64.
    assert!(os["NumberOfProcesses"].as_u64().unwrap() > 10);
    assert!(os["TotalVisibleMemorySize"].as_u64().unwrap() > 1024 * 1024);
    // String array.
    let WmiValue::Array(langs) = &os["MUILanguages"] else {
        panic!("MUILanguages is not an array: {:?}", os["MUILanguages"]);
    };
    assert!(
        langs
            .iter()
            .all(|l| l.as_str().is_some_and(|s| s.contains('-'))),
        "{langs:?}"
    );
    // Only the selected properties (plus none of the __SYSTEM ones).
    assert!(os.keys().all(|k| !k.starts_with("__")), "{:?}", os.keys());
}

#[tokio::test]
async fn logical_disks_report_size_as_numbers() {
    let rows = wmi()
        .query(
            CIMV2,
            "SELECT DeviceID, DriveType, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3",
        )
        .await
        .unwrap();
    assert!(!rows.is_empty());
    for disk in &rows {
        assert_eq!(disk["DriveType"].as_u64(), Some(3));
        let size = disk["Size"].as_u64().unwrap();
        let free = disk["FreeSpace"].as_u64().unwrap();
        assert!(free <= size, "{disk:?}");
    }
}

#[tokio::test]
async fn errors_are_classified() {
    let wmi = wmi();
    let err = wmi
        .query(
            r"root\does_not_exist",
            "SELECT * FROM Win32_OperatingSystem",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProbeError::Unavailable(m) if m.contains("invalid namespace")),
        "{err:?}"
    );

    let err = wmi
        .query(CIMV2, "SELECT * FROM Win32_NoSuchClass")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProbeError::Other(m) if m.contains("0x80041010")),
        "{err:?}"
    );

    let err = wmi
        .query(CIMV2, "SELEKT * FROM Win32_OperatingSystem")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProbeError::Other(m) if m.contains("0x80041017")),
        "{err:?}"
    );

    // The pool is fine after errors.
    assert_eq!(
        wmi.query(CIMV2, "SELECT Caption FROM Win32_OperatingSystem")
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_queries_all_succeed() {
    let wmi = Arc::new(wmi());
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let wmi = wmi.clone();
            tokio::spawn(async move { wmi.query(CIMV2, "SELECT Name FROM Win32_Processor").await })
        })
        .collect();
    for t in tasks {
        let rows = t.await.unwrap().unwrap();
        assert!(!rows.is_empty());
    }
}
