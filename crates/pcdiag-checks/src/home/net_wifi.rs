//! `net.wifi`: signal strength and band of the Wi-Fi connection (PLAN.md
//! section 4). Local state only, nothing is sent.
//!
//! Signal is judged by RSSI (or, without it, the signal quality Windows
//! computes, which maps -100..-50 dBm to 0..100): -75 dBm or weaker is a
//! warning (pages slow, calls break up), -85 dBm or weaker a failure (the
//! connection drops). A computer without a Wi-Fi adapter, or not
//! connected over Wi-Fi, is skipped.

use async_trait::async_trait;
use pcdiag_core::probe::WifiLink;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::probe_failed;

const WARN_DBM: i32 = -75;
const FAIL_DBM: i32 = -85;

pub struct NetWifi;

fn key(suffix: &str) -> Text {
    Text::new(format!("net.wifi.{suffix}"))
}

/// RSSI, or the RSSI the signal quality stands for.
fn dbm(link: &WifiLink) -> i32 {
    link.rssi_dbm
        .unwrap_or(i32::from(link.signal_quality) / 2 - 100)
}

/// Catalog key of the band: by frequency, else by channel (1-14 are
/// 2.4 GHz; higher channel numbers exist in both 5 and 6 GHz).
fn band(link: &WifiLink) -> &'static str {
    match (link.frequency_mhz, link.channel) {
        (Some(2400..=2500), _) | (None, Some(1..=14)) => "net.wifi.band.2_4",
        (Some(4900..=5900), _) => "net.wifi.band.5",
        (Some(5925..=7125), _) => "net.wifi.band.6",
        _ => "net.wifi.band.unknown",
    }
}

#[async_trait]
impl Check for NetWifi {
    fn id(&self) -> CheckId {
        CheckId::new("net.wifi")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Network
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let interfaces = match ctx.probes.net.wifi().await {
            Ok(list) => list,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        if interfaces.is_empty() {
            return CheckResult::skipped(self.id(), self.category(), key("skip.no_adapter"));
        }
        let connected: Vec<(&str, &WifiLink)> = interfaces
            .iter()
            .filter_map(|i| Some((i.description.as_str(), i.link.as_ref()?)))
            .collect();
        let Some(&(_, first)) = connected.first() else {
            return CheckResult::skipped(self.id(), self.category(), key("skip.not_connected"));
        };

        let mut findings = Vec::new();
        for (adapter, link) in &connected {
            let level = dbm(link);
            if level > WARN_DBM {
                continue;
            }
            let severity = if level <= FAIL_DBM {
                Severity::Fail
            } else {
                Severity::Warning
            };
            let mut finding = Finding::new(
                severity,
                key("weak.title"),
                key("weak.what")
                    .arg("quality", link.signal_quality)
                    .arg("dbm", level),
            )
            .cause(key("weak.cause"))
            .step(key("step.closer"))
            .step(key("step.band"))
            .step(key("step.router"))
            .tech(key("tech.adapter"), (*adapter).to_owned())
            .tech(key("tech.rssi"), level.to_string());
            if let Some(channel) = link.channel {
                finding = finding.tech(key("tech.channel"), channel.to_string());
            }
            findings.push(finding);
        }

        // Catalog templates get their arguments, not those of a nested
        // key, so a hidden name has its own summary.
        let summary = match &first.ssid {
            Some(ssid) => key("summary").arg("ssid", ssid),
            None => key("summary_hidden"),
        }
        .arg("quality", first.signal_quality)
        .arg("band", band(first));
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (adapter, link) in connected {
            result = result.detail(
                key("detail.link")
                    .arg("dbm", dbm(link))
                    .arg("band", band(link))
                    .arg(
                        "channel",
                        link.channel.map(|c| c.to_string()).unwrap_or_default(),
                    )
                    .arg(
                        "generation",
                        link.generation.map(|g| g.to_string()).unwrap_or_default(),
                    )
                    .arg("rx", link.rx_mbps)
                    .arg("tx", link.tx_mbps),
                adapter.to_owned(),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn machine(link: &str) -> String {
        format!(
            r#"{{"net": {{"wifi": [{{"description": "Example Wi-Fi 6 Adapter", "link": {link}}}]}}}}"#
        )
    }

    fn link(
        rssi: Option<i32>,
        quality: u8,
        frequency: Option<u32>,
        channel: Option<u32>,
    ) -> String {
        let opt = |v: Option<String>| v.unwrap_or_else(|| "null".to_owned());
        format!(
            r#"{{"ssid": "Dom", "signal_quality": {quality}, "rssi_dbm": {}, "channel": {},
                "frequency_mhz": {}, "generation": 6, "rx_mbps": 866, "tx_mbps": 780}}"#,
            opt(rssi.map(|v| v.to_string())),
            opt(channel.map(|v| v.to_string())),
            opt(frequency.map(|v| v.to_string()))
        )
    }

    #[tokio::test]
    async fn developer_pc_adapter_not_connected() {
        let r = run_on(
            &NetWifi,
            include_str!("../../../../fixtures/net/wifi_disconnected.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "net.wifi.skip.not_connected");
        assert_eq!(
            run_on(&NetWifi, r#"{"net": {"wifi": []}}"#)
                .await
                .summary()
                .key,
            "net.wifi.skip.no_adapter"
        );
    }

    #[tokio::test]
    async fn strong_signal_on_5_ghz() {
        let r = run_on(
            &NetWifi,
            include_str!("../../../../fixtures/net/wifi_strong.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let catalog = pcdiag_core::locale::Catalog::polish();
        assert_eq!(
            catalog.render(r.summary()),
            "Sieć Dom-5G: sygnał 88%, pasmo 5 GHz"
        );
        assert_eq!(
            catalog.render(&r.details()[0].label),
            "Sygnał -56 dBm, pasmo 5 GHz, kanał 36, Wi-Fi 6, prędkość odbioru 1201 Mb/s, wysyłania 1201 Mb/s"
        );
        assert_eq!(r.summary().get("band"), Some("net.wifi.band.5"));
        assert_eq!(r.summary().get("ssid"), Some("Dom-5G"));
        assert_eq!(r.details()[0].label.get("generation"), Some("6"));
    }

    #[tokio::test]
    async fn signal_thresholds() {
        let status = |rssi, quality| async move {
            run_on(
                &NetWifi,
                &machine(&link(rssi, quality, Some(2437), Some(6))),
            )
            .await
            .status()
        };
        assert_eq!(status(Some(-74), 52).await, Status::Ok);
        assert_eq!(status(Some(-75), 50).await, Status::Warning);
        assert_eq!(status(Some(-85), 30).await, Status::Fail);
        // Without RSSI the quality decides: 50 = -75 dBm.
        assert_eq!(status(None, 52).await, Status::Ok);
        assert_eq!(status(None, 50).await, Status::Warning);
    }

    #[tokio::test]
    async fn bands_and_hidden_name() {
        let band_of = |frequency, channel| async move {
            let r = run_on(
                &NetWifi,
                &machine(&link(Some(-50), 100, frequency, channel)),
            )
            .await;
            r.summary().get("band").map(str::to_owned)
        };
        assert_eq!(
            band_of(Some(2412), Some(1)).await.as_deref(),
            Some("net.wifi.band.2_4")
        );
        assert_eq!(
            band_of(Some(6115), Some(33)).await.as_deref(),
            Some("net.wifi.band.6")
        );
        assert_eq!(
            band_of(None, Some(11)).await.as_deref(),
            Some("net.wifi.band.2_4")
        );
        assert_eq!(
            band_of(None, Some(36)).await.as_deref(),
            Some("net.wifi.band.unknown")
        );
        let hidden = machine(&link(Some(-50), 100, None, None).replace(r#""ssid": "Dom", "#, ""));
        let r = run_on(&NetWifi, &hidden).await;
        assert_eq!(r.summary().key, "net.wifi.summary_hidden");
    }
}
