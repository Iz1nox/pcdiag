//! The areas (tiles) of the start screen: which checks each one stands
//! for. Every check of a mode belongs to exactly one tile, so the tiles
//! together show the whole scan.
//!
//! The mockup also has "Profil użytkownika" and "Certyfikaty". Those
//! checks (PLAN.md section 5.3) do not exist yet, and a tile without a
//! check would claim something nobody looked at.

use pcdiag_core::{CheckId, Mode};

/// One tile.
#[derive(Debug, PartialEq, Eq)]
pub struct Area {
    /// Key of the title.
    pub title: &'static str,
    pub icon: Icon,
    /// Check ids, or groups of them (`gpo` = every `gpo.*`).
    checks: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Alert,
    Drive,
    Gauge,
    Globe,
    Key,
    Monitor,
    Policy,
    Server,
    Shield,
    Wifi,
}

impl Area {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the scan will colour the tiles with it")
    )]
    pub fn contains(&self, id: &CheckId) -> bool {
        self.checks.iter().any(|selector| {
            id.as_str()
                .strip_prefix(selector)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
    }
}

const HOME: [Area; 6] = [
    Area {
        title: "gui.area.system",
        icon: Icon::Monitor,
        checks: &["sys", "updates", "integrity"],
    },
    Area {
        title: "gui.area.storage",
        icon: Icon::Drive,
        checks: &["storage"],
    },
    Area {
        title: "gui.area.performance",
        icon: Icon::Gauge,
        checks: &["mem", "startup", "power"],
    },
    Area {
        title: "gui.area.security",
        icon: Icon::Shield,
        checks: &["security"],
    },
    Area {
        title: "gui.area.stability",
        icon: Icon::Alert,
        checks: &["stability", "drivers"],
    },
    Area {
        title: "gui.area.internet",
        icon: Icon::Wifi,
        checks: &["net", "time"],
    },
];

const DESK: [Area; 6] = [
    Area {
        title: "gui.area.domain",
        icon: Icon::Server,
        checks: &[
            "domain.membership",
            "domain.dc_discovery",
            "domain.secure_channel",
            "domain.ldap_bind",
            "domain.ports",
        ],
    },
    Area {
        title: "gui.area.gpo",
        icon: Icon::Policy,
        checks: &["gpo"],
    },
    Area {
        title: "gui.area.kerberos",
        icon: Icon::Key,
        checks: &["domain.kerberos", "domain.time_skew", "time"],
    },
    Area {
        title: "gui.area.dns",
        icon: Icon::Globe,
        checks: &["domain.dns_srv", "domain.sysvol"],
    },
    Area {
        title: "gui.area.network",
        icon: Icon::Wifi,
        checks: &["net", "domain.network_profile", "security.firewall"],
    },
    Area {
        title: "gui.area.computer",
        icon: Icon::Monitor,
        checks: &[
            "sys",
            "storage",
            "mem",
            "startup",
            "security.defender",
            "updates",
            "stability",
            "drivers",
            "power",
            "integrity",
        ],
    },
];

pub fn areas(mode: Mode) -> &'static [Area; 6] {
    match mode {
        Mode::Home => &HOME,
        Mode::ServiceDesk => &DESK,
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Registry;

    use super::*;

    #[test]
    fn every_check_is_in_exactly_one_tile_and_no_tile_is_empty() {
        let mut registry = Registry::new();
        pcdiag_checks::register_all(&mut registry).unwrap();
        for mode in [Mode::Home, Mode::ServiceDesk] {
            let mut used = [0; 6];
            for check in registry.for_mode(mode) {
                let id = check.id();
                let tiles: Vec<usize> = (0..6).filter(|&n| areas(mode)[n].contains(&id)).collect();
                assert_eq!(tiles.len(), 1, "{mode:?} {id}: tiles {tiles:?}");
                used[tiles[0]] += 1;
            }
            assert!(used.iter().all(|&n| n > 0), "{mode:?}: {used:?}");
        }
    }

    #[test]
    fn a_group_is_a_whole_segment() {
        let area = Area {
            title: "",
            icon: Icon::Key,
            checks: &["net"],
        };
        assert!(area.contains(&CheckId::new("net.wifi")));
        assert!(!area.contains(&CheckId::new("network.wifi")));
    }
}
