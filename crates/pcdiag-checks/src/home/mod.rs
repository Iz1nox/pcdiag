//! Checks of the home mode (PLAN.md section 4). They also run in service
//! desk mode.

pub mod drivers_problems;
pub mod integrity_hint;
pub mod mem_pressure;
pub mod net_basics;
pub mod net_wifi;
pub mod power_battery;
pub mod security_defender;
pub mod security_firewall;
pub mod stability_app_crashes;
pub mod stability_crashes;
pub mod startup_programs;
pub mod storage_free_space;
pub mod storage_health;
pub mod sys_info;
pub mod sys_pending_reboot;
pub mod sys_uptime;
pub mod time_sync;
pub mod updates_status;
