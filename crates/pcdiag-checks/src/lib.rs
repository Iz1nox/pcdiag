//! pcdiag check implementations: `home` (PLAN.md section 4) and
//! `domain` (section 5). One check per file.

use pcdiag_core::{DuplicateCheck, Registry};

mod common;
pub mod domain;
pub mod home;

/// Registers every check, in the order they are listed in the plan.
///
/// # Errors
/// A duplicate id, which is a programming error caught by tests.
pub fn register_all(registry: &mut Registry) -> Result<(), DuplicateCheck> {
    registry.register(home::sys_info::SysInfo)?;
    registry.register(home::storage_free_space::StorageFreeSpace)?;
    registry.register(home::net_basics::NetBasics)?;
    registry.register(domain::membership::DomainMembership)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_checks_register_without_duplicates() {
        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        assert!(!registry.all().is_empty());
    }
}
