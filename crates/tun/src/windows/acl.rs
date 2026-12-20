//! Check the effective grants on installed files separately from inheritance
//! inside the service's private tree. No Win32 calls in this module.
use anyhow::{Result, ensure};
use windows_sys::Win32::{
    Security::{CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, INHERITED_ACE, OBJECT_INHERIT_ACE},
    Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ},
};

pub(super) const SYSTEM: &str = "S-1-5-18";
pub(super) const ADMINS: &str = "S-1-5-32-544";
pub(super) const INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const INVALID: &str = "Untrusted installation permissions";
const INHERIT: u32 = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Object {
    Package,
    PrivateRoot,
    PrivateDirectory,
    PrivateFile,
}

pub(super) struct Permissions {
    object: Object,
    grants: u8,
}

impl Permissions {
    pub fn new(object: Object, owner: &str, protected: bool) -> Result<Self> {
        ensure!(
            (matches!(owner, SYSTEM | ADMINS) || (object == Object::Package && owner == INSTALLER))
                && (object != Object::PrivateRoot || protected),
            INVALID
        );
        Ok(Self { object, grants: 0 })
    }

    pub fn allow(&mut self, sid: &str, mask: u32, flags: u32) -> Result<()> {
        if self.object == Object::Package {
            // Program Files contains inherit-only CREATOR OWNER entries.
            // Verify each installed object separately, including engines/.
            if flags & INHERIT_ONLY_ACE == 0 {
                if matches!(sid, SYSTEM | ADMINS | INSTALLER) {
                    self.grants = 1;
                } else {
                    ensure!(
                        mask & !(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE) == 0,
                        INVALID
                    );
                }
            }
        } else {
            // Both files and subdirectories must inherit the system-only
            // policy. A private parent alone does not protect a child on NTFS.
            let propagation = if self.object == Object::PrivateFile {
                0
            } else {
                INHERIT
            };
            ensure!(
                mask == FILE_ALL_ACCESS && flags & !INHERITED_ACE == propagation,
                INVALID
            );
            let bit = match sid {
                SYSTEM => 1,
                ADMINS => 2,
                _ => anyhow::bail!(INVALID),
            };
            ensure!(self.grants & bit == 0, INVALID);
            self.grants |= bit;
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        ensure!(
            self.grants == if self.object == Object::Package { 1 } else { 3 },
            INVALID
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::{
        Security::NO_PROPAGATE_INHERIT_ACE,
        Storage::FileSystem::{
            DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
            FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
        },
    };

    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn program_files_and_each_installed_object_must_have_no_untrusted_writer() -> Result<()> {
        for owner in [ADMINS, SYSTEM, INSTALLER] {
            let mut acl = Permissions::new(Object::Package, owner, false)?;
            acl.allow(SYSTEM, FILE_ALL_ACCESS, INHERIT)?;
            acl.allow("S-1-3-0", FILE_ALL_ACCESS, INHERIT | INHERIT_ONLY_ACE)?;
            acl.allow(
                USER,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                INHERITED_ACE,
            )?;
            for extra in [
                DELETE,
                FILE_DELETE_CHILD,
                FILE_APPEND_DATA,
                FILE_WRITE_DATA,
                FILE_WRITE_EA,
                FILE_WRITE_ATTRIBUTES,
                WRITE_DAC,
                WRITE_OWNER,
                u32::MAX,
            ] {
                assert!(acl.allow(USER, FILE_GENERIC_READ | extra, INHERIT).is_err());
            }
            acl.finish()?;
        }
        assert!(Permissions::new(Object::Package, USER, true).is_err());
        assert!(
            Permissions::new(Object::Package, ADMINS, true)?
                .finish()
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn private_tree_requires_both_trustees_and_propagation_to_every_generation() -> Result<()> {
        assert!(Permissions::new(Object::PrivateRoot, SYSTEM, false).is_err());
        for object in [
            Object::PrivateRoot,
            Object::PrivateDirectory,
            Object::PrivateFile,
        ] {
            let flags = match object {
                Object::PrivateRoot => INHERIT,
                Object::PrivateDirectory => INHERIT | INHERITED_ACE,
                Object::PrivateFile => INHERITED_ACE,
                _ => unreachable!(),
            };
            for owner in [INSTALLER, USER] {
                assert!(Permissions::new(object, owner, true).is_err());
            }
            let mut acl = Permissions::new(object, SYSTEM, object == Object::PrivateRoot)?;
            for foreign in [USER, INSTALLER, "S-1-1-0", "S-1-3-0"] {
                assert!(acl.allow(foreign, FILE_ALL_ACCESS, flags).is_err());
                assert!(
                    acl.allow(foreign, FILE_GENERIC_READ, flags | INHERIT_ONLY_ACE)
                        .is_err()
                );
            }
            for change in [
                CONTAINER_INHERIT_ACE,
                OBJECT_INHERIT_ACE,
                INHERIT_ONLY_ACE,
                NO_PROPAGATE_INHERIT_ACE,
            ] {
                assert!(acl.allow(SYSTEM, FILE_ALL_ACCESS, flags ^ change).is_err());
            }
            assert!(acl.allow(SYSTEM, FILE_GENERIC_READ, flags).is_err());
            acl.allow(SYSTEM, FILE_ALL_ACCESS, flags)?;
            assert!(acl.allow(SYSTEM, FILE_ALL_ACCESS, flags).is_err());
            assert!(acl.finish().is_err());
            let mut acl = Permissions::new(object, ADMINS, true)?;
            for sid in [ADMINS, SYSTEM] {
                acl.allow(sid, FILE_ALL_ACCESS, flags)?;
            }
            acl.finish()?;
        }
        Ok(())
    }
}
