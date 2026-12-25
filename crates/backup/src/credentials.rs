//! Opt-in only. No fallback to a file or an in-process store in production.
use anyhow::{Result, anyhow, ensure};

const SERVICE: &str = "JetClash.WebDAV";

fn check(key: &str) -> Result<()> {
    ensure!(
        (1..=128).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid credential account ID"
    );
    Ok(())
}

#[cfg(any(test, target_os = "macos", windows, target_os = "linux"))]
mod backend {
    use super::*;
    use keyring::{Entry, Error};

    #[cfg(not(test))]
    fn with_entry<T>(key: &str, action: impl FnOnce(&Entry) -> Result<T>) -> Result<T> {
        #[cfg(target_os = "macos")]
        use keyring::macos as platform;
        #[cfg(target_os = "linux")]
        use keyring::secret_service as platform;
        #[cfg(windows)]
        use keyring::windows as platform;
        check(key)?;
        let credential = platform::default_credential_builder()
            .build(None, SERVICE, key)
            .map_err(|_| anyhow!("OS credential store unavailable"))?;
        action(&Entry::new_with_credential(credential))
    }

    #[cfg(test)]
    fn with_entry<T>(key: &str, action: impl FnOnce(&Entry) -> Result<T>) -> Result<T> {
        use std::{cell::RefCell, collections::HashMap};
        thread_local! {
            static MOCK: RefCell<HashMap<String, Entry>> = RefCell::default();
        }
        check(key)?;
        MOCK.with_borrow_mut(|store| {
            let entry = store.entry(key.to_owned()).or_insert_with(|| {
                Entry::new_with_credential(
                    keyring::mock::default_credential_builder()
                        .build(None, SERVICE, key)
                        .unwrap(),
                )
            });
            action(entry)
        })
    }

    /// Explicitly save or replace a WebDAV password for an opaque account ID.
    pub fn save_password(key: &str, password: &str) -> Result<()> {
        ensure!(!password.contains('\0'), "invalid WebDAV password");
        with_entry(key, |entry| {
            entry
                .set_password(password)
                .map_err(|_| anyhow!("could not save WebDAV password"))
        })
    }

    /// Missing entries return None; unavailable or locked stores return errors.
    pub fn load_password(key: &str) -> Result<Option<String>> {
        with_entry(key, |entry| match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(Error::NoEntry) => Ok(None),
            Err(_) => Err(anyhow!("could not load WebDAV password")),
        })
    }

    /// Idempotent when the account has no credential.
    pub fn forget_password(key: &str) -> Result<()> {
        with_entry(key, |entry| match entry.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(_) => Err(anyhow!("could not remove WebDAV password")),
        })
    }

    #[test]
    fn mock_password_lifecycle() -> Result<()> {
        assert_eq!(load_password("account-a")?, None);
        save_password("account-a", "first")?;
        save_password("account-a", "更新")?;
        assert_eq!(load_password("account-a")?.as_deref(), Some("更新"));
        assert_eq!(load_password("account-b")?, None);
        forget_password("account-a")?;
        forget_password("account-a")?;
        assert_eq!(load_password("account-a")?, None);
        for key in ["", "../foo", "a\0b", "https://user:secret@example.invalid"] {
            assert!(save_password(key, "test").is_err());
        }
        with_entry("account-b", |entry| {
            entry
                .get_credential()
                .downcast_ref::<keyring::mock::MockCredential>()
                .unwrap()
                .set_error(Error::BadEncoding(b"secret".to_vec()));
            Ok(())
        })?;
        assert_eq!(
            format!("{:?}", load_password("account-b").unwrap_err()),
            "could not load WebDAV password"
        );
        Ok(())
    }
}

#[cfg(not(any(test, target_os = "macos", windows, target_os = "linux")))]
mod backend {
    use super::*;
    pub fn save_password(_: &str, _: &str) -> Result<()> {
        anyhow::bail!("OS credential store unsupported")
    }
    pub fn load_password(_: &str) -> Result<Option<String>> {
        anyhow::bail!("OS credential store unsupported")
    }
    pub fn forget_password(_: &str) -> Result<()> {
        anyhow::bail!("OS credential store unsupported")
    }
}

pub use backend::{forget_password, load_password, save_password};
