use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct TestSite {
    pub id: String,
    pub name: String,
    pub url: String,
}

impl TestSite {
    pub const LIMIT: usize = 64;

    pub(crate) fn valid_id(id: &str) -> bool {
        !id.trim().is_empty() && id.len() <= 256 && !id.contains(char::is_control)
    }
}

pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Vec<TestSite>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Sites {
        Ordered(Vec<TestSite>),
        Legacy(BTreeMap<String, String>),
    }
    Ok(match Sites::deserialize(input)? {
        Sites::Ordered(sites) => sites,
        // Keep the old display order and repeatable IDs until the next save.
        Sites::Legacy(map) => map
            .into_iter()
            .enumerate()
            .map(|(index, (name, url))| TestSite {
                id: format!("legacy-{index}"),
                name,
                url,
            })
            .collect(),
    })
}

pub(super) fn validate(sites: &[TestSite]) -> Result<()> {
    ensure!(
        sites.len() <= TestSite::LIMIT,
        msgid!("Maximum 64 test sites")
    );
    let mut ids = HashSet::new();
    for site in sites {
        ensure!(
            TestSite::valid_id(&site.id) && ids.insert(&site.id),
            msgid!("Invalid or duplicate site ID")
        );
        ensure!(
            !site.name.trim().is_empty() && !site.name.contains(char::is_control),
            msgid!("Invalid site name")
        );
        web_url(&site.url)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_ordered_sites_round_trip() -> Result<()> {
        let legacy = r#"{"test_sites":{"Z":"https://z.invalid","A":"https://a.invalid"}}"#;
        let mut prefs: Preferences = serde_json::from_str(legacy)?;
        assert_eq!(prefs.test_sites[0].name, "A");
        assert_eq!(
            prefs.test_sites,
            serde_json::from_str::<Preferences>(legacy)?.test_sites
        );
        prefs.test_sites.reverse();
        prefs.test_sites[1].name = "Z".into();
        prefs.test_sites[1].url = "https://z.invalid".into();
        prefs.validate()?;
        let saved: Preferences = serde_json::from_slice(&serde_json::to_vec(&prefs)?)?;
        assert_eq!(saved.test_sites, prefs.test_sites);
        prefs.test_sites[1].id = prefs.test_sites[0].id.clone();
        assert!(prefs.validate().is_err());
        prefs.test_sites[1].id.clear();
        assert!(prefs.validate().is_err());
        for empty in ["{}", "[]"] {
            let prefs: Preferences = serde_json::from_str(&format!(r#"{{"test_sites":{empty}}}"#))?;
            assert!(prefs.test_sites.is_empty());
        }
        Ok(())
    }
}
