//! Capture the effective manual overrides separately from the catalog shown
//! by the UI. Automatic groups can temporarily route through a different node
//! than their pin. For those groups, restoring `now` would change the policy.
use super::*;

mod global;

impl Proxy {
    fn selected(&self) -> Option<&str> {
        let node = if is_selector(&self.kind) {
            self.now.as_deref()
        } else {
            self.fixed.as_deref()
        };
        node.filter(|name| !name.is_empty())
    }
}

impl Controller {
    // Keep the effective target for optional connection cleanup separate
    // from the actual setting needed to undo a failed pin or unpin.
    pub(crate) fn group_choice(&self, group: &str) -> Result<(Option<String>, String)> {
        let p = self.get::<Proxy>(&format!("/proxies/{}", segment(group)?))?;
        ensure!(
            p.all.is_some()
                && if is_selector(&p.kind) {
                    p.selected().is_some()
                } else {
                    p.fixed.is_some()
                },
            "请刷新代理组 · Refresh group before switching"
        );
        Ok((p.selected().map(str::to_owned), p.now.unwrap_or_default()))
    }

    pub(crate) fn selection(&self, group: &str) -> Result<Option<String>> {
        self.group_choice(group).map(|(choice, _)| choice)
    }

    pub(crate) fn selections(&self) -> Result<BTreeMap<String, String>> {
        let snapshot = self.get::<Proxies>("/proxies")?;
        Ok(snapshot
            .proxies
            .into_iter()
            .filter_map(|(group, proxy)| {
                proxy.all.as_ref()?;
                Some((group, proxy.selected()?.to_owned()))
            })
            .collect())
    }

    pub(crate) fn choose(&self, group: &str, target: Option<&str>) -> Result<()> {
        match target {
            Some(node) => self.select(group, node)?,
            None => self.unpin(group)?,
        }
        ensure!(
            self.selection(group)?.as_deref() == target,
            "请刷新代理组 · Refresh group before switching"
        );
        Ok(())
    }

    pub(crate) fn restore_selections(&self, selected: &BTreeMap<String, String>) -> Result<()> {
        if selected.is_empty() {
            return Ok(());
        }
        let snapshot = self.get::<Proxies>("/proxies")?;
        for (name, node) in selected {
            // A refreshed feed may have removed a group or member. Skip
            // obsolete choices, but never ignore an error setting a valid one.
            if let Some(group) = snapshot.proxies.get(name)
                && (is_selector(&group.kind) || group.fixed.is_some())
                && group.selected() != Some(node)
                && group.all.as_ref().is_some_and(|all| all.contains(node))
            {
                self.choose(name, Some(node))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_groups_restore_the_pin_even_during_failover() -> Result<()> {
        for (kind, fixed, expected) in [
            ("sElEcToR", Value::Null, Some("current")),
            ("Select", Value::Null, Some("current")),
            ("URLTest", json!(""), None),
            ("Fallback", json!("preferred"), Some("preferred")),
        ] {
            let proxy: Proxy = serde_json::from_value(json!({
                "type": kind, "now": "current", "fixed": fixed,
                "all": ["current", "preferred"]
            }))?;
            assert_eq!(proxy.selected(), expected);
        }
        Ok(())
    }
}
