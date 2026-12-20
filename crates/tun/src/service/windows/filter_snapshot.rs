//! The strict routing policy and the durable evidence needed to prove
//! release. No calls into the Windows filtering engine are made here.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;
use windows_sys::{Win32::NetworkManagement::WindowsFilteringPlatform::*, core::GUID};

const INVALID: &str = "Unconfirmed strict routing policy";

pub(super) fn key(g: GUID) -> Uuid {
    Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4)
}

/// # Safety
/// `ptr` must be null or point at a live NUL-terminated FWPM display string.
pub(super) unsafe fn named(ptr: *const u16, expected: &str) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: compare only up to the shorter NUL-terminated string.
    expected
        .encode_utf16()
        .chain([0])
        .enumerate()
        .all(|(i, c)| unsafe { *ptr.add(i) == c })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Condition {
    Application,
    Interface,
    RemotePort(u16),
    LocalPort(u16),
    Icmp6,
    AllRouters,
}
use Condition::*;

unsafe fn condition(c: &FWPM_FILTER_CONDITION0, app: &[u8], index: u32) -> Result<Condition> {
    ensure!(c.matchType == FWP_MATCH_EQUAL, INVALID);
    let field = |g| key(g) == key(c.fieldKey);
    let value = c.conditionValue;
    // SAFETY: consume only the union arm selected by the returned type,
    // while the FWPM allocation containing the nested objects is live.
    unsafe {
        Ok(match value.r#type {
            FWP_BYTE_BLOB_TYPE if field(FWPM_CONDITION_ALE_APP_ID) => {
                let blob = value.Anonymous.byteBlob.as_ref().context(INVALID)?;
                ensure!(
                    blob.size as usize == app.len()
                        && !blob.data.is_null()
                        && std::slice::from_raw_parts(blob.data, app.len()) == app,
                    INVALID
                );
                Application
            }
            FWP_UINT32
                if field(FWPM_CONDITION_INTERFACE_INDEX) && value.Anonymous.uint32 == index =>
            {
                Interface
            }
            FWP_UINT16 if field(FWPM_CONDITION_IP_REMOTE_PORT) => {
                RemotePort(value.Anonymous.uint16)
            }
            FWP_UINT16 if field(FWPM_CONDITION_IP_LOCAL_PORT) => LocalPort(value.Anonymous.uint16),
            FWP_UINT8 if field(FWPM_CONDITION_IP_PROTOCOL) && value.Anonymous.uint8 == 58 => Icmp6,
            FWP_BYTE_ARRAY16_TYPE
                if field(FWPM_CONDITION_IP_REMOTE_ADDRESS)
                    && value
                        .Anonymous
                        .byteArray16
                        .as_ref()
                        .context(INVALID)?
                        .byteArray16
                        == std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets() =>
            {
                AllRouters
            }
            _ => bail!(INVALID),
        })
    }
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Rule {
    v6: bool,
    action: u32,
    weight: u8,
    clear_right: bool,
    conditions: BTreeSet<Condition>,
}

pub(super) fn expected(ipv6: bool, hijack: bool) -> BTreeSet<Rule> {
    let mut rules = BTreeSet::new();
    let mut add = |v6, action, weight, clear_right, items: &[Condition]| {
        rules.insert(Rule {
            v6,
            action,
            weight,
            clear_right,
            conditions: items.iter().copied().collect(),
        });
    };
    for v6 in [false, true] {
        add(v6, FWP_ACTION_PERMIT, 13, true, &[Application]);
        if !v6 || ipv6 {
            add(v6, FWP_ACTION_PERMIT, 11, false, &[Interface]);
        }
        if hijack {
            add(v6, FWP_ACTION_BLOCK, 10, false, &[RemotePort(53)]);
        }
    }
    if !ipv6 {
        add(true, FWP_ACTION_BLOCK, 12, false, &[]);
        add(
            true,
            FWP_ACTION_PERMIT,
            13,
            false,
            &[Icmp6, LocalPort(133), RemotePort(0), AllRouters],
        );
        for ty in [135, 136] {
            add(
                true,
                FWP_ACTION_PERMIT,
                13,
                false,
                &[Icmp6, LocalPort(ty), RemotePort(0)],
            );
        }
    }
    rules
}

/// # Safety
/// `row` and all nested condition, display and blob pointers must be from
/// a live FWPM allocation or an equivalent, fully initialized test fixture.
pub(super) unsafe fn check(
    row: &FWPM_FILTER0,
    app: &[u8],
    index: u32,
    want: &mut BTreeSet<Rule>,
) -> Result<()> {
    // SAFETY: the live filter owns the display string.
    ensure!(
        index != 0
            && !app.is_empty()
            && row.filterId != 0
            && unsafe { named(row.displayData.name, "Meta") }
            && row.flags & !(FWPM_FILTER_FLAG_INDEXED | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) == 0
            && row.providerKey.is_null()
            && row.providerData.size == 0
            && row.weight.r#type == FWP_UINT8
            && row.numFilterConditions <= 4,
        INVALID
    );
    let v6 = key(row.layerKey) == key(FWPM_LAYER_ALE_AUTH_CONNECT_V6);
    ensure!(
        v6 || key(row.layerKey) == key(FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        INVALID
    );
    let mut conditions = BTreeSet::new();
    if row.numFilterConditions > 0 {
        ensure!(!row.filterCondition.is_null(), INVALID);
        // SAFETY: the live filter owns this many SDK conditions, including
        // the nested values read by condition().
        unsafe {
            for c in
                std::slice::from_raw_parts(row.filterCondition, row.numFilterConditions as usize)
            {
                ensure!(conditions.insert(condition(c, app, index)?), INVALID);
            }
        }
    }
    // SAFETY: the filter's weight type was checked above.
    let weight = unsafe { row.weight.Anonymous.uint8 };
    ensure!(
        want.remove(&Rule {
            v6,
            action: row.action.r#type,
            weight,
            clear_right: row.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0,
            conditions
        }),
        INVALID
    );
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Active {
    pub session: Uuid,
    pub layer: Uuid,
    pub filters: BTreeSet<u64>,
}

pub(super) struct Evidence {
    before: BTreeSet<Uuid>,
    active: Option<Active>,
}

fn read<T: serde::de::DeserializeOwned + Serialize>(data: &[u8]) -> Result<T> {
    let value = serde_json::from_slice(data).ok().context(INVALID)?;
    ensure!(serde_json::to_vec(&value)? == data, INVALID);
    Ok(value)
}

impl Evidence {
    pub fn parse(
        ipv6: bool,
        hijack: bool,
        baseline: &[u8],
        journal: Option<&[u8]>,
    ) -> Result<Self> {
        let before: BTreeSet<Uuid> = read(baseline)?;
        ensure!(
            before.len() <= 1024 && !before.contains(&Uuid::nil()),
            INVALID
        );
        let active = journal.map(read::<Active>).transpose()?;
        if let Some(a) = &active {
            ensure!(
                !a.layer.is_nil()
                    && !a.session.is_nil()
                    && !before.contains(&a.layer)
                    && !a.filters.contains(&0)
                    && a.filters.len() == expected(ipv6, hijack).len(),
                INVALID
            );
        }
        Ok(Self { before, active })
    }

    pub fn removed(
        &self,
        current: &BTreeSet<Uuid>,
        session_gone: impl FnOnce(Uuid) -> Result<bool>,
        layer_gone: impl FnOnce(Uuid) -> Result<bool>,
    ) -> Result<()> {
        // A partial activation can leave a layer without a completed
        // journal. In that case we can only accept the original baseline.
        ensure!(current.is_subset(&self.before), INVALID);
        if let Some(active) = &self.active {
            ensure!(
                session_gone(active.session)? && layer_gone(active.layer)?,
                INVALID
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
