use super::*;
use std::ptr::null_mut;

const APP: &[u8] = b"private-core\0";
const INDEX: u32 = 97;

// Reconstruct SDK records, including the pointer-valued condition arms.
// The consumer runs before any backing storage is released.
fn fixture(rule: &Rule, mut visit: impl FnMut(FWPM_FILTER0, &mut [FWPM_FILTER_CONDITION0])) {
    let mut name = "Meta\0".encode_utf16().collect::<Vec<_>>();
    let mut blob = FWP_BYTE_BLOB {
        size: APP.len() as u32,
        data: APP.as_ptr().cast_mut(),
    };
    let mut routers = FWP_BYTE_ARRAY16 {
        byteArray16: "ff02::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
    };
    let mut conditions = Vec::new();
    for item in &rule.conditions {
        let (field, ty, data) = match *item {
            Application => (
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: &raw mut blob,
                },
            ),
            Interface => (
                FWPM_CONDITION_INTERFACE_INDEX,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: INDEX },
            ),
            RemotePort(p) => (
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: p },
            ),
            LocalPort(p) => (
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: p },
            ),
            Icmp6 => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 58 },
            ),
            AllRouters => (
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: &raw mut routers,
                },
            ),
        };
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: data,
            },
        });
    }
    let mut row = FWPM_FILTER0 {
        filterId: 18,
        layerKey: if rule.v6 {
            FWPM_LAYER_ALE_AUTH_CONNECT_V6
        } else {
            FWPM_LAYER_ALE_AUTH_CONNECT_V4
        },
        flags: if rule.clear_right {
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
        } else {
            0
        },
        numFilterConditions: conditions.len() as u32,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        ..Default::default()
    };
    row.action.r#type = rule.action;
    row.weight.r#type = FWP_UINT8;
    row.weight.Anonymous.uint8 = rule.weight;
    visit(row, &mut conditions);
}

#[test]
fn only_complete_sets_for_the_selected_families_and_dns_mode_are_accepted() {
    for (ipv6, hijack, count) in [
        (true, true, 6),
        (true, false, 4),
        (false, true, 9),
        (false, false, 7),
    ] {
        let set = expected(ipv6, hijack);
        assert_eq!(set.len(), count);
        assert_eq!(set.iter().filter(|r| r.clear_right).count(), 2);
        assert_eq!(
            set.iter()
                .filter(|r| r.conditions.contains(&RemotePort(53)))
                .count(),
            if hijack { 2 } else { 0 }
        );
        assert_eq!(
            set.iter().any(|r| r.conditions.contains(&AllRouters)),
            !ipv6
        );
        let mut want = expected(ipv6, hijack);
        for rule in &set {
            fixture(rule, |mut row, conditions| {
                row.filterCondition = conditions.as_mut_ptr();
                // SAFETY: the fixture holds all nested values throughout.
                unsafe {
                    assert!(check(&row, APP, INDEX, &mut want).is_ok());
                    assert!(check(&row, APP, INDEX, &mut want).is_err());
                }
            });
        }
        assert!(want.is_empty());
    }
}

#[test]
fn mismatched_application_interface_action_weight_and_conditions_are_rejected() {
    for rule in expected(false, true) {
        fixture(&rule, |mut row, conditions| {
            row.filterCondition = conditions.as_mut_ptr();
            // SAFETY: all supplied pointers live until the callback returns.
            let reject = |row: &FWPM_FILTER0, app: &[u8], index| {
                let mut want = expected(false, true);
                assert!(unsafe { check(row, app, index, &mut want) }.is_err());
                assert_eq!(want.len(), 9);
            };
            if rule.conditions.contains(&Application) {
                reject(&row, b"another-core\0", INDEX);
            }
            if rule.conditions.contains(&Interface) {
                reject(&row, APP, INDEX + 1);
            }
            for n in 0..9 {
                let mut invalid = row;
                match n {
                    0 => invalid.filterId = 0,
                    1 => invalid.flags |= FWPM_FILTER_FLAG_DISABLED,
                    2 => invalid.flags |= FWPM_FILTER_FLAG_PERSISTENT,
                    3 => invalid.layerKey = GUID::from_u128(0),
                    4 => invalid.action.r#type = 0,
                    5 => invalid.weight.Anonymous.uint8 = 15,
                    6 => invalid.weight.r#type = FWP_UINT16,
                    7 => invalid.displayData.name = null_mut(),
                    _ => invalid.flags ^= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                }
                reject(&invalid, APP, INDEX);
            }
            if let Some(first) = conditions.first_mut() {
                first.matchType = FWP_MATCH_NOT_EQUAL;
                row.filterCondition = conditions.as_mut_ptr();
                reject(&row, APP, INDEX);
                row.filterCondition = null_mut();
                reject(&row, APP, INDEX);
            }
        });
    }
}

#[test]
fn partial_installation_or_unconfirmed_removal_never_grants_a_receipt() -> Result<()> {
    let session = Uuid::new_v4();
    let layer = Uuid::new_v4();
    let other = Uuid::new_v4();
    let before = BTreeSet::from([other]);
    let baseline = serde_json::to_vec(&before)?;
    let partial = Evidence::parse(true, true, &baseline, None)?;
    let never = |_| -> Result<bool> { panic!("no committed IDs") };
    partial.removed(&before, never, never)?;
    assert!(
        partial
            .removed(&BTreeSet::from([other, layer]), never, never)
            .is_err()
    );

    let active = Active {
        session,
        layer,
        filters: (1..=6).collect(),
    };
    let journal = serde_json::to_vec(&active)?;
    let proof = Evidence::parse(true, true, &baseline, Some(&journal))?;
    for s in [true, false] {
        for l in [true, false] {
            let result = proof.removed(
                &before,
                |id| Ok(id == session && s),
                |id| Ok(id == layer && l),
            );
            assert_eq!(result.is_ok(), s && l);
        }
    }
    assert!(
        proof
            .removed(&BTreeSet::from([layer]), never, never)
            .is_err()
    );
    assert!(
        proof
            .removed(&before, |_| bail!("query failed"), never)
            .is_err()
    );
    assert!(Evidence::parse(false, true, &baseline, Some(&journal)).is_err());
    assert!(Evidence::parse(true, true, &serde_json::to_vec(&[layer])?, Some(&journal)).is_err());
    for n in 0..journal.len() {
        assert!(Evidence::parse(true, true, &baseline, Some(&journal[..n])).is_err());
    }
    let invalid = [
        serde_json::to_vec(&Active {
            session: Uuid::nil(),
            layer,
            filters: active.filters.clone(),
        })?,
        serde_json::to_vec(&Active {
            layer: Uuid::nil(),
            ..active
        })?,
        serde_json::to_vec(&Active {
            filters: (0..6).collect(),
            ..active
        })?,
        serde_json::to_vec(&Active {
            filters: (1..=5).collect(),
            ..active
        })?,
        [journal.as_slice(), b" "].concat(),
    ];
    for bytes in invalid {
        assert!(Evidence::parse(true, true, &baseline, Some(&bytes)).is_err());
    }
    for bytes in [
        vec![],
        serde_json::to_vec(&[Uuid::nil()])?,
        serde_json::to_vec(&[other, other])?,
    ] {
        assert!(Evidence::parse(true, true, &bytes, None).is_err());
    }
    Ok(())
}
