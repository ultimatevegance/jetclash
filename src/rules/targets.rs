//! Summarize policy names once on the worker, from the same document used
//! to start Mihomo. These are rule references, not observed traffic counts.
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

// Mihomo's ParseRulePayload takes the third field for ordinary rules
// (options may follow), but the final field for comma-bearing expressions.
fn target(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.split(',').map(str::trim);
    let kind = fields.next()?;
    let policy = if is_match(kind) {
        fields.next()?
    } else if [
        "NOT",
        "AND",
        "OR",
        "SUB-RULE",
        "DOMAIN-REGEX",
        "PROCESS-NAME-REGEX",
        "PROCESS-PATH-REGEX",
    ]
    .iter()
    .any(|s| kind.eq_ignore_ascii_case(s))
    {
        fields.next_back()?
    } else {
        fields.nth(1)?
    };
    (!policy.is_empty()).then_some((kind, policy))
}

fn is_match(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("MATCH") || kind.eq_ignore_ascii_case("FINAL")
}

pub(super) fn summary<'a>(
    config: &'a Value,
    rules: &'a [Value],
) -> (Option<Arc<str>>, Arc<[String]>) {
    let mut groups = HashSet::from(["GLOBAL"]);
    if let Some(rows) = config["proxy-groups"].as_array() {
        groups.extend(rows.iter().filter_map(|group| group["name"].as_str()));
    }
    let mut fallback = None;
    let mut counts = HashMap::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([(rules, true)]);
    while let Some((rows, root)) = queue.pop_front() {
        for (kind, name) in rows.iter().filter_map(Value::as_str).filter_map(target) {
            if kind.eq_ignore_ascii_case("SUB-RULE") {
                if let Some(children) = config["sub-rules"][name].as_array()
                    && visited.insert(name)
                {
                    queue.push_back((children, false));
                }
                continue;
            }
            if groups.contains(name) {
                let order = counts.len();
                counts.entry(name).or_insert((0_usize, order)).0 += 1;
            }
            if is_match(kind) {
                if root {
                    fallback = Some(name);
                }
                break;
            }
        }
    }
    let mut order: Vec<_> = counts.into_iter().collect();
    order.sort_unstable_by_key(|&(name, (count, first))| {
        (Some(name) != fallback, Reverse(count), first)
    });
    (
        fallback.map(Arc::from),
        order.into_iter().map(|(name, _)| name.to_owned()).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::super::RulePlan;
    use serde_json::json;

    #[test]
    fn overview_prioritizes_match_then_frequency_and_first_use() {
        let config = json!({
            "proxy-groups": [{"name":"Last"}, {"name":"Head"}, {"name":"Unused"}, {"name":"Wide"}],
            "rules": [
                "DOMAIN,one.invalid,Head",
                "IP-CIDR,192.0.2.0/24,Wide,no-resolve",
                "DOMAIN-REGEX,abc{1,3},Wide",
                "AND,((NETWORK,tcp),(DOMAIN,example.invalid)), GLOBAL",
                "MATCH, Last ",
                "DOMAIN,unreachable.invalid,Unused",
                "MATCH,Unused"
            ]
        });
        let plan = RulePlan::prepare(std::path::Path::new("."), &[], None, &config).unwrap();
        assert_eq!(plan.fallback.as_deref(), Some("Last"));
        assert_eq!(&*plan.targets, ["Last", "Wide", "Head", "GLOBAL"]);
    }

    #[test]
    fn only_referenced_sub_rules_contribute_and_cycles_are_bounded() {
        let config = json!({
            "proxy-groups": [{"name":"Inner"}, {"name":"List"}, {"name":"Nested"}, {"name":"Unused"}],
            "rules": ["SUB-RULE,(DOMAIN-SUFFIX,example.invalid),List", "MATCH,DIRECT"],
            "sub-rules": {
                "List": ["SUB-RULE,(NETWORK,UDP),Other", "MATCH,Inner"],
                "Other": ["SUB-RULE,(NETWORK,UDP),List", "DOMAIN,one.invalid,Nested"],
                "Never": ["MATCH,Unused"]
            }
        });
        let plan = RulePlan::prepare(std::path::Path::new("."), &[], None, &config).unwrap();
        assert_eq!(plan.fallback.as_deref(), Some("DIRECT"));
        assert_eq!(&*plan.targets, ["Inner", "Nested"]);
    }

    #[test]
    fn catch_all_without_a_group_has_no_proxy_to_switch() {
        let config = json!({
            "proxy-groups": [{"name":"Unused"}],
            "rules": ["DOMAIN,one.invalid,REJECT", "MATCH,DIRECT"]
        });
        let plan = RulePlan::prepare(std::path::Path::new("."), &[], None, &config).unwrap();
        assert!(plan.targets.is_empty());
    }
}
