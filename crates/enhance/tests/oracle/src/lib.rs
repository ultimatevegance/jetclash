//! Optional differential tests. See the enhancement crate's PORTING.md.
#[cfg(test)]
mod upstream {
    include!(concat!(env!("VERGE_ENHANCE"), "/seq.rs"));
}

#[cfg(test)]
#[path = "../../scale.rs"]
mod scale;

#[test]
#[ignore = "manual paired release benchmark"]
fn compare_bulk() {
    use jetclash_enhance::{Enhancement, apply};
    use std::time::Instant;

    let input = scale::fixture();
    let original: serde_yaml_ng::Mapping = serde_json::from_value(input.clone()).unwrap();
    let mut edits = scale::edits();
    edits.merge.clear();
    // Upstream's SeqMap requires all three arrays, including empty ones.
    let mut proxy_edits: serde_json::Value = serde_json::from_str(&edits.proxies).unwrap();
    proxy_edits["prepend"] = serde_json::json!([]);
    edits.proxies = proxy_edits.to_string();
    let mut upstream_times = Vec::new();
    let mut native_times = Vec::new();
    for i in 0..12 {
        let reference = original.clone();
        let rules = serde_json::from_str(&edits.rules).unwrap();
        let proxies = serde_json::from_str(&edits.proxies).unwrap();
        let start = Instant::now();
        let reference = upstream::use_seq(rules, reference, "rules");
        let reference = upstream::use_seq(proxies, reference, "proxies");
        let reference = upstream::use_seq(Default::default(), reference, "proxy-groups");
        let upstream_time = start.elapsed();

        let candidate = input.clone();
        let start = Instant::now();
        let actual = apply(candidate, "scale", &Enhancement::default(), &edits).unwrap();
        let native_time = start.elapsed();
        assert!(serde_json::to_value(reference).unwrap() == actual);
        if i > 0 {
            upstream_times.push(upstream_time);
            native_times.push(native_time);
        }
    }
    for (label, mut samples) in [
        ("upstream use_seq", upstream_times),
        ("native apply", native_times),
    ] {
        samples.sort();
        eprintln!(
            "{label}: median {:?}, range {:?}..{:?}",
            samples[5], samples[0], samples[10]
        );
    }
}

#[test]
fn compare_sequence_edits() {
    use jetclash_enhance::{Enhancement, apply};
    use serde_json::{Value, json};

    let base = json!({
        "rules":["A","B","A"], "proxies":[{"name":"A"}, "B"],
        "proxy-groups":[
            {"name":"one","type":"url-test","proxies":["B","A"]},
            {"name":"two","type":"Selector","proxies":["B","B","A"]},
            {"name":"three","type":"select","proxies":["A","B"]}
        ]
    });
    for field in ["rules", "proxies", "proxy-groups"] {
        for (prepend, append, delete) in [
            (json!([]), json!([]), json!([])),
            (json!([]), json!([]), json!(["A", "one"])),
            (json!(["A"]), json!(["B", "A"]), json!(["A"])),
            (
                json!([{"name":"C"}]),
                json!([{"name":"D"}]),
                json!(["B", "two"]),
            ),
        ] {
            let edits = json!({"prepend":prepend,"append":append,"delete":delete});
            let expected = upstream::use_seq(
                serde_json::from_value(edits.clone()).unwrap(),
                serde_json::from_value(base.clone()).unwrap(),
                field,
            );
            let mut local = Enhancement::default();
            match field {
                "rules" => local.rules = edits.to_string(),
                "proxies" => local.proxies = edits.to_string(),
                _ => local.groups = edits.to_string(),
            }
            let actual = apply(base.clone(), "", &Enhancement::default(), &local).unwrap();
            let expected: Value = serde_json::to_value(expected).unwrap();
            assert_eq!(actual, expected, "{field}: {edits}");
        }
    }
}
