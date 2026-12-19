use jetclash_enhance::{Enhancement, apply, apply_proxy_chain, proxy_chain};
use serde_json::{Value, json};
use std::time::Instant;

const NODES: usize = 3000;
const RULES: usize = 50_000;
const GROUPS: usize = 96;
const WIDTH: usize = 750;

fn node(i: usize) -> String {
    format!("node-{i:04}")
}

fn rule(i: usize) -> String {
    format!("DOMAIN-SUFFIX,s{i}.example.org,group-{}", i % GROUPS)
}

pub(crate) fn fixture() -> Value {
    let proxies = (0..NODES)
        .map(|i| {
            json!({
                "name":node(i), "server":format!("s{i}.example.org"), "port":443,
                "type":"ss", "cipher":"aes-128-gcm", "password":"fixture", "udp":true
            })
        })
        .collect::<Vec<_>>();
    let groups = (0..GROUPS)
        .map(|i| {
            let members = (0..WIDTH)
                .map(|j| node((i * 37 + j) % NODES))
                .collect::<Vec<_>>();
            json!({"name":format!("group-{i}"),"type":"select","proxies":members})
        })
        .collect::<Vec<_>>();
    json!({"proxies":proxies,"proxy-groups":groups,"rules":(0..RULES).map(rule).collect::<Vec<_>>()})
}

pub(crate) fn edits() -> Enhancement {
    Enhancement {
        rules: json!({"delete":(0..RULES).step_by(10).map(rule).collect::<Vec<_>>(),
            "prepend":["DOMAIN,first.example.org,DIRECT"],"append":["MATCH,DIRECT"]})
        .to_string(),
        proxies: json!({"delete":(0..NODES).step_by(5).map(node).collect::<Vec<_>>(),
            "append":[{"name":"added","type":"direct"}]})
        .to_string(),
        merge: "dns: {enable: true}".into(),
        ..Default::default()
    }
}

#[test]
fn bulk_edit_preserves_order_and_membership() {
    let out = apply(fixture(), "scale", &Enhancement::default(), &edits()).unwrap();
    let rules = out["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 45_002);
    assert_eq!(rules[0], "DOMAIN,first.example.org,DIRECT");
    assert_eq!(rules[45_001], "MATCH,DIRECT");
    assert!(
        rules[1..45_001]
            .iter()
            .map(|v| v.as_str().unwrap())
            .eq((0..RULES).filter(|i| i % 10 != 0).map(rule))
    );
    assert_eq!(out["proxies"].as_array().unwrap().len(), 2401);
    for i in 0..GROUPS {
        let members = out["proxy-groups"][i]["proxies"].as_array().unwrap();
        let expected = (i == 0).then(|| "added".to_owned()).into_iter().chain(
            (0..WIDTH)
                .map(|j| (i * 37 + j) % NODES)
                .filter(|j| j % 5 != 0)
                .map(node),
        );
        assert!(members.iter().map(|v| v.as_str().unwrap()).eq(expected));
    }
}

#[test]
fn unchanged_and_delete_only_edits_reuse_large_buffers() {
    let mut input = fixture();
    for local in [
        Enhancement::default(),
        Enhancement {
            rules: format!("delete: [\"{}\"]", rule(0)),
            proxies: "delete: [node-0000]".into(),
            ..Default::default()
        },
    ] {
        let buffers = |v: &Value| {
            ["rules", "proxies", "proxy-groups"].map(|k| v[k].as_array().unwrap().as_ptr())
        };
        let original = buffers(&input);
        input = apply(input, "scale", &Enhancement::default(), &local).unwrap();
        assert_eq!(buffers(&input), original);
    }
    assert_eq!(input["rules"][0], rule(1));
    assert_eq!(input["proxy-groups"][0]["proxies"][0], node(1));
}

#[test]
fn long_chain_is_iterative_and_rejects_cycle() {
    let path = (0..NODES).map(node).collect::<Vec<_>>();
    let mut profile =
        json!({"proxies":path.iter().map(|name|json!({"name":name})).collect::<Vec<_>>()});
    apply_proxy_chain(&mut profile, &path).unwrap();
    let exit = path.last().unwrap();
    assert_eq!(proxy_chain(&profile, exit).unwrap(), path);
    profile["proxies"][0]["dialer-proxy"] = exit.clone().into();
    assert!(proxy_chain(&profile, exit).is_err());
}

#[test]
#[ignore = "manual release benchmark; no wall-time assertions"]
fn measure() {
    let base = fixture();
    eprintln!("{} bytes", serde_json::to_vec(&base).unwrap().len());
    let global = Enhancement::default();
    let script = Enhancement {
        script: "function main(c,n){c.rules.push('MATCH,DIRECT');c.profileName=n;return c}".into(),
        ..Default::default()
    };
    let path = (0..NODES).map(node).collect::<Vec<_>>();
    for (label, local) in [
        ("default", Enhancement::default()),
        ("bulk", edits()),
        ("script", script),
        ("chain", Enhancement::default()),
    ] {
        let mut samples = vec![];
        for i in 0..12 {
            let mut input = base.clone();
            let start = Instant::now();
            let output = if label == "chain" {
                apply_proxy_chain(&mut input, &path).unwrap();
                let names = proxy_chain(&input, path.last().unwrap()).unwrap();
                assert_eq!(names, path);
                input
            } else {
                apply(input, "scale", &global, &local).unwrap()
            };
            let elapsed = start.elapsed();
            if i > 0 {
                samples.push(elapsed);
            }
            if label == "script" {
                assert_eq!(output["rules"][RULES], "MATCH,DIRECT");
            }
            std::hint::black_box(output);
        }
        samples.sort();
        eprintln!(
            "{label}: median {:?}, range {:?}..{:?}",
            samples[5], samples[0], samples[10]
        );
    }
}
