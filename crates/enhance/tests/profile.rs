use jetclash_enhance::{
    ConsoleEntry, Enhancement, apply, apply_proxy_chain, apply_with_logs, apply_with_options,
    proxy_chain,
};
use serde_json::{Value, json};

fn local(input: Value, e: Enhancement) -> anyhow::Result<Value> {
    apply(input, "sample", &Enhancement::default(), &e)
}

fn script(source: &str) -> Enhancement {
    Enhancement {
        script: source.into(),
        ..Default::default()
    }
}

#[test]
fn empty_templates_materialize_sequences() {
    let e: Enhancement = serde_json::from_str("{}").unwrap();
    assert!(e == Enhancement::default());
    assert_eq!(
        local(
            json!({}),
            Enhancement {
                merge: "# merge\n".into(),
                ..e
            }
        )
        .unwrap(),
        json!({"rules":[],"proxies":[],"proxy-groups":[]})
    );
}

#[test]
fn merge_replaces_arrays_preserves_nested_case_and_literal_prefixes() {
    let result = local(
        json!({"DNS":{"Nested":true, "list":[1,2]}, "rules":["old"]}),
        Enhancement {
            merge: "DnS: {list: [3], Flag: null}\nprepend-rules: [new]".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(result["dns"], json!({"Nested":true,"list":[3],"Flag":null}));
    assert_eq!(result["rules"], json!(["old"]));
    assert_eq!(result["prepend-rules"], json!(["new"]));
}

#[test]
fn manual_overrides_follow_expected_priority() {
    let global = Enhancement {
        merge: "nested: {global: true, winner: global}\nrules: [replaced]".into(),
        ..script(
            "function main(c) { c.nested.winner='global-script'; c.rules.push('global'); return c }",
        )
    };
    let profile = Enhancement {
        rules: "prepend: [ignored]".into(),
        merge: "nested: {winner: profile}".into(),
        ..script(
            "function main(c) { c.rules.push(c.nested.winner); c.nested.winner='profile-script'; return c }",
        )
    };
    let result = apply(json!({}), "", &global, &profile).unwrap();
    assert_eq!(result["rules"], json!(["replaced", "global", "profile"]));
    assert_eq!(
        result["nested"],
        json!({"global":true,"winner":"profile-script"})
    );
}

#[test]
fn authority_and_builtins() {
    let input = json!({"mode":"script","allow-lan":true,"bind-address":"127.1","dns":{"ipv6":false},
        "tun":{"enable":true}, "proxies":[{"type":"hysteria","alpn":"h3"}]});
    let edits = Enhancement {
        merge: "tun: {enable: false}\nsecret: sample\ndns: {ipv6: true}".into(),
        ..script("function main(c){ c.mode='direct'; c.port=80; return c }")
    };
    let out = apply_with_options(
        input.clone(),
        "",
        &edits,
        &Enhancement::default(),
        true,
        true,
    )
    .unwrap();
    assert_eq!(out["mode"], "rule");
    assert_eq!(out["bind-address"], "*");
    assert_eq!(out["proxies"][0]["alpn"], json!(["h3"]));
    assert!(out.get("secret").is_none() && out.get("port").is_none());
    assert_eq!(out["tun"]["enable"], true);
    assert_eq!(out["dns"]["ipv6"], false);
    let out = apply_with_options(input, "", &edits, &Enhancement::default(), false, false).unwrap();
    assert_eq!(out["mode"], "script");
    assert_eq!(out["dns"]["ipv6"], true);
}

#[test]
fn deletes_only_old_items_and_adds_to_first_selector_before_group_edits() {
    let out = local(
        json!({"rules":["A","B","A"],"proxies":["a","b"],"proxy-groups":[
        {"name":"old","type":"SeLeCtOr","proxies":["a","b","b"]},
        {"name":"second","type":"select","proxies":["a","b","b"]}]}),
        Enhancement {
            rules: "prepend: [A]\nappend: [A]\ndelete: [A]".into(),
            proxies: "prepend: [{name: a}]\nappend: [c, c]\ndelete: [a]".into(),
            groups: "prepend: [{name: new, type: select, proxies: [DIRECT]}]".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out["rules"], json!(["A", "B", "A"]));
    assert_eq!(out["proxies"], json!([{"name":"a"},"b","c","c"]));
    let groups = &out["proxy-groups"];
    assert_eq!(groups[0]["proxies"], json!(["DIRECT"]));
    assert_eq!(groups[1]["proxies"], json!(["a", "c", "b"]));
    assert_eq!(groups[2]["proxies"], json!(["b", "b"]));
}

#[test]
fn valid_provider_keeps_dynamic_members() {
    let out = local(
        json!({"proxy-providers":{"provider":{}},"proxy-groups":[
        {"name":"a","use":["provider","missing"],"proxies":["dynamic"]},
        {"name":"b","use":["missing"],"proxies":["dynamic","a","provider","PASS","REJECT-DROP","PASS-RULE","COMPATIBLE"]}]}),
        Enhancement::default(),
    )
    .unwrap();
    assert_eq!(out["proxy-groups"][0]["use"], json!(["provider"]));
    assert_eq!(out["proxy-groups"][0]["proxies"], json!(["dynamic"]));
    assert_eq!(
        out["proxy-groups"][1]["proxies"],
        json!([
            "a",
            "provider",
            "PASS",
            "REJECT-DROP",
            "PASS-RULE",
            "COMPATIBLE"
        ])
    );
}

#[test]
fn isolated_js_name_console_and_host_boundaries() {
    let name = "'\\\n\r中文'); throw Error();//";
    let global = script("function main(c) {globalThis.marker=1; return c}");
    let e = script(
        r#"const main = (c, n) => {
        for (const f of Object.values(console)) f(c);
        c.NAME=n; c.frozen=Object.isFrozen(console);
        c.isolated=[typeof marker,typeof require,typeof process,typeof fetch,typeof std,
          typeof os,typeof Deno,typeof Atomics,typeof SharedArrayBuffer].every(x=>x==='undefined');
        c.rules=[...c.rules, 'add']; return c;
    }"#,
    );
    let out = apply(json!({"Rules":[111,222]}), name, &global, &e).unwrap();
    assert_eq!(out["name"], name);
    assert_eq!(out["rules"], json!([111, 222, "add"]));
    assert_eq!(out["frozen"], true);
    assert_eq!(out["isolated"], true);
}

#[test]
fn reality_short_ids_survive_merge_and_sequence_edits() {
    for edits in [
        Enhancement {
            merge: "PrOxIeS: [{name: A, reality-opts: {short-id: 1234e123}}, {name: B, reality-opts: {short-id: 0012}}]".into(),
            ..Default::default()
        },
        Enhancement {
            merge: "proxies: [{name: A, reality-opts: {short-id: 1234e123}}, {name: B, reality-opts: {short-id: 0012}}]\nappend: [{reality-opts: {short-id: 12}}]".into(),
            ..Default::default()
        },
        Enhancement {
            proxies: "append: [{name: B, reality-opts: {short-id: 0012}}]\nprepend: [{name: A, reality-opts: {short-id: 1234e123}}]".into(),
            ..Default::default()
        },
    ] {
        let result = local(json!({}), edits).unwrap();
        let yaml = serde_saphyr::to_string(&result).unwrap();
        let decoded: Value = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(decoded["proxies"][0]["reality-opts"]["short-id"], "1234e123");
        assert_eq!(decoded["proxies"][1]["reality-opts"]["short-id"], "0012");
        if let Some(append) = decoded.get("append") {
            assert_eq!(append[0]["reality-opts"]["short-id"], 12);
        }
    }
}

#[test]
fn reality_ids_do_not_depend_on_edit_order_or_sibling_shape() {
    for (first, second) in [("prepend", "append"), ("append", "prepend")] {
        let edits = Enhancement {
            proxies: format!(
                "'{first}': [plain, {{name: A, reality-opts: &opts {{short-id: 0012}}}}]\n{second}: [{{name: B, reality-opts: {{<<: *opts}}}}, {{reality-opts: false}}]"
            ),
            ..Default::default()
        };
        let output = local(json!({}), edits).unwrap();
        let (a, b) = if first == "prepend" { (1, 2) } else { (3, 0) };
        for i in [a, b] {
            assert_eq!(output["proxies"][i]["reality-opts"]["short-id"], "0012");
        }
    }
}

#[test]
fn invalid_inputs_and_errors_never_echo_details() {
    for edits in [
        Enhancement {
            merge: "proxies: [{reality-opts: {short-id: &id 12e999}}]\nsensitive: *id".into(),
            ..Default::default()
        },
        Enhancement {
            proxies: "append: [{name: sensitive, reality-opts: {short-id: 0012, short-id: 1234}}]"
                .into(),
            ..Default::default()
        },
        Enhancement {
            merge: "proxies: [{name: sensitive, reality-opts: {short-id: *missing}}]".into(),
            ..Default::default()
        },
        Enhancement {
            merge: "password: [sensitive".into(),
            ..Default::default()
        },
        Enhancement {
            merge: "[sensitive]".into(),
            ..Default::default()
        },
        Enhancement {
            rules: "delete: sensitive".into(),
            ..Default::default()
        },
        Enhancement {
            groups: "append: [sensitive]\nunknown: []".into(),
            ..Default::default()
        },
        script("function main(c){throw Error(c.password)}"),
        script("function main(c){return [c.password]}"),
        script("function main(){return {rules:'sensitive'}}"),
        script("async function main(c){return c}"),
        script("function main(c){c.loop=c;return c}"),
        script("function main(sensitive"),
        script("function main(c){for(let i=0;i<2000;i++) console.log(c);return c}"),
    ] {
        let error = local(json!({"password":"sensitive"}), edits).unwrap_err();
        assert!(!format!("{error:?}").contains("sensitive"));
    }
    assert!(local(json!([]), Enhancement::default()).is_err());
}

#[test]
fn memory_limit() {
    assert!(
        local(
            json!({}),
            script("function main(c){c.x=new ArrayBuffer(128*1024*1024);return c}")
        )
        .is_err()
    );
}

#[test]
fn oversized_and_malformed_documents_fail_closed() {
    let mib = 1024 * 1024;
    let over = "x".repeat(10 * mib + 1);
    for edits in [
        Enhancement {
            merge: format!("key: {over}"),
            ..Default::default()
        },
        Enhancement {
            rules: format!("append: [{over}]"),
            ..Default::default()
        },
        Enhancement {
            merge: format!("key: {}0{}", "[".repeat(100), "]".repeat(100)),
            ..Default::default()
        },
        Enhancement {
            proxies: "delete: [null]".into(),
            ..Default::default()
        },
        Enhancement {
            groups: "append: *missing".into(),
            ..Default::default()
        },
        script(&format!(
            "/*{}*/function main(c){{return c}}",
            "x".repeat(mib)
        )),
    ] {
        assert!(local(json!({}), edits).is_err());
    }
    let identity = script("function main(c){return c}");
    let err = local(json!({"oversize":over}), identity.clone()).unwrap_err();
    assert!(format!("{err:#}").contains("input size limit"));
    let err = local(
        json!({}),
        script("function main(){return {data:'x'.repeat(10*1024*1024)}}"),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("output size limit"));
    assert!(
        apply(
            json!({}),
            &"'".repeat(513),
            &identity,
            &Enhancement::default()
        )
        .is_err()
    );
    assert!(local(json!({}), identity).is_ok());
}

#[test]
fn ambiguous_hop_leaves_existing_chain_untouched() {
    let mut c = json!({"proxies":[{"name":"a"},{"name":"b","dialer-proxy":"a"},{"name":"a"}]});
    let original = c.clone();
    assert!(apply_proxy_chain(&mut c, &["a".into(), "b".into()]).is_err());
    assert_eq!(c, original);
}

#[test]
fn interrupt_stops_guest_loop() {
    let err = local(json!({}), script("function main(){while(true){}}")).unwrap_err();
    assert!(format!("{err:#}").contains("timed out"));
}

#[test]
fn dialer_links_round_trip_and_clear_unrelated_links() {
    let mut c = json!({"proxies":[{"name":"exit"},{"name":"hop"},{"name":"entry"},{"name":"old","dialer-proxy":"entry"}]});
    let hops = ["entry", "hop", "exit"].map(String::from);
    apply_proxy_chain(&mut c, &hops).unwrap();
    assert_eq!(proxy_chain(&c, "exit").unwrap(), hops);
    assert!(proxy_chain(&c, "old").unwrap().is_empty());
    assert!(proxy_chain(&c, "entry").unwrap().is_empty());
    let before = c.clone();
    assert!(apply_proxy_chain(&mut c, &["entry".into(), "missing".into()]).is_err());
    assert!(apply_proxy_chain(&mut c, &["hop".into(), "hop".into()]).is_err());
    assert_eq!(c, before);
    c["proxies"][2]["dialer-proxy"] = "exit".into();
    assert!(proxy_chain(&c, "exit").is_err());
    apply_proxy_chain(&mut c, &[]).unwrap();
    assert!(proxy_chain(&c, "exit").unwrap().is_empty());
}

#[test]
fn captures_ordered_console_logs_across_global_and_profile_scripts() {
    let global = script(
        r#"function main(c) {
            console.log("global", "hi\r\n\t\x00\x1bthere");
            console.info(42, true, null, undefined);
            return c;
        }"#,
    );
    let profile = script(
        r#"function main(c) {
            console.warn("warn-msg", { ok: true });
            console.error("err-msg");
            console.debug("dbg-msg");
            return c;
        }"#,
    );
    let enhanced = apply_with_logs(json!({}), "demo", &global, &profile, true, false).unwrap();
    let expected = vec![
        ConsoleEntry {
            scope: "global".into(),
            level: "log".into(),
            message: "global hi  there".into(),
        },
        ConsoleEntry {
            scope: "global".into(),
            level: "info".into(),
            message: "42 true null undefined".into(),
        },
        ConsoleEntry {
            scope: "profile".into(),
            level: "warn".into(),
            message: "warn-msg {\"ok\":true}".into(),
        },
        ConsoleEntry {
            scope: "profile".into(),
            level: "error".into(),
            message: "err-msg".into(),
        },
        ConsoleEntry {
            scope: "profile".into(),
            level: "debug".into(),
            message: "dbg-msg".into(),
        },
    ];
    assert_eq!(enhanced.logs, expected);
    assert_eq!(
        apply_with_options(json!({}), "demo", &global, &profile, true, false).unwrap(),
        enhanced.config
    );
}

#[test]
fn script_tampering_cannot_break_log_extraction_or_forge_entries() {
    let profile = script(
        r#"function main(c) {
            const origLog = console.log;
            console.log("before-tamper");
            Array.prototype.push = () => { throw Error("hijack"); };
            Array.prototype.toJSON = () => "forged";
            Object.prototype.l = "forged-level";
            Object.prototype.m = "forged-msg";
            Object.prototype.length = 999;
            Object.prototype.entries = [];
            String.prototype.slice = () => "hijack";
            JSON.stringify = () => { throw Error("hijack"); };
            Object.defineProperty = () => { throw Error("hijack"); };
            globalThis.__verge_log__ = () => { throw Error("hijack"); };
            origLog("after-tamper", { a: 1 });
            c.loop = c;
            origLog(c);
            c.loop = undefined;
            console = { log() {} };
            console.log("ignored-after-reassign");
            delete c.rules;
            delete c.proxies;
            delete c["proxy-groups"];
            return c;
        }"#,
    );
    let enhanced = apply_with_logs(
        json!({}),
        "demo",
        &Enhancement::default(),
        &profile,
        true,
        false,
    )
    .unwrap();
    assert_eq!(
        enhanced.logs,
        vec![
            ConsoleEntry {
                scope: "profile".into(),
                level: "log".into(),
                message: "before-tamper".into(),
            },
            ConsoleEntry {
                scope: "profile".into(),
                level: "log".into(),
                message: "after-tamper {\"a\":1}".into(),
            },
            ConsoleEntry {
                scope: "profile".into(),
                level: "log".into(),
                message: "[Unserializable]".into(),
            },
        ]
    );
}

#[test]
fn log_entry_count_and_byte_caps_truncate_cleanly_while_flood_limits_fail() {
    let many = script("function main(c){ for (let i=0;i<250;i++) console.log(i); return c; }");
    let enhanced = apply_with_logs(
        json!({}),
        "demo",
        &Enhancement::default(),
        &many,
        true,
        false,
    )
    .unwrap();
    assert_eq!(enhanced.logs.len(), 200);
    assert_eq!(enhanced.logs[0].message, "0");
    assert_eq!(enhanced.logs[199].message, "199");

    let large_ascii = script(
        "function main(c){ for (let i=0;i<20;i++) console.log('a'.repeat(4000)); return c; }",
    );
    let enhanced = apply_with_logs(
        json!({}),
        "demo",
        &Enhancement::default(),
        &large_ascii,
        true,
        false,
    )
    .unwrap();
    let total_bytes: usize = enhanced.logs.iter().map(|e| e.message.len()).sum();
    assert_eq!(total_bytes, 64 * 1024);
    assert!(enhanced.logs.iter().all(|e| e.message.len() <= 4096));

    let large_utf8 = script(
        "function main(c){ for (let i=0;i<30;i++) console.log('中'.repeat(2000)); return c; }",
    );
    let enhanced = apply_with_logs(
        json!({}),
        "demo",
        &Enhancement::default(),
        &large_utf8,
        true,
        false,
    )
    .unwrap();
    let total_utf8: usize = enhanced.logs.iter().map(|e| e.message.len()).sum();
    assert!(total_utf8 <= 64 * 1024);
    assert!(enhanced.logs.iter().all(|e| e.message.len() <= 4096));

    for flood in [
        script("function main(c){ for (let i=0;i<1001;i++) console.log(c.secret); return c; }"),
        script(
            "function main(c){ console.log(c.secret.repeat(600000)); console.log(c.secret.repeat(600000)); return c; }",
        ),
    ] {
        let err = apply_with_logs(
            json!({"secret": "s"}),
            "demo",
            &Enhancement::default(),
            &flood,
            true,
            false,
        )
        .unwrap_err();
        assert!(!format!("{err:#}").contains("secret"));
    }
}
