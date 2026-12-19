use jetclash::display::*;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Samples {
    delays: Vec<(i64, u64, String, usize)>,
    ports: Vec<(Value, u16)>,
    content: Vec<String>,
    searches: Vec<(String, Search, bool, Vec<bool>)>,
    sizes: Vec<(u64, (String, String))>,
}

fn corpus() -> Samples {
    serde_json::from_str(include_str!("reference.json")).unwrap()
}

#[test]
fn delay_states_and_stable_order_match_typescript() {
    let data = corpus();
    for (value, timeout, name, position) in &data.delays {
        let state = Delay::classify(Some(*value), *timeout);
        let actual = match state {
            Delay::Measured(_) => "measured",
            Delay::Timeout => "timeout",
            Delay::Error => "error",
            Delay::Testing => "testing",
            Delay::Untested => "untested",
        };
        assert_eq!(actual, name, "{value} ms / {timeout} ms");
        let mut series: Vec<_> = data
            .delays
            .iter()
            .filter(|d| d.1 == *timeout)
            .map(|d| d.0)
            .collect();
        series.sort_by_key(|&ms| Delay::classify(Some(ms), *timeout));
        assert_eq!(series[*position], *value);
    }
}

#[test]
fn port_fallback_matches_typescript() {
    for (input, expected) in corpus().ports {
        let ports = ["live", "runtime", "selected", "merge"].map(|k| yaml_port(&input[k]));
        assert_eq!(mixed_port(ports), expected, "{input}");
    }
}

#[test]
fn byte_units_match_typescript() {
    for (n, (value, unit)) in corpus().sizes {
        assert_eq!(traffic(n), (value, unit.as_str()), "{n} bytes");
    }
}

#[test]
fn match_options_and_malformed_patterns_match_typescript() {
    let data = corpus();
    for (query, options, valid, expected) in data.searches {
        let matcher = options.compile(&query);
        assert_eq!(
            !matches!(matcher, Matcher::Invalid),
            valid,
            "{query} {options:?}"
        );
        let result: Vec<bool> = data.content.iter().map(|s| matcher.matches(s)).collect();
        assert_eq!(result, expected, "{query} {options:?}");
    }
}
