use anyhow::{Result, anyhow, ensure};
use rquickjs::{Context, Function, Runtime};
use serde_json::Value;
use std::io::{self, Write};
use std::time::{Duration, Instant};

const MAX_JSON: usize = 10 * 1024 * 1024;
const TIME_LIMIT: Duration = Duration::from_secs(5);

// Reject oversized configurations during encoding, before building a second
// complete copy. Leave room for QuickJS's terminating NUL.
#[derive(Default)]
struct Input(Vec<u8>);

impl Write for Input {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_JSON - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// No native callbacks. Count console traffic in the guest and discard it:
// logging even a single argument can disclose subscription credentials.
const PRELUDE: &str = r#"
delete globalThis.Atomics;
delete globalThis.SharedArrayBuffer;
var __verge_log__ = (() => {
    let count = 0, size = 0;
    return (level, data) => {
        size += String(level).length + String(data).length;
        if (++count > 1000 || size > 1048576) throw Error();
    };
})();
var console = Object.freeze(Object.fromEntries(
    ['log','info','error','debug','warn','table'].map(level =>
        [level, data => __verge_log__(level, JSON.stringify(data, null, 2))])
));
"#;

pub(super) fn run(source: &str, config: &Value, name: &str) -> Result<Value> {
    ensure!(source.len() <= 1024 * 1024, "script size limit exceeded");
    ensure!(
        name.len() <= 1024
            && name.len()
                + name
                    .bytes()
                    .filter(|b| matches!(b, b'\\' | b'\'' | b'\n' | b'\r'))
                    .count()
                <= 1024,
        "profile name too long"
    );
    let mut input = Input::default();
    serde_json::to_writer(&mut input, config)
        .map_err(|_| anyhow!("script input size limit exceeded"))?;
    input.0.reserve(1);
    let started = Instant::now();
    let result = evaluate(source, input.0, name, move || {
        started.elapsed() >= TIME_LIMIT
    });
    ensure!(started.elapsed() < TIME_LIMIT, "script timed out");
    let output = result
        .map_err(|_| anyhow!("script failed or exceeded resource limits"))?
        .ok_or_else(|| anyhow!("script output size limit exceeded"))?;
    serde_json::from_str(&output).map_err(|_| anyhow!("invalid script output"))
}

fn evaluate(
    source: &str,
    input: Vec<u8>,
    name: &str,
    interrupt: impl FnMut() -> bool + Send + 'static,
) -> rquickjs::Result<Option<String>> {
    // A fresh ECMAScript realm per invocation, without module loaders, std/os
    // bindings, job pumps, or any other host APIs.
    let runtime = Runtime::new()?;
    runtime.set_memory_limit(64 * 1024 * 1024);
    runtime.set_max_stack_size(256 * 1024);
    runtime.set_interrupt_handler(Some(Box::new(interrupt)));
    let context = Context::full(&runtime)?;
    context.with(|ctx| {
        ctx.eval::<(), _>(PRELUDE)?;
        let config = ctx.json_parse(input)?;
        let main: Function = ctx.eval(format!("{source}\n;main"))?;
        let result: rquickjs::Value = main.call((config, name))?;
        if !result.is_object() || result.is_array() || result.is_promise() {
            return Err(rquickjs::Error::new_from_js("return value", "profile"));
        }
        let output = ctx
            .json_stringify(result)?
            .ok_or_else(|| rquickjs::Error::new_from_js("return value", "JSON"))?
            .to_cstring()?;
        if output.as_bytes().len() > MAX_JSON {
            return Ok(None);
        }
        Ok(Some(output.validate()?.as_str().to_owned()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn interrupts_cover_evaluation_call_and_serialization() {
        // Stop at the first engine checkpoint, independent of machine speed.
        for script in [
            "while(true){}; function main(c){return c}",
            "function main(){try{while(true){}}catch(e){return {}}}",
            "function main(){return {get field(){while(true){}}}}",
            "function main(){return {toJSON(){while(true){}}}}",
        ] {
            let fired = Arc::new(AtomicBool::new(false));
            let flag = fired.clone();
            let result = evaluate(script, b"{}".to_vec(), "", move || {
                flag.store(true, Ordering::Relaxed);
                true
            });
            assert!(fired.load(Ordering::Relaxed));
            assert!(result.is_err());
            assert_eq!(
                run("function main(c){return c}", &serde_json::json!({}), "").unwrap(),
                serde_json::json!({})
            );
        }
    }
}
