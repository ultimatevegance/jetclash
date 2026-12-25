use crate::ConsoleEntry;
use anyhow::{Result, anyhow, ensure};
use rquickjs::{Context, Function, Object, Runtime};
use serde_json::Value;
use std::io::{self, Write};
use std::time::{Duration, Instant};

const MAX_JSON: usize = 10 * 1024 * 1024;
const MAX_LOG_ENTRIES: usize = 200;
const MAX_LOG_LEVEL_BYTES: usize = 16;
const MAX_LOG_MESSAGE_BYTES: usize = 4096;
const MAX_LOG_TOTAL_BYTES: usize = 64 * 1024;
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

// No native callbacks. Capture bounded console entries in a closure using
// null-prototype containers and pre-saved built-ins so untrusted scripts cannot
// hijack extraction, while still throwing past 1000 calls or 1 MiB total text.
// Returns the private reader function so scripts cannot access the buffer.
const PRELUDE: &str = r#"
(() => {
    'use strict';
    delete globalThis.Atomics;
    delete globalThis.SharedArrayBuffer;
    const MAX_ENTRIES = 200;
    const MAX_MSG_CHARS = 4096;
    const MAX_STORED_CHARS = 65536;
    const MAX_CALLS = 1000;
    const MAX_TOTAL_CHARS = 1048576;
    const objCreate = Object.create;
    const define = Object.defineProperty;
    const freeze = Object.freeze;
    const fromEntries = Object.fromEntries;
    const jsonStringify = JSON.stringify;
    const toStr = String;
    const slice = Function.prototype.call.bind(String.prototype.slice);
    const charCodeAt = Function.prototype.call.bind(String.prototype.charCodeAt);
    const entries = objCreate(null);
    let count = 0, size = 0, stored = 0, storedChars = 0;
    const safeToStr = value => {
        try {
            return typeof value === 'string' ? value : toStr(value);
        } catch (_) {
            return '[Unserializable]';
        }
    };
    const clip = (text, maxChars) => {
        if (text.length <= maxChars) return text;
        let end = maxChars;
        if (end > 0) {
            const code = charCodeAt(text, end - 1);
            if (code >= 0xD800 && code <= 0xDBFF) end -= 1;
        }
        return slice(text, 0, end);
    };
    const formatArg = arg => {
        const t = typeof arg;
        if (t === 'string') return arg;
        if (t === 'undefined') return 'undefined';
        if (t === 'number' || t === 'boolean' || t === 'bigint' || arg === null) {
            return safeToStr(arg);
        }
        if (t === 'symbol') return safeToStr(arg);
        if (t === 'function') return '[Function]';
        try {
            const out = jsonStringify(arg);
            return out === undefined ? safeToStr(arg) : out;
        } catch (_) {
            return '[Unserializable]';
        }
    };
    const record = (level, args) => {
        const lvl = safeToStr(level);
        if (++count > MAX_CALLS) throw Error();
        let nextSize = size + lvl.length;
        if (nextSize > MAX_TOTAL_CHARS) throw Error();
        let msg = '';
        for (let i = 0; i < args.length; i++) {
            const part = formatArg(args[i]);
            nextSize += (i > 0 ? 1 : 0) + part.length;
            if (nextSize > MAX_TOTAL_CHARS) throw Error();
            if (msg.length < MAX_MSG_CHARS) {
                msg += (i > 0 ? ' ' : '') + part;
            }
        }
        size = nextSize;
        if (stored < MAX_ENTRIES && storedChars < MAX_STORED_CHARS) {
            const remaining = MAX_STORED_CHARS - storedChars;
            const bounded = clip(msg, remaining < MAX_MSG_CHARS ? remaining : MAX_MSG_CHARS);
            const pair = objCreate(null);
            define(pair, 'l', { value: clip(lvl, 16), enumerable: true, writable: false, configurable: false });
            define(pair, 'm', { value: bounded, enumerable: true, writable: false, configurable: false });
            define(entries, stored, { value: pair, enumerable: true, writable: false, configurable: false });
            stored += 1;
            storedChars += bounded.length;
        }
    };
    globalThis.__verge_log__ = (level, data) => record(level, [data]);
    globalThis.console = freeze(fromEntries(
        ['log','info','error','debug','warn','table'].map(level =>
            [level, function () { record(level, arguments); }])
    ));
    return () => {
        const out = objCreate(null);
        define(out, 'length', { value: stored, enumerable: true, writable: false, configurable: false });
        define(out, 'entries', { value: entries, enumerable: true, writable: false, configurable: false });
        return out;
    };
})()
"#;

fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut prev_cr = false;
    for ch in raw.chars() {
        if prev_cr && ch == '\n' {
            prev_cr = false;
            continue;
        }
        prev_cr = ch == '\r';
        let next = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => continue,
            c => c,
        };
        if out.len() + next.len_utf8() > max_bytes {
            break;
        }
        out.push(next);
    }
    out
}

fn bound_logs(scope: &str, raw_logs: Vec<(String, String)>) -> Vec<ConsoleEntry> {
    let mut remaining = MAX_LOG_TOTAL_BYTES;
    let mut logs = Vec::with_capacity(raw_logs.len().min(MAX_LOG_ENTRIES));
    for (level, message) in raw_logs.into_iter().take(MAX_LOG_ENTRIES) {
        if remaining == 0 {
            break;
        }
        let level = sanitize_text(&level, MAX_LOG_LEVEL_BYTES);
        let message = sanitize_text(&message, MAX_LOG_MESSAGE_BYTES.min(remaining));
        remaining -= message.len();
        logs.push(ConsoleEntry {
            scope: scope.to_owned(),
            level,
            message,
        });
    }
    logs
}

pub(super) fn run(
    source: &str,
    config: &Value,
    name: &str,
    scope: &str,
) -> Result<(Value, Vec<ConsoleEntry>)> {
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
    let (output, raw_logs) = result
        .map_err(|_| anyhow!("script failed or exceeded resource limits"))?
        .ok_or_else(|| anyhow!("script output size limit exceeded"))?;
    let value = serde_json::from_str(&output).map_err(|_| anyhow!("invalid script output"))?;
    Ok((value, bound_logs(scope, raw_logs)))
}

type EvalOutput = (String, Vec<(String, String)>);

fn extract_logs(read_logs: Function<'_>) -> rquickjs::Result<Vec<(String, String)>> {
    let out: Object = read_logs.call(())?;
    let count = out.get::<_, u32>("length")?.min(MAX_LOG_ENTRIES as u32) as usize;
    let entries: Object = out.get("entries")?;
    let mut logs = Vec::with_capacity(count);
    for i in 0..count {
        let pair: Object = entries.get(i.to_string())?;
        let level: String = pair.get("l")?;
        let message: String = pair.get("m")?;
        logs.push((level, message));
    }
    Ok(logs)
}

fn evaluate(
    source: &str,
    input: Vec<u8>,
    name: &str,
    interrupt: impl FnMut() -> bool + Send + 'static,
) -> rquickjs::Result<Option<EvalOutput>> {
    // A fresh ECMAScript realm per invocation, without module loaders, std/os
    // bindings, job pumps, or any other host APIs.
    let runtime = Runtime::new()?;
    runtime.set_memory_limit(64 * 1024 * 1024);
    runtime.set_max_stack_size(256 * 1024);
    runtime.set_interrupt_handler(Some(Box::new(interrupt)));
    let context = Context::full(&runtime)?;
    context.with(|ctx| {
        let read_logs: Function = ctx.eval(PRELUDE)?;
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
        let text = output.validate()?.as_str().to_owned();
        let logs = extract_logs(read_logs)?;
        Ok(Some((text, logs)))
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
                run(
                    "function main(c){return c}",
                    &serde_json::json!({}),
                    "",
                    "profile"
                )
                .unwrap()
                .0,
                serde_json::json!({})
            );
        }
    }
}
