//! The administrator fixture controls only installation and removal. A
//! separate test binary in the desktop slot owns the real Worker and all
//! session decisions. Confirm data-plane traffic from this second process.
use super::{adapter, fixture};
use crate::{
    Action,
    hosted::wire::{self, Channel},
};
use anyhow::{Context, Result, ensure};
use std::time::Duration;

fn expect(ch: &mut Channel, expected: &str) -> Result<()> {
    ch.reset(Duration::from_secs(90));
    let actual: String = wire::read(ch, 2048).with_context(|| format!("Awaiting {expected}"))?;
    ensure!(actual == expected, "Expected {expected}, received {actual}");
    Ok(())
}

fn send(ch: &mut Channel, step: &str) -> Result<()> {
    ch.reset(Duration::from_secs(10));
    wire::write(ch, &step, 2048)
}

pub(crate) fn run(ch: &mut Channel, mut maintain: impl FnMut(Action) -> Result<()>) -> Result<()> {
    fixture::desktop_only()?;
    expect(ch, "ordinary")?;
    maintain(Action::Install).context("Authorize installed Worker client")?;
    send(ch, "registered")?;
    expect(ch, "checked")?;
    println!("PASS: stale and unapproved requests preserved the ordinary proxy");
    send(ch, "enable")?;
    for (step, report) in [
        (
            "active",
            "Worker switched to a private service controller on the same mixed port",
        ),
        (
            "reloaded",
            "Worker preserved the selected proxy and adapter across a rule reload",
        ),
    ] {
        expect(ch, step)?;
        adapter::exchange(false).with_context(|| format!("TCP and UDP DNS after {step}"))?;
        println!("PASS: {report}");
        send(ch, "observed")?;
    }
    expect(ch, "restored")?;
    println!("PASS: explicit disable returned the same port and selection to ordinary Mihomo");
    send(ch, "again")?;
    expect(ch, "active")?;
    adapter::exchange(false).context("TCP and UDP DNS on the next lease")?;
    send(ch, "quit")?;
    expect(ch, "reopened")?;
    println!("PASS: quitting an active session and reopening started only ordinary Mihomo");
    send(ch, "interrupt")?;
    expect(ch, "terminating")?;
    adapter::exchange(false).context("TCP and UDP DNS before losing the Worker")?;
    send(ch, "observed")?;
    expect(ch, "recovered")?;
    println!("PASS: lost Worker blocked automatic restart and maintenance until explicit recovery");
    maintain(Action::Uninstall).context("Remove installed service")?;
    send(ch, "removed")?;
    expect(ch, "done")
}
