//! The native client's state, controller, and background runtime.
#[macro_use]
extern crate jetclash_i18n;

pub mod bridge;
pub mod controller;
pub mod data;
pub mod display;
pub mod metrics;
pub mod migration;
pub mod rules;
pub mod runtime;
pub mod system_proxy;
pub mod watchdog;
pub mod worker;

#[cfg(test)]
#[path = "../tests/support/ports.rs"]
mod fixture_ports;

#[cfg(test)]
#[test]
fn jetclash_core_supervisor() -> anyhow::Result<()> {
    watchdog::libtest_entry()
}
