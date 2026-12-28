//! Read-only checks for the dynamic WFP session created by strict routing.
//! The service never installs, deletes or changes a WFP object. It verifies
//! the running core's application ID, interface and entire filter set, then
//! requires Windows to have disposed of that session before issuing a receipt.
use super::{
    INVALID, Policy, assets,
    filter_snapshot::{Active, Evidence, check, expected, key, named},
    wide,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    path::Path,
    ptr::{null, null_mut},
    sync::OnceLock,
};
use uuid::Uuid;
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    },
    core::GUID,
};

struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self> {
        let mut handle = null_mut();
        // SAFETY: null parameters select the local filtering engine and our
        // current credentials. The handle is owned for the duration of a scan.
        ensure!(
            unsafe {
                FwpmEngineOpen0(
                    null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    null(),
                    null(),
                    &mut handle,
                )
            } == 0
                && !handle.is_null(),
            INVALID
        );
        Ok(Self(handle))
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: this is the only owner of the engine handle.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

struct Memory(*mut std::ffi::c_void);
impl Drop for Memory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: all allocations wrapped here were returned by FWPM.
            unsafe {
                FwpmFreeMemory0(&mut self.0);
            }
        }
    }
}

struct Cursor<'a>(
    &'a Engine,
    HANDLE,
    unsafe extern "system" fn(HANDLE, HANDLE) -> u32,
);
impl Drop for Cursor<'_> {
    fn drop(&mut self) {
        // SAFETY: each cursor is paired with its matching SDK destructor.
        unsafe {
            (self.2)(self.0.0, self.1);
        }
    }
}

// Each page owns its records, including the storage behind pointer fields.
// Keep the borrow within this loop, even on malformed or incomplete results.
macro_rules! visit {
    ($engine:expr,$create:ident,$next:ident,$destroy:ident,$item:ident,$body:block) => {{
        let mut handle = null_mut();
        // SAFETY: live engine, no filter template and a writable output.
        ensure!(
            unsafe { $create($engine.0, null(), &mut handle) } == 0,
            INVALID
        );
        let cursor = Cursor($engine, handle, $destroy);
        let mut total = 0usize;
        loop {
            let (mut page, mut n) = (null_mut(), 0);
            // SAFETY: the SDK allocates the array and reports its length.
            ensure!(
                unsafe { $next($engine.0, cursor.1, 256, &mut page, &mut n) } == 0,
                INVALID
            );
            let _page = Memory(page.cast());
            if n == 0 {
                break;
            }
            total += n as usize;
            ensure!(n <= 256 && total <= 1_048_576 && !page.is_null(), INVALID);
            // SAFETY: FWPM returns n pointers to the specified record type.
            for &ptr in unsafe { std::slice::from_raw_parts(page, n as usize) } {
                // SAFETY: the page owns every pointer until the loop ends.
                let $item = unsafe { ptr.as_ref() }.context(INVALID)?;
                $body
            }
            if n < 256 {
                break;
            }
        }
    }};
}

fn layers(engine: &Engine) -> Result<BTreeSet<Uuid>> {
    let mut layers = BTreeSet::new();
    visit!(
        engine,
        FwpmSubLayerCreateEnumHandle0,
        FwpmSubLayerEnum0,
        FwpmSubLayerDestroyEnumHandle0,
        row,
        {
            // SAFETY: all display strings are owned by the live FWPM page.
            if unsafe {
                named(row.displayData.name, "Meta")
                    && named(row.displayData.description, "auto-route rules")
            } {
                ensure!(
                    row.weight == u16::MAX
                        && row.flags & FWPM_SUBLAYER_FLAG_PERSISTENT == 0
                        && layers.len() < 1024
                        && !key(row.subLayerKey).is_nil()
                        && layers.insert(key(row.subLayerKey)),
                    INVALID
                );
            }
        }
    );
    Ok(layers)
}

fn sessions(engine: &Engine, pid: Option<u32>) -> Result<BTreeSet<Uuid>> {
    let mut sessions = BTreeSet::new();
    visit!(
        engine,
        FwpmSessionCreateEnumHandle0,
        FwpmSessionEnum0,
        FwpmSessionDestroyEnumHandle0,
        row,
        {
            if pid.is_none_or(|p| p == row.processId)
                && row.flags & FWPM_SESSION_FLAG_DYNAMIC != 0
                && row.kernelMode == 0
            {
                sessions.insert(key(row.sessionKey));
            }
        }
    );
    Ok(sessions)
}

fn application(path: &Path) -> Result<Vec<u8>> {
    let mut app = null_mut();
    // SAFETY: the system receives the same absolute, terminated executable
    // name used for CreateProcess. The resulting blob owns its data.
    unsafe {
        ensure!(
            FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut app) == 0 && !app.is_null(),
            INVALID
        );
        let _data = Memory(app.cast());
        ensure!(
            (1..=65536).contains(&(*app).size) && !(*app).data.is_null(),
            INVALID
        );
        Ok(std::slice::from_raw_parts((*app).data, (*app).size as usize).to_vec())
    }
}

pub(super) struct Audit {
    before: BTreeSet<Uuid>,
    app: Vec<u8>,
    active: OnceLock<Active>,
}

impl Audit {
    pub(super) fn prepare(bin: &Path) -> Result<Self> {
        let before = layers(&Engine::open()?)?;
        Ok(Self {
            before,
            app: application(bin)?,
            active: OnceLock::new(),
        })
    }

    pub(super) fn record(&self, dir: &Path) -> Result<()> {
        if let Some(active) = self.active.get() {
            assets::publish(&dir.join("wfp.json"), active)
        } else {
            // Save the baseline before the first possible PATCH.
            assets::publish(&dir.join("wfp.pending"), &self.before)
        }
    }

    pub(super) fn verify(&self, initial: bool, policy: &Policy, pid: u32, luid: u64) -> Result<()> {
        let engine = Engine::open()?;
        let mut index = 0;
        // SAFETY: LUID was independently observed in the IP Helper snapshot.
        ensure!(
            unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) } == 0
                && index != 0,
            INVALID
        );
        let mut want = expected(policy.ipv6, policy.adapter.dns_mode == "hijack");
        let sessions = sessions(&engine, Some(pid))?;
        ensure!(sessions.len() == 1, INVALID);
        let session = *sessions.first().context(INVALID)?;
        ensure!(!session.is_nil(), INVALID);
        if let Some(active) = self.active.get() {
            ensure!(active.session == session, INVALID);
            // No whole-machine filter enumeration on each heartbeat. The
            // original IDs must still describe the same complete policy.
            for &id in &active.filters {
                let mut ptr = null_mut();
                // SAFETY: the caller owns the returned record until the end of this iteration.
                ensure!(
                    unsafe { FwpmFilterGetById0(engine.0, id, &mut ptr) } == 0 && !ptr.is_null(),
                    INVALID
                );
                let _data = Memory(ptr.cast());
                let row = unsafe { &*ptr };
                ensure!(
                    key(row.subLayerKey) == active.layer && row.filterId == id,
                    INVALID
                );
                // SAFETY: the FWPM allocation and nested objects remain live.
                unsafe { check(row, &self.app, index, &mut want) }?;
            }
            ensure!(want.is_empty(), INVALID);
            return Ok(());
        }
        // Only Commit is allowed to establish and journal the initial IDs.
        // A heartbeat or config update must prove that same set still exists.
        ensure!(initial, INVALID);
        let current = layers(&engine)?;
        let mut added = current.difference(&self.before);
        let layer = *added.next().context(INVALID)?;
        ensure!(!layer.is_nil() && added.next().is_none(), INVALID);
        let mut filters = BTreeSet::new();
        let engine = &engine;
        visit!(
            engine,
            FwpmFilterCreateEnumHandle0,
            FwpmFilterEnum0,
            FwpmFilterDestroyEnumHandle0,
            row,
            {
                if key(row.subLayerKey) == layer {
                    // SAFETY: the FWPM page owns the filter and all conditions.
                    unsafe { check(row, &self.app, index, &mut want) }?;
                    ensure!(filters.insert(row.filterId), INVALID);
                }
            }
        );
        ensure!(want.is_empty(), INVALID);
        let active = Active {
            session,
            layer,
            filters,
        };
        self.active.set(active).ok().context(INVALID)?;
        Ok(())
    }
}

pub(super) fn removed(evidence: &Evidence) -> Result<()> {
    let engine = Engine::open()?;
    let current = layers(&engine)?;
    evidence.removed(
        &current,
        |session| Ok(!sessions(&engine, None)?.contains(&session)),
        |layer| {
            // A sublayer cannot be deleted while filters reference it. Also
            // check by GUID, irrespective of a renamed display string.
            let mut sub = null_mut();
            let id = GUID::from_u128(layer.as_u128());
            // SAFETY: engine, key and output pointer live for the entire query.
            let result = unsafe { FwpmSubLayerGetByKey0(engine.0, &id, &mut sub) };
            let _data = Memory(sub.cast());
            Ok(result == windows_sys::Win32::Foundation::FWP_E_SUBLAYER_NOT_FOUND as u32)
        },
    )
}

#[cfg(test)]
pub(super) fn observe_runner() -> Result<()> {
    let engine = Engine::open()?;
    let _ = layers(&engine)?;
    ensure!(
        sessions(&engine, Some(std::process::id()))?.is_empty(),
        INVALID
    );
    let _ = application(&std::env::current_exe()?)?;
    Ok(())
}
