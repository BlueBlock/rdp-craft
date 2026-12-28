//! Native Windows 11 File Explorer `IExplorerCommand` / `IEnumExplorerCommand` COM DLL for `RdpCraft`.
//!
//! Exposes a single clean top-level cascading submenu (`RdpCraft ▸`) scoped strictly to `.rdp`
//! files via `AppxManifest.xml` (`desktop4:FileExplorerContextMenus` + `com:SurrogateServer`):
//!
//! 1. **Launch on Pinned Monitors** → spawns `rdpcraft.exe launch "<file.rdp>"`
//! 2. **Edit in `RdpCraft`…** → spawns `rdpcraft.exe edit "<file.rdp>"`
//! 3. **Sign / Re-sign `.rdp` File** *(shown conditionally when a signing cert thumbprint is configured)*
//!
//! Strict shell-extension hygiene:
//! - Every `PWSTR` returned to File Explorer is allocated with `CoTaskMemAlloc`.
//! - Zero blocking disk/network work during menu hover/open; `Invoke` spawns detached `rdpcraft.exe`.
//! - Atomic COM object + lock ref-counting keeps `DllCanUnloadNow` accurate.

#![cfg(windows)]
#![allow(clippy::inline_always)]

use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_POINTER, HMODULE,
    MAX_PATH, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    CoTaskMemAlloc, CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECF_HASSUBCOMMANDS, ECS_ENABLED, IEnumExplorerCommand, IEnumExplorerCommand_Impl,
    IExplorerCommand, IExplorerCommand_Impl, IShellItemArray, SIGDN_FILESYSPATH,
};
use windows_core::{BOOL, GUID, HRESULT, IUnknown, Interface, PWSTR, Ref, Result, implement};

/// COM CLSID for the top-level `RdpCraft` cascading context menu handler.
/// Matches `AppxManifest.xml` `<com:Class Id="7A4E2F10-8C3B-4D9A-9E61-4F2B7C8D1001" ... />`.
pub const CLSID_RDPCRAFT_ROOT: GUID = GUID::from_u128(0x7A4E_2F10_8C3B_4D9A_9E61_4F2B_7C8D_1001);

const CLSID_RDPCRAFT_LAUNCH: GUID = GUID::from_u128(0x7A4E_2F10_8C3B_4D9A_9E61_4F2B_7C8D_1002);
const CLSID_RDPCRAFT_EDIT: GUID = GUID::from_u128(0x7A4E_2F10_8C3B_4D9A_9E61_4F2B_7C8D_1003);
const CLSID_RDPCRAFT_SIGN: GUID = GUID::from_u128(0x7A4E_2F10_8C3B_4D9A_9E61_4F2B_7C8D_1004);

static DLL_HMODULE: AtomicIsize = AtomicIsize::new(0);
static ACTIVE_OBJECTS: AtomicUsize = AtomicUsize::new(0);
static SERVER_LOCKS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubAction {
    Launch,
    Edit,
    Sign,
}

impl SubAction {
    const fn title(self) -> &'static str {
        match self {
            Self::Launch => "Launch on Pinned Monitors",
            Self::Edit => "Edit in RdpCraft...",
            Self::Sign => "Sign / Re-sign .rdp File",
        }
    }

    const fn tooltip(self) -> &'static str {
        match self {
            Self::Launch => "Resolve pinned physical monitors and launch mstsc.exe",
            Self::Edit => "Open this .rdp file in the RdpCraft editor",
            Self::Sign => "Sign or re-sign this .rdp file using rdpsign.exe",
        }
    }

    const fn cli_verb(self) -> &'static str {
        match self {
            Self::Launch => "launch",
            Self::Edit => "edit",
            Self::Sign => "sign",
        }
    }

    const fn clsid(self) -> GUID {
        match self {
            Self::Launch => CLSID_RDPCRAFT_LAUNCH,
            Self::Edit => CLSID_RDPCRAFT_EDIT,
            Self::Sign => CLSID_RDPCRAFT_SIGN,
        }
    }
}

struct ObjectRefGuard;

impl ObjectRefGuard {
    fn new() -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for ObjectRefGuard {
    fn drop(&mut self) {
        ACTIVE_OBJECTS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Top-level `RdpCraft ▸` cascading command registered in Windows 11 File Explorer.
#[implement(IExplorerCommand)]
struct RootExplorerCommand {
    _guard: ObjectRefGuard,
}

impl RootExplorerCommand {
    fn new() -> Self {
        Self {
            _guard: ObjectRefGuard::new(),
        }
    }
}

impl IExplorerCommand_Impl for RootExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        alloc_cotask_pwstr("RdpCraft")
    }

    fn GetIcon(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        match resolve_icon_spec() {
            Some(spec) => alloc_cotask_pwstr(&spec),
            None => Err(E_NOTIMPL.into()),
        }
    }

    fn GetToolTip(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        alloc_cotask_pwstr("Edit, pin monitors, or launch .rdp files with RdpCraft")
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(CLSID_RDPCRAFT_ROOT)
    }

    fn GetState(
        &self,
        _psiitemarray: Ref<'_, IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> Result<u32> {
        Ok(u32::try_from(ECS_ENABLED.0).unwrap_or(0))
    }

    fn Invoke(
        &self,
        _psiitemarray: Ref<'_, IShellItemArray>,
        _pbc: Ref<'_, IBindCtx>,
    ) -> Result<()> {
        Ok(())
    }

    fn GetFlags(&self) -> Result<u32> {
        Ok(u32::try_from(ECF_HASSUBCOMMANDS.0).unwrap_or(0))
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        let mut actions = vec![SubAction::Launch, SubAction::Edit];
        if has_configured_signing_cert() {
            actions.push(SubAction::Sign);
        }
        Ok(SubCommandEnumerator::new(actions).into())
    }
}

/// Individual leaf action inside the `RdpCraft ▸` submenu.
#[implement(IExplorerCommand)]
struct LeafExplorerCommand {
    action: SubAction,
    _guard: ObjectRefGuard,
}

impl LeafExplorerCommand {
    fn new(action: SubAction) -> Self {
        Self {
            action,
            _guard: ObjectRefGuard::new(),
        }
    }
}

impl IExplorerCommand_Impl for LeafExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        alloc_cotask_pwstr(self.action.title())
    }

    fn GetIcon(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        match resolve_icon_spec() {
            Some(spec) => alloc_cotask_pwstr(&spec),
            None => Err(E_NOTIMPL.into()),
        }
    }

    fn GetToolTip(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> Result<PWSTR> {
        alloc_cotask_pwstr(self.action.tooltip())
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(self.action.clsid())
    }

    fn GetState(
        &self,
        _psiitemarray: Ref<'_, IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> Result<u32> {
        Ok(u32::try_from(ECS_ENABLED.0).unwrap_or(0))
    }

    fn Invoke(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _pbc: Ref<'_, IBindCtx>,
    ) -> Result<()> {
        let paths = extract_selected_rdp_paths(psiitemarray);
        let Some(exe) = resolve_rdpcraft_exe() else {
            return Ok(());
        };
        for rdp_path in paths {
            let _ = Command::new(&exe)
                .arg(self.action.cli_verb())
                .arg(&rdp_path)
                .creation_flags(CREATE_NO_WINDOW.0)
                .spawn();
        }
        Ok(())
    }

    fn GetFlags(&self) -> Result<u32> {
        Ok(u32::try_from(ECF_DEFAULT.0).unwrap_or(0))
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        Err(E_NOTIMPL.into())
    }
}

/// COM enumerator returning the submenu actions for `RdpCraft ▸`.
#[implement(IEnumExplorerCommand)]
struct SubCommandEnumerator {
    actions: Vec<SubAction>,
    index: AtomicUsize,
    _guard: ObjectRefGuard,
}

impl SubCommandEnumerator {
    fn new(actions: Vec<SubAction>) -> Self {
        Self {
            actions,
            index: AtomicUsize::new(0),
            _guard: ObjectRefGuard::new(),
        }
    }
}

impl IEnumExplorerCommand_Impl for SubCommandEnumerator_Impl {
    fn Next(
        &self,
        celt: u32,
        pui: *mut Option<IExplorerCommand>,
        pceltfetched: *mut u32,
    ) -> HRESULT {
        if pui.is_null() {
            return E_POINTER;
        }
        if celt > 1 && pceltfetched.is_null() {
            return E_INVALIDARG;
        }

        let mut fetched = 0u32;
        while fetched < celt {
            let curr = self.index.load(Ordering::Acquire);
            if curr >= self.actions.len() {
                break;
            }
            if self
                .index
                .compare_exchange(curr, curr + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            let cmd: IExplorerCommand = LeafExplorerCommand::new(self.actions[curr]).into();
            unsafe {
                pui.add(fetched as usize).write(Some(cmd));
            }
            fetched += 1;
        }

        if !pceltfetched.is_null() {
            unsafe {
                *pceltfetched = fetched;
            }
        }

        if fetched == celt {
            S_OK
        } else {
            S_FALSE
        }
    }

    fn Skip(&self, celt: u32) -> Result<()> {
        let curr = self.index.load(Ordering::Acquire);
        let next = curr.saturating_add(celt as usize);
        if next <= self.actions.len() {
            self.index.store(next, Ordering::Release);
            Ok(())
        } else {
            self.index.store(self.actions.len(), Ordering::Release);
            Err(S_FALSE.into())
        }
    }

    fn Reset(&self) -> Result<()> {
        self.index.store(0, Ordering::Release);
        Ok(())
    }

    fn Clone(&self) -> Result<IEnumExplorerCommand> {
        let cloned = SubCommandEnumerator {
            actions: self.actions.clone(),
            index: AtomicUsize::new(self.index.load(Ordering::Acquire)),
            _guard: ObjectRefGuard::new(),
        };
        Ok(cloned.into())
    }
}

#[implement(IClassFactory)]
struct RootClassFactory {
    _guard: ObjectRefGuard,
}

impl RootClassFactory {
    fn new() -> Self {
        Self {
            _guard: ObjectRefGuard::new(),
        }
    }
}

impl IClassFactory_Impl for RootClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Ref<'_, IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> Result<()> {
        if ppvobject.is_null() || riid.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *ppvobject = std::ptr::null_mut();
        }
        if punkouter.is_some() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }

        let cmd: IExplorerCommand = RootExplorerCommand::new().into();
        let hr = unsafe { cmd.query(riid, ppvobject) };
        hr.ok()
    }

    fn LockServer(&self, flock: BOOL) -> Result<()> {
        if flock.as_bool() {
            SERVER_LOCKS.fetch_add(1, Ordering::AcqRel);
        } else {
            SERVER_LOCKS.fetch_sub(1, Ordering::AcqRel);
        }
        Ok(())
    }
}

/// Standard DLL entry point saving our `HMODULE` for reliable sibling binary resolution.
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        DLL_HMODULE.store(hinst_dll.0 as isize, Ordering::Release);
    }
    BOOL(1)
}

/// COM class object factory export invoked by Windows File Explorer / COM Surrogate.
///
/// # Safety
/// `rclsid`, `riid`, and `ppv` must follow standard COM `DllGetClassObject` pointer contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = std::ptr::null_mut();
    }

    let clsid = unsafe { *rclsid };
    if clsid != CLSID_RDPCRAFT_ROOT {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    let factory: IClassFactory = RootClassFactory::new().into();
    unsafe { factory.query(riid, ppv) }
}

/// Standard COM unload query export.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if ACTIVE_OBJECTS.load(Ordering::Acquire) == 0 && SERVER_LOCKS.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

fn alloc_cotask_pwstr(text: &str) -> Result<PWSTR> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len().saturating_mul(std::mem::size_of::<u16>());
    let ptr = unsafe { CoTaskMemAlloc(byte_len) };
    if ptr.is_null() {
        return Err(windows::Win32::Foundation::E_OUTOFMEMORY.into());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr.cast::<u16>(), wide.len());
    }
    Ok(PWSTR(ptr.cast::<u16>()))
}

fn dll_directory() -> Option<PathBuf> {
    let raw_hmod = DLL_HMODULE.load(Ordering::Acquire);
    let hmod = if raw_hmod == 0 {
        None
    } else {
        Some(HMODULE(raw_hmod as *mut c_void))
    };
    let mut buf = vec![0u16; MAX_PATH as usize * 4];
    let len = unsafe { GetModuleFileNameW(hmod, &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len]);
    Path::new(&full).parent().map(Path::to_path_buf)
}

fn resolve_rdpcraft_exe() -> Option<PathBuf> {
    let dir = dll_directory()?;
    let candidate = dir.join("rdpcraft.exe");
    candidate.is_file().then_some(candidate)
}

fn resolve_icon_spec() -> Option<String> {
    let dir = dll_directory()?;
    let ico = dir.join("rdpcraft.ico");
    if ico.is_file() {
        return Some(ico.display().to_string());
    }
    let exe = dir.join("rdpcraft.exe");
    if exe.is_file() {
        return Some(format!("{},0", exe.display()));
    }
    None
}

fn has_configured_signing_cert() -> bool {
    rdpcraft_win::gpo::load_effective_policy()
        .effective
        .rdp_sign_cert_thumbprint
        .value
        .is_some()
}

fn extract_selected_rdp_paths(items_ref: Ref<'_, IShellItemArray>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(items) = items_ref.ok() else {
        return out;
    };
    let Ok(count) = (unsafe { items.GetCount() }) else {
        return out;
    };
    for idx in 0..count {
        let Ok(item) = (unsafe { items.GetItemAt(idx) }) else {
            continue;
        };
        let Ok(pwstr) = (unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }) else {
            continue;
        };
        if !pwstr.is_null() {
            if let Ok(path_str) = unsafe { pwstr.to_string() } {
                let p = PathBuf::from(path_str);
                if p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rdp"))
                {
                    out.push(p);
                }
            }
            unsafe {
                CoTaskMemFree(Some(pwstr.0.cast()));
            }
        }
    }
    out
}


