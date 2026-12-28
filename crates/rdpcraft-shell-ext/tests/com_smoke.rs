//! Real Win32 COM ABI smoke test loading `rdpcraft_shell_ext.dll` via `LoadLibraryW`,
//! verifying `DllGetClassObject`, `IClassFactory`, `IExplorerCommand`, `IEnumExplorerCommand`,
//! `CoTaskMemFree` string ownership, and clean `DllCanUnloadNow` ref-counting.

#![cfg(windows)]

use std::ffi::c_void;
use std::path::PathBuf;

use windows::Win32::Foundation::{FreeLibrary, HMODULE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize, IClassFactory,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Shell::{ECF_HASSUBCOMMANDS, ECS_ENABLED, IExplorerCommand};
use windows_core::{GUID, HRESULT, Interface, PCSTR, PCWSTR};

const CLSID_RDPCRAFT_ROOT: GUID = GUID::from_u128(0x7A4E_2F10_8C3B_4D9A_9E61_4F2B_7C8D_1001);

type DllGetClassObjectFn =
    unsafe extern "system" fn(*const GUID, *const GUID, *mut *mut c_void) -> HRESULT;
type DllCanUnloadNowFn = unsafe extern "system" fn() -> HRESULT;

fn locate_compiled_dll() -> PathBuf {
    let exe = std::env::current_exe().expect("current test exe");
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join("rdpcraft_shell_ext.dll");
        if candidate.is_file() {
            return candidate;
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join("rdpcraft_shell_ext.dll")
}

#[test]
fn com_dll_exposes_root_cascading_command_and_releases_cleanly() {
    let dll_path = locate_compiled_dll();
    assert!(
        dll_path.is_file(),
        "expected compiled DLL at {} (run `cargo build -p rdpcraft-shell-ext` first)",
        dll_path.display()
    );

    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }

    let wide: Vec<u16> = dll_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hmod: HMODULE =
        unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())).expect("LoadLibraryW rdpcraft_shell_ext.dll") };

    let get_class_obj: DllGetClassObjectFn = unsafe {
        let sym = GetProcAddress(hmod, PCSTR(c"DllGetClassObject".as_ptr().cast()))
            .expect("DllGetClassObject export");
        std::mem::transmute(sym)
    };
    let can_unload: DllCanUnloadNowFn = unsafe {
        let sym = GetProcAddress(hmod, PCSTR(c"DllCanUnloadNow".as_ptr().cast()))
            .expect("DllCanUnloadNow export");
        std::mem::transmute(sym)
    };

    assert_eq!(unsafe { can_unload() }, S_OK);

    {
        let clsid = CLSID_RDPCRAFT_ROOT;
        let iid = IClassFactory::IID;
        let mut factory_ptr: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            get_class_obj(&raw const clsid, &raw const iid, &raw mut factory_ptr)
        };
        assert_eq!(hr, S_OK);
        assert!(!factory_ptr.is_null());

        let factory: IClassFactory = unsafe { IClassFactory::from_raw(factory_ptr) };
        let root: IExplorerCommand =
            unsafe { factory.CreateInstance(None).expect("CreateInstance IExplorerCommand") };

        assert_eq!(unsafe { can_unload() }, S_FALSE);

        // Verify root title + CoTaskMemFree ownership.
        let title_ptr = unsafe { root.GetTitle(None).expect("GetTitle") };
        let title = unsafe { title_ptr.to_string().expect("UTF-16 title") };
        unsafe {
            CoTaskMemFree(Some(title_ptr.0.cast()));
        }
        assert_eq!(title, "RdpCraft");

        let flags = unsafe { root.GetFlags().expect("GetFlags") };
        assert_ne!(flags & u32::try_from(ECF_HASSUBCOMMANDS.0).unwrap(), 0);

        let state = unsafe { root.GetState(None, false).expect("GetState") };
        assert_eq!(state, u32::try_from(ECS_ENABLED.0).unwrap());

        // Enumerate submenu commands and verify Next / Reset / Skip / Clone.
        let enumerator = unsafe { root.EnumSubCommands().expect("EnumSubCommands") };
        let mut titles = Vec::new();
        loop {
            let mut slot: [Option<IExplorerCommand>; 1] = [None];
            let mut fetched = 0u32;
            let hr = unsafe { enumerator.Next(&mut slot, Some(&raw mut fetched)) };
            if fetched == 0 {
                assert_eq!(hr, S_FALSE);
                break;
            }
            let cmd = slot[0].take().expect("subcommand");
            let sub_title_ptr = unsafe { cmd.GetTitle(None).expect("sub GetTitle") };
            let sub_title = unsafe { sub_title_ptr.to_string().expect("UTF-16 sub title") };
            unsafe {
                CoTaskMemFree(Some(sub_title_ptr.0.cast()));
            }
            titles.push(sub_title);
        }

        assert!(titles.len() >= 2);
        assert_eq!(titles[0], "Launch on Pinned Monitors");
        assert_eq!(titles[1], "Edit in RdpCraft...");

        unsafe {
            enumerator.Reset().expect("Reset");
            enumerator.Skip(1).expect("Skip(1)");
            let cloned = enumerator.Clone().expect("Clone");
            let mut slot: [Option<IExplorerCommand>; 1] = [None];
            let mut fetched = 0u32;
            assert_eq!(cloned.Next(&mut slot, Some(&raw mut fetched)), S_OK);
            assert_eq!(fetched, 1);
            let second_title_ptr = slot[0].take().unwrap().GetTitle(None).unwrap();
            let second_title = second_title_ptr.to_string().unwrap();
            CoTaskMemFree(Some(second_title_ptr.0.cast()));
            assert_eq!(second_title, "Edit in RdpCraft...");
        }
    }

    // All COM references dropped -> DllCanUnloadNow must report S_OK (zero leaks).
    assert_eq!(unsafe { can_unload() }, S_OK);

    unsafe {
        let _ = FreeLibrary(hmod);
        CoUninitialize();
    }
}
