//! Zero-SDK native Windows 10/11 `.msix` packing (`System32\AppxPackaging.dll`) and Authenticode
//! signing (`System32\mssign32.dll` + `System32\AppxSip.dll`).
//!
//! Uses only OS-bundled Win32 COM and cryptography APIs so end-user PCs never need the Windows
//! SDK (`makeappx.exe` or `signtool.exe`) or Developer Mode to register the Windows 11 top-level
//! `RdpCraft` File Explorer context menu.

use std::path::Path;

/// Pack a sparse `.msix` directly via built-in Windows `IAppxFactory` / `IAppxPackageWriter`.
///
/// Each item in `assets` is `(package_relative_path, content_type, bytes)`, for example:
/// `("Assets\\StoreLogo.png", "image/png", STORE_LOGO_PNG)`.
pub fn pack_sparse_msix_native(
    msix_path: &Path,
    manifest_xml: &str,
    assets: &[(&str, &str, &[u8])],
) -> Result<(), String> {
    #[cfg(windows)]
    {
        pack_sparse_msix_win32(msix_path, manifest_xml, assets)
    }
    #[cfg(not(windows))]
    {
        let _ = (msix_path, manifest_xml, assets);
        Err("native MSIX packing is Windows-only".to_owned())
    }
}

/// Sign an `.msix` package in-place with SHA-256 via built-in `mssign32.dll::SignerSignEx2` and
/// `AppxSip.dll` using a certificate located by SHA-1 thumbprint in `CurrentUser\My` or
/// `LocalMachine\My`.
pub fn sign_msix_native(msix_path: &Path, sha1_thumbprint: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        sign_msix_win32(msix_path, sha1_thumbprint)
    }
    #[cfg(not(windows))]
    {
        let _ = (msix_path, sha1_thumbprint);
        Err("native MSIX signing is Windows-only".to_owned())
    }
}

#[cfg(windows)]
struct ComAptGuard {
    should_uninit: bool,
}

#[cfg(windows)]
impl ComAptGuard {
    fn init() -> Result<Self, String> {
        use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
        use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};

        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(format!("CoInitializeEx failed (HRESULT 0x{:08x})", hr.0))
        }
    }
}

#[cfg(windows)]
impl Drop for ComAptGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

#[cfg(windows)]
fn pack_sparse_msix_win32(
    msix_path: &Path,
    manifest_xml: &str,
    assets: &[(&str, &str, &[u8])],
) -> Result<(), String> {
    use std::fs;
    use std::mem::ManuallyDrop;

    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows::Win32::Storage::Packaging::Appx::{
        APPX_COMPRESSION_OPTION_NONE, APPX_PACKAGE_SETTINGS, AppxFactory, IAppxFactory,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, CreateUri, STGM_CREATE, STGM_SHARE_EXCLUSIVE,
        STGM_WRITE, Uri_CREATE_CANONICALIZE,
    };
    use windows::Win32::UI::Shell::{SHCreateMemStream, SHCreateStreamOnFileEx};
    use windows::core::{BOOL, PCWSTR, w};

    use crate::gpo::to_wide_null;

    if let Some(parent) = msix_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let _com = ComAptGuard::init()?;

    let factory: IAppxFactory =
        unsafe { CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("failed to create Windows IAppxFactory: {e}"))?;

    let hash_uri = unsafe {
        CreateUri(
            w!("http://www.w3.org/2001/04/xmlenc#sha256"),
            Uri_CREATE_CANONICALIZE,
            None,
        )
    }
    .map_err(|e| format!("CreateUri(SHA256) failed: {e}"))?;

    let msix_w = to_wide_null(&msix_path.to_string_lossy());
    let out_stream = unsafe {
        SHCreateStreamOnFileEx(
            PCWSTR(msix_w.as_ptr()),
            (STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE).0,
            FILE_ATTRIBUTE_NORMAL.0,
            true,
            None,
        )
    }
    .map_err(|e| format!("failed to open {} for writing: {e}", msix_path.display()))?;

    let mut settings = APPX_PACKAGE_SETTINGS {
        forceZip32: BOOL(0),
        hashMethod: ManuallyDrop::new(Some(hash_uri)),
    };
    let writer_res = unsafe { factory.CreatePackageWriter(&out_stream, &raw const settings) };
    unsafe {
        ManuallyDrop::drop(&mut settings.hashMethod);
    }
    let writer = writer_res.map_err(|e| format!("IAppxFactory::CreatePackageWriter failed: {e}"))?;

    for &(rel_name, content_type, bytes) in assets {
        let name_w = to_wide_null(rel_name);
        let ct_w = to_wide_null(content_type);
        let stream = unsafe { SHCreateMemStream(Some(bytes)) }
            .ok_or_else(|| format!("SHCreateMemStream failed for {rel_name}"))?;
        unsafe {
            writer.AddPayloadFile(
                PCWSTR(name_w.as_ptr()),
                PCWSTR(ct_w.as_ptr()),
                APPX_COMPRESSION_OPTION_NONE,
                &stream,
            )
        }
        .map_err(|e| format!("AddPayloadFile({rel_name}) failed: {e}"))?;
    }

    let manifest_stream = unsafe { SHCreateMemStream(Some(manifest_xml.as_bytes())) }
        .ok_or_else(|| "SHCreateMemStream failed for AppxManifest.xml".to_owned())?;
    unsafe { writer.Close(&manifest_stream) }
        .map_err(|e| format!("IAppxPackageWriter::Close failed: {e}"))?;

    drop(writer);
    drop(out_stream);
    Ok(())
}

#[cfg(windows)]
struct CertStoreGuard(windows::Win32::Security::Cryptography::HCERTSTORE);

#[cfg(windows)]
impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = windows::Win32::Security::Cryptography::CertCloseStore(Some(self.0), 0);
            }
        }
    }
}

#[cfg(windows)]
struct CertContextGuard(*const windows::Win32::Security::Cryptography::CERT_CONTEXT);

#[cfg(windows)]
impl Drop for CertContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ =
                    windows::Win32::Security::Cryptography::CertFreeCertificateContext(Some(self.0));
            }
        }
    }
}

#[cfg(windows)]
fn find_signing_cert_by_sha1(
    sha1_thumbprint: &str,
) -> Result<(CertStoreGuard, CertContextGuard), String> {
    use windows::Win32::Security::Cryptography::{
        CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
        CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB, CertFindCertificateInStore,
        CertOpenStore, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows::core::w;

    let mut sha1_bytes = decode_sha1_hex(sha1_thumbprint)?;
    let hash_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(sha1_bytes.len()).unwrap_or(20),
        pbData: sha1_bytes.as_mut_ptr(),
    };

    for store_flag in [CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE] {
        let Ok(hstore) = (unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(store_flag) | CERT_STORE_READONLY_FLAG,
                Some(w!("My").as_ptr().cast()),
            )
        }) else {
            continue;
        };
        let store_guard = CertStoreGuard(hstore);
        let cert_ptr = unsafe {
            CertFindCertificateInStore(
                store_guard.0,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some((&raw const hash_blob).cast()),
                None,
            )
        };
        if !cert_ptr.is_null() {
            return Ok((store_guard, CertContextGuard(cert_ptr)));
        }
    }

    Err(format!(
        "signing certificate {sha1_thumbprint} not found in CurrentUser\\My or LocalMachine\\My"
    ))
}

// Official Microsoft ABI for AppxSip.dll client data passed through SignerSignEx2.
#[cfg(windows)]
#[repr(C)]
struct SignerSignEx2Params {
    dw_flags: u32,
    p_subject_info: *const windows::Win32::Security::Cryptography::SIGNER_SUBJECT_INFO,
    p_signing_cert: *const windows::Win32::Security::Cryptography::SIGNER_CERT,
    p_signature_info: *const windows::Win32::Security::Cryptography::SIGNER_SIGNATURE_INFO,
    p_provider_info: *const std::ffi::c_void,
    dw_timestamp_flags: u32,
    psz_algorithm_oid: *const u8,
    pwsz_timestamp_url: *const u16,
    p_crypt_attrs: *const std::ffi::c_void,
    p_sip_data: *mut std::ffi::c_void,
    p_signer_context: *mut *mut windows::Win32::Security::Cryptography::SIGNER_CONTEXT,
    p_crypto_policy: *const std::ffi::c_void,
    p_reserved: *const std::ffi::c_void,
}

#[cfg(windows)]
#[repr(C)]
struct AppxSipClientData {
    p_signer_params: *mut SignerSignEx2Params,
    p_appx_sip_state: *mut std::ffi::c_void,
}

#[cfg(windows)]
fn sign_msix_win32(msix_path: &Path, sha1_thumbprint: &str) -> Result<(), String> {
    use std::mem::size_of;
    use std::ptr::null_mut;

    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::Cryptography::{
        CALG_SHA_256, HCERTSTORE, SIGNER_CERT, SIGNER_CERT_0, SIGNER_CERT_POLICY_CHAIN,
        SIGNER_CERT_STORE, SIGNER_CERT_STORE_INFO, SIGNER_CONTEXT, SIGNER_FILE_INFO,
        SIGNER_NO_ATTR, SIGNER_SIGN_FLAGS, SIGNER_SIGNATURE_INFO, SIGNER_SUBJECT_FILE,
        SIGNER_SUBJECT_INFO, SIGNER_SUBJECT_INFO_0, SignerFreeSignerContext, SignerSignEx2,
    };
    use windows::core::{IUnknown, Interface, PCSTR, PCWSTR};

    use crate::gpo::to_wide_null;

    let _com = ComAptGuard::init()?;
    let (_store_guard, cert_guard) = find_signing_cert_by_sha1(sha1_thumbprint)?;

    let msix_w = to_wide_null(&msix_path.to_string_lossy());
    let mut file_info = SIGNER_FILE_INFO {
        cbSize: u32::try_from(size_of::<SIGNER_FILE_INFO>()).unwrap_or(0),
        pwszFileName: PCWSTR(msix_w.as_ptr()),
        hFile: HANDLE::default(),
    };

    let mut idx = 0u32;
    let subject_info = SIGNER_SUBJECT_INFO {
        cbSize: u32::try_from(size_of::<SIGNER_SUBJECT_INFO>()).unwrap_or(0),
        pdwIndex: &raw mut idx,
        dwSubjectChoice: SIGNER_SUBJECT_FILE,
        Anonymous: SIGNER_SUBJECT_INFO_0 {
            pSignerFileInfo: &raw mut file_info,
        },
    };

    let mut store_info = SIGNER_CERT_STORE_INFO {
        cbSize: u32::try_from(size_of::<SIGNER_CERT_STORE_INFO>()).unwrap_or(0),
        pSigningCert: cert_guard.0,
        dwCertPolicy: SIGNER_CERT_POLICY_CHAIN,
        hCertStore: HCERTSTORE::default(),
    };

    let signer_cert = SIGNER_CERT {
        cbSize: u32::try_from(size_of::<SIGNER_CERT>()).unwrap_or(0),
        dwCertChoice: SIGNER_CERT_STORE,
        Anonymous: SIGNER_CERT_0 {
            pCertStoreInfo: &raw mut store_info,
        },
        hwnd: HWND::default(),
    };

    let sig_info = SIGNER_SIGNATURE_INFO {
        cbSize: u32::try_from(size_of::<SIGNER_SIGNATURE_INFO>()).unwrap_or(0),
        algidHash: CALG_SHA_256,
        dwAttrChoice: SIGNER_NO_ATTR,
        ..Default::default()
    };

    let mut signer_ctx: *mut SIGNER_CONTEXT = null_mut();
    let mut params = SignerSignEx2Params {
        dw_flags: 0,
        p_subject_info: &raw const subject_info,
        p_signing_cert: &raw const signer_cert,
        p_signature_info: &raw const sig_info,
        p_provider_info: std::ptr::null(),
        dw_timestamp_flags: 0,
        psz_algorithm_oid: std::ptr::null(),
        pwsz_timestamp_url: std::ptr::null(),
        p_crypt_attrs: std::ptr::null(),
        p_sip_data: null_mut(),
        p_signer_context: &raw mut signer_ctx,
        p_crypto_policy: std::ptr::null(),
        p_reserved: std::ptr::null(),
    };
    let mut sip_data = AppxSipClientData {
        p_signer_params: &raw mut params,
        p_appx_sip_state: null_mut(),
    };
    unsafe {
        (*sip_data.p_signer_params).p_sip_data = (&raw mut sip_data).cast();
    }

    let sign_res = unsafe {
        SignerSignEx2(
            SIGNER_SIGN_FLAGS(0),
            &raw const subject_info,
            &raw const signer_cert,
            &raw const sig_info,
            None,
            None,
            PCSTR::null(),
            PCWSTR::null(),
            None,
            Some((&raw const sip_data).cast()),
            &raw mut signer_ctx,
            None,
            None,
        )
    };

    if !sip_data.p_appx_sip_state.is_null() {
        let _sip_state: IUnknown = unsafe { IUnknown::from_raw(sip_data.p_appx_sip_state) };
    }
    if !signer_ctx.is_null() {
        unsafe {
            let _ = SignerFreeSignerContext(signer_ctx);
        }
    }

    sign_res.map_err(|e| format!("SignerSignEx2 failed to sign {}: {e}", msix_path.display()))
}

#[cfg(windows)]
fn decode_sha1_hex(raw: &str) -> Result<[u8; 20], String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if clean.len() != 40 {
        return Err(format!(
            "expected 40-char SHA-1 thumbprint, got {} chars",
            clean.len()
        ));
    }
    let mut bytes = [0u8; 20];
    let (chunks, _) = clean.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let hex_pair = std::str::from_utf8(chunk).map_err(|_| "non-ASCII thumbprint".to_owned())?;
        bytes[i] = u8::from_str_radix(hex_pair, 16)
            .map_err(|_| format!("invalid hex byte '{hex_pair}' in SHA-1 thumbprint"))?;
    }
    Ok(bytes)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::shell_menu::render_appx_manifest;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows::Win32::Storage::Packaging::Appx::{AppxFactory, IAppxFactory};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, STGM_READ, STGM_SHARE_DENY_WRITE,
    };
    use windows::Win32::UI::Shell::SHCreateStreamOnFileEx;
    use windows::core::PCWSTR;

    #[test]
    fn packs_valid_sparse_msix_natively_without_windows_sdk() {
        let dir = std::env::temp_dir().join(format!(
            "rdpcraft-native-msix-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let msix = dir.join("RdpCraft-Sparse.msix");

        let manifest = render_appx_manifest("CN=RdpCraft Test", "0.1.5.0", true);
        let store_png = include_bytes!("../../../packaging/assets/StoreLogo.png");
        let sq44_png = include_bytes!("../../../packaging/assets/Square44x44Logo.png");
        let sq150_png = include_bytes!("../../../packaging/assets/Square150x150Logo.png");

        pack_sparse_msix_native(
            &msix,
            &manifest,
            &[
                ("Assets\\StoreLogo.png", "image/png", store_png),
                ("Assets\\Square44x44Logo.png", "image/png", sq44_png),
                ("Assets\\Square150x150Logo.png", "image/png", sq150_png),
            ],
        )
        .expect("native MSIX pack");

        assert!(msix.is_file(), "sparse MSIX should be created");
        assert!(std::fs::metadata(&msix).expect("meta").len() > 2048);

        // Read back with Windows' own IAppxFactory::CreatePackageReader to verify full spec compliance.
        let _com = ComAptGuard::init().expect("COM init");
        let factory: IAppxFactory =
            unsafe { CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER) }
                .expect("IAppxFactory");
        let msix_w = crate::gpo::to_wide_null(&msix.to_string_lossy());
        let stream = unsafe {
            SHCreateStreamOnFileEx(
                PCWSTR(msix_w.as_ptr()),
                (STGM_READ | STGM_SHARE_DENY_WRITE).0,
                FILE_ATTRIBUTE_NORMAL.0,
                false,
                None,
            )
        }
        .expect("open msix stream");
        let reader = unsafe { factory.CreatePackageReader(&stream) }.expect("valid MSIX package");
        let mf = unsafe { reader.GetManifest() }.expect("manifest reader");
        let id = unsafe { mf.GetPackageId() }.expect("package id");
        let name = unsafe { id.GetName() }.expect("package name");
        let name_str = unsafe { name.to_string() }.expect("utf16");
        assert_eq!(name_str, "BlueBlock.RdpCraft");

        drop(id);
        drop(mf);
        drop(reader);
        drop(stream);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
