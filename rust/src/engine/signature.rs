use std::fs::File;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptQueryObject, CERT_FIND_ANY, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::infra::native::to_wide_null;

#[derive(Debug, Clone)]
pub struct SignatureStatus {
    pub is_valid: bool,
    pub publisher: Option<String>,
    pub is_trusted_vendor: bool,
}

impl SignatureStatus {
    fn invalid() -> Self {
        Self {
            is_valid: false,
            publisher: None,
            is_trusted_vendor: false,
        }
    }
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
    data1: 0x00aac56b,
    data2: 0xcd44,
    data3: 0x11d0,
    data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

const DRIVER_ACTION_VERIFY: GUID = GUID {
    data1: 0xf750e6c3,
    data2: 0x38ee,
    data3: 0x11d1,
    data4: [0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

const KNOWN_TRUSTED_PUBLISHERS: &[&str] = &[
    "Microsoft Corporation",
    "Microsoft Windows",
    "Google LLC",
    "Mozilla Corporation",
    "NVIDIA Corporation",
    "Advanced Micro Devices",
    "Intel Corporation",
    "Valve Corp",
    "Roblox Corporation",
    "Discord Inc",
    "Cisco Systems",
    "Apple Inc",
    "Adobe Inc",
    "Oracle America",
    "JetBrains",
    "GitHub, Inc",
    "Cloudflare, Inc",
    "Realtek Semiconductor",
    "Logitech",
    "Corsair Memory",
    "Razer USA",
    "SteelSeries",
    "Epic Games",
];

/// Gömülü Authenticode + Windows Katalog (.cat) dijital imza doğrulayıcı.
pub fn verify_signature(path: &Path) -> SignatureStatus {
    let embedded = verify_embedded(path);
    if embedded.is_valid {
        return embedded;
    }
    verify_catalog(path)
}

fn verify_embedded(path: &Path) -> SignatureStatus {
    let wide = to_wide_null(&path.to_string_lossy());
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = zeroed();
        file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide.as_ptr();

        let mut data: WINTRUST_DATA = zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);

        if status != 0 {
            return SignatureStatus::invalid();
        }
        extract_publisher_status(&wide)
    }
}

fn verify_catalog(path: &Path) -> SignatureStatus {
    let Ok(file) = File::open(path) else {
        return SignatureStatus::invalid();
    };
    let h_file = file.as_raw_handle() as HANDLE;
    let algo_wide = to_wide_null("SHA256");
    let member_path_wide = to_wide_null(&path.to_string_lossy());

    unsafe {
        let mut h_cat_admin: isize = 0;
        if CryptCATAdminAcquireContext2(&mut h_cat_admin, null(), algo_wide.as_ptr(), null(), 0) == 0
        {
            return SignatureStatus::invalid();
        }

        let mut hash_len = 0u32;
        CryptCATAdminCalcHashFromFileHandle2(h_cat_admin, h_file, &mut hash_len, null_mut(), 0);
        if hash_len == 0 || hash_len > 128 {
            CryptCATAdminReleaseContext(h_cat_admin, 0);
            return SignatureStatus::invalid();
        }

        let mut hash = vec![0u8; hash_len as usize];
        if CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin,
            h_file,
            &mut hash_len,
            hash.as_mut_ptr(),
            0,
        ) == 0
        {
            CryptCATAdminReleaseContext(h_cat_admin, 0);
            return SignatureStatus::invalid();
        }

        let h_cat_info = CryptCATAdminEnumCatalogFromHash(
            h_cat_admin,
            hash.as_ptr(),
            hash_len,
            0,
            null_mut(),
        );
        if h_cat_info == 0 {
            CryptCATAdminReleaseContext(h_cat_admin, 0);
            return SignatureStatus::invalid();
        }

        let mut cat_info: CATALOG_INFO = zeroed();
        cat_info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let got_info = CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) != 0;

        let result = if got_info {
            let member_tag_wide = to_wide_null(&hex::encode_upper(&hash));
            let mut wt_cat: WINTRUST_CATALOG_INFO = zeroed();
            wt_cat.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            wt_cat.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
            wt_cat.pcwszMemberFilePath = member_path_wide.as_ptr();
            wt_cat.pcwszMemberTag = member_tag_wide.as_ptr();
            wt_cat.hMemberFile = h_file;

            let mut data: WINTRUST_DATA = zeroed();
            data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous = WINTRUST_DATA_0 {
                pCatalog: &mut wt_cat,
            };
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

            let mut action = DRIVER_ACTION_VERIFY;
            let status = WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut _);

            if status == 0 {
                let mut st = extract_publisher_status(cat_info.wszCatalogFile.as_slice());
                let cat_path_len = cat_info
                    .wszCatalogFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(cat_info.wszCatalogFile.len());
                let cat_path = String::from_utf16_lossy(&cat_info.wszCatalogFile[..cat_path_len])
                    .to_ascii_lowercase();
                if st.publisher.is_none() && cat_path.contains(r"\windows\system32\catroot\") {
                    st.publisher = Some("Microsoft Windows".to_string());
                    st.is_trusted_vendor = true;
                }
                st
            } else {
                SignatureStatus::invalid()
            }
        } else {
            SignatureStatus::invalid()
        };

        CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
        CryptCATAdminReleaseContext(h_cat_admin, 0);
        result
    }
}

fn matches_trusted_publisher(publisher: &str) -> bool {
    let p = publisher.trim().to_ascii_lowercase();
    KNOWN_TRUSTED_PUBLISHERS.iter().any(|v| {
        let vl = v.to_ascii_lowercase();
        p == vl
            || p.starts_with(&format!("{vl},"))
            || p.starts_with(&format!("{vl}."))
            || p.starts_with(&format!("{vl} "))
    })
}

fn extract_publisher_status(signed_file_wide: &[u16]) -> SignatureStatus {
    let publisher = extract_signer_name(signed_file_wide);
    let trusted = publisher.as_deref().is_some_and(matches_trusted_publisher);
    SignatureStatus {
        is_valid: true,
        publisher,
        is_trusted_vendor: trusted,
    }
}

fn extract_signer_name(file_wide: &[u16]) -> Option<String> {
    unsafe {
        let mut store = null_mut();
        let mut msg = null_mut();
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            file_wide.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut store,
            &mut msg,
            null_mut(),
        );
        if ok == 0 || store.is_null() {
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            return None;
        }

        let mut best: Option<String> = None;
        let mut prev = null();
        loop {
            let ctx = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_ANY,
                null(),
                prev,
            );
            if ctx.is_null() {
                break;
            }
            let mut buf = [0u16; 256];
            let len = CertGetNameStringW(
                ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            );
            if len > 1 {
                let s = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
                if matches_trusted_publisher(&s) {
                    best = Some(s);
                    CertFreeCertificateContext(ctx);
                    break;
                }
                if best.is_none() && !s.contains("Root") && !s.contains("Authority") {
                    best = Some(s);
                }
            }
            prev = ctx;
        }

        CertCloseStore(store, 0);
        if !msg.is_null() {
            CryptMsgClose(msg);
        }
        best
    }
}
