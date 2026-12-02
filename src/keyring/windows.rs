/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
use super::*;
use std::ffi::{OsStr, OsString, c_void};
use std::iter::once;
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use crate::error::KeyRingError;
use ::windows::Win32::Foundation::{FILETIME, HLOCAL, LocalFree};
use ::windows::Win32::Security::Credentials::{
    CRED_ENUMERATE_ALL_CREDENTIALS, CRED_ENUMERATE_FLAGS, CRED_FLAGS, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC, CREDENTIAL_ATTRIBUTEW, CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree,
    CredReadW, CredWriteW,
};
use ::windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};
use ::windows::core::{PCWSTR, PWSTR};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Every DPAPI blob starts with its version (1) and the DPAPI provider GUID
/// `{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}`. Cryptex 2.x wrapped each secret
/// in one before handing it to Credential Manager.
const DPAPI_BLOB_PREFIX: [u8; 20] = [
    0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0,
    0x4f, 0xc2, 0x97, 0xeb,
];

/// Unwrap a secret stored by cryptex 2.x, or `None` if `blob` is not a DPAPI
/// blob this user can decrypt.
fn unprotect_legacy(blob: &[u8]) -> Option<Vec<u8>> {
    if !blob.starts_with(&DPAPI_BLOB_PREFIX) {
        return None;
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(blob.len()).ok()?,
        pbData: blob.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: `in_blob` describes `blob`, which outlives the call and which
    // CryptUnprotectData only reads. On success it allocates `out_blob`.
    unsafe { CryptUnprotectData(&in_blob, None, None, None, None, 0, &mut out_blob) }.ok()?;
    // SAFETY: on success `out_blob` holds `cbData` bytes we own until LocalFree.
    let plain =
        unsafe { std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
    let secret = plain.to_vec();
    plain.zeroize();
    unsafe { LocalFree(Some(HLOCAL(out_blob.pbData as _))) };
    Some(secret)
}

/// Generic credentials in Windows Credential Manager, named
/// `user:service:id`.
pub struct WindowsOsKeyRing {
    service: String,
    username: String,
}

unsafe impl Send for WindowsOsKeyRing {}

unsafe impl Sync for WindowsOsKeyRing {}

impl WindowsOsKeyRing {
    fn get_target_name(&self, id: &str) -> Vec<u16> {
        let target_name = [&self.username, &self.service, id].join(":");
        to_utf16_bytes(&target_name)
    }
}

impl DynKeyRing for WindowsOsKeyRing {
    fn get_secret(&mut self, id: &str) -> Result<KeyRingSecret> {
        let target_name = self.get_target_name(id);
        let mut pcredential: *mut CREDENTIALW = std::ptr::null_mut();

        unsafe {
            CredReadW(
                PCWSTR(target_name.as_ptr()),
                CRED_TYPE_GENERIC,
                Some(0),
                &mut pcredential,
            )
        }
        .map_err(|e: ::windows::core::Error| {
            KeyRingError::from(e.message().to_string().as_str())
        })?;

        let credential: CREDENTIALW = unsafe { *pcredential };
        let secret = if credential.CredentialBlob.is_null() {
            Vec::new()
        } else {
            // SAFETY: CredReadW succeeded, so CredentialBlob points to
            // CredentialBlobSize bytes owned by `pcredential` until CredFree.
            let blob = unsafe {
                std::slice::from_raw_parts_mut(
                    credential.CredentialBlob,
                    credential.CredentialBlobSize as usize,
                )
            };
            let secret = blob.to_vec();
            blob.zeroize();
            secret
        };
        unsafe { CredFree(pcredential as *const c_void) };

        let Some(plain) = unprotect_legacy(&secret) else {
            return Ok(KeyRingSecret(secret));
        };
        let mut legacy = secret;
        legacy.zeroize();
        // Store it the 3.0 way so the next read skips DPAPI. If that write
        // fails the secret is still correct, and the next read tries again.
        let _ = DynKeyRing::set_secret(self, id, &plain);
        Ok(KeyRingSecret(plain))
    }

    fn set_secret(&mut self, id: &str, secret: &[u8]) -> Result<()> {
        let mut target_name = self.get_target_name(id);
        let mut empty = to_utf16_bytes("");
        let attributes: *mut CREDENTIAL_ATTRIBUTEW = std::ptr::null_mut();
        let mut user_name = to_utf16_bytes(&self.username);
        let mut secret_cp = secret.to_vec();

        let credential = CREDENTIALW {
            Flags: CRED_FLAGS(0),
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(target_name.as_mut_ptr()),
            Comment: PWSTR(empty.as_mut_ptr()),
            LastWritten: FILETIME {
                dwHighDateTime: 0,
                dwLowDateTime: 0,
            },
            CredentialBlobSize: secret_cp.len() as u32,
            CredentialBlob: secret_cp.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            Attributes: attributes,
            AttributeCount: 0,
            TargetAlias: PWSTR(empty.as_mut_ptr()),
            UserName: PWSTR(user_name.as_mut_ptr()),
        };
        let res = match unsafe { CredWriteW(&credential, 0) } {
            Err(_) => Err(KeyRingError::from("Windows Vault Error")),
            Ok(()) => Ok(()),
        };
        secret_cp.zeroize();
        res
    }

    fn delete_secret(&mut self, id: &str) -> Result<()> {
        let target_name = self.get_target_name(id);

        unsafe { CredDeleteW(PCWSTR(target_name.as_ptr()), CRED_TYPE_GENERIC, Some(0)) }.map_err(
            |e: ::windows::core::Error| KeyRingError::from(e.message().to_string().as_str()),
        )?;
        Ok(())
    }
}

impl NewKeyRing for WindowsOsKeyRing {
    fn new<S: AsRef<str>>(service: S) -> Result<Self> {
        Ok(WindowsOsKeyRing {
            service: service.as_ref().to_string(),
            username: whoami::username().unwrap_or_else(|_| String::from("unknown")),
        })
    }
}

impl PeekableKeyRing for WindowsOsKeyRing {
    fn peek_secret<S: AsRef<str>>(id: S) -> Result<Vec<(String, KeyRingSecret)>> {
        let id = id.as_ref();
        let flags = if id.is_empty() {
            Some(CRED_ENUMERATE_ALL_CREDENTIALS)
        } else {
            None
        };

        let found_credentials = unsafe { get_credentials(id, flags)? };

        Ok(found_credentials)
    }
}

impl ListKeyRing for WindowsOsKeyRing {
    fn list_secrets() -> Result<Vec<BTreeMap<String, String>>> {
        let mut pcredentials: *mut *mut CREDENTIALW = std::ptr::null_mut();
        let mut count = 0u32;

        unsafe {
            CredEnumerateW(
                PCWSTR::null(),
                Some(CRED_ENUMERATE_ALL_CREDENTIALS),
                &mut count,
                &mut pcredentials,
            )
        }
        .map_err(|e: ::windows::core::Error| {
            KeyRingError::from(e.message().to_string().as_str())
        })?;

        let credentials: &[*mut CREDENTIALW] =
            unsafe { std::slice::from_raw_parts(pcredentials, count as usize) };

        let mut found_credentials = Vec::new();

        for c in credentials {
            let cred: CREDENTIALW = unsafe { **c };
            let mut i = 0isize;
            while unsafe { *cred.TargetName.0.offset(i) } != 0u16 {
                i += 1;
            }
            let target = unsafe { std::slice::from_raw_parts(cred.TargetName.0, i as usize) };
            let name = OsString::from_wide(target).into_string().unwrap();
            let mut value = BTreeMap::new();
            value.insert("targetname".to_string(), name);

            found_credentials.push(value);
        }
        unsafe { CredFree(pcredentials as *const c_void) };
        Ok(found_credentials)
    }
}

fn to_utf16_bytes(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(once(0)).collect()
}

unsafe fn get_credentials(
    id: &str,
    flags: Option<CRED_ENUMERATE_FLAGS>,
) -> Result<Vec<(String, KeyRingSecret)>> {
    let id = if !id.is_empty() {
        to_utf16_bytes(id)
    } else {
        Vec::new()
    };
    let filter = if flags.is_some() {
        PCWSTR::null()
    } else {
        PCWSTR(id.as_ptr())
    };
    let mut pcredentials: *mut *mut CREDENTIALW = std::ptr::null_mut();
    let mut count = 0u32;
    unsafe { CredEnumerateW(filter, flags, &mut count, &mut pcredentials) }.map_err(
        |e: ::windows::core::Error| KeyRingError::from(e.message().to_string().as_str()),
    )?;

    let credentials: &[*mut CREDENTIALW] =
        unsafe { std::slice::from_raw_parts(pcredentials, count as usize) };

    let mut found_credentials = Vec::new();

    for c in credentials {
        let cred: CREDENTIALW = unsafe { **c };
        let blob: *const u8 = cred.CredentialBlob;
        let blob_len: usize = cred.CredentialBlobSize as usize;
        let mut i = 0isize;
        while unsafe { *cred.TargetName.0.offset(i) } != 0u16 {
            i += 1;
        }
        let target = unsafe { std::slice::from_raw_parts(cred.TargetName.0, i as usize) };
        let name = OsString::from_wide(target).into_string().unwrap();

        let secret = unsafe { std::slice::from_raw_parts(blob, blob_len) };
        let mut secret_u16 = vec![0u16; blob_len / 2];
        for (i, chunk) in secret.as_chunks::<2>().0.iter().enumerate() {
            secret_u16[i] = u16::from_le_bytes(*chunk);
        }
        let t = match String::from_utf16(secret_u16.as_slice()).map(|pass| pass.to_string()) {
            Ok(s) => s,
            Err(_) => {
                match String::from_utf8(secret.to_vec()).map(|pass| pass.to_string()) {
                    Ok(s1) => s1,
                    Err(_) => {
                        //Binary blob
                        secret
                            .iter()
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join("")
                    }
                }
            }
        };
        found_credentials.push((name, KeyRingSecret(t.as_bytes().to_vec())));
    }
    unsafe { CredFree(pcredentials as *const c_void) };
    Ok(found_credentials)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::windows::Win32::Security::Cryptography::CryptProtectData;

    #[test]
    fn plain_secrets_are_not_unwrapped() {
        assert!(unprotect_legacy(b"plain secret").is_none());
        assert!(unprotect_legacy(&DPAPI_BLOB_PREFIX).is_none());
    }

    #[test]
    fn secrets_wrapped_by_2x_are_unwrapped() {
        let secret = b"legacy secret";
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: secret.len() as u32,
            pbData: secret.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // The same call cryptex 2.x made before writing the credential.
        unsafe { CryptProtectData(&in_blob, None, None, None, None, 0, &mut out_blob) }.unwrap();
        let wrapped =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        unsafe { LocalFree(Some(HLOCAL(out_blob.pbData as _))) };

        assert!(wrapped.starts_with(&DPAPI_BLOB_PREFIX));
        assert_eq!(unprotect_legacy(&wrapped).unwrap(), secret);
    }
}
