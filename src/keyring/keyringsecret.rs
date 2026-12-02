/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
use std::{
    fmt::{self, Debug, Display, Formatter},
    ops::{Index, Range, RangeFrom, RangeFull, RangeTo},
    str::FromStr,
};
use subtle::ConstantTimeEq;

use crate::error::KeyRingError;
#[cfg(feature = "serde")]
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeOwned, Error as DError, Visitor},
};
use zeroize::Zeroize;

/// Represents a value stored in the keyring
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct KeyRingSecret(pub Vec<u8>);

unsafe impl Send for KeyRingSecret {}

unsafe impl Sync for KeyRingSecret {}

impl KeyRingSecret {
    /// Wrap `d` as a secret; it is zeroized when the secret is dropped.
    pub fn new(d: Vec<u8>) -> Self {
        KeyRingSecret(d)
    }

    /// The secret's bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The secret's bytes, mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    /// A copy of the secret's bytes. The copy is not zeroized on drop.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    #[inline]
    /// Converts the object to a raw pointer for FFI interfacing
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_slice().as_ptr()
    }

    #[inline]
    /// Converts the object to a mutable raw pointer for FFI interfacing
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_slice().as_mut_ptr()
    }

    #[inline]
    /// Returns the length of the object as an array
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    /// Whether the secret has no bytes
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Encode `input` with postcard as a secret.
    #[cfg(feature = "serde")]
    pub fn from_serde<S: Serialize>(input: S) -> Result<Self, KeyRingError> {
        Ok(Self(
            postcard::to_stdvec(&input).map_err(|e| KeyRingError::from(e.to_string().as_str()))?,
        ))
    }

    /// Decode the secret with postcard.
    #[cfg(feature = "serde")]
    pub fn to_serde<D: DeserializeOwned>(&self) -> Result<D, KeyRingError> {
        postcard::from_bytes(&self.0).map_err(|e| KeyRingError::from(e.to_string().as_str()))
    }
}

impl PartialEq for KeyRingSecret {
    #[inline]
    fn eq(&self, other: &KeyRingSecret) -> bool {
        self.0.ct_eq(&other.0).unwrap_u8() == 1
    }
}

impl Eq for KeyRingSecret {}

impl Clone for KeyRingSecret {
    #[inline]
    fn clone(&self) -> KeyRingSecret {
        KeyRingSecret(self.0.clone())
    }
}

impl Index<usize> for KeyRingSecret {
    type Output = u8;

    #[inline]
    fn index(&self, index: usize) -> &u8 {
        &self.0[index]
    }
}

impl Index<Range<usize>> for KeyRingSecret {
    type Output = [u8];

    #[inline]
    fn index(&self, index: Range<usize>) -> &[u8] {
        &self.0[index]
    }
}

impl Index<RangeTo<usize>> for KeyRingSecret {
    type Output = [u8];

    #[inline]
    fn index(&self, index: RangeTo<usize>) -> &[u8] {
        &self.0[index]
    }
}

impl Index<RangeFrom<usize>> for KeyRingSecret {
    type Output = [u8];

    #[inline]
    fn index(&self, index: RangeFrom<usize>) -> &[u8] {
        &self.0[index]
    }
}

impl Index<RangeFull> for KeyRingSecret {
    type Output = [u8];

    #[inline]
    fn index(&self, _: RangeFull) -> &[u8] {
        self.0.as_slice()
    }
}

impl Display for KeyRingSecret {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "KeyRingSecret {{ redacted, len: {} }}",
            self.len()
        )
    }
}

impl Debug for KeyRingSecret {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "KeyRingSecret {{ redacted, len: {} }}",
            self.len()
        )
    }
}

impl FromStr for KeyRingSecret {
    type Err = KeyRingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|e| KeyRingError::from(e.to_string().as_str()))?;
        Ok(Self(bytes))
    }
}

impl From<String> for KeyRingSecret {
    fn from(s: String) -> Self {
        Self::from_str(&s).unwrap()
    }
}

impl From<&str> for KeyRingSecret {
    fn from(s: &str) -> Self {
        Self::from_str(s).unwrap()
    }
}

impl From<&[u8]> for KeyRingSecret {
    fn from(value: &[u8]) -> Self {
        Self(value.to_vec())
    }
}

impl From<Vec<u8>> for KeyRingSecret {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

#[cfg(feature = "serde")]
impl Serialize for KeyRingSecret {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_newtype_struct("KeyRingSecret", &hex::encode(&self.0[..]))
    }
}

#[cfg(feature = "serde")]
impl<'a> Deserialize<'a> for KeyRingSecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'a>,
    {
        struct Thingvisitor;

        impl<'a> Visitor<'a> for Thingvisitor {
            type Value = KeyRingSecret;

            fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
                write!(formatter, "expected string")
            }

            fn visit_str<E>(self, value: &str) -> Result<KeyRingSecret, E>
            where
                E: DError,
            {
                Ok(KeyRingSecret(hex::decode(value).map_err(DError::custom)?))
            }
        }

        deserializer.deserialize_str(Thingvisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::KeyRingSecret;

    #[test]
    fn debug_and_display_redact_secret_bytes() {
        let secret = KeyRingSecret::from(b"super-secret".as_slice());

        let debug = format!("{secret:?}");
        let display = format!("{secret}");

        assert!(debug.contains("redacted"));
        assert!(display.contains("redacted"));
        assert!(!debug.contains("super-secret"));
        assert!(!display.contains("super-secret"));
        assert!(!debug.contains("73757065722d736563726574"));
        assert!(!display.contains("73757065722d736563726574"));
    }
}
