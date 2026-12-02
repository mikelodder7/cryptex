/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
use secret_service::EncryptionType;
use secret_service::blocking::{Collection, Item, SecretService};

use super::*;
use crate::error::KeyRingError;

use std::collections::{BTreeMap, HashMap};

/// Secrets in the Secret Service's default collection, tagged with the
/// service, user and id.
pub struct LinuxOsKeyRing<'a> {
    keychain: SecretService<'a>,
    service: String,
    username: String,
}

unsafe impl<'a> Send for LinuxOsKeyRing<'a> {}

unsafe impl<'a> Sync for LinuxOsKeyRing<'a> {}

/// The `application` attribute tagged on every item this keyring writes.
const APPLICATION: &str = "cryptex";
/// The `application` attribute written by releases before 3.0, still read so
/// existing items keep working.
const LEGACY_APPLICATION: &str = "lox";

impl<'a> LinuxOsKeyRing<'a> {
    fn unlocked_collection(&self) -> Result<Collection<'_>> {
        let collection = self
            .keychain
            .get_default_collection()
            .map_err(KeyRingError::from)?;
        if collection.is_locked().map_err(KeyRingError::from)? {
            collection.unlock().map_err(KeyRingError::from)?
        }
        Ok(collection)
    }

    fn attributes<'b>(&'b self, application: &'b str, id: &'b str) -> HashMap<&'b str, &'b str> {
        HashMap::from([
            ("application", application),
            ("service", self.service.as_str()),
            ("username", self.username.as_str()),
            ("id", id),
        ])
    }

    /// Finds the item for `id`, preferring the current tag over the legacy one.
    fn find_item<'c>(&self, collection: &'c Collection<'_>, id: &str) -> Result<Option<Item<'c>>> {
        for application in [APPLICATION, LEGACY_APPLICATION] {
            let search = collection
                .search_items(self.attributes(application, id))
                .map_err(KeyRingError::from)?;
            if let Some(item) = search.into_iter().next() {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }
}

impl<'a> DynKeyRing for LinuxOsKeyRing<'a> {
    fn get_secret(&mut self, id: &str) -> Result<KeyRingSecret> {
        let collection = self.unlocked_collection()?;
        let item = self
            .find_item(&collection, id)?
            .ok_or(KeyRingError::ItemNotFound)?;
        let secret = item.get_secret().map_err(KeyRingError::from)?;
        Ok(KeyRingSecret(secret))
    }

    fn set_secret(&mut self, id: &str, secret: &[u8]) -> Result<()> {
        let collection = self.unlocked_collection()?;
        collection
            .create_item(
                &format!("Secret for {}", id),
                self.attributes(APPLICATION, id),
                secret,
                true,
                "text/plain",
            )
            .map_err(KeyRingError::from)?;
        // Drop a legacy copy so a later delete can't resurface the old secret.
        let legacy = collection
            .search_items(self.attributes(LEGACY_APPLICATION, id))
            .map_err(KeyRingError::from)?;
        legacy
            .iter()
            .try_for_each(|item| item.delete().map_err(KeyRingError::from))
    }

    fn delete_secret(&mut self, id: &str) -> Result<()> {
        let collection = self.unlocked_collection()?;
        let item = self
            .find_item(&collection, id)?
            .ok_or_else(|| KeyRingError::from("No secret found"))?;
        item.delete().map_err(KeyRingError::from)
    }
}

impl<'a> NewKeyRing for LinuxOsKeyRing<'a> {
    fn new<S: AsRef<str>>(service: S) -> Result<Self> {
        Ok(LinuxOsKeyRing {
            keychain: SecretService::connect(EncryptionType::Dh)?,
            service: service.as_ref().to_string(),
            username: get_username(),
        })
    }
}

impl<'a> PeekableKeyRing for LinuxOsKeyRing<'a> {
    fn peek_secret<S: AsRef<str>>(id: S) -> Result<Vec<(String, KeyRingSecret)>> {
        let id = id.as_ref();
        let key_chain = SecretService::connect(EncryptionType::Dh).map_err(KeyRingError::from)?;
        let collection = key_chain
            .get_default_collection()
            .map_err(KeyRingError::from)?;
        if collection.is_locked().map_err(KeyRingError::from)? {
            collection.unlock().map_err(KeyRingError::from)?
        }
        let attributes = parse_peek_criteria(id);

        let items = collection.get_all_items().map_err(KeyRingError::from)?;
        let mut out = Vec::new();

        for item in &items {
            match item.get_attributes() {
                Ok(atts) => {
                    let mut matches = true;
                    for (k, v) in &attributes {
                        if atts.contains_key(k) {
                            matches = atts[k] == v.as_str();
                        } else {
                            matches = false;
                        }
                        if !matches {
                            break;
                        }
                    }
                    if matches || id.is_empty() {
                        let secret = item.get_secret().map_err(KeyRingError::from)?;
                        out.push((format!("{:?}", atts), KeyRingSecret(secret)));
                    }
                }
                Err(e) => {
                    if !out.is_empty() {
                        return Ok(out);
                    } else {
                        return Err(KeyRingError::from(e));
                    }
                }
            }
        }

        Ok(out)
    }
}

impl<'a> ListKeyRing for LinuxOsKeyRing<'a> {
    fn list_secrets() -> Result<Vec<BTreeMap<String, String>>> {
        let key_chain = SecretService::connect(EncryptionType::Dh).map_err(KeyRingError::from)?;
        let collection = key_chain
            .get_default_collection()
            .map_err(KeyRingError::from)?;
        if collection.is_locked().map_err(KeyRingError::from)? {
            collection.unlock().map_err(KeyRingError::from)?
        }
        let items = collection.get_all_items().map_err(KeyRingError::from)?;
        let mut out = Vec::new();
        for item in &items {
            match item.get_attributes() {
                Ok(atts) => {
                    out.push(BTreeMap::from_iter(atts));
                }
                Err(e) => {
                    if !out.is_empty() {
                        return Ok(out);
                    } else {
                        return Err(KeyRingError::from(e));
                    }
                }
            }
        }

        Ok(out)
    }
}
