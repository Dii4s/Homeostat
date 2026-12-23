//! Chiffrement des secrets gardés en base (ChaCha20-Poly1305). La clé est dans
//! `pki/secrets.key`, hors de la base : une copie de la base seule ne les livre pas.

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use std::path::Path;

pub struct Vault(LessSafeKey);

pub fn aead_key(bytes: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&CHACHA20_POLY1305, bytes)
        .map(LessSafeKey::new)
        .map_err(|_| anyhow::anyhow!("clé de chiffrement invalide"))
}

impl Vault {
    pub fn load_or_create(pki_dir: &Path) -> Result<Self> {
        let path = pki_dir.join("secrets.key");
        if !path.exists() {
            let key: [u8; 32] = rand::random();
            crate::pki::write_private(&path, &hex::encode(key))?;
        }
        let key = std::fs::read_to_string(&path)
            .with_context(|| format!("lecture de {}", path.display()))?;
        Ok(Vault(aead_key(&hex::decode(key.trim())?)?))
    }

    /// `context` lie le secret à son usage : déplacé ailleurs en base, il ne s'ouvre plus.
    pub fn seal(&self, secret: &[u8], context: &str) -> Result<String> {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let mut data = secret.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context.as_bytes()),
                &mut data,
            )
            .map_err(|_| anyhow::anyhow!("chiffrement impossible"))?;
        Ok(B64.encode([&nonce[..], &data].concat()))
    }

    pub fn open(&self, sealed: &str, context: &str) -> Result<Vec<u8>> {
        let raw = B64.decode(sealed)?;
        anyhow::ensure!(raw.len() > NONCE_LEN, "secret tronqué");
        let (nonce, data) = raw.split_at(NONCE_LEN);
        let mut data = data.to_vec();
        let plain = self
            .0
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow::anyhow!("nonce"))?,
                Aad::from(context.as_bytes()),
                &mut data,
            )
            .map_err(|_| anyhow::anyhow!("secret illisible avec pki/secrets.key"))?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_bound_to_their_use() {
        let dir = std::env::temp_dir().join(format!("homeostat-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let v = Vault::load_or_create(&dir).unwrap();
        let s = v.seal(b"graine", "totp:1").unwrap();
        assert!(!s.contains("graine"));
        assert_ne!(s, v.seal(b"graine", "totp:1").unwrap());
        assert_eq!(
            Vault::load_or_create(&dir)
                .unwrap()
                .open(&s, "totp:1")
                .unwrap(),
            b"graine"
        );
        assert!(v.open(&s, "totp:2").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
