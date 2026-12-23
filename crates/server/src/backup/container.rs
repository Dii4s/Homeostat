//! Format des fichiers `.hbk`.
//!
//! `HBK1` · taille de l'en-tête (u32) · en-tête JSON · morceaux chiffrés.
//! Chaque morceau (64 Kio) est chiffré et authentifié par ChaCha20-Poly1305 avec une clé
//! propre au fichier. Le numéro du morceau et la marque de fin sont dans le nonce, l'en-tête
//! est authentifié : un fichier tronqué, réordonné ou modifié est refusé.

use crate::vault::aead_key;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

const MAGIC: &[u8; 4] = b"HBK1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const MAX_HEADER: u32 = 4096;

/// Clé tirée du mot de passe de sauvegarde (argon2id, 64 Mio, 3 passes : fixés par `HBK1`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Key {
    pub salt: String,
    pub key: String,
}

impl Key {
    pub fn new(password: &str) -> Result<Self> {
        Self::derive(password, &B64.encode(rand::random::<[u8; 16]>()))
    }

    pub fn derive(password: &str, salt: &str) -> Result<Self> {
        let raw = B64.decode(salt).context("sel illisible")?;
        let params = argon2::Params::new(64 * 1024, 3, 1, Some(32))
            .map_err(|e| anyhow::anyhow!("argon2 : {e}"))?;
        let mut out = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &raw, &mut out)
            .map_err(|e| anyhow::anyhow!("argon2 : {e}"))?;
        Ok(Key {
            salt: salt.into(),
            key: B64.encode(out),
        })
    }
}

/// Lisible sans le mot de passe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub created_at: String,
    pub host: String,
    pub version: String,
    /// Début de l'empreinte de la CA : reconnaît les fichiers de ce serveur.
    pub ca: String,
    pub salt: String,
    /// Aléatoire, propre au fichier.
    pub file: String,
}

struct Cipher {
    key: LessSafeKey,
    header: Vec<u8>,
    n: u64,
}

impl Cipher {
    fn new(key: &Key, header: &Header, raw: Vec<u8>) -> Result<Self> {
        let master = hmac::Key::new(hmac::HMAC_SHA256, &B64.decode(&key.key)?);
        let file = hmac::sign(
            &master,
            format!("homeostat-backup:{}", header.file).as_bytes(),
        );
        Ok(Cipher {
            key: aead_key(file.as_ref())?,
            header: raw,
            n: 0,
        })
    }

    fn nonce(&mut self, last: bool) -> Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.n.to_be_bytes());
        n[11] = last as u8;
        self.n += 1;
        Nonce::assume_unique_for_key(n)
    }

    fn seal(&mut self, buf: &mut Vec<u8>, last: bool) -> io::Result<()> {
        let nonce = self.nonce(last);
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(&self.header), buf)
            .map_err(|_| io::Error::other("chiffrement impossible"))
    }

    fn open(&mut self, buf: &mut Vec<u8>, last: bool) -> io::Result<()> {
        let nonce = self.nonce(last);
        let len = self
            .key
            .open_in_place(nonce, Aad::from(&self.header), buf)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mot de passe faux, ou fichier incomplet ou modifié",
                )
            })?
            .len();
        buf.truncate(len);
        Ok(())
    }
}

pub struct Writer<W: Write> {
    out: W,
    cipher: Cipher,
    buf: Vec<u8>,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, key: &Key, header: &Header) -> Result<Self> {
        let raw = serde_json::to_vec(header)?;
        out.write_all(MAGIC)?;
        out.write_all(&(raw.len() as u32).to_be_bytes())?;
        out.write_all(&raw)?;
        Ok(Writer {
            out,
            cipher: Cipher::new(key, header, raw)?,
            buf: Vec::with_capacity(CHUNK + TAG),
        })
    }

    fn flush_chunk(&mut self, last: bool) -> io::Result<()> {
        self.cipher.seal(&mut self.buf, last)?;
        self.out.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    /// Écrit le dernier morceau. Sans cet appel, le fichier est refusé à la lecture.
    pub fn finish(mut self) -> io::Result<W> {
        self.flush_chunk(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Un morceau plein ne part qu'à l'arrivée de la suite : ce n'est donc pas le dernier.
        if self.buf.len() == CHUNK {
            self.flush_chunk(false)?;
        }
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// En-tête d'un fichier, avec ses octets exacts.
pub fn read_header(src: &mut impl Read) -> Result<(Header, Vec<u8>)> {
    const NOT_OURS: &str = "ce n'est pas une sauvegarde Homeostat";
    let mut start = [0u8; 8];
    src.read_exact(&mut start).context(NOT_OURS)?;
    let len = u32::from_be_bytes([start[4], start[5], start[6], start[7]]);
    if &start[..4] != MAGIC || len > MAX_HEADER {
        bail!(NOT_OURS);
    }
    let mut raw = vec![0; len as usize];
    src.read_exact(&mut raw).context(NOT_OURS)?;
    Ok((serde_json::from_slice(&raw).context(NOT_OURS)?, raw))
}

pub struct Reader<R: Read> {
    src: R,
    cipher: Cipher,
    /// Morceau chiffré suivant, lu d'avance pour savoir si le courant est le dernier.
    next: Vec<u8>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

fn read_chunk(src: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(CHUNK + TAG);
    src.take((CHUNK + TAG) as u64).read_to_end(&mut v)?;
    Ok(v)
}

impl<R: Read> Reader<R> {
    pub fn new(mut src: R, password: &str) -> Result<(Self, Header)> {
        let (header, raw) = read_header(&mut src)?;
        let key = Key::derive(password, &header.salt)?;
        let next = read_chunk(&mut src)?;
        Ok((
            Reader {
                cipher: Cipher::new(&key, &header, raw)?,
                src,
                next,
                buf: vec![],
                pos: 0,
                done: false,
            },
            header,
        ))
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.buf.len() {
            if self.done {
                return Ok(0);
            }
            let following = read_chunk(&mut self.src)?;
            self.buf = std::mem::replace(&mut self.next, following);
            self.pos = 0;
            self.done = self.next.is_empty();
            self.cipher.open(&mut self.buf, self.done)?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(data: &[u8]) -> Vec<u8> {
        let key = Key::new("mot de passe long").unwrap();
        let h = Header {
            created_at: "2026-01-01T00:00:00Z".into(),
            host: "patch".into(),
            version: "0".into(),
            ca: "ab".into(),
            salt: key.salt.clone(),
            file: hex::encode(rand::random::<[u8; 32]>()),
        };
        let mut w = Writer::new(vec![], &key, &h).unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap()
    }

    fn open(file: &[u8], password: &str) -> Result<Vec<u8>> {
        let mut out = vec![];
        Reader::new(file, password)?.0.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn round_trip_at_chunk_edges() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let f = sealed(&data);
            assert_eq!(open(&f, "mot de passe long").unwrap(), data, "{len}");
        }
    }

    #[test]
    fn damaged_files_are_refused() {
        let f = sealed(&vec![7; 3 * CHUNK]);
        let pw = "mot de passe long";
        assert!(open(&f, "autre mot de passe").is_err());
        // Coupé exactement entre deux morceaux, ou au milieu.
        let whole = CHUNK + TAG;
        assert!(open(&f[..f.len() - whole], pw).is_err());
        assert!(open(&f[..f.len() - 10], pw).is_err());
        // Un octet modifié dans les données, puis dans l'en-tête.
        for at in [f.len() / 2, 20] {
            let mut bad = f.clone();
            bad[at] ^= 1;
            assert!(open(&bad, pw).is_err(), "octet {at}");
        }
        // Morceaux échangés.
        let start = f.len() - 3 * whole;
        let mut swapped = f[..start].to_vec();
        swapped.extend(&f[start + whole..start + 2 * whole]);
        swapped.extend(&f[start..start + whole]);
        swapped.extend(&f[start + 2 * whole..]);
        assert!(open(&swapped, pw).is_err());
        assert!(open(b"PK\x03\x04 pas une sauvegarde", pw).is_err());
    }
}
