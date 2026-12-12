use aes::cipher::BlockEncrypt;
use aes::Aes128;
use aes_gcm::{aead::Aead, aead::KeyInit as AeadKeyInit, aead::Payload, Aes128Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::sniff::tls::extract_tls_handshake_sni;

const QUIC_VERSION_V1: u32 = 0x0000_0001;
const QUIC_VERSION_V2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

pub fn read_quic_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let length = 1usize << (first >> 6);
    if b.len() < length {
        return None;
    }
    let val = match length {
        1 => u64::from(first & 0x3f),
        2 => (u64::from(first & 0x3f) << 8) | u64::from(b[1]),
        4 => {
            (u64::from(first & 0x3f) << 24)
                | (u64::from(b[1]) << 16)
                | (u64::from(b[2]) << 8)
                | u64::from(b[3])
        }
        8 => {
            (u64::from(first & 0x3f) << 56)
                | (u64::from(b[1]) << 48)
                | (u64::from(b[2]) << 40)
                | (u64::from(b[3]) << 32)
                | (u64::from(b[4]) << 24)
                | (u64::from(b[5]) << 16)
                | (u64::from(b[6]) << 8)
                | u64::from(b[7])
        }
        _ => return None,
    };
    Some((val, length))
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(salt).expect("HMAC key");
    mac.update(ikm);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn hkdf_expand_sha256(prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk).expect("HMAC key");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        let need = (out_len - out.len()).min(prev.len());
        out.extend_from_slice(&prev[..need]);
        counter = counter.wrapping_add(1);
    }
    out
}

fn hkdf_expand_label_sha256(secret: &[u8], label: &str, context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.push((out_len >> 8) as u8);
    hkdf_label.push(out_len as u8);
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label.as_bytes());
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_expand_sha256(secret, &hkdf_label, out_len)
}

pub const MAX_QUIC_CRYPTO_SPAN: usize = 16384;
const MAX_QUIC_TOTAL_CHUNK_BYTES: usize = MAX_QUIC_CRYPTO_SPAN * 2;

type QuicCryptoChunk = (usize, Vec<u8>);
type QuicInitialCrypto = (Vec<u8>, Vec<QuicCryptoChunk>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicSniffResult {
    Found(String),
    NeedMore,
    NotFound,
}

#[derive(Debug, Default)]
pub struct QuicInitialReassembler {
    dcid: Option<Vec<u8>>,
    chunks: Vec<(usize, Vec<u8>)>,
    total_chunk_bytes: usize,
}

pub(crate) fn is_quic_initial(pkt: &[u8]) -> bool {
    extract_quic_initial_crypto_chunks(pkt).is_some()
}

impl QuicInitialReassembler {
    pub(crate) fn recognized(&self) -> bool {
        self.dcid.is_some()
    }

    /// Feeds a UDP payload (possibly carrying a single or coalesced QUIC Initial fragment).
    pub fn feed(&mut self, pkt: &[u8]) -> QuicSniffResult {
        match extract_quic_initial_crypto_chunks(pkt) {
            None => {
                if self.chunks.is_empty() {
                    return QuicSniffResult::NotFound;
                }
                return QuicSniffResult::NeedMore;
            }
            Some((dcid, new_chunks)) => {
                if let Some(ref expected) = self.dcid {
                    if *expected != dcid {
                        return if self.chunks.is_empty() {
                            QuicSniffResult::NotFound
                        } else {
                            QuicSniffResult::NeedMore
                        };
                    }
                } else {
                    self.dcid = Some(dcid);
                }
                for (off, data) in new_chunks {
                    if data.is_empty() || off + data.len() > MAX_QUIC_CRYPTO_SPAN {
                        continue;
                    }
                    if self.chunks.iter().any(|(o, d)| *o == off && *d == data) {
                        continue;
                    }
                    if self.total_chunk_bytes + data.len() <= MAX_QUIC_TOTAL_CHUNK_BYTES {
                        self.total_chunk_bytes += data.len();
                        self.chunks.push((off, data));
                    }
                }
            }
        }

        let Some(crypto_data) = assemble_contiguous_prefix(&self.chunks) else {
            return QuicSniffResult::NeedMore;
        };
        if let Some(sni) = extract_tls_handshake_sni(&crypto_data) {
            return QuicSniffResult::Found(sni);
        }
        if tls_handshake_client_hello_need_more(&crypto_data) {
            QuicSniffResult::NeedMore
        } else {
            QuicSniffResult::NotFound
        }
    }
}

/// Decrypts RFC 9001 (QUIC v1) or RFC 9369 (QUIC v2) Initial packets and extracts ClientHello SNI.
pub fn extract_quic_initial_sni(pkt: &[u8]) -> Option<String> {
    let mut r = QuicInitialReassembler::default();
    match r.feed(pkt) {
        QuicSniffResult::Found(h) => Some(h),
        _ => None,
    }
}

fn extract_quic_initial_crypto_chunks(pkt: &[u8]) -> Option<QuicInitialCrypto> {
    let mut rem = pkt;
    let mut dcid_out: Option<Vec<u8>> = None;
    let mut all_chunks: Vec<(usize, Vec<u8>)> = Vec::new();
    for _ in 0..4 {
        if rem.len() < 20 {
            break;
        }
        let (parsed, consumed) = parse_single_quic_initial_crypto(rem);
        if let Some((dcid, chunks)) = parsed {
            match dcid_out {
                Some(ref exp) if *exp != dcid => {}
                _ => {
                    if dcid_out.is_none() {
                        dcid_out = Some(dcid);
                    }
                    all_chunks.extend(chunks);
                }
            }
        }
        if consumed == 0 || consumed >= rem.len() {
            break;
        }
        rem = &rem[consumed..];
    }
    if all_chunks.is_empty() {
        None
    } else {
        dcid_out.map(|d| (d, all_chunks))
    }
}

fn parse_single_quic_initial_crypto(pkt: &[u8]) -> (Option<QuicInitialCrypto>, usize) {
    if pkt.len() < 20 || (pkt[0] & 0xC0) != 0xC0 {
        return (None, 0);
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let pkt_type = (pkt[0] & 0x30) >> 4;

    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_VERSION_V1 => {
            if pkt_type != 0x00 {
                return (None, 0);
            }
            (&QUIC_V1_INITIAL_SALT, "quic key", "quic iv", "quic hp")
        }
        QUIC_VERSION_V2 => {
            if pkt_type != 0x01 {
                return (None, 0);
            }
            (&QUIC_V2_INITIAL_SALT, "quicv2 key", "quicv2 iv", "quicv2 hp")
        }
        _ => return (None, 0),
    };

    let mut pos = 5usize;
    if pos >= pkt.len() {
        return (None, 0);
    }
    let dcid_len = pkt[pos] as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > pkt.len() {
        return (None, 0);
    }
    let dcid = &pkt[pos..pos + dcid_len];
    pos += dcid_len;

    if pos >= pkt.len() {
        return (None, 0);
    }
    let scid_len = pkt[pos] as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > pkt.len() {
        return (None, 0);
    }
    pos += scid_len;

    let Some((token_len, n)) = read_quic_varint(&pkt[pos..]) else {
        return (None, 0);
    };
    pos += n;
    if token_len > (pkt.len() - pos) as u64 {
        return (None, 0);
    }
    pos += token_len as usize;

    let Some((payload_len, n)) = read_quic_varint(&pkt[pos..]) else {
        return (None, 0);
    };
    pos += n;
    let pn_offset = pos;
    if payload_len < 20 || payload_len > (pkt.len() - pn_offset) as u64 {
        return (None, 0);
    }
    let pkt_end = pn_offset + payload_len as usize;
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > pkt_end {
        return (None, pkt_end);
    }

    let initial_secret = hkdf_extract_sha256(salt, dcid);
    let client_secret = hkdf_expand_label_sha256(&initial_secret, "client in", &[], 32);
    let key = hkdf_expand_label_sha256(&client_secret, key_label, &[], 16);
    let iv = hkdf_expand_label_sha256(&client_secret, iv_label, &[], 12);
    let hp = hkdf_expand_label_sha256(&client_secret, hp_label, &[], 16);

    let Ok(hp_cipher) = <Aes128 as aes::cipher::KeyInit>::new_from_slice(&hp) else {
        return (None, pkt_end);
    };
    let mut mask = aes::Block::default();
    mask.copy_from_slice(&pkt[sample_offset..sample_offset + 16]);
    hp_cipher.encrypt_block(&mut mask);

    let mut hdr = pkt[..pn_offset + 4].to_vec();
    hdr[0] ^= mask[0] & 0x0f;
    let pn_len = ((hdr[0] & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > pkt_end {
        return (None, pkt_end);
    }

    let mut pn: u64 = 0;
    for i in 0..pn_len {
        hdr[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(hdr[pn_offset + i]);
    }
    let aad = &hdr[..pn_offset + pn_len];

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    let pn_buf = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_buf[i];
    }

    let Ok(gcm) = <Aes128Gcm as AeadKeyInit>::new_from_slice(&key) else {
        return (None, pkt_end);
    };
    let Ok(plain) = gcm.decrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &pkt[pn_offset + pn_len..pkt_end],
            aad,
        },
    ) else {
        return (None, pkt_end);
    };

    let chunks = extract_crypto_frames_from_plaintext(&plain);
    if chunks.is_empty() {
        (None, pkt_end)
    } else {
        (Some((dcid.to_vec(), chunks)), pkt_end)
    }
}

fn extract_crypto_frames_from_plaintext(plain: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut chunks: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;

    while pos < plain.len() {
        let ft = plain[pos];
        pos += 1;
        match ft {
            0x00 => {
                while pos < plain.len() && plain[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {}
            0x02 | 0x03 => match skip_quic_ack_frame(&plain[pos..], ft == 0x03) {
                Some(n) => pos += n,
                None => pos = plain.len(),
            },
            0x06 => {
                let Some((off, n1)) = read_quic_varint(&plain[pos..]) else {
                    break;
                };
                pos += n1;
                let Some((clen, n2)) = read_quic_varint(&plain[pos..]) else {
                    break;
                };
                if clen > (plain.len() - pos - n2) as u64 {
                    break;
                }
                pos += n2;
                let off = off as usize;
                let clen = clen as usize;
                if off > MAX_QUIC_CRYPTO_SPAN
                    || clen > MAX_QUIC_CRYPTO_SPAN
                    || off + clen > MAX_QUIC_CRYPTO_SPAN
                {
                    pos += clen;
                    continue;
                }
                chunks.push((off, plain[pos..pos + clen].to_vec()));
                pos += clen;
            }
            _ => pos = plain.len(),
        }
    }
    chunks
}

fn assemble_contiguous_prefix(chunks: &[(usize, Vec<u8>)]) -> Option<Vec<u8>> {
    if chunks.is_empty() {
        return None;
    }
    let mut refs: Vec<(usize, &[u8])> = chunks.iter().map(|(o, d)| (*o, d.as_slice())).collect();
    refs.sort_by_key(|c| c.0);
    if refs[0].0 != 0 {
        return None;
    }
    let mut assembled = Vec::with_capacity(512);
    for (offset, data) in refs {
        if offset > assembled.len() {
            break;
        }
        let overlap = assembled.len() - offset;
        if overlap < data.len() {
            assembled.extend_from_slice(&data[overlap..]);
        }
    }
    if assembled.is_empty() {
        None
    } else {
        Some(assembled)
    }
}

fn tls_handshake_client_hello_need_more(crypto: &[u8]) -> bool {
    if crypto.is_empty() || crypto[0] != 0x01 {
        return false;
    }
    if crypto.len() < 4 {
        return true;
    }
    let hs_len = ((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize);
    hs_len > 0 && hs_len <= MAX_QUIC_CRYPTO_SPAN && crypto.len() < 4 + hs_len
}

fn skip_quic_ack_frame(b: &[u8], has_ecn: bool) -> Option<usize> {
    let mut pos = 0usize;
    let mut range_count = 0u64;
    for i in 0..4 {
        let (v, n) = read_quic_varint(&b[pos..])?;
        if i == 2 {
            range_count = v;
        }
        pos += n;
    }
    if range_count > 64 {
        return None;
    }
    for _ in 0..range_count {
        let (_, n1) = read_quic_varint(&b[pos..])?;
        pos += n1;
        let (_, n2) = read_quic_varint(&b[pos..])?;
        pos += n2;
    }
    if has_ecn {
        for _ in 0..3 {
            let (_, n) = read_quic_varint(&b[pos..])?;
            pos += n;
        }
    }
    Some(pos)
}

#[cfg(test)]
fn encode_test_varint2(v: usize, out: &mut Vec<u8>) {
    out.push(0x40 | ((v >> 8) as u8 & 0x3f));
    out.push((v & 0xff) as u8);
}

#[cfg(test)]
fn seal_test_quic_initial_crypto_chunk(
    version: u32,
    dcid: &[u8],
    pn: u64,
    crypto_offset: usize,
    crypto_slice: &[u8],
) -> Vec<u8> {
    let mut plain = Vec::new();
    plain.push(0x06); // CRYPTO frame
    encode_test_varint2(crypto_offset, &mut plain);
    encode_test_varint2(crypto_slice.len(), &mut plain);
    plain.extend_from_slice(crypto_slice);
    while plain.len() < 64 {
        plain.push(0x00);
    }

    let (salt, key_label, iv_label, hp_label, first_byte_type) = match version {
        QUIC_VERSION_V2 => (&QUIC_V2_INITIAL_SALT, "quicv2 key", "quicv2 iv", "quicv2 hp", 0xD0u8),
        _ => (&QUIC_V1_INITIAL_SALT, "quic key", "quic iv", "quic hp", 0xC0u8),
    };

    let pn_len = 2usize;
    let first_byte = first_byte_type | ((pn_len as u8) - 1);

    let mut hdr = Vec::new();
    hdr.push(first_byte);
    hdr.extend_from_slice(&version.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(0); // scid len
    hdr.push(0); // token len
    let payload_len = pn_len + plain.len() + 16;
    encode_test_varint2(payload_len, &mut hdr);
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&(pn as u16).to_be_bytes());

    let initial_secret = hkdf_extract_sha256(salt, dcid);
    let client_secret = hkdf_expand_label_sha256(&initial_secret, "client in", &[], 32);
    let key = hkdf_expand_label_sha256(&client_secret, key_label, &[], 16);
    let iv = hkdf_expand_label_sha256(&client_secret, iv_label, &[], 12);
    let hp = hkdf_expand_label_sha256(&client_secret, hp_label, &[], 16);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    let pn_buf = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_buf[i];
    }

    let gcm = <Aes128Gcm as AeadKeyInit>::new_from_slice(&key).unwrap();
    let cipher_and_tag = gcm
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &hdr,
            },
        )
        .unwrap();

    let mut out = hdr;
    out.extend_from_slice(&cipher_and_tag);

    let sample_offset = pn_offset + 4;
    let hp_cipher = <Aes128 as aes::cipher::KeyInit>::new_from_slice(&hp).unwrap();
    let mut mask = aes::Block::default();
    mask.copy_from_slice(&out[sample_offset..sample_offset + 16]);
    hp_cipher.encrypt_block(&mut mask);

    out[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        out[pn_offset + i] ^= mask[1 + i];
    }
    out
}

#[cfg(test)]
pub fn build_test_quic_client_hello_bytes(sni: Option<&str>, key_share_pad_len: usize) -> Vec<u8> {
    let mut ext = Vec::new();
    if key_share_pad_len > 0 {
        // Put large post-quantum key_share BEFORE server_name (like randomized Chrome ClientHello)
        ext.extend_from_slice(&0x0033u16.to_be_bytes());
        ext.extend_from_slice(&(key_share_pad_len as u16).to_be_bytes());
        ext.resize(ext.len() + key_share_pad_len, 0xaa);
    }
    if let Some(host) = sni {
        let sni_bytes = host.as_bytes();
        let list_len = 1 + 2 + sni_bytes.len();
        let sni_ext_len = 2 + list_len;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_bytes);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

#[cfg(test)]
pub fn build_test_quic_fragmented_packets(
    version: u32,
    dcid: &[u8],
    sni: Option<&str>,
    key_share_pad_len: usize,
    chunk_size: usize,
) -> Vec<Vec<u8>> {
    let hs = build_test_quic_client_hello_bytes(sni, key_share_pad_len);
    let mut packets = Vec::new();
    let mut off = 0usize;
    let mut pn = 0u64;
    while off < hs.len() {
        let end = (off + chunk_size).min(hs.len());
        packets.push(seal_test_quic_initial_crypto_chunk(
            version,
            dcid,
            pn,
            off,
            &hs[off..end],
        ));
        off = end;
        pn += 1;
    }
    packets
}

#[cfg(test)]
pub fn build_test_quic_initial_packet(version: u32, dcid: &[u8], sni: &str) -> Vec<u8> {
    let hs = build_test_quic_client_hello_bytes(Some(sni), 0);
    seal_test_quic_initial_crypto_chunk(version, dcid, 1, 0, &hs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quic_v1_and_v2_initial_sni() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let pkt_v1 = build_test_quic_initial_packet(QUIC_VERSION_V1, &dcid, "quic.example.org");
        let orig = pkt_v1.clone();
        assert_eq!(
            extract_quic_initial_sni(&pkt_v1),
            Some("quic.example.org".to_string())
        );
        assert_eq!(pkt_v1, orig, "must not mutate input slice");

        let pkt_v2 = build_test_quic_initial_packet(QUIC_VERSION_V2, &dcid, "v2.example.net");
        assert_eq!(
            extract_quic_initial_sni(&pkt_v2),
            Some("v2.example.net".to_string())
        );
    }

    #[test]
    fn test_quic_reassembler_fragmented_post_quantum_sni() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pkts = build_test_quic_fragmented_packets(
            QUIC_VERSION_V1,
            &dcid,
            Some("www.google.com"),
            1250,
            1100,
        );
        assert_eq!(pkts.len(), 2);
        // Single-packet extraction must fail on each fragment individually
        assert_eq!(extract_quic_initial_sni(&pkts[0]), None);
        assert_eq!(extract_quic_initial_sni(&pkts[1]), None);

        // In-order reassembly (pkt0 -> pkt1)
        let mut r1 = QuicInitialReassembler::default();
        assert_eq!(r1.feed(&pkts[0]), QuicSniffResult::NeedMore);
        assert_eq!(
            r1.feed(&pkts[1]),
            QuicSniffResult::Found("www.google.com".to_string())
        );

        // Out-of-order reassembly (pkt1 -> pkt0) + duplicate tolerance
        let mut r2 = QuicInitialReassembler::default();
        assert_eq!(r2.feed(&pkts[1]), QuicSniffResult::NeedMore);
        assert_eq!(r2.feed(&pkts[1]), QuicSniffResult::NeedMore);
        assert_eq!(
            r2.feed(&pkts[0]),
            QuicSniffResult::Found("www.google.com".to_string())
        );

        // 3-fragment split on QUIC v2
        let pkts3 = build_test_quic_fragmented_packets(
            QUIC_VERSION_V2,
            &dcid,
            Some("www.google.com"),
            1300,
            520,
        );
        assert_eq!(pkts3.len(), 3);
        let mut r3 = QuicInitialReassembler::default();
        assert_eq!(r3.feed(&pkts3[0]), QuicSniffResult::NeedMore);
        assert_eq!(r3.feed(&pkts3[1]), QuicSniffResult::NeedMore);
        assert_eq!(
            r3.feed(&pkts3[2]),
            QuicSniffResult::Found("www.google.com".to_string())
        );

        // Non-QUIC UDP returns NotFound immediately
        let mut r_non = QuicInitialReassembler::default();
        assert_eq!(r_non.feed(b"\x01\x02hello-udp"), QuicSniffResult::NotFound);

        // Complete ClientHello without SNI returns NotFound after final fragment
        let pkts_no_sni = build_test_quic_fragmented_packets(
            QUIC_VERSION_V1,
            &dcid,
            None,
            1250,
            1100,
        );
        let mut r_none = QuicInitialReassembler::default();
        assert_eq!(r_none.feed(&pkts_no_sni[0]), QuicSniffResult::NeedMore);
        assert_eq!(r_none.feed(&pkts_no_sni[1]), QuicSniffResult::NotFound);
    }
}
