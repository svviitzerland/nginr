//! Clients fill packets up with PADDING frames, and `quinn` reads those one byte at a time
//! as a frame each. For a small request that is more work than everything else about the
//! packet. The keys are the one place to look at a packet before `quinn` does, so here they
//! are wrapped to drop the padding right after decryption.

use bytes::BytesMut;
use quinn_proto::crypto::{
    CryptoError, ExportKeyingMaterialError, KeyPair, Keys, PacketKey, ServerConfig, Session,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError};
use std::any::Any;
use std::sync::Arc;

pub struct Config(pub Arc<dyn ServerConfig>);

impl ServerConfig for Config {
    fn initial_keys(&self, version: u32, cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        self.0.initial_keys(version, cid)
    }
    fn retry_tag(&self, version: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.retry_tag(version, cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(Tls(self.0.clone().start_session(version, params)))
    }
}

struct Tls(Box<dyn Session>);

type Pair = KeyPair<Box<dyn PacketKey>>;

fn wrap(k: Pair) -> Pair {
    KeyPair {
        local: k.local,
        remote: Box::new(Key(k.remote)),
    }
}

impl Session for Tls {
    fn initial_keys(&self, cid: &ConnectionId, side: Side) -> Keys {
        self.0.initial_keys(cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.peer_identity()
    }
    fn early_crypto(
        &self,
    ) -> Option<(Box<dyn quinn_proto::crypto::HeaderKey>, Box<dyn PacketKey>)> {
        self.0.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.0.read_handshake(buf)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.0.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let k = self.0.write_handshake(buf)?;
        Some(Keys {
            header: k.header,
            packet: wrap(k.packet),
        })
    }
    fn next_1rtt_keys(&mut self) -> Option<Pair> {
        self.0.next_1rtt_keys().map(wrap)
    }
    fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}

struct Key(Box<dyn PacketKey>);

impl PacketKey for Key {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        self.0.encrypt(packet, buf, header_len)
    }
    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        self.0.decrypt(packet, header, payload)?;
        if let Some(n) = without_padding(payload) {
            // A copy, not a cut. `quinn` takes the length for the memory that the packet
            // holds, and limits what a client can pin with many tiny pieces by it.
            *payload = BytesMut::from(&payload[..n]);
        }
        Ok(())
    }
    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }
    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// Less than this is not worth a copy.
const WORTH: usize = 64;

/// The length of a packet without the padding at its end, if there is much of it. One byte
/// of it stays, because a packet that had padding must not look as if it had none.
///
/// Zeros at the end can also be the end of a frame, so the frames before them are walked
/// over. Whatever is not known here, or not right, is left for `quinn` to judge.
fn without_padding(p: &[u8]) -> Option<usize> {
    let tail = p.len().checked_sub(WORTH)?;
    if p[tail..].iter().any(|b| *b != 0) {
        return None;
    }
    let mut at = 0;
    while at < tail {
        let ty = p[at];
        if ty == 0 {
            // zeros to the end, or a gap between frames that is not worth the trouble
            return p[at..].iter().all(|b| *b == 0).then_some(at + 1);
        }
        at += 1;
        let ints = match ty {
            0x01 => 0,
            0x02 | 0x03 => {
                skip(p, &mut at, 2)?;
                let ranges = int(p, &mut at)?;
                // each takes at least two bytes
                if ranges > p.len() as u64 {
                    return None;
                }
                1 + 2 * ranges as usize + if ty == 3 { 3 } else { 0 }
            }
            0x04 => 3,
            0x05 | 0x11 | 0x15 => 2,
            0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => 1,
            // STREAM with a length. Without one it goes to the end of the packet
            0x0a | 0x0b | 0x0e | 0x0f => {
                skip(p, &mut at, if ty & 4 != 0 { 2 } else { 1 })?;
                let len = int(p, &mut at)?;
                at = at.checked_add(usize::try_from(len).ok()?)?;
                0
            }
            0x18 => {
                skip(p, &mut at, 2)?;
                at += 1 + *p.get(at)? as usize + 16;
                0
            }
            0x1a | 0x1b => {
                at += 8;
                0
            }
            _ => return None,
        };
        skip(p, &mut at, ints)?;
    }
    None
}

fn int(p: &[u8], at: &mut usize) -> Option<u64> {
    let first = *p.get(*at)?;
    let len = 1usize << (first >> 6);
    let b = p.get(*at..*at + len)?;
    *at += len;
    let n = b[1..].iter().fold(0, |n, b| n << 8 | *b as u64);
    Some(n | ((first & 0x3f) as u64) << (8 * (len - 1)))
}

fn skip(p: &[u8], at: &mut usize, ints: usize) -> Option<()> {
    for _ in 0..ints {
        *at += 1usize << (*p.get(*at)? >> 6);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_padding_is_dropped() {
        let z = [0u8; 200];
        let cut = |head: &[u8]| without_padding(&[head, &z].concat());
        // PING, ACK with a range, STREAM with offset and length, NEW_CONNECTION_ID
        assert_eq!(cut(&[]), Some(1));
        assert_eq!(cut(&[1]), Some(2));
        assert_eq!(cut(&[2, 0x40, 9, 0, 1, 0, 1, 1]), Some(9));
        assert_eq!(cut(&[0x0f, 4, 1, 3, b'a', 0, 0]), Some(8));
        let id = [&[0x18, 2, 0, 4][..], &[7; 20]].concat();
        assert_eq!(cut(&id), Some(id.len() + 1));
        assert_eq!(cut(&[&[1, 0x1a][..], &[5; 8]].concat()), Some(11));
        // zeros that are data: the length covers some of them, or all
        assert_eq!(cut(&[0x0a, 4, 0x40, 100]), Some(105));
        assert_eq!(cut(&[0x0a, 4, 0x40, 200]), None);
        assert_eq!(cut(&[0x08, 4]), None);
        // CRYPTO, CONNECTION_CLOSE and what does not exist are not looked into
        for ty in [0x06, 0x1c, 0x1d, 0x1e, 0x30, 0xff] {
            assert_eq!(cut(&[ty]), None, "{ty}");
        }
        // padding in front of a frame, little padding, none
        assert_eq!(without_padding(&[&[0, 1][..], &z].concat()), None);
        assert_eq!(without_padding(&[1; 300]), None);
        assert_eq!(without_padding(&z[..20]), None);
        assert_eq!(without_padding(&[]), None);
    }

    /// Whatever a packet says, a cut never takes a byte that is not zero, and it takes none
    /// that a frame before it claims.
    #[test]
    fn nonsense_is_left_alone() {
        let mut x = 1u64;
        for _ in 0..200_000 {
            let mut p = vec![0u8; 160];
            for b in p.iter_mut().take(60) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = if x & 3 == 0 {
                    (x >> 8) as u8
                } else {
                    (x >> 8) as u8 & 0x1f
                };
            }
            if let Some(n) = without_padding(&p) {
                assert!(n > 0 && p[n - 1..].iter().all(|b| *b == 0));
            }
        }
    }
}
