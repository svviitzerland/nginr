//! One UDP socket per worker for QUIC, so that no core waits for another one.
//!
//! The kernel picks a socket by the addresses of a packet. That is the right one until a
//! client changes its address, as a phone does when it leaves the Wi-Fi. So connection IDs
//! name their worker, and a packet that ends up with another worker is passed on. nginx has
//! the kernel do this with eBPF, which needs privileges that a web server should not have.

use parking_lot::Mutex;
use quinn_proto::{ConnectionId, ConnectionIdGenerator};
use quinn_udp::RecvMeta;
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

const CID: usize = 8;
/// Packets that wait to be picked up. As with a full socket buffer, more are dropped.
const MAX_WAITING: usize = 2048;

#[derive(Default)]
struct Post {
    packets: VecDeque<(Box<[u8]>, RecvMeta)>,
    waker: Option<Waker>,
}

/// The sockets of one port.
pub struct Group {
    /// Hides the worker number: an ID must not tell which connections belong together.
    key: RandomState,
    posts: Vec<Mutex<Post>>,
}

impl Group {
    pub fn new(sockets: usize) -> Arc<Group> {
        // the number has to fit in one byte
        let n = sockets.min(256);
        Arc::new(Group {
            key: RandomState::new(),
            posts: (0..n).map(|_| Mutex::default()).collect(),
        })
    }

    fn mask(&self, rest: &[u8]) -> u8 {
        self.key.hash_one(rest) as u8
    }

    /// The socket that has the connection of `packet`, if it says so.
    pub fn owner(&self, packet: &[u8]) -> Option<usize> {
        // Long headers belong to a handshake, during which a client may not move.
        if packet.len() <= CID || packet[0] & 0x80 != 0 {
            return None;
        }
        let i = (packet[1] ^ self.mask(&packet[2..=CID])) as usize;
        (i < self.posts.len()).then_some(i)
    }

    pub fn pass(&self, to: usize, data: &[u8], meta: &RecvMeta) {
        let mut meta = *meta;
        (meta.len, meta.stride) = (data.len(), data.len());
        let mut p = self.posts[to].lock();
        if p.packets.len() < MAX_WAITING {
            p.packets.push_back((data.into(), meta));
        }
        let w = p.waker.take();
        drop(p);
        if let Some(w) = w {
            w.wake();
        }
    }

    /// The next packet that others passed to `me`.
    pub fn poll_take(&self, me: usize, cx: &mut Context) -> Poll<(Box<[u8]>, RecvMeta)> {
        let mut p = self.posts[me].lock();
        match p.packets.pop_front() {
            Some(x) => Poll::Ready(x),
            None => {
                if !p.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    p.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }

    pub fn sockets(&self) -> usize {
        self.posts.len()
    }
}

pub struct Ids {
    pub group: Arc<Group>,
    pub me: usize,
}

impl ConnectionIdGenerator for Ids {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut id = [0; CID];
        // it only fails when the system has no random numbers, and then TLS is gone too
        let _ = aws_lc_rs::rand::fill(&mut id);
        id[0] = self.me as u8 ^ self.group.mask(&id[1..]);
        ConnectionId::new(&id)
    }
    fn cid_len(&self) -> usize {
        CID
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_find_their_worker() {
        let group = Group::new(4);
        let packet = |me: usize| {
            let group = group.clone();
            let mut p = vec![0x40];
            p.extend_from_slice(&Ids { group, me }.generate_cid());
            p.push(0);
            p
        };
        for w in 0..4 {
            assert_eq!(group.owner(&packet(w)), Some(w));
        }
        let mut long = packet(2);
        long[0] = 0xc0;
        assert_eq!(group.owner(&long), None);
        assert_eq!(group.owner(b"@short"), None);

        let mut cx = Context::from_waker(Waker::noop());
        assert!(group.poll_take(3, &mut cx).is_pending());
        let meta = RecvMeta::default();
        group.pass(3, b"one", &meta);
        group.pass(3, b"two", &meta);
        for want in [b"one", b"two"] {
            let Poll::Ready((data, m)) = group.poll_take(3, &mut cx) else {
                panic!("nothing there");
            };
            assert_eq!((&*data, m.len, m.stride), (&want[..], 3, 3));
        }
        assert!(group.poll_take(3, &mut cx).is_pending());
        assert!(group.poll_take(0, &mut cx).is_pending());
    }
}
