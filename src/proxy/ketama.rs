//! Ketama consistent hashing (nginx/memcached compatible point layout), after `pingora-ketama`.

pub const POINTS_PER_WEIGHT: u32 = 160;

#[derive(Clone, Copy)]
struct Point {
    hash: u32,
    node: u32,
}

pub struct Continuum {
    ring: Box<[Point]>,
}

impl Continuum {
    /// `nodes`: (identity string such as "10.0.0.1:80", weight)
    pub fn new(nodes: &[(String, u32)]) -> Continuum {
        let mut ring = Vec::new();
        for (idx, (name, weight)) in nodes.iter().enumerate() {
            // nginx hashes "host\0port" then chains the previous hash
            let ident = match name.rsplit_once(':') {
                Some((h, p)) => {
                    format!("{}\0{}", h.trim_start_matches('[').trim_end_matches(']'), p)
                }
                None => name.clone(),
            };
            let mut base = crc32fast::Hasher::new();
            base.update(ident.as_bytes());
            let mut prev: u32 = 0;
            for _ in 0..(weight.max(&1) * POINTS_PER_WEIGHT) {
                let mut h = base.clone();
                h.update(&prev.to_le_bytes());
                let hash = h.finalize();
                ring.push(Point {
                    hash,
                    node: idx as u32,
                });
                prev = hash;
            }
        }
        ring.sort_unstable_by_key(|p| p.hash);
        ring.dedup_by_key(|p| p.hash);
        Continuum {
            ring: ring.into_boxed_slice(),
        }
    }

    fn start_idx(&self, key: &[u8]) -> usize {
        let h = crc32fast::hash(key);
        match self.ring.binary_search_by_key(&h, |p| p.hash) {
            Ok(i) => i,
            Err(i) if i == self.ring.len() => 0,
            Err(i) => i,
        }
    }

    /// Node indices in ring order starting at the key's position (each node once).
    pub fn iter(&self, key: &[u8]) -> impl Iterator<Item = usize> + '_ {
        let start = if self.ring.is_empty() {
            0
        } else {
            self.start_idx(key)
        };
        let n = self.ring.len();
        let mut seen: Vec<u32> = Vec::new();
        (0..n).filter_map(move |off| {
            let p = self.ring[(start + off) % n];
            if seen.contains(&p.node) {
                None
            } else {
                seen.push(p.node);
                Some(p.node as usize)
            }
        })
    }

    pub fn node(&self, key: &[u8]) -> Option<usize> {
        self.iter(key).next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_minimal_movement() {
        let nodes: Vec<(String, u32)> = (1..=4).map(|i| (format!("10.0.0.{i}:80"), 1)).collect();
        let c = Continuum::new(&nodes);
        let fewer = Continuum::new(&nodes[..3]);
        let mut moved = 0;
        for k in 0..1000 {
            let key = format!("key-{k}");
            let a = c.node(key.as_bytes()).unwrap();
            assert_eq!(a, c.node(key.as_bytes()).unwrap());
            let b = fewer.node(key.as_bytes()).unwrap();
            if a != 3 && a != b {
                moved += 1;
            }
        }
        // keys not on the removed node must stay put
        assert_eq!(moved, 0);
        let all: Vec<usize> = c.iter(b"x").collect();
        assert_eq!(all.len(), 4);
    }
}
