//! `split`: shares of the requests that are handled in different ways.
//!
//! ```text
//! split {
//!     90 {
//!         reverse_proxy app:80
//!     }
//!     10 {
//!         header X-Version new
//!         reverse_proxy app-new:80
//!     }
//! }
//! ```

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::route::{Subroute, compile_block};
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};

pub struct Split {
    /// (up to here, what is done)
    ways: Vec<(u64, Subroute)>,
    all: u64,
}

impl Split {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Split, String> {
        if !n.args.is_empty() || n.children().is_empty() {
            return Err(format!(
                "{}: split needs a block with a weight and a block for each way",
                n.loc()
            ));
        }
        let (mut ways, mut all) = (Vec::new(), 0u64);
        for c in n.children() {
            let weight: u32 = c
                .name
                .parse()
                .map_err(|_| format!("{}: '{}' is no weight, that is a number", c.loc(), c.name))?;
            if !c.args.is_empty() || c.block.is_none() {
                return Err(format!("{}: usage: {weight} {{ what to do }}", c.loc()));
            }
            let entries = compile_block(c.children(), b, true)?;
            if weight > 0 {
                all += u64::from(weight);
                ways.push((
                    all,
                    Subroute {
                        entries,
                        strip_prefix: None,
                    },
                ));
            }
        }
        if ways.is_empty() {
            return Err(format!("{}: one weight has to be above 0", n.loc()));
        }
        Ok(Split { ways, all })
    }

    fn way(&self, at: u64) -> usize {
        self.ways.partition_point(|(to, _)| *to <= at)
    }
}

impl Handler for Split {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let i = self.way(fastrand::u64(..self.all));
        self.ways[i].1.handle(req, ctx, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares() {
        let way = |to| {
            let entries = Vec::new();
            let strip_prefix = None;
            (
                to,
                Subroute {
                    entries,
                    strip_prefix,
                },
            )
        };
        let s = Split {
            ways: vec![way(3), way(4)],
            all: 4,
        };
        let all: Vec<usize> = (0..4).map(|i| s.way(i)).collect();
        assert_eq!(all, [0, 0, 0, 1]);
    }
}
