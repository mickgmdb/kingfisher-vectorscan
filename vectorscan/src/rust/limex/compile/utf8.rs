// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Shared UTF-8 heads and trailers from parser/Utf8ComponentClass.cpp.
//! For a repeated class the last positions lead back to every head. A
//! separate path per Unicode interval makes that product unnecessarily
//! large, especially with SOM where every transition also carries a start.

use super::{Graph, HashMap, Node, Reach, Result, Utf8Sequences, TOO_LARGE};
use regex_syntax::{hir::ClassUnicode, utf8::Utf8Sequence};

#[derive(Default)]
struct Trailers {
    // Equal bytes may be shared only when every outgoing edge also agrees.
    positions: HashMap<(usize, [u64; 4]), usize>,
}

impl Graph<'_> {
    pub(super) fn shared_utf8(&mut self, class: &ClassUnicode, next: usize) -> Result<usize> {
        let mut paths = Vec::with_capacity(class.ranges().len());
        for interval in class.iter() {
            let seqs = Utf8Sequences::new(interval.start(), interval.end());
            for seq in seqs {
                *self.budget = self.budget.checked_sub(1).ok_or(TOO_LARGE)?;
                paths.push(seq);
            }
        }
        Trailers::default().branch(self, &paths, 0, next)
    }
}

impl Trailers {
    // Scalar encodings are prefix-free. Recursion consumes one byte per
    // level, so even the largest input property has depth at most four.
    fn branch(
        &mut self,
        graph: &mut Graph<'_>,
        mut paths: &[Utf8Sequence],
        depth: usize,
        next: usize,
    ) -> Result<usize> {
        let mut heads = Vec::<(usize, Reach)>::new();
        while let Some((first, rest)) = paths.split_first() {
            let bytes = first.as_slice();
            let head = bytes[depth];
            let child = if depth + 1 == bytes.len() {
                paths = rest;
                next
            } else {
                // getHead: paths with the same lead range have a union of
                // successors. Keep partially overlapping ranges separate.
                let n = 1 + rest
                    .iter()
                    .take_while(|seq| seq.as_slice()[depth] == head)
                    .count();
                let (siblings, tail) = paths.split_at(n);
                paths = tail;
                self.branch(graph, siblings, depth + 1, next)?
            };
            // addToTail: union disjoint reaches with identical trailers.
            if let Some((_, reach)) = heads.iter_mut().find(|(out, _)| *out == child) {
                reach.range(head.start, head.end);
            } else {
                heads.push((child, Reach::single(head.start, head.end)));
            }
        }
        let mut entry = None;
        for (child, reach) in heads {
            let key = (child, reach.0);
            let pos = match self.positions.get(&key) {
                Some(&id) => id,
                None => {
                    let id = graph.position(reach, child)?;
                    self.positions.insert(key, id);
                    id
                }
            };
            entry = Some(if let Some(prev) = entry {
                graph.node(Node::Split(prev, pos))?
            } else {
                pos
            });
        }
        entry.ok_or(TOO_LARGE)
    }
}
