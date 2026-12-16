// Copyright (c) 2015-2019, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Port of the layered position graph construction in nfagraph/ng_fuzzy.cpp.
//! A shadow at budget k can follow the original transition at budget k,
//! or consume one edit and transfer to a shadow at k-1. Insertion stays on
//! the same source, replacement consumes a wildcard, deletion skips a
//! position. Hamming distance permits replacements only.
use super::super::REPORT_BACK;
use super::*;

impl Graph<'_> {
    // connect_preds in ng_fuzzy.cpp does not wire a replacement edge on
    // a self-loop. Returning to the same position through splits/guards may
    // consume its original reach only. Incoming edges from other positions
    // still have both choices. Clone only the epsilon closure on that loop.
    fn hamming_next(
        &mut self,
        source: usize,
        next: usize,
        base: usize,
        exact: usize,
    ) -> Result<usize> {
        if next != source && matches!(self.nodes[next], Node::Position(_) | Node::Accept) {
            return Ok(base + next);
        }
        let mut stack = vec![next];
        let mut copies = HashMap::new();
        let mut repeat = false;
        while let Some(i) = stack.pop() {
            if i == source {
                repeat = true;
                continue;
            }
            if copies.contains_key(&i) {
                continue;
            }
            *self.budget = self.budget.checked_sub(1).ok_or(TOO_LARGE)?;
            match self.nodes[i] {
                Node::Split(a, b) => stack.extend([a, b]),
                Node::Assert(_, a) => stack.push(a),
                _ => continue,
            }
            copies.insert(i, self.nodes.len() + copies.len());
        }
        if !repeat {
            return Ok(base + next);
        }
        if self.nodes.len() + copies.len() > 2 * MAX_POSITIONS {
            return Err(TOO_LARGE);
        }
        self.nodes
            .resize(self.nodes.len() + copies.len(), Node::Accept);
        let dest = |i| {
            if i == source {
                exact
            } else {
                copies.get(&i).copied().unwrap_or(base + i)
            }
        };
        for (&original, &copy) in &copies {
            self.nodes[copy] = match self.nodes[original] {
                Node::Split(a, b) => Node::Split(dest(a), dest(b)),
                Node::Assert(mask, a) => Node::Assert(mask, dest(a)),
                _ => unreachable!(),
            };
        }
        Ok(dest(next))
    }
    pub(super) fn approximate(&mut self, root: usize, edits: u32, hamming: u32) -> Result<usize> {
        let distance = edits.max(hamming) as usize;
        if distance == 0 {
            return Ok(root);
        }
        // A terminal dollar has two predecessors of accept in the original
        // graph. One reaches acceptEod directly, the other consumes LF and
        // reports one byte earlier. The LF position can itself be edited.
        // With no multiline flag it too must end at acceptEod.
        for i in 0..self.nodes.len() {
            let Node::Assert(guard, 0) = self.nodes[i] else {
                continue;
            };
            if guard != Look::EndLF as u32 && guard != FINAL_LF {
                continue;
            }
            let end = self.assertion(Look::End as u32, 0)?;
            let extra = if guard == FINAL_LF {
                Look::End as u32
            } else {
                0
            };
            let adjusted = self.assertion(REPORT_BACK | extra, 0)?;
            let lf = self.position(Reach::single(b'\n', b'\n'), adjusted)?;
            self.nodes[i] = Node::Split(end, lf);
        }
        let count = self.nodes.len();
        let mut previous = 0;
        let mut continuations: Vec<_> = self.positions.iter().map(|&(_, next)| next).collect();
        let any = || Reach([u64::MAX; 4]);
        for _ in 0..distance {
            *self.budget = self.budget.checked_sub(count).ok_or(TOO_LARGE)?;
            let base = self.nodes.len();
            if base + count > 2 * MAX_POSITIONS {
                return Err(TOO_LARGE);
            }
            // Reserve indices before adding helper nodes so cycles and
            // forward references resolve without a second patching pass.
            self.nodes.resize(base + count, Node::Accept);
            for i in 0..count {
                let node = match self.nodes[i] {
                    Node::Position(id) => {
                        let (reach, next) = &self.positions[id as usize];
                        let (reach, next) = (Reach(reach.0), *next);
                        let exact = self.position(reach, base + next)?;
                        let mut replace_next = previous + next;
                        if hamming != 0 {
                            let continuation = self.hamming_next(i, next, base, exact)?;
                            replace_next =
                                std::mem::replace(&mut continuations[id as usize], continuation);
                            let Node::Position(shadow) = self.nodes[exact] else {
                                unreachable!()
                            };
                            self.positions[shadow as usize].1 = continuation;
                        }
                        let replace = self.position(any(), replace_next)?;
                        let mut choices = self.node(Node::Split(exact, replace))?;
                        if edits != 0 {
                            let insert = self.position(any(), previous + i)?;
                            // Removing a multiline LF links its predecessor
                            // to accept as well as acceptEod. Its original
                            // (unadjusted) report is kept alongside the clone.
                            let deletion =
                                if matches!(self.nodes[next], Node::Assert(REPORT_BACK, 0)) {
                                    self.node(Node::Split(previous + next, previous))?
                                } else {
                                    previous + next
                                };
                            let change = self.node(Node::Split(insert, deletion))?;
                            choices = self.node(Node::Split(choices, change))?;
                        }
                        self.nodes[choices]
                    }
                    Node::Split(a, b) => Node::Split(base + a, base + b),
                    Node::Assert(test, next) => {
                        // A report adjustment belongs to the accepting edge.
                        // Insertions must precede it, never inherit its flag.
                        let guard = Node::Assert(
                            test,
                            if test & REPORT_BACK != 0 {
                                0
                            } else {
                                base + next
                            },
                        );
                        let ends = Look::End as u32
                            | Look::EndLF as u32
                            | Look::EndCRLF as u32
                            | FINAL_LF
                            | REPORT_BACK;
                        if edits != 0 && test == Look::StartLF as u32 {
                            // Multiline startDs has a virtual newline position.
                            // Deleting that predecessor lets any start reach
                            // the body with one less edit available.
                            let exact = self.node(guard)?;
                            Node::Split(exact, previous + next)
                        } else if edits != 0 && test & ends != 0 {
                            let exact = self.node(guard)?;
                            let insert = self.position(any(), previous + i)?;
                            Node::Split(exact, insert)
                        } else {
                            guard
                        }
                    }
                    Node::Accept if edits != 0 => {
                        let insert = self.position(any(), previous + i)?;
                        Node::Split(0, insert)
                    }
                    Node::Accept => Node::Accept,
                };
                self.nodes[base + i] = node;
            }
            previous = base;
        }
        Ok(previous + root)
    }
}
