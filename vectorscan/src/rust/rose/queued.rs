// Copyright (c) 2015-2018, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Block Rose queues for bounded acyclic suffixes. A literal opens a
//! bounded gap followed by a class run and a disjoint delimiter. When the
//! gap is shorter than the mandatory run, every possible path crosses a
//! common byte and stops at the same delimiter. We can therefore compute
//! each top's first and only possible report without expanding the graph.

mod catchup;
pub(in crate::rust) use catchup::merge;
mod filter;
mod small;

use super::{Hir, HirKind, Shufti};
use crate::rust::repeat::Pure;
use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) struct Bank {
    matcher: filter::Filter,
    small_write: bool,
    paired: bool,
    min_tail: u8,
    roles: Box<[Role]>,
}

#[derive(Clone, Debug)]
struct Role {
    class: Shufti,
    min: u8,
    max: u16,
    gap: u8,
    delimiter: u8,
}

// Bound the block stack. The original MQ holds START, eight TOPs and END.
const QUEUES: usize = 64;
const TOPS: usize = 8;

#[derive(Clone, Copy, Default)]
struct Queue {
    ends: [usize; TOPS + 2],
    alive_through: usize,
    len: u8,
    tops: u8,
    // Two TOPs can report on one delimiter in a merged acyclic NFA.
    // Bit 2*i and bit 2*i+1 select the two roles at ends[i].
    accepts: u32,
}

impl Queue {
    fn key<const PAIRED: bool>(&self, id: usize, slot: usize) -> usize {
        if PAIRED {
            id * 4 + ((self.accepts >> (2 * slot)) & 3) as usize
        } else {
            id
        }
    }
}

impl Bank {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if !(2..=QUEUES).contains(&patterns.len()) {
            return None;
        }
        let mut words: Vec<&[u8]> = Vec::new();
        let mut roles = Vec::new();
        let mut small = None;
        let mut small_count = 0;
        for &(hir, som) in patterns {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let (word, gap, run, delimiter) = match parts.as_slice() {
                [word, run, end] => (word, 0, run, end),
                [word, gap, run, end] => {
                    let dot = Pure::from_hir(gap)?;
                    if dot.anchored || dot.min != 0 || dot.class != std::array::from_fn(|i| i != 10)
                    {
                        return None;
                    }
                    (word, dot.max?, run, end)
                }
                _ => return None,
            };
            let (HirKind::Literal(word), HirKind::Literal(delimiter)) =
                (word.kind(), delimiter.kind())
            else {
                return None;
            };
            let &[delimiter] = delimiter.0.as_ref() else {
                return None;
            };
            let word = word.0.as_ref();
            if som
                || !(3..=8).contains(&word.len())
                || !word.is_ascii()
                || words.iter().any(|other| {
                    let shared = word.len().min(other.len());
                    word.windows(other.len()).any(|s| s == *other)
                        || other.windows(word.len()).any(|s| s == word)
                        || (1..shared)
                            .any(|n| word.ends_with(&other[..n]) || other.ends_with(&word[..n]))
                })
            {
                return None;
            }
            let run = Pure::from_hir(run)?;
            let max = run.max?;
            // A longer mandatory prefix changes which 32 advisory
            // lookarounds Rose retains.
            if run.anchored
                || gap >= run.min
                || run.min > 31
                || run.min == max
                || gap + max < 32
                || max > 512
                || run.class[10]
                || run.class[usize::from(delimiter)]
                || !(3..=64).contains(&run.class.iter().filter(|&&x| x).count())
            {
                return None;
            }
            // mergeAcyclicSuffixes groups graphs in insertion order.
            // Each graph has gap+max+1 consuming vertices and four
            // special vertices. Two such graphs reach the 64-vertex
            // cutoff even after sharing their special vertices.
            if gap + max < 59 {
                let suffix = &parts[1..];
                if small.replace(suffix).is_some_and(|prev| prev != suffix) {
                    return None;
                }
                small_count += 1;
            }
            words.push(word);
            roles.push(Role {
                class: Shufti::new(&run.class),
                min: run.min as u8,
                max: max as u16,
                gap: gap as u8,
                delimiter,
            });
        }
        // A singleton has no partner. For multiple small suffixes,
        // handle one common graph shape so the queue's two reports
        // share the same ordering and the same confirmation rules.
        let paired = small_count > 1;
        // A single-byte flood can make Rose select a different
        // literal and use a leftfix instead of a suffix queue.
        if paired
            && (small_count != roles.len()
                || words.iter().any(|word| word.iter().all(|&b| b == word[0])))
        {
            return None;
        }
        Some(Box::new(Self {
            paired,
            matcher: filter::Filter::new(&words),
            small_write: small::fits(&words, &roles),
            min_tail: roles.iter().map(|r| r.min + 1).min()?,
            roles: roles.into_boxed_slice(),
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self) + self.matcher.heap_bytes() + size_of_val(&*self.roles)
    }
    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        // A small-write engine delivers reports on the same transition
        // in role order. The slow DFA cutoff in smallwrite_build.cpp
        // is exclusive. Represent each accepting state by a role mask.
        if self.small_write && data.len() < small::LIMIT {
            // Every match requires a class run and a delimiter after
            // the trigger. In this path late activations cannot affect
            // tie order, so scanning the last min_tail bytes is needless.
            let limit = data.len().saturating_sub(usize::from(self.min_tail));
            let mut accepts = [0u64; small::LIMIT];
            let mut ready = 0u64;
            self.matcher.scan(&data[..limit], |id, end| {
                let role = &self.roles[id];
                let tail = &data[end..];
                // The minimum run is longer than the maximum gap. Every
                // possible run must therefore include tail[gap]. Only
                // bypass a failed activation on the short path, where it
                // cannot affect the order of other queued reports.
                if !tail
                    .get(usize::from(role.gap))
                    .is_some_and(|&b| role.class.contains(b))
                {
                    return false;
                }
                // With room for only the minimum run and delimiter,
                // a nonempty gap cannot fit. The class excludes LF.
                let min = usize::from(role.min);
                if tail.len() == min + 1 {
                    if tail[min] == role.delimiter && role.class.all(&tail[..min]) {
                        accepts[data.len()] |= 1 << id;
                        ready |= 1 << data.len();
                    }
                    return false;
                }
                if let Some((through, true)) = role.confirm(tail) {
                    let to = end + through + 1;
                    accepts[to] |= 1 << id;
                    ready |= 1 << to;
                }
                false
            });
            while ready != 0 {
                let end = ready.trailing_zeros() as usize;
                ready &= ready - 1;
                let mut mask = accepts[end];
                while mask != 0 {
                    if report(mask.trailing_zeros() as usize, 0, end as u64) {
                        return true;
                    }
                    mask &= mask - 1;
                }
            }
            return false;
        }
        // Reject an absent key before clearing up to 64 queues.
        // Pass the window to the filter so positive scans search once.
        let Some(start) = self.matcher.first_window(data) else {
            return false;
        };
        if self.paired {
            self.batch::<{ QUEUES / 2 }, true>(data, start, report)
        } else if self.roles.len() <= 8 {
            self.batch::<8, false>(data, start, report)
        } else {
            self.batch::<QUEUES, false>(data, start, report)
        }
    }

    fn batch<const N: usize, const PAIRED: bool>(
        &self,
        data: &[u8],
        start: usize,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut queues = [Queue::default(); N];
        let mut active = 0u64;
        let stopped = self.matcher.scan_from(data, start, |id, end| {
            let Some((through, hit)) = self.roles[id].confirm(&data[end..]) else {
                return false;
            };
            // Distinct TOPs in a shared graph consume the same MQ.
            let queue = if PAIRED { id / 2 } else { id };
            if queues[queue].tops as usize == TOPS
                && flush::<N, PAIRED>(&mut queues, &mut active, end, &mut report)
            {
                return true;
            }
            active |= 1 << queue;
            let q = &mut queues[queue];
            q.tops += 1;
            q.alive_through = q.alive_through.max(end + through);
            if hit {
                let to = end + through + 1;
                let len = usize::from(q.len);
                if len == 0 || q.ends[len - 1] != to {
                    debug_assert!(len == 0 || q.ends[len - 1] < to);
                    q.ends[len] = to;
                    q.len += 1;
                }
                // A later successful start cannot end before a prior
                // one: its delimiter would lie inside the prior class
                // run, since the gap is shorter than the minimum.
                if PAIRED {
                    q.accepts |= 1 << (2 * (usize::from(q.len) - 1) + (id & 1));
                }
            }
            false
        });
        stopped || flush::<N, PAIRED>(&mut queues, &mut active, data.len(), &mut report)
    }
}

impl Role {
    // Return the last viable position and whether the following byte
    // reports. Rose first checks the union of all paths at each offset
    // up to the shortest end. Missing lookahead bytes are inconclusive.
    fn confirm(&self, tail: &[u8]) -> Option<(usize, bool)> {
        let gap = usize::from(self.gap);
        let min = usize::from(self.min);
        let left = &tail[..gap.min(tail.len())];
        if left.contains(&b'\n') {
            return None;
        }
        if tail.len() < gap {
            return Some((tail.len(), false));
        }
        let right = &tail[gap..tail.len().min(gap + usize::from(self.max))];
        let through = gap + self.class.find_nonmember(right).unwrap_or(right.len());
        let delimiter = tail.get(through) == Some(&self.delimiter);
        if through < tail.len() && (through < min || (through == min && !delimiter)) {
            return None;
        }
        // Only the last min bytes need confirmation. Anything before
        // that inside the gap can be consumed by the wildcard.
        let hit = delimiter
            && through >= min
            && (through >= min + gap || self.class.all(&left[through - min..]));
        Some((through, hit))
    }
}

fn flush<const N: usize, const PAIRED: bool>(
    queues: &mut [Queue; N],
    active: &mut u64,
    limit: usize,
    report: &mut impl FnMut(usize, u64, u64) -> bool,
) -> bool {
    if *active == 0 {
        return false;
    }
    let queue = |id: usize| {
        let q = &queues[id];
        let ends = &q.ends[..usize::from(q.len)];
        let n = ends.partition_point(|&end| end <= limit);
        ends[..n]
            .iter()
            .enumerate()
            .map(move |(i, &end)| (end, q.key::<PAIRED>(id, i)))
            .peekable()
    };
    let mut emit = |key: usize, end| {
        if !PAIRED {
            return report(key, 0, end as u64);
        }
        // In these paired LimEx graphs the second accept position
        // precedes the first. Stop immediately if either callback asks.
        let first = (key / 4) * 2;
        (key & 2 != 0 && report(first + 1, 0, end as u64))
            || (key & 1 != 0 && report(first, 0, end as u64))
    };
    // Skip inactive queues. Preserve increasing engine order and
    // keep the final active queue even if it has no ready reports.
    let stopped = if active.count_ones() <= 2 {
        let first = active.trailing_zeros() as usize;
        let last = QUEUES - 1 - active.leading_zeros() as usize;
        if first == last {
            queue(first).any(|(end, id)| emit(id, end))
        } else {
            catchup::merge(&mut [queue(first), queue(last)], limit, &mut emit)
        }
    } else {
        let count = QUEUES - active.leading_zeros() as usize;
        let mut heap: [_; N] = std::array::from_fn(queue);
        catchup::merge(&mut heap[..count], limit, &mut emit)
    };
    if stopped {
        return true;
    }
    let mut pending = *active;
    while pending != 0 {
        let id = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        let q = &mut queues[id];
        q.tops = 0;
        let n = usize::from(q.len);
        let mut sent = q.ends[..n].partition_point(|&end| end <= limit);
        // runNewNfaToNextMatch handles report_ok_loc before entering
        // the next heap. This is the first byte past the cut. No new
        // top can report there (at least one class byte, then a
        // delimiter), so release pending accepts now in queue order.
        if sent < n && q.ends[sent] == limit + 1 {
            if emit(q.key::<PAIRED>(id, sent), limit + 1) {
                return true;
            }
            sent += 1;
        }
        if PAIRED {
            q.accepts >>= 2 * sent;
        }
        q.ends.copy_within(sent..n, 0);
        q.len = (n - sent) as u8;
        // For tops already posted, all future runs must start by
        // limit + gap. Two delimiters are separated by more than the
        // gap, so at most one fits before that position and one after.
        debug_assert!(q.len <= 2);
        if q.alive_through < limit {
            *active &= !(1 << id);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_syntax::ParserBuilder;

    fn build(count: usize, max: usize) -> Option<Box<Bank>> {
        let rules = (0..count)
            .map(|id| {
                let gap = if id == 0 { 4 } else { 7 };
                ParserBuilder::new()
                    .utf8(false)
                    .unicode(false)
                    .build()
                    .parse(&format!("key{id:02}.{{0,{gap}}}[A-Z]{{9,{max}}}!"))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        Bank::build(&rules.iter().map(|p| (p, false)).collect::<Vec<_>>())
    }

    #[test]
    fn pair_identical_tails_only_after_distinct_non_flood_triggers() {
        let paired = |words: [&str; 3]| {
            let rules = words.map(|word| {
                ParserBuilder::new()
                    .utf8(false)
                    .unicode(false)
                    .build()
                    .parse(&format!("{word}.{{0,3}}[A-Z]{{29,30}}!"))
                    .unwrap()
            });
            Bank::build(&rules.iter().map(|p| (p, false)).collect::<Vec<_>>())
        };
        assert!(paired(["AXX", "BXX", "CXX"]).unwrap().paired);
        assert!(paired(["AAA", "BBB", "CCC"]).is_none());
        assert!(paired(["AXX", "BXX", "CCC"]).is_none());
    }

    #[test]
    fn short_block_uses_role_order_only_when_the_joint_dfa_fits() {
        assert!(build(2, 51).is_none()); // Unequal mergeable suffixes.
        let compact = build(2, 53).unwrap();
        let wide = build(16, 53).unwrap();
        assert!(compact.small_write);
        assert!(!wide.small_write);
        let mut text = b"key01key00AAAAAAAAA!".to_vec();
        for len in [20, 34, 35, 1024] {
            text.resize(len, 0);
            for bank in [&compact, &wide] {
                let mut seen = Vec::new();
                assert!(!bank.scan(&text, |id, _, end| {
                    seen.push((id, end));
                    false
                }));
                if len < 35 && bank.small_write {
                    assert_eq!(seen, [(0, 20), (1, 20)]);
                } else {
                    assert_eq!(seen, [(1, 20), (0, 20)]);
                }
            }
        }
    }

    #[test]
    fn late_triggers_keep_block_offsets_and_stop_on_the_first_report() {
        let bank = build(16, 53).unwrap();
        let mut data = vec![b'.'; 16 * 1024];
        assert!(bank.matcher.first_window(&data).is_none());
        assert!(!bank.scan(&data, |_, _, _| panic!("unexpected match")));
        data.extend_from_slice(b"key14AAAAAAAAA!");
        let first = (14, 0, data.len() as u64);
        data.extend_from_slice(b"key01AAAAAAAAA!");
        let second = (1, 0, data.len() as u64);
        for stop in [false, true] {
            let mut hits = Vec::new();
            let stopped = bank.scan(&data, |id, from, to| {
                hits.push((id, from, to));
                stop
            });
            assert_eq!(stopped, stop);
            assert_eq!(hits, [first, second][..if stop { 1 } else { 2 }]);
        }
    }

    #[test]
    fn short_write_checks_the_byte_common_to_every_gap_length() {
        let bank = build(2, 53).unwrap();
        assert!(bank.small_write);
        for gap in 0..=7 {
            let mut text = b"key01".to_vec();
            text.resize(5 + gap, b'.');
            text.extend_from_slice(b"AAAAAAAAA!");
            for byte in *b"AZ_!\n" {
                text[5 + 7] = byte;
                let mut seen = Vec::new();
                let stopped = bank.scan(&text, |id, _, end| {
                    seen.push((id, end));
                    true
                });
                if byte.is_ascii_uppercase() {
                    assert!(stopped);
                    assert_eq!(seen, [(1, text.len() as u64)]);
                } else {
                    assert!(!stopped);
                    assert!(seen.is_empty());
                }
            }
        }
    }

    #[test]
    fn exact_confirmation_across_the_whole_gap_and_every_short_tail() {
        let bank = build(2, 53).unwrap();
        let role = &bank.roles[1];
        for gap in 0..=8 {
            for count in [0, 8, 9, 10, 52, 53, 54, 60, 61] {
                for &fill in b"_A!\n" {
                    let mut tail = vec![fill; gap];
                    tail.extend(std::iter::repeat_n(b'A', count));
                    tail.push(b'!');
                    for len in 0..=tail.len() {
                        let bytes = &tail[..len];
                        let expected = bytes.last() == Some(&b'!')
                            && (0..=7.min(len - 1)).any(|skip| {
                                (9..=53).contains(&(len - 1 - skip))
                                    && !bytes[..skip].contains(&b'\n')
                                    && bytes[skip..len - 1].iter().all(u8::is_ascii_uppercase)
                            });
                        let found = role
                            .confirm(bytes)
                            .is_some_and(|(pos, hit)| hit && pos + 1 == len);
                        assert_eq!(found, expected, "{bytes:?}");
                    }
                }
            }
        }
    }
}
