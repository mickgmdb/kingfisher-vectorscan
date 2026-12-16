// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Acceleration for the unanchored start state. See src/nfa/accel.h,
//! accelcompile.cpp and limex_accel.c. The stop set includes all paths
//! out of the start state, including those conditional on look assertions.
//! Only the actual position NFA can produce reports.

use super::super::shufti::{DoubleShufti, Shufti, Vermicelli};
use super::{Limex, Look, Selection, ACCEPT, SOM};

pub(in crate::rust) const MIN_LEN: usize = 16;
const BAD_ACCEL_DIST: usize = 4;
const SMALL_ACCEL_PENALTY: usize = 8;
const BIG_ACCEL_PENALTY: usize = 32;

#[derive(Clone, Debug)]
pub(in crate::rust) enum Accel {
    End,
    Literal(Vermicelli),
    Class(Shufti),
    Pair(DoubleShufti),
    Offset(Box<Offset>),
}

mod offset;
use offset::Offset;

impl Limex {
    pub(super) fn acceleration<'a>(&'a self, selected: Option<&'a Selection>) -> Option<&'a Accel> {
        match selected {
            Some(s) => s.accel.as_ref(),
            None => self.accel.as_ref(),
        }
    }

    pub(super) fn build_accel(&self, selected: Option<&Selection>) -> Option<Accel> {
        let guarded = selected.map_or(&self.guarded, |s| &s.guarded);
        let mut first = vec![0u64; self.words.len()];
        self.collect_starts(selected, &mut first);
        if self.first != 0 {
            debug_assert!(self.starts.is_empty());
            first[0] = self.first;
        }
        for &edge in guarded {
            // Acceleration only runs after the first byte of a scan.
            if edge.guard & Look::Start as u32 != 0 {
                continue;
            }
            if edge.dest & ACCEPT != 0 {
                return None; // zero-width matches
            }
            let pos = (edge.dest & !SOM) as usize;
            first[pos / 64] |= 1 << (pos % 64);
        }
        // Do not compile a new table when a block selects a subset of rules.
        if selected.is_none()
            && guarded.is_empty()
            && !self.som
            && self.looks == 0
            && self.dfa.is_none()
            && self.words.len() <= 128
            && (32..128).contains(&self.reports)
        {
            if let Some(offset) = self.offset_accel(&first) {
                return Some(offset);
            }
        }
        let mut accept = [false; 256];
        let mut positions = Vec::new();
        for (w, mut mask) in first.into_iter().enumerate() {
            if mask == 0 {
                continue;
            }
            for (byte, yes) in accept.iter_mut().enumerate() {
                *yes |= self.reach(w, byte as u8) & mask != 0;
            }
            // Restrict the extra lookahead compilation to small fan-outs.
            while mask != 0 && positions.len() <= 32 {
                positions.push(w * 64 + mask.trailing_zeros() as usize);
                mask &= mask - 1;
            }
        }
        let stops: Vec<_> = (0..=255u8).filter(|&b| accept[b as usize]).collect();
        if stops.len() > 64 {
            return None;
        }
        if stops.len() <= 16 && positions.len() <= 32 {
            if let Some(accel) = self.pair_accel(&positions, &stops) {
                return Some(accel);
            }
        }
        Some(Accel::single(&stops))
    }

    fn pair_accel(&self, positions: &[usize], stops: &[u8]) -> Option<Accel> {
        let mut singles = Vec::new();
        let mut pairs = Vec::new();
        for &a in stops {
            let mut second = [false; 256];
            let mut single = false;
            for &p in positions {
                let w = p / 64;
                let bit = 1 << (p % 64);
                if self.reach(w, a) & bit == 0 {
                    continue;
                }
                let mut include = |q: usize| {
                    for (b, yes) in second.iter_mut().enumerate() {
                        *yes |= self.reach(q / 64, b as u8) & (1 << (q % 64)) != 0;
                    }
                };
                if self.words[w].stay & bit != 0 {
                    include(p);
                }
                if self.words[w].shift & bit != 0 {
                    include(p + 1);
                }
                let edges = self.outgoing(p);
                if edges.len() > 16 {
                    single = true;
                    break;
                }
                for edge in edges {
                    if edge.dest & ACCEPT != 0 {
                        single = true;
                        break;
                    }
                    include((edge.dest & !SOM) as usize);
                }
                if single {
                    break;
                }
            }
            if single || second.iter().filter(|&&yes| yes).count() > 16 {
                singles.push(a);
            } else {
                pairs.extend((0..=255u8).filter(|&b| second[b as usize]).map(|b| [a, b]));
            }
        }
        if pairs.is_empty() {
            return None;
        }
        if singles.is_empty() && pairs.len() == 1 {
            return Some(Accel::Literal(Vermicelli::pair(pairs[0], false)));
        }
        DoubleShufti::new(&singles, &pairs).map(Accel::Pair)
    }
}

impl Accel {
    /// Derive the stop set of a validated silent start row from all 256
    /// input bytes. A serialized accelerator is never used as evidence
    /// that a transition can be skipped.
    pub(in crate::rust) fn silent_start(mut exits: impl FnMut(u8) -> bool) -> Option<Self> {
        let mut stops = [0; 32];
        let mut n = 0;
        for byte in 0..=u8::MAX {
            if exits(byte) {
                *stops.get_mut(n)? = byte;
                n += 1;
            }
        }
        Some(Self::single(&stops[..n]))
    }

    pub(super) fn single(stops: &[u8]) -> Self {
        match stops {
            [] => Self::End,
            &[b] => Self::Literal(Vermicelli::byte(b, false, false)),
            &[a, b] if a ^ b == 0x20 => Self::Literal(Vermicelli::byte(a, true, false)),
            _ => {
                let mut accept = [false; 256];
                for &b in stops {
                    accept[b as usize] = true;
                }
                Self::Class(Shufti::new(&accept))
            }
        }
    }

    // Both double-byte scanners stop at a possible first byte on a chunk
    // boundary. The NFA consumes it and retains the pending positions.
    #[inline]
    pub(in crate::rust) fn skip(&self, data: &[u8], pos: usize, next: &mut usize) -> usize {
        let tail = &data[pos..];
        let length = match self {
            Self::End => None,
            Self::Literal(v) => v.find(tail),
            Self::Class(c) => c.find(tail),
            Self::Offset(plan) => Some(plan.skip(tail)),
            Self::Pair(p) => p.find(tail),
        }
        .unwrap_or(tail.len());
        *next = pos
            + length
            + if length < BAD_ACCEL_DIST {
                BIG_ACCEL_PENALTY
            } else {
                SMALL_ACCEL_PENALTY
            };
        length
    }
}
