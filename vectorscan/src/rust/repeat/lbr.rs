// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Limited bounded repeat, corresponding to lbr.c and lbr_common_impl.h.
//! The class accelerator locates an escape byte that kills all active tops.

use super::super::shufti::{Shufti, Vermicelli};
use super::{Match, Repeat};
use regex_syntax::hir::Hir;

#[derive(Clone, Debug)]
pub(crate) enum Escape {
    None,
    Dot,
    Byte(Vermicelli),
    Class(Shufti),
}

impl Escape {
    pub(crate) fn new(class: &[bool; 256]) -> Self {
        let count = class.iter().filter(|&&v| v).count();
        let single = |accept: bool| class.iter().position(|&v| v == accept).unwrap() as u8;
        match count {
            0 => Self::None,
            256 => Self::Dot,
            255 => Self::Byte(Vermicelli::byte(single(false), false, false)),
            1 => Self::Byte(Vermicelli::byte(single(true), false, true)),
            _ => Self::Class(Shufti::new(&class.map(|v| !v))),
        }
    }
    pub(crate) fn find(&self, data: &[u8]) -> Option<usize> {
        match self {
            Self::Dot => None,
            Self::None => (!data.is_empty()).then_some(0),
            Self::Byte(v) => v.find(data),
            Self::Class(s) => s.find(data),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Lbr {
    escape: Escape,
    repeat: Repeat,
    offset: u64,
}

impl Lbr {
    /// Recognize the anchored, one-byte-class repeats handled by ng_lbr.
    /// The caller supplies queue tops and owns the external report ID.
    pub fn from_hir(hir: &Hir, period: u32) -> Option<Self> {
        let pure = super::class::Pure::from_hir(hir)?;
        if !pure.anchored {
            return None;
        }
        Self::new(&pure.class, pure.min, pure.max, period)
    }

    pub fn bounds(&self) -> (u32, Option<u32>) {
        let info = &self.repeat.layout;
        (info.min, (info.max != super::INF).then_some(info.max))
    }

    pub fn new(class: &[bool; 256], min: u32, max: Option<u32>, period: u32) -> Option<Self> {
        let escape = Escape::new(class);
        if matches!(escape, Escape::None) {
            return None;
        }
        Some(Self {
            escape,
            repeat: Repeat::new(min, max, period)?,
            offset: 0,
        })
    }

    pub fn reset(&mut self, offset: u64) {
        self.offset = offset;
        self.repeat.reset();
    }

    pub fn trigger(&mut self) -> bool {
        self.repeat.store(self.offset)
    }
    pub fn offset(&self) -> u64 {
        self.offset
    }
    pub fn accepts(&self) -> bool {
        self.repeat.has_match(self.offset) == Match::Match
    }
    pub fn stream_size(&self) -> usize {
        self.repeat.stream_size()
    }

    /// Write the packed control followed by the ring/range history.
    pub fn compress(&self, dest: &mut [u8]) -> bool {
        if dest.len() < self.stream_size() || self.repeat.has_match(self.offset) == Match::Stale {
            return false;
        }
        let layout = &self.repeat.layout;
        let (ctrl, state) = dest[..self.stream_size()].split_at_mut(layout.packed_size as usize);
        layout.pack(&self.repeat.ctrl, self.offset, ctrl);
        state.copy_from_slice(&self.repeat.history);
        true
    }

    /// Return true to pause at the current match. Resume with the unconsumed
    /// suffix, starting at offset(). A top at the current offset is tested
    /// separately by accepts(), as queue matches are strictly after start.
    pub fn scan(&mut self, data: &[u8], mut on_match: impl FnMut(u64) -> bool) -> bool {
        let end = self
            .offset
            .checked_add(data.len() as u64)
            .expect("stream too long");
        if self.repeat.last_top().is_some() {
            let escape = self.escape.find(data);
            let stop = escape.map_or(end, |i| self.offset + i as u64);
            while let Some(next) = self.repeat.next_match(self.offset) {
                if next > stop {
                    break;
                }
                self.offset = next;
                if on_match(next) {
                    return true;
                }
            }
            if escape.is_some() || self.repeat.has_match(end) == Match::Stale {
                self.repeat.reset();
            }
        }
        self.offset = end;
        false
    }
}
