// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Pure repeats (nfagraph/ng_repeat.cpp). Adjacent intervals over identical
//! classes are closed under concatenation. A repeated multi-byte group, in
//! contrast, can have gaps in its possible widths, so it stays in LimEx.

use super::lbr::Escape;
use regex_syntax::hir::{Class, Hir, HirKind, Look};

pub(crate) struct Pure {
    pub(crate) class: [bool; 256],
    pub(crate) min: u32,
    pub(crate) max: Option<u32>,
    pub(crate) anchored: bool,
}

pub(crate) fn single(hir: &Hir) -> Option<[bool; 256]> {
    let mut class = [false; 256];
    match hir.kind() {
        HirKind::Capture(c) => return single(&c.sub),
        HirKind::Class(Class::Bytes(set)) => {
            for range in set.iter() {
                class[range.start() as usize..=range.end() as usize].fill(true);
            }
        }
        HirKind::Class(Class::Unicode(set)) => {
            for range in set.iter() {
                if !range.end().is_ascii() {
                    return None;
                }
                class[range.start() as usize..=range.end() as usize].fill(true);
            }
        }
        HirKind::Literal(lit) if lit.0.len() == 1 => class[lit.0[0] as usize] = true,
        _ => return None,
    }
    Some(class)
}

impl Pure {
    pub(crate) fn from_hir(hir: &Hir) -> Option<Self> {
        let mut pure = Self {
            class: [false; 256],
            min: 0,
            max: Some(0),
            anchored: false,
        };
        pure.add(hir)?;
        (pure.max != Some(0)).then_some(pure)
    }

    fn add(&mut self, hir: &Hir) -> Option<()> {
        let (class, min, max) = match hir.kind() {
            HirKind::Empty => return Some(()),
            HirKind::Look(Look::Start) if self.max == Some(0) => {
                self.anchored = true;
                return Some(());
            }
            HirKind::Capture(c) => return self.add(&c.sub),
            HirKind::Concat(parts) => {
                for part in parts {
                    self.add(part)?;
                }
                return Some(());
            }
            HirKind::Repetition(rep) => {
                // Keep ComponentRepeat's bound even when bypassing NFA expansion.
                if rep.min > 32_767 || rep.max.is_some_and(|max| max > 32_767) {
                    return None;
                }
                (single(&rep.sub)?, rep.min, rep.max)
            }
            HirKind::Literal(lit) => {
                let b = *lit.0.first()?;
                if !lit.0.iter().all(|&v| v == b) {
                    return None;
                }
                let len = u32::try_from(lit.0.len()).ok()?;
                let mut class = [false; 256];
                class[b as usize] = true;
                (class, len, Some(len))
            }
            _ => (single(hir)?, 1, Some(1)),
        };
        if self.max == Some(0) {
            self.class = class;
        } else if self.class != class {
            return None;
        }
        self.min = self.min.checked_add(min)?;
        self.max = match (self.max, max) {
            (Some(a), Some(b)) => Some(a.checked_add(b)?),
            _ => None,
        };
        Some(())
    }
}

/// Closed form of a single repeat triggered either once at start or at
/// every boundary. After a break all prior tops are dead, so one run
/// length is sufficient even for very large bounds and SOM reporting.
#[derive(Clone, Debug)]
pub struct ClassRepeat {
    escape: Escape,
    enter: Escape,
    min: u64,
    max: u64,
    anchored: bool,
}

impl ClassRepeat {
    pub fn compile(hir: &Hir) -> Option<Self> {
        let pure = Pure::from_hir(hir)?;
        // Keep nullable expressions on the normal assertion/boundary path.
        if pure.min == 0 {
            return None;
        }
        Some(Self {
            escape: Escape::new(&pure.class),
            enter: Escape::new(&pure.class.map(|v| !v)),
            min: pure.min.into(),
            max: pure.max.map_or(u64::MAX, u64::from),
            anchored: pure.anchored,
        })
    }

    pub fn scan(
        &self,
        length: &mut u64,
        mut offset: u64,
        mut data: &[u8],
        mut report: impl FnMut(u64, u64) -> bool,
    ) -> bool {
        if self.anchored && (*length != offset || offset >= self.max) {
            return false;
        }
        while !data.is_empty() {
            let n = self.escape.find(data).unwrap_or(data.len());
            let start = self.min.saturating_sub(*length).max(1);
            let stop = if self.anchored {
                (n as u64).min(self.max.saturating_sub(*length))
            } else {
                n as u64
            };
            for i in start..=stop {
                let end = offset + i;
                if report(end - (*length + i).min(self.max), end) {
                    *length += i;
                    return true;
                }
            }
            *length += n as u64;
            if n == data.len() {
                break;
            }
            *length = 0;
            if self.anchored {
                break;
            }
            let tail = &data[n + 1..];
            let Some(next) = self.enter.find(tail) else {
                break;
            };
            data = &tail[next..];
            offset += (n + 1 + next) as u64;
        }
        false
    }
}
