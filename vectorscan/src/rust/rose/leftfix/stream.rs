// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Streaming Rose leftfix with one SOM slot. Given an unbounded byte
//! repeat, every live prefix can match the same future suffixes. The
//! earliest start therefore dominates until the repeat rejects a byte.
//! A bounded repeat would also need the later starts on expiry.

use super::{byte_class, Atom, Hir, HirKind, Shufti};

#[derive(Debug, Clone)]
pub(crate) struct Stream {
    prefix: Atom,
    suffix: Atom,
    reject: Option<Shufti>,
    min: u64,
}

impl Stream {
    pub(crate) fn build(hir: &Hir) -> Option<Self> {
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let (at, rep) = parts
            .iter()
            .enumerate()
            .find_map(|(i, part)| match part.kind() {
                HirKind::Repetition(rep) if rep.max.is_none() => Some((i, rep)),
                _ => None,
            })?;
        if at == 0 || at + 1 == parts.len() {
            return None;
        }
        let accept = byte_class(&rep.sub)?;
        let prefix = Atom::new(&parts[..at])?;
        let suffix = Atom::new(&parts[at + 1..])?;
        if suffix.width() < 2 {
            return None;
        }
        Some(Self {
            min: prefix.width() as u64 + u64::from(rep.min),
            prefix,
            suffix,
            reject: accept
                .contains(&false)
                .then(|| Shufti::new(&accept.map(|a| !a))),
        })
    }

    pub(crate) fn history(&self) -> usize {
        // Defer the last S-1 bytes until we know whether a terminal
        // starts there. A prefix ending after that boundary can start
        // up to P-1 bytes before it.
        self.prefix.width() - 1 + self.suffix.width() - 1
    }

    #[inline]
    fn advance(
        &self,
        origin: &mut Option<u64>,
        data: &[u8],
        base: u64,
        mut start: usize,
        stop: usize,
    ) {
        if start == stop {
            return;
        }
        if let Some(reject) = &self.reject {
            if let Some(i) = reject.rfind(&data[start..stop]) {
                // A rejection can itself be the last prefix byte.
                start += i;
                *origin = None;
            }
        }
        if origin.is_none() {
            let width = self.prefix.width();
            let lo = start.saturating_sub(width - 1);
            self.prefix.scan(&data[lo..stop], |end| {
                *origin = Some(base + (lo + end - width) as u64);
                true
            });
        }
    }

    pub(crate) fn scan(
        &self,
        origin: &mut Option<u64>,
        data: &[u8],
        base: u64,
        history: usize,
        mut report: impl FnMut(u64, u64) -> bool,
    ) -> bool {
        let width = self.suffix.width();
        let mut cursor = history.saturating_sub(width - 1);
        let first = cursor;
        if self.suffix.scan(&data[first..], |end| {
            let to = first + end;
            let suffix = to - width;
            self.advance(origin, data, base, cursor, suffix);
            cursor = suffix;
            origin.is_some_and(|from| {
                (base + suffix as u64).saturating_sub(from) >= self.min
                    && report(from, base + to as u64)
            })
        }) {
            return true;
        }
        self.advance(
            origin,
            data,
            base,
            cursor,
            data.len().saturating_sub(width - 1),
        );
        false
    }
}
