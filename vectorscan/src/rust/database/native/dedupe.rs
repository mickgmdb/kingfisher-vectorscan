// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Overlapping floating literals such as a word and its suffix may
//! deliver the same report at the same offset. The native dedupe log
//! is indexed by external report ID. Rust already shares a report slot
//! for that ID, so only the checked ID and flags survive translation.

use super::{
    fixed_som_key, report, u32_at, Flag, Report, CHECK_EXHAUSTED, DEDUPE_AND_REPORT,
    SOM_FROM_REPORT,
};
use crate::rust::multibit::Layout;

const DEDUPE: u8 = 28;
const REPORT_EXHAUST: u8 = 34;

#[derive(Default)]
struct Uses {
    count: u8,
    som: bool,
    exhaustion: Option<u32>,
}

pub(super) struct Dedupe<'a> {
    has_som: bool,
    ids: &'a [[u8; 4]],
    uses: Vec<Uses>,
}

impl<'a> Dedupe<'a> {
    pub(super) fn new(code: &'a [u8], floating: usize) -> Option<Self> {
        let has_som = *code.get(7)? == 1;
        let count = u32_at(code, 44)?;
        let start = u32_at(code, 52)? as usize;
        if count == 0 {
            return (start == 0).then_some(Self {
                has_som,
                ids: &[],
                uses: Vec::new(),
            });
        }
        // writeDkeyInfo appends the inverse table immediately before
        // the cache-line aligned HWLM matcher. assignDkeys traverses
        // external IDs in ascending order.
        let n = count as usize;
        if n > super::super::MAX_PATTERNS
            || n > code.len() / 16
            || u32_at(code, 48)? as usize != Layout::new(count)?.size().max(32)
            || start < 512
            || !start.is_multiple_of(4)
        {
            return None;
        }
        let table = code.get(start..floating)?;
        if table.len().checked_sub(n * 4)? >= 64 {
            return None;
        }
        let ids = table.get(..n * 4)?.as_chunks::<4>().0;
        if ids
            .windows(2)
            .any(|pair| u32::from_le_bytes(pair[0]) >= u32::from_le_bytes(pair[1]))
        {
            return None;
        }
        Some(Self {
            has_som,
            ids,
            uses: (0..n).map(|_| Uses::default()).collect(),
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub(super) fn complete(&self) -> bool {
        self.uses.iter().all(|k| k.count >= 2)
    }

    pub(super) fn read(&mut self, p: &[u8], width: u32) -> Option<Report> {
        // An unkeyed dedupe operation is needed only to catch up
        // pending SOM reports in a database tracking start offsets.
        let op = *p.first()?;
        if !self.has_som
            && ((op == DEDUPE_AND_REPORT && u32_at(p, 4)? == u32::MAX)
                || (op == CHECK_EXHAUSTED && *p.get(16)? == DEDUPE && u32_at(p, 20)? == u32::MAX))
        {
            return None;
        }
        if self.is_empty() {
            return report(p, width);
        }
        let (key, result) = match *p.first()? {
            DEDUPE_AND_REPORT if *p.get(1)? == 0 && u32_at(p, 12)? == 0 && u32_at(p, 16)? == 24 => {
                (
                    u32_at(p, 4)?,
                    Report {
                        id: u32_at(p, 8)?,
                        flags: Flag::empty(),
                        exhaustion: None,
                        bytes: 24,
                    },
                )
            }
            CHECK_EXHAUSTED if *p.get(16)? == DEDUPE => {
                let exhaustion = u32_at(p, 4)?;
                if u32_at(p, 8)? != 48
                    || *p.get(17)? != 0
                    || u32_at(p, 24)? != 0
                    || u32_at(p, 28)? != 32
                    || *p.get(32)? != REPORT_EXHAUST
                    || u32_at(p, 40)? != 0
                    || u32_at(p, 44)? != exhaustion
                {
                    return None;
                }
                (
                    u32_at(p, 20)?,
                    Report {
                        id: u32_at(p, 36)?,
                        flags: Flag::SINGLEMATCH,
                        exhaustion: Some(exhaustion),
                        bytes: 48,
                    },
                )
            }
            SOM_FROM_REPORT => {
                let key = u32_at(p, 28)?;
                (key, fixed_som_key(p, 1, width, key)?)
            }
            _ => (u32::MAX, report(p, width)?),
        };
        if key == u32::MAX {
            // An unrelated ID need not use a key. Never silently
            // accept an unkeyed report for an ID with a log slot.
            self.ids
                .binary_search_by_key(&result.id, |&b| u32::from_le_bytes(b))
                .err()?;
            return Some(result);
        }
        let slot = key as usize;
        if u32::from_le_bytes(*self.ids.get(slot)?) != result.id {
            return None;
        }
        let usage = self.uses.get_mut(slot)?;
        let som = result.flags.contains(Flag::SOM_LEFTMOST);
        if usage.count > 0 && (usage.som != som || usage.exhaustion != result.exhaustion) {
            return None;
        }
        usage.count = usage.count.saturating_add(1);
        usage.som = som;
        usage.exhaustion = result.exhaustion;
        Some(result)
    }
}

// A rolling FDR can suppress a later bucket and run an included
// suffix's program immediately. Both literals are already present in
// the confirmation table. Accept this shortcut only for a direct pair
// with the same keyed report. Each program is also decoded normally.
pub(super) fn inclusions(code: &[u8], fragments: &mut [super::Fragment<'_>]) -> Option<()> {
    const INCLUDED_JUMP: u8 = 61;
    let mut by_program = None;
    for i in 0..fragments.len() {
        let parent = &fragments[i];
        let program = code.get(parent.entry..)?;
        let (len, key) = match *program.first()? {
            DEDUPE_AND_REPORT => (24, 4),
            SOM_FROM_REPORT => (56, 28),
            CHECK_EXHAUSTED if *program.get(16)? == DEDUPE => (48, 20),
            _ => continue,
        };
        if program.get(len) != Some(&INCLUDED_JUMP) {
            continue;
        }
        let jump = program.get(len..)?;
        let target = u32_at(jump, 4)? as usize;
        // Shared program offsets cannot identify a unique child.
        let index = by_program.get_or_insert_with(|| {
            let mut index = std::collections::HashMap::new();
            for (i, f) in fragments.iter().enumerate() {
                index
                    .entry(f.entry)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(i));
            }
            index
        });
        let child = fragments.get((*index.get(&target)?)?)?;
        let other = code.get(target..parent.entry)?;
        if *jump.get(8)? != 0
            || child.bucket <= parent.bucket
            || child.bucket >= 8
            || jump[1] != 1 << child.bucket
            || child.value.len() >= parent.value.len()
            || !parent.value.ends_with(child.value)
            || !parent.mask.ends_with(child.mask)
            || u32_at(program, key)? == u32::MAX
            || other.get(len)? != &0
        {
            return None;
        }
        // Only the relative start distance can differ. fixed_som_key
        // checks that field against the width of its own word.
        if program[0] == SOM_FROM_REPORT {
            if program[..16] != other[..16] || program[20..len] != other[20..len] {
                return None;
            }
        } else if program[..len] != other[..len] {
            return None;
        }
        fragments[i].included = true;
    }
    Some(())
}
