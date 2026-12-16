// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Validate the stream history layout from rose_build_long_lit.cpp.
//! Rust reuses the complete strings from CHECK_LONG_LIT, so the native
//! lookup hashes and bloom filters are discarded after checking their
//! boundaries and the prefixes their entries describe.

use super::{u32_at, Flag, Pattern};

struct Prefixes {
    start: usize,
    min: usize,
    max: usize,
}

pub(super) fn validate(
    code: &[u8],
    start: usize,
    limit: usize,
    history: usize,
    patterns: &[Pattern],
) -> Option<()> {
    let region = code.get(start..limit)?;
    let n = u32_at(region, 0)? as usize;
    let table = region.get(..n)?;
    let header = table.get(..32)?;
    if !start.is_multiple_of(16)
        || region.len() - n >= 64
        || (u32_at(code, 44)? != 0 && region.len() != n)
        || !n.is_multiple_of(16)
        || history < 24
        || usize::from(header[29]) != history
        || u32_at(code, 348)? != u32::from(header[28])
    {
        return None;
    }

    // Only partial matches cross a write. Drop the last byte, sort
    // by case mode and spelling, then retain only maximal strings.
    let mut words = patterns
        .iter()
        .filter(|p| p.expression.len() > history + 1)
        .map(|p| {
            let word = &p.expression;
            (p.flags.contains(Flag::CASELESS), &word[..word.len() - 1])
        })
        .collect::<Vec<_>>();
    if words.is_empty() {
        return None;
    }
    words.sort_unstable();
    let mut banks = [Vec::new(), Vec::new()];
    let mut cursor = 32;
    for (i, &(nocase, word)) in words.iter().enumerate() {
        if words
            .get(i + 1)
            .is_some_and(|&(other, next)| other == nocase && next.starts_with(word))
        {
            continue;
        }
        if table.get(cursor..)?.get(..word.len())? != word {
            return None;
        }
        let bank: &mut Vec<Prefixes> = &mut banks[usize::from(nocase)];
        // computeLitHashes keeps the first occurrence of every prefix.
        let shared = bank.last().map_or(0, |prev| {
            let before = &table[prev.start..prev.start + prev.max];
            before.iter().zip(word).take_while(|(a, b)| a == b).count()
        });
        bank.push(Prefixes {
            start: cursor,
            min: history.max(shared) + 1,
            max: word.len(),
        });
        cursor += word.len();
    }
    let mut seen = vec![false; cursor];
    cursor = cursor.checked_next_multiple_of(16)?;
    let mut state_bits = 0;
    for (i, bank) in banks.iter().enumerate() {
        let at = 4 + i * 12;
        let bits = header[at + 8];
        let state = header[at + 10];
        if u32_at(header, at)? as usize != cursor || state != bits.checked_add(1)? {
            return None;
        }
        state_bits += usize::from(state);
        if bank.is_empty() {
            if bits != 0 {
                return None;
            }
            continue;
        }
        // Hash storage uses the number of positions before duplicate
        // elimination, a 70% load ceiling and a 128-entry minimum.
        let positions = bank.iter().map(|p| p.max - history).sum::<usize>();
        let count = ((positions as u64 * 10 / 7) + 1)
            .max(128)
            .next_power_of_two();
        if u32::from(bits) != count.ilog2() {
            return None;
        }
        let bytes = usize::try_from(count * 8).ok()?;
        let slots = table.get(cursor..)?.get(..bytes)?;
        cursor += bytes;
        let mut pending = bank.iter().map(|p| p.max + 1 - p.min).sum::<usize>();
        for slot in slots.as_chunks::<8>().0 {
            let offset = u32_at(slot, 0)? as usize;
            let len = u32_at(slot, 4)? as usize;
            if offset == 0 && len == 0 {
                continue;
            }
            let p = &bank[bank.binary_search_by_key(&offset, |p| p.start).ok()?];
            if !(p.min..=p.max).contains(&len)
                || std::mem::replace(&mut seen[offset + len - 1], true)
            {
                return None;
            }
            pending = pending.checked_sub(1)?;
        }
        if pending != 0 {
            return None;
        }
    }
    for (i, bank) in banks.iter().enumerate() {
        let at = 4 + i * 12;
        let bits = header[at + 9];
        if u32_at(header, at + 4)? as usize != cursor {
            return None;
        }
        match (bank.is_empty(), bits) {
            (true, 0) => {}
            (false, 8..=31) => cursor = cursor.checked_add(1usize << (bits - 3))?,
            _ => return None,
        }
    }
    (cursor == n && state_bits.div_ceil(8) == usize::from(header[28])).then_some(())
}
