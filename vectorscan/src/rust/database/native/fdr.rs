// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Recover the literal records shared by FDR and Teddy. The native SIMD
//! filters and flood tables are accelerators. Only the confirmation
//! chains and the Rose programs they refer to define matches.
use super::{u32_at, Fragment};

fn word(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..)?.get(..8)?.try_into().ok()?,
    ))
}

pub(super) fn fragments(table: &[u8], literals: usize) -> Option<Vec<Fragment<'_>>> {
    let result = confirmations(table, literals)?;
    check_width(table, &result)?;
    Some(result)
}

// Ordinary literal confirmations have no masked prefix. A lookaround
// program can instead check extra masked bytes ahead of the literal.
pub(super) fn check_width(table: &[u8], rows: &[Fragment<'_>]) -> Option<()> {
    (rows.iter().map(|f| f.value.len()).max()? == u32_at(table, 8)? as usize).then_some(())
}

// For a masked four-byte literal, LitInfo verifies four additional
// bytes ahead of the exact suffix. Only accept a complete Cartesian
// product of the two possible suffix bytes with a single Rose entry.
pub(super) fn binary_suffix(table: &[u8], entry: usize, other: u8) -> Option<()> {
    if u32_at(table, 8)? != 4 || u32_at(table, 12)? != 16 || other == 10 {
        return None;
    }
    let common = !(10 ^ other);
    let mut seen = 0u16;
    for f in confirmations(table, 16)? {
        if f.entry != entry
            || f.no_repeat
            || f.value.len() != 8
            || f.mask[..4] != [common; 4]
            || f.mask[4..] != [255; 4]
            || f.value[..4] != [10 & common; 4]
        {
            return None;
        }
        let mut key = 0;
        for &b in &f.value[4..] {
            if b != 10 && b != other {
                return None;
            }
            key = 2 * key + usize::from(b == other);
        }
        seen |= 1 << key;
    }
    (seen == u16::MAX).then_some(())
}

pub(super) fn confirmations(table: &[u8], literals: usize) -> Option<Vec<Fragment<'_>>> {
    // Engine descriptions in fdr_engine_description.cpp and
    // teddy_engine_description.cpp. The bucket switch occupies 64 bytes.
    let buckets = match u32_at(table, 0)? {
        0 | 11..=18 => 8,
        3..=10 => 16,
        _ => return None,
    };
    let table = table.get(..u32_at(table, 4)? as usize)?;
    let start = u32_at(table, 16)? as usize;
    let end = u32_at(table, 20)? as usize;
    let count = u32_at(table, 12)? as usize;
    if start < 64
        || !start.is_multiple_of(64)
        || !end.is_multiple_of(64)
        || !(1..=literals).contains(&count)
    {
        return None;
    }
    let confirm = table.get(start..end)?;
    if count > confirm.len() / 32 {
        return None;
    }
    let mut result = Vec::with_capacity(count);
    let mut cursor = 64;
    for i in 0..16 {
        let offset = u32_at(confirm, 4 * i)? as usize;
        if offset == 0 {
            continue;
        }
        if i >= buckets || offset != cursor {
            return None;
        }
        cursor += bucket(confirm.get(offset..)?, &mut result, count, i as u8)?;
    }
    if result.len() != count || confirm.len().checked_sub(cursor)? >= 64 {
        return None;
    }
    Some(result)
}

// setupFullConfs lays out a hash index followed by contiguous 32-byte
// LitInfo chains in ascending hash order. Require that each link consumes
// the very next record, so corrupt offsets cannot cause cycles or aliasing.
fn bucket<'a>(
    data: &'a [u8],
    out: &mut Vec<Fragment<'a>>,
    count: usize,
    bucket: u8,
) -> Option<usize> {
    let and_mask = word(data, 0)?;
    let mult = word(data, 8)?;
    let bits = u32_at(data, 16)?;
    if word(data, 24)? != 1 || !(1..=27).contains(&bits) {
        return None;
    }
    let index = data.get(32..32 + (4usize << bits))?;
    let mut offset = 32 + index.len();
    let mut intersection = u64::MAX;
    let before = out.len();
    for (hash, word_index) in index.as_chunks::<4>().0.iter().enumerate() {
        let first = u32_at(word_index, 0)? as usize;
        if first == 0 {
            continue;
        }
        if first != offset {
            return None;
        }
        loop {
            let record = data.get(offset..)?.get(..32)?;
            let len = usize::from(record[28]);
            let actual = (word(record, 0)? & and_mask).wrapping_mul(mult) >> (64 - bits);
            if out.len() >= count
                || actual != hash as u64
                || word(record, 16)? != 1
                || !(1..=8).contains(&len)
                || record[29] > 1
                || record[30] > 1
                || record[..8 - len]
                    .iter()
                    .chain(&record[8..16 - len])
                    .any(|&b| b != 0)
            {
                return None;
            }
            intersection &= word(record, 8)?;
            out.push(Fragment {
                entry: u32_at(record, 24)? as usize,
                bucket,
                included: false,
                value: &record[8 - len..8],
                mask: &record[16 - len..16],
                nocase: None,
                no_repeat: record[29] != 0,
            });
            offset += 32;
            if record[30] == 0 {
                break;
            }
        }
    }
    (out.len() > before && intersection == and_mask).then_some(offset)
}
