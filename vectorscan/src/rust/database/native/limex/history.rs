// Copyright (c) 2015-2021 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! One exact repeat with one position trigger. Check the native
//! NFARepeatInfo, RepeatInfo and optional sparse history table.

use super::u32_at;
use crate::rust::{
    multibit,
    repeat::{Layout, Model},
};

pub(super) fn check(
    data: &[u8],
    size: usize,
    reach: &[u64; 256],
    pos: usize,
    variable: bool,
) -> Option<usize> {
    let count = u32_at(data, 28)?;
    // Bound both the native lookup and the number of positions the
    // recovered expression can ask the Rust compiler to construct.
    if !(65..=4096).contains(&count) || u32_at(data, 32)? != count {
        return None;
    }
    let (model, period) = match u32_at(data, 24)? {
        0 => (Model::Ring, 1),
        5 if !variable => {
            // A sparse history is exact only when successive tops are
            // separated by the encoded minimum period. Two class strings
            // can overlap if each corresponding pair intersects.
            let period = (1..=pos).find(|&d| {
                (1..=pos - d).all(|i| {
                    let pair = (1u64 << i) | (1u64 << (i + d));
                    reach.iter().any(|&mask| mask & pair == pair)
                })
            })? as u32;
            if period <= 6 {
                return None;
            }
            (Model::SparseOptimal, period)
        }
        _ => return None,
    };
    let (layout, table) = Layout::build(model, count, count, period);
    let (horizon, patches, encoding, offset, tug) = if model == Model::Ring {
        (2 * count + 1, 0, 0, 0, 80)
    } else {
        let patches = count.div_ceil(layout.patch_size) + 1;
        let offset = multibit::Layout::new(patches)?.size() as u32;
        let encoding = layout.state_size.checked_sub(offset)? / patches;
        // The native compiler reserves count+1 entries. Only the first
        // patch_size+1 entries are referenced by a sparse patch.
        for (i, entry) in table.iter().enumerate() {
            if data.get(80 + 8 * i..88 + 8 * i)? != entry.to_le_bytes() {
                return None;
            }
        }
        (
            2 * patches * layout.patch_size + 1,
            patches,
            encoding,
            offset,
            80 + 8 * (count + 1),
        )
    };
    let ctrl = layout.packed_size;
    let bytes = ctrl + layout.state_size;
    let expected = [
        pos as u32 + 1,
        0,
        0,
        ctrl,
        bytes,
        tug,
        model as u32,
        count,
        count,
        horizon,
        ctrl,
        layout.state_size,
        0,
        0,
        0,
        patches,
        layout.patch_size,
        encoding,
        56 + 8 * table.len() as u32,
        offset,
    ];
    if expected
        .iter()
        .enumerate()
        .any(|(i, &v)| u32_at(data, i * 4) != Some(v))
        || data.len() != (tug as usize + size).next_multiple_of(64)
    {
        return None;
    }
    Some(tug as usize)
}
