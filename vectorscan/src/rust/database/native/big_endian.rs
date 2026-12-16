// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Host-order archives from database.c. Convert only typed fields consumed
//! by the existing decoders. Byte arrays (including Noodle masks, strings,
//! shuffle lanes and byte transitions) keep their original memory order.

use super::{
    crc32c_update, u32_at, CHECK_BOUNDS, CHECK_EXHAUSTED, CHECK_LIT_EARLY, DEDUPE_AND_REPORT,
    FINAL_REPORT, REPORT, ROSE_HEADER, SOM_FROM_REPORT, SQUASH_GROUPS,
};

// dbCreate and both native deserializers checksum an aligned bytecode
// buffer. crc32c_sb8_64_bit loads two host u32s for each eight bytes
// and consumes the low byte first. A partial tail is read bytewise.
pub(super) fn checksum(code: &[u8]) -> u32 {
    let (pairs, tail) = code.as_chunks::<8>();
    let mut crc = 0;
    for &[a, b, c, d, e, f, g, h] in pairs {
        crc = crc32c_update(crc, &[d, c, b, a, h, g, f, e]);
    }
    crc32c_update(crc, tail)
}

fn swap<const N: usize>(bytes: &mut [u8], range: std::ops::Range<usize>) -> Option<()> {
    let (words, tail) = bytes.get_mut(range)?.as_chunks_mut::<N>();
    if !tail.is_empty() {
        return None;
    }
    for word in words {
        word.reverse();
    }
    Some(())
}

pub(super) fn normalize(source: &[u8]) -> Option<Vec<u8>> {
    let header = source.get(..ROSE_HEADER)?;
    if !matches!(header[4], 1 | 2) || header[2] != 0 || header[44..48] != [0; 4] {
        return None;
    }
    let mut code = source.to_vec();
    // RoseEngine starts with byte flags, then words with the exception
    // of the two rose_group masks. The scatter plan is never executed.
    swap::<4>(&mut code, 12..240)?;
    swap::<8>(&mut code, 240..256)?;
    swap::<4>(&mut code, 256..432)?;
    let (pc, limit) = match code[4] {
        1 => {
            let floating = u32_at(&code, 96)? as usize;
            if floating < 512 || *code.get(floating)? != 16 || u32_at(&code, 388)? != 1 {
                return None;
            }
            // noodBuildTable uses memcpy into the mask and compare
            // fields. Only the Rose program pointer is a numeric field.
            let table = code.get_mut(floating..)?.get_mut(256..288)?;
            swap::<4>(table, 0..4)?;
            (u32_at(table, 0)? as usize, floating)
        }
        2 if u32_at(&code, 136)? == 1 && u32_at(&code, 396)? == 0 => outfix(&mut code)?,
        _ => return None,
    };
    if pc < ROSE_HEADER || !pc.is_multiple_of(8) {
        return None;
    }
    program(code.get_mut(pc..limit)?)?;
    Some(code)
}

// One Sheng16 or McClellan8 outfix without end-of-data reports.
// Only the sole report program can be reached. The ordinary decoder
// checks that each list refers to it and verifies the full automaton.
fn outfix(code: &mut [u8]) -> Option<(usize, usize)> {
    let info = u32_at(code, 236)? as usize;
    if info < ROSE_HEADER {
        return None;
    }
    let entry = code.get_mut(info..)?.get_mut(..20)?;
    swap::<4>(entry, 0..16)?;
    let offset = u32_at(entry, 0)? as usize;
    if offset < 512 {
        return None;
    }
    let region = code.get_mut(offset..info)?;
    swap::<4>(region, 0..8)?;
    let size = u32_at(region, 4)? as usize;
    let nfa = region.get_mut(..size)?;
    swap::<4>(nfa, 16..44)?;
    let count = u32_at(nfa, 20)? as usize;
    if !(1..=256).contains(&count) {
        return None;
    }
    let sheng = nfa[8] == 17;
    let (pc, aux, accel) = match nfa[8] {
        17 => {
            let meta = nfa.get_mut(64 + 256 * 16..)?.get_mut(..24)?;
            swap::<4>(meta, 0..16)?;
            swap::<4>(meta, 20..24)?;
            (
                u32_at(meta, 20)?,
                u32_at(meta, 4)?,
                u32_at(meta, 12)? as usize,
            )
        }
        6 => {
            let m = nfa.get_mut(64..)?.get_mut(..308)?;
            swap::<2>(m, 0..2)?;
            swap::<4>(m, 4..8)?;
            swap::<2>(m, 8..12)?;
            swap::<4>(m, 12..24)?;
            swap::<2>(m, 24..32)?;
            swap::<4>(m, 292..308)?;
            (
                u32_at(m, 292)?,
                u32_at(m, 12)?,
                (u32_at(m, 296)? as usize).checked_add(64)?,
            )
        }
        _ => return None,
    };
    let aux = aux as usize;
    if aux < if sheng { 64 + 256 * 16 + 24 } else { 64 + 308 } {
        return None;
    }
    let records = nfa.get_mut(aux..accel)?;
    let (states, lists) = records.split_at_mut_checked(count * 16)?;
    for state in states.as_chunks_mut::<16>().0 {
        if sheng {
            swap::<4>(state, 0..16)?;
        } else {
            swap::<4>(state, 0..8)?;
            swap::<2>(state, 8..10)?;
            swap::<4>(state, 12..16)?;
        }
    }
    swap::<4>(lists, 0..lists.len())?;
    Some((pc as usize, offset))
}

// rose_program.h uses byte opcodes and eight-byte aligned instructions.
// Keep jump and operand validation in the ordinary report decoders.
fn program(mut p: &mut [u8]) -> Option<()> {
    loop {
        let size = match *p.first()? {
            0 => return Some(()),
            CHECK_LIT_EARLY | REPORT | FINAL_REPORT | CHECK_EXHAUSTED | 35 /* REPORT_SOM */ => {
                swap::<4>(p, 4..12)?;
                16
            }
            CHECK_BOUNDS => {
                swap::<8>(p, 8..24)?;
                swap::<4>(p, 24..28)?;
                32
            }
            SOM_FROM_REPORT => {
                // som_operation::type is a byte. Its distance is u64.
                swap::<4>(p, 12..16)?;
                swap::<8>(p, 16..24)?;
                24
            }
            29 | 34 | 53 | 54 => {
                // DEDUPE_SOM, REPORT_EXHAUST and both CHECK_MED_LIT forms.
                swap::<4>(p, 4..16)?;
                16
            }
            DEDUPE_AND_REPORT => {
                swap::<4>(p, 4..20)?;
                24
            }
            SQUASH_GROUPS => {
                swap::<8>(p, 8..16)?;
                16
            }
            _ => return None,
        };
        p = p.get_mut(size..)?;
    }
}
