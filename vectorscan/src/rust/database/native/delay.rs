// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A literal with a short extension may share its prefix's HWLM entry.
//! Reconstruct the extension only for an unconditional delayed byte check.
use super::{u32_at, Dedupe, Flag, Report, ScanMode, ROSE_HEADER};

pub(super) const PUSH_DELAYED: u8 = 18;
const CHECK_GROUPS: u8 = 3;
const CHECK_BYTE: u8 = 11;

pub(super) struct Delays {
    index: usize,
    pub(super) history: usize,
    pub(super) pending: Vec<bool>,
}

impl Delays {
    pub(super) fn new(
        code: &[u8],
        floating: usize,
        program_limit: usize,
        mode: ScanMode,
        count: usize,
        literals: usize,
    ) -> Option<Self> {
        let small_write = u32_at(code, 84)? as usize;
        let rebuild = u32_at(code, 100)? as usize;
        let index = u32_at(code, 140)? as usize;
        if count == 0 {
            if small_write != 0 || rebuild != 0 || index != 0 {
                return None;
            }
        } else {
            // Only the pure literal compiler permits us to regenerate the
            // short-write and history-rebuild tables from these words.
            if code[0] != 1
                || count > literals / 2
                || index < ROSE_HEADER
                || index.checked_add(4 * count)? > program_limit
            {
                return None;
            }
            let (aux, other) = if mode == ScanMode::BLOCK {
                (small_write, rebuild)
            } else {
                (rebuild, small_write)
            };
            if other != 0
                || aux <= floating
                || aux >= code.len()
                || aux % 64 != 0
                || u32_at(code, 276)? != u32::MAX
            {
                return None;
            }
        }
        Some(Self {
            index,
            history: 0,
            pending: vec![true; count],
        })
    }

    pub(super) fn push(
        &mut self,
        code: &[u8],
        push: &[u8],
        literal: &[u8],
        nocase: bool,
        keys: &mut Dedupe,
        emit: &mut impl FnMut(&[u8], Report) -> Option<()>,
    ) -> Option<()> {
        let id = u32_at(push, 4)? as usize;
        if push[1] != 1 || !std::mem::take(self.pending.get_mut(id)?) {
            return None;
        }
        let entry = u32_at(code, self.index + 4 * id)? as usize;
        if entry < ROSE_HEADER || !entry.is_multiple_of(8) {
            return None;
        }
        let program = code.get(entry..self.index)?;
        if program.first()? != &CHECK_GROUPS || program.get(8..16)? != 1u64.to_le_bytes() {
            return None;
        }
        let check = program.get(16..)?;
        let tail = *check.get(2)?;
        let mask = if nocase && tail.is_ascii_alphabetic() {
            0xdf
        } else {
            0xff
        };
        if check[0] != CHECK_BYTE
            || check[1] != mask
            || tail & mask != tail
            || check[3] != 0
            || u32_at(check, 4)? != u32::MAX
        {
            return None;
        }
        self.history = self.history.max(literal.len());
        let mut word = literal.to_vec();
        word.push(tail);
        let mut result = keys.read(check.get(16..)?, word.len() as u32)?;
        let end = 16 + result.bytes;
        if u32_at(check, 8)? as usize != end || check.get(end)? != &0 {
            return None;
        }
        if nocase {
            result.flags |= Flag::CASELESS;
        }
        emit(&word, result)
    }
}
