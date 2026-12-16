// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The floating literal can trigger an output queue instead of reporting
//! itself. Recognize one exact repeat of a single literal byte, with no
//! other trigger, reporting path or end-of-data behavior.

use super::super::super::MAX_LENGTH;
use super::super::{direct, mpv};
use super::u32_at;

pub(super) struct Suffix {
    pub(super) id: u32,
    pub(super) width: u32,
    pub(super) state_size: u32,
    class: [bool; 256],
    chained: bool,
}

impl Suffix {
    pub(super) fn read(code: &[u8], h: &[u8], queue: usize, init: usize) -> Option<Self> {
        let once = h[6] == 1;
        let index = u32_at(h, 132)? as usize;
        let pc = u32_at(code, index)? as usize;
        let mut report = code.get(pc..index)?;
        if once {
            // The MPV callback starts with CATCH_UP_MPV. There is
            // no other active output queue to catch up.
            if report.first()? != &21 {
                return None;
            }
            report = report.get(8..)?;
        }
        let (id, bytes) = direct(report, once)?;
        let q = code.get(queue..init)?;
        let at = u32_at(q, 0)? as usize;
        let next = u32_at(q, 20)? as usize;
        let region = code.get(at..next)?;
        let n = region.get(..u32_at(region, 4)? as usize)?;
        // One LBR suffix, or an MPV activated by REPORT_CHAIN with
        // an empty ordinary top range and a single exhaustion key.
        if pc != 512
            || report.len() != bytes + 4
            || at != (index + 4).next_multiple_of(64)
            || region.len() != n.len().next_multiple_of(64)
            || u32_at(h, 136)? != 1
            || h[140..148] != [0; 8]
            || u32_at(h, 148)? != 1
            || u32_at(h, 404)? != 1
            || u32_at(h, 396)? != u32::from(once)
            || u32_at(h, 400)? != u32::from(once)
            || u32_at(q, 4)? != u32_at(h, 368)?
            || u32_at(q, 8)? != 0
            || q.get(16..19)? != [0; 3]
        {
            return None;
        }
        let width = u32_at(n, 36)?;
        if !(1..=MAX_LENGTH as u32).contains(&width) {
            return None;
        }
        let class = if once {
            let keys = queue.checked_sub(8)?;
            if u32_at(q, 12)? as usize != keys
                || code.get(keys..queue)? != [0, 0, 0, 0, 255, 255, 255, 255]
            {
                return None;
            }
            mpv::triggered(n, pc, width)?
        } else {
            if u32_at(q, 12)? != 0 {
                return None;
            }
            lbr(n, pc, width)?
        };
        Some(Self {
            id,
            width,
            class,
            state_size: u32_at(n, 28)?,
            chained: once,
        })
    }

    pub(super) fn look(&self) -> u32 {
        if self.chained {
            0
        } else if self.width == 1 {
            16
        } else if self.width <= 8 {
            40
        } else {
            80
        }
    }

    pub(super) fn check(&self, p: &[u8], nocase: bool) -> Option<u8> {
        let byte = self.class.iter().position(|&b| b)? as u8;
        let mask = if nocase && byte.is_ascii_alphabetic() {
            0xdf
        } else {
            0xff
        };
        // Every accepted byte must be reproduced by the recovered
        // literal, including both cases if ASCII folding is active.
        if self
            .class
            .iter()
            .enumerate()
            .any(|(b, &yes)| yes != ((b as u8 & mask) == byte))
        {
            return None;
        }
        let t = p.get(72 + self.look() as usize..)?;
        if self.chained {
            // MQE_TOP_FIRST, no squash distance. handleTopN ignores a
            // retrigger while active. For SINGLEMATCH this is exact:
            // either the old repeat reports first or both die on the
            // same byte outside the class.
            if u32_at(t, 0)? != 30 || u32_at(t, 4)? != 4 || t.get(8..16)? != [0; 8] {
                return None;
            }
        } else {
            // CHECK_BYTE or CHECK_MASK at relative offset zero. Check
            // every lane, including unused lanes, so lookahead cannot
            // suppress any successful suffix or read past its end.
            let look = p.get(48..)?;
            if self.width == 1 {
                if look.get(..4)? != [11, mask, byte, 0]
                    || u32_at(look, 4)? != 0
                    || u32_at(look, 8)? != 56
                {
                    return None;
                }
            } else {
                let (and, cmp) = if self.width <= 8 {
                    if u32_at(look, 0)? != 9
                        || look.get(24..36)? != [0; 12]
                        || u32_at(look, 36)? != 80
                    {
                        return None;
                    }
                    (&look[8..16], &look[16..24])
                } else {
                    // CHECK_MASK_32 can inspect just the first 32 bytes
                    // of a longer repeat. Its unused lanes are zero.
                    if look.first()? != &10
                        || look.get(68..76)? != [0; 8]
                        || u32_at(look, 76)? != 120
                    {
                        return None;
                    }
                    (&look[1..33], &look[33..65])
                };
                for (i, (&a, &b)) in and.iter().zip(cmp).enumerate() {
                    if (a, b)
                        != if i < self.width as usize {
                            (mask, byte)
                        } else {
                            (0, 0)
                        }
                    {
                        return None;
                    }
                }
            }
            // TRIGGER_SUFFIX(queue 0, MQE_TOP).
            if u32_at(t, 0)? != 27 || u32_at(t, 4)? != 0 || u32_at(t, 8)? != 2 {
                return None;
            }
        }
        Some(byte)
    }
}

fn lbr(n: &[u8], pc: usize, width: u32) -> Option<[bool; 256]> {
    let m = n.get(64..)?;
    let offset = u32_at(m, 0)? as usize;
    let repeat = m.get(offset..)?;
    // Every top survives independently until its exact repeat
    // count. A nonmatching byte clears all outstanding tops.
    if u32_at(n, 0)? != 0
        || n[9..20] != [0; 11]
        || u32_at(n, 20)? != width
        || u32_at(n, 24)? != 24
        || u32_at(n, 28)? != super::exact_repeat(repeat, width)?
        || u32_at(n, 32)? != width
        || u32_at(n, 40)? != 0
        || u32_at(m, 4)? as usize != pc
    {
        return None;
    }
    match (n[8], offset) {
        (13, 12) => Some(std::array::from_fn(|b| b == m[8] as usize)), // NVERM
        (14, 48) => Some(std::array::from_fn(|b| {
            m[16 + (b & 15)] & m[32 + (b >> 4)] == 0
        })), // SHUFTI escapes
        _ => None,
    }
}
