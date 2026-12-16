// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Decode the serialized hs_database header from database.c. Only translate
//! Rose programs whose complete match conditions can be recovered. Never
//! execute native bytecode or turn serialized offsets into pointers.
use super::{checksum::crc32c_update, CompiledDatabase, Error, Ext, Flag, Pattern, ScanMode};

mod anchored;
mod anchored_end;
mod big_endian;
mod dedupe;
mod delay;
mod end;
mod fdr;
mod guarded;
mod limex;
mod long;
mod lookaround;
mod mcsheng;
mod mpv;
mod sheng;
mod som;
mod suffix;
use dedupe::Dedupe;
use delay::{Delays, PUSH_DELAYED};

const ROSE_HEADER: usize = 472;
const MAGIC: [u8; 4] = [0xdb; 4];
const VERSION: u32 = 0x0504_0d00;
// The native serializer charges sizeof(hs_database) but writes the bytecode
// immediately after the eight header words, leaving alignment space at EOF.
const DATABASE_SIZE: usize = 104;
const HEADER: usize = 32;

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..)?.get(..4)?.try_into().ok()?,
    ))
}

/// Metadata from an original Vectorscan 5.4.13 database.
/// Header inspection also works for engines that Rust cannot import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeDatabaseInfo {
    pub mode: ScanMode,
    /// Instruction set reported by the original compiler.
    pub features: &'static str,
}

impl NativeDatabaseInfo {
    pub fn has_magic(bytes: &[u8]) -> bool {
        bytes.starts_with(&MAGIC)
    }

    /// Validate the framing and original CRC before reading the Rose header.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode(bytes, false).map(|(info, _)| info)
    }

    fn decode(bytes: &[u8], importing: bool) -> Result<(Self, bool), Error> {
        const NO_AVX2: u64 = 4 << 13;
        const NO_AVX512: u64 = 8 << 13;
        const NO_AVX512VBMI: u64 = 16 << 13;

        let invalid = || Error::from(-1);
        if !Self::has_magic(bytes) || bytes.len() < DATABASE_SIZE {
            return Err(invalid());
        }
        // The magic is byte-symmetric. Only the exact version determines
        // the producer's byte order, independently of the host reading it.
        let big = match u32_at(bytes, 4) {
            Some(VERSION) => false,
            Some(v) if v == VERSION.swap_bytes() => true,
            _ => return Err(Error::from(-5)),
        };
        let word = |data: &[u8], at| u32_at(data, at).map(|v| if big { v.swap_bytes() } else { v });
        let n = bytes.len() - DATABASE_SIZE;
        if word(bytes, 8) != u32::try_from(n).ok() || n < 16 {
            return Err(invalid());
        }
        // As in db_check_platform, validate the complete platform word
        // before the CRC on import only. Rust rebuilds supported programs
        // for the host, so any combination of known SIMD bits is portable.
        let platform = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
        let platform = if big { platform.swap_bytes() } else { platform };
        if importing && platform & !(NO_AVX2 | NO_AVX512 | NO_AVX512VBMI) != 0 {
            return Err(Error::from(-6));
        }
        let code = &bytes[HEADER..HEADER + n];
        let crc = if big {
            big_endian::checksum(code)
        } else {
            crc32c_update(0, code)
        };
        if word(bytes, 20) != Some(crc) {
            return Err(invalid());
        }
        let features = if platform & NO_AVX512VBMI == 0 {
            "AVX512VBMI"
        } else if platform & NO_AVX512 == 0 {
            "AVX512"
        } else if platform & NO_AVX2 == 0 {
            "AVX2"
        } else {
            ""
        };
        let mode = match word(code, 12) {
            Some(1) => ScanMode::BLOCK,
            Some(2) => ScanMode::STREAM,
            Some(4) => ScanMode::VECTORED,
            _ => return Err(invalid()),
        };
        Ok((Self { mode, features }, big))
    }
}

pub(in crate::rust) fn restore(bytes: &[u8]) -> Result<CompiledDatabase, Error> {
    let (info, big) = NativeDatabaseInfo::decode(bytes, true)?;
    let mut mode = info.mode;
    let mut code = &bytes[HEADER..HEADER + (bytes.len() - DATABASE_SIZE)];
    let normalized;
    if big {
        normalized = big_endian::normalize(code).ok_or_else(|| Error::from(-1))?;
        code = &normalized;
    }
    if mode == ScanMode::STREAM {
        mode |= match code[8] {
            // The pure literal API permits leftmost starts without an
            // explicit SOM horizon. Each start follows from its fixed length.
            0 => ScanMode::empty(),
            2 => ScanMode::SOM_SMALL,
            4 => ScanMode::SOM_MEDIUM,
            8 => ScanMode::SOM_LARGE,
            _ => return Err(Error::from(-1)),
        };
    }
    if code[4] == 0 && u32_at(code, 88).is_some_and(|off| off != 0) {
        if u32_at(code, 96).is_some_and(|off| off != 0) {
            return guarded::decode(code, mode).ok_or_else(|| Error::from(-1));
        }
        return anchored::decode(code, mode).ok_or_else(|| Error::from(-1));
    }
    if code[4] == 0 && u32_at(code, 92).is_some_and(|off| off != 0) {
        return suffix::decode(code, mode)
            .or_else(|| limex::guarded_end(code, mode))
            .ok_or_else(|| Error::from(-1));
    }
    if code[4] == 0 && u32_at(code, 396) == Some(1) {
        return mpv::chain::decode(code, mode).ok_or_else(|| Error::from(-1));
    }
    if code[4] == 2 {
        if !big && code[7] == 1 {
            return som::decode(code, mode).ok_or_else(|| Error::from(-1));
        }
        // With the MPV in queue zero, outfixBeginQueue points to one.
        if u32_at(code, 396) == Some(1) {
            return mpv::decode(code, mode).ok_or_else(|| Error::from(-1));
        }
        return limex::decode(code, mode)
            .or_else(|| sheng::decode(code, mode))
            .ok_or_else(|| Error::from(-1));
    }
    let (patterns, ext, literal) = literals(code, mode).ok_or_else(|| Error::from(-1))?;
    CompiledDatabase::compile(patterns, ext, mode, literal)
}

// RoseEngine in rose_internal.h, the 64-byte rounded HWLM header in
// hwlm_internal.h and the 32-byte noodTable in noodle_internal.h.
fn literals(code: &[u8], mode: ScanMode) -> Option<(Vec<Pattern>, Vec<Ext>, bool)> {
    const FULL_ROSE: u8 = 0;
    const PURE_LITERAL: u8 = 1;
    const NOODLE: u8 = 16;
    const HWLM_HEADER: usize = 256;
    const FDR: u8 = 12;
    // Exclude any extra source of reports, guards or state. FULL_ROSE
    // is also used for long literals with a stream history table.
    let header = code.get(..ROSE_HEADER)?;
    let count = u32_at(header, 388)? as usize;
    if !matches!(header[4], PURE_LITERAL | FULL_ROSE)
        || u32_at(code, 256)? as usize != code.len()
        || !(1..=super::MAX_PATTERNS).contains(&count) || count > code.len()/16
        || header[1..4] != [0; 3]
        || header[5] != 0
        || header[24..44] != [0; 20] // logical keys
        || u32_at(header, 56)? != 0
        || header[64..84] != [0; 20]
        || header[88..96] != [0; 8] // anchored and EOD matchers
        || u32_at(header, 104)? != 0 // small-block matcher
        || header[144..160] != [0; 16] // NFA queues
        || header[176..200] != [0; 24] // leftfixes and EOD programs
        || header[376..388] != [0; 12] // boundary reports
        || u32_at(code, 240)? != 1 || u32_at(code, 248)? != 1
    {
        return None;
    }
    let floating = u32_at(code, 96)? as usize;
    let hwlm = code.get(floating..)?;
    if floating < 512 || !floating.is_multiple_of(64) {
        return None;
    }
    let table = hwlm.get(HWLM_HEADER..)?;
    let mut fragments = match hwlm[0] {
        NOODLE => vec![noodle(table)?],
        FDR => fdr::confirmations(table, count)?,
        _ => return None,
    };
    let long_table = u32_at(code, 108)? as usize;
    let delay_count = u32_at(code, 260)? as usize;
    let history = u32_at(code, 16)? as usize;
    let mut keys = Dedupe::new(code, floating)?;
    // Rose lays out the programs and strings first, then the optional
    // long-literal table, inverse dedupe keys and aligned HWLM matcher.
    let key_start = if keys.is_empty() {
        floating
    } else {
        u32_at(code, 52)? as usize
    };
    let limit = if long_table == 0 {
        key_start
    } else {
        if mode == ScanMode::BLOCK || long_table >= key_start {
            return None;
        }
        long_table
    };
    if (header[4] == FULL_ROSE) != (long_table != 0 || delay_count != 0) {
        return None;
    }
    let mut delays = Delays::new(code, floating, limit, mode, delay_count, count)?;
    // A fixed-width lookaround can refine a Noodle key or several
    // disjoint confirmations sharing the same Rose program.
    if header[0] == 0
        && header[4] == PURE_LITERAL
        && keys.is_empty()
        && (hwlm[0] == NOODLE || count == fragments.len())
        && count <= 256
    {
        if let Some((pattern, ext)) = lookaround::pattern(&code[..limit], &fragments, table, mode) {
            return Some((vec![pattern], ext.into_iter().collect(), false));
        }
    }
    if hwlm[0] == FDR {
        fdr::check_width(table, &fragments)?;
    }
    if !keys.is_empty() && hwlm[0] == FDR && u32_at(table, 0)? == 0 {
        dedupe::inclusions(code.get(..limit)?, &mut fragments)?;
    }
    let mut patterns = Vec::with_capacity(count);
    let mut min = usize::MAX;
    let mut max = 0;
    let mut som = false;
    let mut total = 0usize;
    let mut exhausted = std::collections::HashMap::new();
    let mut literals = 0;
    let mut bounds = None;
    for fragment in fragments {
        literals += fragment.visit(
            code.get(..limit)?,
            (long_table != 0).then_some(history),
            &mut delays,
            &mut keys,
            &mut bounds,
            |literal, report| {
                total = total.checked_add(literal.len())?;
                // Avoid expansion through repeated references to shared strings.
                if total > code.len()
                    || patterns.len() >= code.len() / 16
                    || patterns.len() >= super::MAX_PATTERNS
                {
                    return None;
                }
                min = min.min(literal.len());
                max = max.max(literal.len());
                som |= report.flags.contains(Flag::SOM_LEFTMOST);
                if let Some(key) = report.exhaustion {
                    if exhausted
                        .insert(key, report.id)
                        .is_some_and(|id| id != report.id)
                    {
                        return None;
                    }
                }
                patterns.push(Pattern::new(
                    literal.to_vec(),
                    report.flags,
                    Some(report.id),
                ));
                Some(())
            },
        )?;
    }
    if literals + 2 * delay_count != count || delays.pending.iter().any(|&v| v) || !keys.complete()
    {
        return None;
    }
    if bounds.is_some() {
        if count != 1 || hwlm[0] != NOODLE || patterns.len() != 1 || delay_count != 0 {
            return None;
        }
        min = min.checked_add(u32_at(header, 224)? as usize)?;
    }
    if long_table != 0 {
        long::validate(code, long_table, key_start, history, &patterns)?;
    }
    // Only delayed words contribute to block history. In stream
    // mode, non-delayed literal confirmations require history too.
    let required = if mode == ScanMode::BLOCK {
        delays.history
    } else {
        max - 1
    };
    if (long_table == 0 && history != required)
        || history >= max
        || u32_at(code, 280)? as usize != delays.history
        || delays.history > history
        || u32_at(code, 116)? as usize != min
        || u32_at(code, 200)? as usize != min
        || u32_at(code, 204)? as usize != min
        || u32_at(code, 232)? as usize != min
        || code[6] != u8::from(patterns.iter().all(|p| p.flags.contains(Flag::SINGLEMATCH)))
        || code[7] != u8::from(som)
        || u32_at(code, 20)? as usize != exhausted.len()
        || exhausted.keys().any(|&key| key as usize >= exhausted.len())
    {
        return None;
    }
    Some((patterns, bounds.into_iter().collect(), true))
}

struct Fragment<'a> {
    value: &'a [u8],
    mask: &'a [u8],
    entry: usize,
    nocase: Option<bool>,
    no_repeat: bool,
    bucket: u8,
    included: bool,
}

fn noodle(table: &[u8]) -> Option<Fragment<'_>> {
    let table = table.get(..32)?;
    let len = usize::from(table[24]);
    let key = usize::from(table[25]);
    if !(1..=8).contains(&len)
        || !(len.min(2)..=len).contains(&key)
        || table[26] > 1
        || table[27] != u8::from(len == 1)
        // Both block and stream confirmation compare the whole u64.
        // make_u64a_mask zeroes every byte beyond the declared length.
        || table[8 + len..16].iter().chain(&table[16 + len..24]).any(|&b| b != 0)
    {
        return None;
    }
    let value = &table[16..16 + len];
    if table[28] != value[len - key] || table[29] != value.get(len - key + 1).copied().unwrap_or(0)
    {
        return None;
    }
    Some(Fragment {
        value,
        mask: &table[8..8 + len],
        entry: u32_at(table, 0)? as usize,
        nocase: Some(table[26] != 0),
        no_repeat: false,
        bucket: 0,
        included: false,
    })
}

impl Fragment<'_> {
    // cmpForward folds only the input. A caseless confirmation,
    // including any bytes before the HWLM suffix, is stored uppercase.
    fn confirmation<'a>(
        &self,
        code: &'a [u8],
        start: usize,
        width: usize,
        nocase: bool,
    ) -> Option<&'a [u8]> {
        let full = code.get(start..self.entry)?.get(..width)?;
        if !full.ends_with(self.value) || (nocase && full.iter().any(u8::is_ascii_lowercase)) {
            return None;
        }
        Some(full)
    }

    // One suffix can trigger multiple complete strings. One string can
    // report several IDs. Each failing string check must branch to the
    // next check or to END, never into a sequence of reports.
    fn visit(
        self,
        code: &[u8],
        long_history: Option<usize>,
        delays: &mut Delays,
        keys: &mut Dedupe,
        bounds: &mut Option<Ext>,
        mut emit: impl FnMut(&[u8], Report) -> Option<()>,
    ) -> Option<usize> {
        const LONG: u8 = 51;
        const LONG_NOCASE: u8 = 52;
        const MEDIUM: u8 = 53;
        const MEDIUM_NOCASE: u8 = 54;
        const CLEAR_WORK_DONE: u8 = 55;
        if self.entry < ROSE_HEADER || !self.entry.is_multiple_of(8) {
            return None;
        }
        let mut program = code.get(self.entry..)?;
        let mut count = 0;
        loop {
            let (literal, nocase, skip, mut size) = match *program.first()? {
                op @ (LONG | LONG_NOCASE | MEDIUM | MEDIUM_NOCASE) => {
                    let width = u32_at(program, 8)? as usize;
                    let start = u32_at(program, 4)? as usize;
                    if ((op <= LONG_NOCASE)
                        != long_history.is_some_and(|n| width.saturating_sub(1) > n))
                        || self.value.len() != 8
                        || !(9..=super::MAX_LENGTH).contains(&width)
                        || start < ROSE_HEADER
                    {
                        return None;
                    }
                    let nocase = matches!(op, LONG_NOCASE | MEDIUM_NOCASE);
                    (
                        self.confirmation(code, start, width, nocase)?,
                        nocase,
                        Some(u32_at(program, 12)? as usize),
                        16,
                    )
                }
                _ if count == 0 => (
                    self.value,
                    self.nocase.unwrap_or_else(|| self.mask.contains(&0xdf)),
                    None,
                    0,
                ),
                _ => return None,
            };
            self.check_mask(nocase)?;
            if matches!(*program.get(size)?, CHECK_LIT_EARLY | CHECK_BOUNDS) {
                let (mut r, ext, len) = bounded(program.get(size..)?, code, literal.len())?;
                if count != 0
                    || skip.is_some_and(|jump| jump != size + len)
                    || (self.no_repeat && r.exhaustion.is_none())
                {
                    return None;
                }
                if nocase {
                    r.flags |= Flag::CASELESS;
                }
                *bounds = Some(ext);
                emit(literal, r)?;
                return Some(1);
            }
            while program.get(size) == Some(&PUSH_DELAYED) {
                delays.push(code, &program[size..], literal, nocase, keys, &mut emit)?;
                size += 8;
            }
            count += 1;
            let mut only_exhaustible = true;
            loop {
                let p = program.get(size..)?;
                let mut report = keys.read(p, literal.len() as u32)?;
                if self.no_repeat && report.exhaustion.is_none() {
                    return None;
                }
                only_exhaustible &= report.exhaustion.is_some();
                if nocase {
                    report.flags |= Flag::CASELESS;
                }
                size += report.bytes;
                emit(literal, report)?;
                if p[0] == FINAL_REPORT
                    || !matches!(
                        *program.get(size)?,
                        SOM_FROM_REPORT
                            | REPORT
                            | DEDUPE_AND_REPORT
                            | FINAL_REPORT
                            | CHECK_EXHAUSTED
                    )
                {
                    break;
                }
            }
            if self.included {
                // Already checked by dedupe::inclusions.
                size += 8;
            }
            let squash = program.get(size) == Some(&SQUASH_GROUPS);
            if squash {
                let rest = program.get(size..)?;
                if !only_exhaustible
                    || rest.get(8..16)? != (u64::MAX - 1).to_le_bytes()
                    || !matches!(*rest.get(16)?, 0 | CLEAR_WORK_DONE)
                {
                    return None;
                }
                size += 16;
            }
            if skip.is_some_and(|offset| offset != size) {
                return None;
            }
            program = program.get(size..)?;
            let clear = program.first()? == &CLEAR_WORK_DONE;
            if (clear || (squash && count != 1))
                && (!squash
                    || skip.is_none()
                    || code[6] != 1
                    || u32_at(code, 20)? != 1
                    || keys.is_empty())
            {
                return None;
            }
            if clear {
                // A fragment shared by several long words clears the
                // work flag between guarded reports. Squashing is safe
                // here because every word exhausts the same ID.
                program = program.get(8..)?;
                if !matches!(
                    *program.first()?,
                    LONG | LONG_NOCASE | MEDIUM | MEDIUM_NOCASE
                ) {
                    return None;
                }
            }
            if program.first()? == &0 {
                return Some(count);
            }
        }
    }

    fn check_mask(&self, nocase: bool) -> Option<()> {
        if self.nocase.is_some_and(|flag| flag != nocase) {
            return None;
        }
        for (&b, &mask) in self.value.iter().zip(self.mask) {
            let expected = if nocase && b.is_ascii_alphabetic() {
                0xdf
            } else {
                0xff
            };
            if mask != expected || b & mask != b {
                return None;
            }
        }
        Some(())
    }
}

struct Report {
    id: u32,
    flags: Flag,
    exhaustion: Option<u32>,
    bytes: usize,
}

// Only accept these complete straight-line programs from rose_program.h.
const CHECK_LIT_EARLY: u8 = 2;
const CHECK_BOUNDS: u8 = 5;
const SOM_FROM_REPORT: u8 = 24;
const REPORT: u8 = 33;
const DEDUPE_AND_REPORT: u8 = 37;
const FINAL_REPORT: u8 = 38;
const CHECK_EXHAUSTED: u8 = 39;
const SQUASH_GROUPS: u8 = 43;
fn report(p: &[u8], width: u32) -> Option<Report> {
    report_at(p, width, 0)
}

// A single floating literal may have absolute end-offset guards
// (rose_program.h, program_runtime.c). CHECK_LIT_EARLY jumps past
// group exhaustion. CHECK_BOUNDS skips exactly the report and may
// reach SQUASH_GROUPS only after the last possible match has passed.
fn bounded(p: &[u8], h: &[u8], width: usize) -> Option<(Report, Ext, usize)> {
    let early = *p.first()? == CHECK_LIT_EARLY;
    let start = if early { 16 } else { 0 };
    let b = p.get(start..)?;
    if *b.first()? != CHECK_BOUNDS
        || u32_at(h, 388)? != 1
        || h.get(212..220)? != [0; 8]
        || u32_at(h, 208)? != u32::MAX
    {
        return None;
    }
    let min_offset = u64::from_le_bytes(b.get(8..16)?.try_into().ok()?);
    let max = u64::from_le_bytes(b.get(16..24)?.try_into().ok()?);
    let limit = u32_at(h, 220)?;
    let shift = u32_at(h, 224)?;
    if max < min_offset.max(width as u64)
        || (limit != u32::MAX && u64::from(limit) != max)
        || (early
            && (u64::from(u32_at(p, 4)?) != min_offset
                || min_offset != width as u64 + u64::from(shift)))
        || (!early && shift != 0)
    {
        return None;
    }
    let tail = b.get(32..)?;
    if !matches!(
        *tail.first()?,
        FINAL_REPORT | CHECK_EXHAUSTED | SOM_FROM_REPORT
    ) {
        return None;
    }
    // SOM_EXTERNAL_CALLBACK_ABS(0) agrees with a relative start only
    // when the guard fixes the end at exactly this literal's width.
    let r = if *tail.first()? == SOM_FROM_REPORT && u32_at(tail, 8)? == 12 {
        if min_offset != width as u64 || max != min_offset {
            return None;
        }
        fixed_som(tail, 12, 0)?
    } else {
        report(tail, width as u32)?
    };
    if u32_at(b, 24)? as usize != 32 + r.bytes {
        return None;
    }
    let mut end = start + 32 + r.bytes;
    if p.get(end) == Some(&SQUASH_GROUPS) {
        if r.exhaustion.is_none()
            || (!early && min_offset > width as u64)
            || p.get(end + 8..end + 16)? != (u64::MAX - 1).to_le_bytes()
        {
            return None;
        }
        end += 16;
    }
    if *p.get(end)? != 0 || (early && u32_at(p, 8)? as usize != end) {
        return None;
    }
    Some((
        r,
        Ext {
            min_offset,
            max_offset: (max != u64::MAX).then_some(max),
            ..Ext::default()
        },
        end,
    ))
}

// Unadjusted single-ID program with at most one exhaustion key.
fn direct(p: &[u8], once: bool) -> Option<(u32, usize)> {
    let r = report(p, 0)?;
    (*p.first()? == if once { CHECK_EXHAUSTED } else { FINAL_REPORT }
        && r.exhaustion == once.then_some(0)
        && *p.get(r.bytes)? == 0)
        .then_some((r.id, r.bytes))
}

// A word assertion after a non-word byte can have a single adjusted
// consuming report and no EOD program. Keep this case local to untagged
// single-report outfixes. The table decoder verifies its entire byte class.
fn outfix_report(p: &[u8], single: bool) -> Option<(Report, bool)> {
    if let Some(r) = report(p, 0) {
        return Some((r, false));
    }
    if !single || !matches!(*p.first()?, REPORT | FINAL_REPORT | CHECK_EXHAUSTED) {
        return None;
    }
    Some((report_at(p, 0, u32::MAX)?, true))
}

fn report_at(p: &[u8], width: u32, adjust: u32) -> Option<Report> {
    const REPORT_EXHAUST: u8 = 34;
    match *p.first()? {
        // A normal ID in a database that also tracks starts. An invalid
        // dkey means no deduplication log is required for this report.
        DEDUPE_AND_REPORT
            if *p.get(1)? == 0
                && u32_at(p, 4)? == u32::MAX
                && u32_at(p, 12)? == 0
                && u32_at(p, 16)? == 24 =>
        {
            Some(Report {
                id: u32_at(p, 8)?,
                flags: Flag::empty(),
                exhaustion: None,
                bytes: 24,
            })
        }
        REPORT | FINAL_REPORT if u32_at(p, 8)? == adjust => Some(Report {
            id: u32_at(p, 4)?,
            flags: Flag::empty(),
            exhaustion: None,
            bytes: 16,
        }),
        CHECK_EXHAUSTED
            if u32_at(p, 8)? == 32
                && *p.get(16)? == REPORT_EXHAUST
                && u32_at(p, 24)? == adjust
                && u32_at(p, 28)? == u32_at(p, 4)? =>
        {
            Some(Report {
                id: u32_at(p, 20)?,
                flags: Flag::SINGLEMATCH,
                exhaustion: Some(u32_at(p, 4)?),
                bytes: 32,
            })
        }
        SOM_FROM_REPORT => fixed_som(p, 1, width),
        _ => None,
    }
}

// Fixed relative or absolute callback from som/som_operation.h,
// followed by DEDUPE_SOM and REPORT_SOM for exactly the same ID.
fn fixed_som(p: &[u8], kind: u32, offset: u32) -> Option<Report> {
    fixed_som_key(p, kind, offset, u32::MAX)
}

fn fixed_som_key(p: &[u8], kind: u32, offset: u32, key: u32) -> Option<Report> {
    fixed_som_adjusted(p, kind, offset, key, 0)
}

fn fixed_som_adjusted(p: &[u8], kind: u32, offset: u32, key: u32, adjust: u32) -> Option<Report> {
    const DEDUPE_SOM: u8 = 29;
    const REPORT_SOM: u8 = 35;
    if *p.first()? != SOM_FROM_REPORT
        || u32_at(p, 8)? != kind
        || u32_at(p, 16)? != offset
        || u32_at(p, 20)? != 0
        || *p.get(24)? != DEDUPE_SOM
        || *p.get(25)? != 0
        || u32_at(p, 28)? != key
        || u32_at(p, 32)? != adjust
        || u32_at(p, 36)? != 32
        || *p.get(40)? != REPORT_SOM
        || u32_at(p, 44)? != u32_at(p, 12)?
        || u32_at(p, 48)? != adjust
    {
        return None;
    }
    Some(Report {
        id: u32_at(p, 44)?,
        flags: Flag::SOM_LEFTMOST,
        exhaustion: None,
        bytes: 56,
    })
}
