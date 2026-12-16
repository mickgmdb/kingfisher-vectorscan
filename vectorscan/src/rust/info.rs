// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Expression analysis corresponding to ng_expr_info.cpp, ng_extparam.cpp
//! and ng_fuzzy.cpp. Widths are in bytes. A boundary assertion can require
//! lookahead without contributing a byte to the reported match.

use super::{database, parser, Ext};
use crate::{Error, Flag, ScanMode};
use regex_syntax::hir::{Class, Hir, HirKind, Look};

pub const MAX_LENGTH: usize = database::MAX_LENGTH;
pub const MAX_PATTERNS: usize = database::MAX_PATTERNS;

/// Check the base scan mode and any stream precision bits.
pub fn validate_mode(mode: ScanMode) -> Result<(), &'static str> {
    let base = ScanMode::BLOCK | ScanMode::STREAM | ScanMode::VECTORED;
    let precision = mode & (ScanMode::SOM_SMALL | ScanMode::SOM_MEDIUM | ScanMode::SOM_LARGE);
    if !ScanMode::all().contains(mode) {
        return Err("Invalid parameter: unrecognised mode flags.");
    }
    if (mode & base).bits().count_ones() != 1 {
        return Err("Invalid parameter: mode must have one (and only one) of HS_MODE_BLOCK, HS_MODE_STREAM or HS_MODE_VECTORED set.");
    }
    if !precision.is_empty() && !mode.contains(ScanMode::STREAM) {
        return Err("Invalid parameter: the HS_MODE_SOM_HORIZON_ mode flags may only be set in streaming mode.");
    }
    if precision.bits().count_ones() > 1 {
        return Err("Invalid parameter: only one HS_MODE_SOM_HORIZON_ mode flag can be set.");
    }
    Ok(())
}

/// Check expression flags using the same rules for the safe and C APIs.
pub fn validate_flags(
    flags: Flag,
    mode: ScanMode,
    literal: bool,
    empty: bool,
) -> Result<(), &'static str> {
    if literal {
        let allowed = Flag::CASELESS | Flag::SINGLEMATCH | Flag::SOM_LEFTMOST;
        if flags.intersects(!allowed) {
            return Err("Only HS_FLAG_CASELESS, HS_FLAG_SINGLEMATCH and HS_FLAG_SOM_LEFTMOST are supported in literal API.");
        }
        if empty {
            return Err("Pure literal API doesn't support empty string.");
        }
    } else if flags.contains(Flag::COMBINATION) {
        let allowed = Flag::COMBINATION | Flag::QUIET | Flag::SINGLEMATCH;
        if !allowed.contains(flags) {
            return Err("only HS_FLAG_QUIET and HS_FLAG_SINGLEMATCH are supported in combination with HS_FLAG_COMBINATION.");
        }
    }
    if !Flag::all().contains(flags) {
        return Err("Unrecognised flag.");
    }
    if flags.contains(Flag::SOM_LEFTMOST) {
        if flags.contains(Flag::QUIET) {
            return Err("HS_FLAG_QUIET is not supported in combination with HS_FLAG_SOM_LEFTMOST.");
        }
        if flags.contains(Flag::SINGLEMATCH) {
            return Err(
                "HS_FLAG_SINGLEMATCH is not supported in combination with HS_FLAG_SOM_LEFTMOST.",
            );
        }
        if flags.contains(Flag::PREFILTER) {
            return Err(
                "HS_FLAG_PREFILTER is not supported in combination with HS_FLAG_SOM_LEFTMOST.",
            );
        }
        if !literal && mode == ScanMode::STREAM {
            return Err("To use a SOM expression flag in streaming mode, an SOM precision mode (e.g. HS_MODE_SOM_HORIZON_LARGE) must be specified.");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpressionInfo {
    pub min_width: u32,
    /// An unbounded maximum is represented by `u32::MAX`.
    pub max_width: u32,
    pub unordered_matches: bool,
    pub matches_at_eod: bool,
    pub matches_only_at_eod: bool,
}

// Track whether the byte before a trailing assertion can be a word
// character. The start of the input is a non-word character. At a floating
// start, the preceding byte is unconstrained.
const WORD: u8 = 1;
const NON_WORD: u8 = 2;
const HIGH: u8 = 4;
const EITHER: u8 = WORD | NON_WORD | HIGH;

#[derive(Clone, Copy, Default)]
struct Reports {
    prev: u8,
    delayed: bool,
    eod: bool,
    eod_only: bool,
}

impl Reports {
    fn after(prev: u8) -> Self {
        Self {
            prev,
            ..Self::default()
        }
    }

    fn union(self, other: Self) -> Self {
        Self {
            prev: self.prev | other.prev,
            delayed: self.delayed || other.delayed,
            eod: self.eod || other.eod,
            eod_only: self.eod_only && other.eod_only,
        }
    }

    // If a repetition can be omitted, a zero-width branch in its
    // body adds no reports. Its assertion is bypassed by the skip edge.
    fn consuming(self, hir: &Hir) -> Self {
        match hir.kind() {
            _ if hir.properties().maximum_len() == Some(0)
                && hir.properties().look_set().contains_word() =>
            {
                self
            }
            HirKind::Alternation(parts) => parts
                .iter()
                .map(|p| self.consuming(p))
                .reduce(Self::union)
                .unwrap_or(self),
            HirKind::Capture(c) if c.name.as_deref() != Some("__kfv_eod") => self.consuming(&c.sub),
            _ => self.advance(hir),
        }
    }

    // Only a *trailing* lookahead affects report ordering. Consuming
    // another character resolves all previously pending assertions.
    fn advance(self, hir: &Hir) -> Self {
        match hir.kind() {
            HirKind::Empty => self,
            HirKind::Literal(lit) => {
                let last = u32::from(*lit.0.last().unwrap());
                Self::after(word_range(last, last))
            }
            HirKind::Class(c) => Self::after(match c {
                Class::Bytes(b) => b
                    .iter()
                    .fold(0, |m, r| m | word_range(r.start().into(), r.end().into())),
                Class::Unicode(u) => u
                    .iter()
                    .fold(0, |m, r| m | word_range(r.start().into(), r.end().into())),
            }),
            HirKind::Look(Look::Start) => Self::after(NON_WORD),
            HirKind::Look(Look::StartLF | Look::StartCRLF) => Self {
                // A prior absolute start rules out the floating LF arm.
                delayed: self.prev != NON_WORD,
                ..Self::after(NON_WORD)
            },
            HirKind::Look(end @ (Look::End | Look::EndLF | Look::EndCRLF)) => Self {
                prev: self.prev,
                delayed: *end != Look::End && (!self.eod_only || self.delayed),
                eod: true,
                eod_only: *end == Look::End,
            },
            HirKind::Look(boundary) => {
                let eod_prev = match boundary {
                    Look::WordAsciiNegate | Look::WordUnicodeNegate => NON_WORD | HIGH,
                    _ => WORD,
                };
                Self {
                    delayed: true,
                    eod: self.prev & eod_prev != 0,
                    ..self
                }
            }
            HirKind::Capture(c) => {
                // ng_asserts.cpp lets high bytes stand for either word
                // class in UCP prefilter mode. Both directions therefore
                // take the same unconditional edge to accept.
                if matches!(
                    c.name.as_deref(),
                    Some("__kfv_ucp_boundary" | "__kfv_ucp_nonword")
                ) {
                    if self.prev == HIGH {
                        return self;
                    }
                    let mut reports = Self {
                        prev: self.prev & !HIGH,
                        ..self
                    }
                    .advance(&c.sub);
                    reports.prev = self.prev;
                    return reports;
                }
                let mut reports = self.advance(&c.sub);
                if c.name.as_deref() == Some("__kfv_eod") && (!self.eod_only || self.delayed) {
                    // '$' and '\Z' inspect a possible final newline.
                    reports.delayed = true;
                }
                reports
            }
            HirKind::Concat(parts) => parts.iter().fold(self, Self::advance),
            HirKind::Alternation(parts) => parts
                .iter()
                .map(|p| self.advance(p))
                .reduce(Self::union)
                .unwrap_or(self),
            HirKind::Repetition(rep) => {
                let next = if rep.min == 0 {
                    self.consuming(&rep.sub)
                } else {
                    self.advance(&rep.sub)
                };
                if rep.min == 0 {
                    self.union(next)
                } else {
                    next
                }
            }
        }
    }
}

pub(super) fn delayed(hir: &Hir) -> bool {
    Reports::after(EITHER).advance(hir).delayed
}

fn word_range(start: u32, end: u32) -> u8 {
    if start >= 128 {
        return HIGH;
    }
    for (lo, hi) in [(48, 57), (65, 90), (95, 95), (97, 122)] {
        if start <= hi && end >= lo {
            return if start >= lo && end <= hi {
                WORD
            } else {
                EITHER
            };
        }
    }
    NON_WORD
}

fn widths(hir: &Hir, edits: u32) -> (u64, u64) {
    let props = hir.properties();
    let min = props.minimum_len().unwrap_or(0) as u64;
    let max = props.maximum_len().map_or(u64::MAX, |n| n as u64);
    (
        min.saturating_sub(edits.into()),
        max.saturating_add(edits.into()),
    )
}

// A global minimum and maximum can overlap the requested interval while
// every individual alternative misses it. The graph compiler prunes such
// reports after computing the bounds returned by hs_expression_ext_info.
#[derive(Clone, Copy, Default)]
struct Branch {
    head: u64,
    tail: u64,
    max: u64,
    anchored: bool,
    suffix: Option<Reports>,
    prune_offsets: bool,
}

// A final LF vertex can receive edges from several alternatives.
// pruneUnmatchable tests its combined interval once, even when no
// individual arm spans that whole interval.
#[derive(Default)]
struct FinalLf {
    within_offset: bool,
    long_enough: bool,
}

fn strip_captures(mut h: &Hir) -> &Hir {
    while let HirKind::Capture(c) = h.kind() {
        if c.name.as_deref() == Some("__kfv_eod") {
            break;
        }
        h = &c.sub;
    }
    h
}

fn alternative(h: &Hir) -> bool {
    matches!(strip_captures(h).kind(), HirKind::Alternation(_))
}

const MAX_CUT_INTERVALS: usize = 32;
const WORD_MASK: u8 = 0b01;
const NON_WORD_MASK: u8 = 0b10;
const BOTH_MASK: u8 = WORD_MASK | NON_WORD_MASK;

#[derive(Clone, Copy, PartialEq, Eq)]
struct CutInterval {
    lo: u64,
    hi: u64,
    // Wordness of the boundary byte (first byte for entries, last byte
    // for exits); BOTH_MASK when unknown or bypassed.
    word: u8,
}

impl CutInterval {
    const ZERO: Self = Self {
        lo: 0,
        hi: 0,
        word: BOTH_MASK,
    };

    fn is_zero(self) -> bool {
        self.lo == 0 && self.hi == 0
    }
}

fn byte_word_mask(b: u8, ucp: bool) -> u8 {
    if b < 128 {
        if b.is_ascii_alphanumeric() || b == b'_' {
            WORD_MASK
        } else {
            NON_WORD_MASK
        }
    } else if ucp {
        BOTH_MASK
    } else {
        NON_WORD_MASK
    }
}

fn has_end_line_look(hir: &Hir) -> bool {
    let looks = hir.properties().look_set();
    looks.contains(Look::EndLF) || looks.contains(Look::EndCRLF)
}

fn has_line_look(hir: &Hir) -> bool {
    let looks = hir.properties().look_set();
    looks.contains(Look::StartLF)
        || looks.contains(Look::EndLF)
        || looks.contains(Look::StartCRLF)
        || looks.contains(Look::EndCRLF)
}

fn push_interval(out: &mut Vec<CutInterval>, iv: CutInterval) {
    if let Some(existing) = out.iter_mut().find(|e| e.lo == iv.lo && e.hi == iv.hi) {
        existing.word |= iv.word;
    } else {
        out.push(iv);
    }
}

fn pool_intervals(out: &mut Vec<CutInterval>, lo: u64, hi: u64) {
    if out.len() > MAX_CUT_INTERVALS {
        out.clear();
        out.push(CutInterval {
            lo,
            hi,
            word: BOTH_MASK,
        });
    }
}

// ComponentRepeat::postSubNotePositionHook lowers (?:sub?){min, max}
// into (?:sub){0, max} when sub has no position flags.
fn flatten_repeat(r: &regex_syntax::hir::Repetition) -> Option<(&Hir, u32, u32)> {
    let n = r.max?;
    let sub = strip_captures(&r.sub);
    if let HirKind::Repetition(inner) = sub.kind() {
        if inner.min == 0 && inner.max == Some(1) && inner.sub.properties().look_set().is_empty() {
            return Some((&inner.sub, 0, n));
        }
    }
    Some((sub, r.min, n))
}

// Extract the non-empty subgraph executed by each copy of a ComponentRepeat.
// In ComponentRepeat::notePositions / wireRepeats, every copy executes only
// non-empty positions (m_firsts[i] -> m_lasts[i]); for (sub){0,k} that non-empty
// subgraph is identical to (sub_ne){1,k}.
fn nonempty_hir(hir: &Hir) -> Option<Hir> {
    let hir = strip_captures(hir);
    if hir.properties().maximum_len() == Some(0) {
        return None;
    }
    if hir.properties().minimum_len().is_some_and(|m| m > 0) {
        return Some(hir.clone());
    }
    match hir.kind() {
        HirKind::Repetition(r) => {
            if r.max == Some(0) {
                return None;
            }
            let sub_ne = nonempty_hir(&r.sub)?;
            Some(Hir::repetition(regex_syntax::hir::Repetition {
                min: r.min.max(1),
                max: r.max,
                greedy: r.greedy,
                sub: Box::new(sub_ne),
            }))
        }
        HirKind::Alternation(parts) => {
            let mut kept = Vec::new();
            for p in parts {
                if p.properties().maximum_len() == Some(0) {
                    continue;
                }
                kept.push(nonempty_hir(p)?);
            }
            if kept.is_empty() {
                None
            } else if kept.len() == 1 {
                kept.pop()
            } else {
                Some(Hir::alternation(kept))
            }
        }
        _ => None,
    }
}

// Mirror ComponentRepeat::notePositions + postSubNotePositionHook:
// - Collapse ((x)?){min, n} via flatten_repeat (same NFA as x{0, n}).
// - Keep outer copy count `n` for ((x){0,k}){min, n} with k >= 2 (each copy
//   executes the non-empty subgraph (x){1,k}, and postSubNotePositionHook
//   lowers outer `min` to 0 when sub is nullable with no position flags).
fn repeat_structure(r: &regex_syntax::hir::Repetition) -> Option<(Hir, u32, u32)> {
    let (sub, mut min, n) = flatten_repeat(r)?;
    if sub.properties().minimum_len() == Some(0) {
        if sub.properties().look_set().is_empty() {
            min = 0;
        }
        if let Some(ne) = nonempty_hir(sub) {
            return Some((ne, min, n));
        }
    }
    Some((sub.clone(), min, n))
}

fn slice_widths(parts: &[Hir]) -> (u64, u64) {
    parts.iter().fold((0u64, 0u64), |(lo, hi), part| {
        let (p_lo, p_hi) = widths(part, 0);
        (lo.saturating_add(p_lo), hi.saturating_add(p_hi))
    })
}

fn unicode_intervals(hir: &Hir, ucp: bool) -> Vec<CutInterval> {
    let HirKind::Class(Class::Unicode(class)) = strip_captures(hir).kind() else {
        return Vec::new();
    };
    let mut masks = [0u8; 5];
    for r in class.iter() {
        let start = r.start() as u32;
        let end = r.end() as u32;
        if start < 128 {
            for b in start..=end.min(127) {
                masks[1] |= byte_word_mask(b as u8, ucp);
            }
        }
        for slot in &mut masks[r.start().len_utf8().max(2)..=r.end().len_utf8()] {
            *slot |= if ucp { BOTH_MASK } else { NON_WORD_MASK };
        }
    }
    (1..=4usize)
        .filter(|&w| masks[w] != 0)
        .map(|w| CutInterval {
            lo: w as u64,
            hi: w as u64,
            word: masks[w],
        })
        .collect()
}

fn slice_entries(parts: &[Hir], total_lo: u64, total_hi: u64, ucp: bool) -> Vec<CutInterval> {
    let mut rem_lo = total_lo;
    let mut rem_hi = total_hi;
    let mut out = Vec::new();
    let mut all_nullable = true;
    for part in parts {
        let (p_lo, p_hi) = widths(part, 0);
        rem_lo -= p_lo;
        rem_hi -= p_hi;
        if part.properties().maximum_len() == Some(0) {
            if has_line_look(part) {
                return vec![CutInterval {
                    lo: total_lo,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            }
            continue;
        }
        let mut nullable = false;
        for iv in node_entries(part, ucp) {
            if iv.is_zero() {
                nullable = true;
            } else {
                push_interval(
                    &mut out,
                    CutInterval {
                        lo: iv.lo + rem_lo,
                        hi: iv.hi + rem_hi,
                        word: iv.word,
                    },
                );
            }
        }
        if !nullable {
            all_nullable = false;
            break;
        }
    }
    if all_nullable {
        push_interval(&mut out, CutInterval::ZERO);
    }
    pool_intervals(&mut out, total_lo, total_hi);
    out
}

fn slice_exits(parts: &[Hir], total_lo: u64, total_hi: u64, ucp: bool) -> Vec<CutInterval> {
    let mut pre_lo = total_lo;
    let mut pre_hi = total_hi;
    let mut out = Vec::new();
    let mut all_nullable = true;
    for part in parts.iter().rev() {
        let (p_lo, p_hi) = widths(part, 0);
        pre_lo -= p_lo;
        pre_hi -= p_hi;
        if part.properties().maximum_len() == Some(0) {
            if has_line_look(part) {
                return vec![CutInterval {
                    lo: total_lo,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            }
            continue;
        }
        let mut nullable = false;
        for iv in node_exits(part, ucp) {
            if iv.is_zero() {
                nullable = true;
            } else {
                push_interval(
                    &mut out,
                    CutInterval {
                        lo: pre_lo + iv.lo,
                        hi: pre_hi + iv.hi,
                        word: iv.word,
                    },
                );
            }
        }
        if !nullable {
            all_nullable = false;
            break;
        }
    }
    if all_nullable {
        push_interval(&mut out, CutInterval::ZERO);
    }
    pool_intervals(&mut out, total_lo, total_hi);
    out
}

// Entry-vertex distances to the end of `hir` in the Glushkov NFA
// (plus `(0, 0)` when `hir` can be bypassed).
fn node_entries(hir: &Hir, ucp: bool) -> Vec<CutInterval> {
    let hir = strip_captures(hir);
    let (total_lo, total_hi) = widths(hir, 0);
    if total_hi == u64::MAX || has_line_look(hir) {
        return vec![CutInterval {
            lo: total_lo,
            hi: total_hi,
            word: BOTH_MASK,
        }];
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![CutInterval::ZERO],
        HirKind::Literal(l) => {
            let len = l.0.len() as u64;
            let word = l.0.first().map_or(BOTH_MASK, |&b| byte_word_mask(b, ucp));
            vec![CutInterval {
                lo: len,
                hi: len,
                word,
            }]
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut word = 0u8;
            for r in c.iter() {
                for b in r.start()..=r.end() {
                    word |= byte_word_mask(b, ucp);
                }
            }
            vec![CutInterval {
                lo: 1,
                hi: 1,
                word: if word == 0 { BOTH_MASK } else { word },
            }]
        }
        HirKind::Class(Class::Unicode(_)) => unicode_intervals(hir, ucp),
        HirKind::Capture(_) => vec![CutInterval {
            lo: total_lo,
            hi: total_hi,
            word: BOTH_MASK,
        }],
        HirKind::Alternation(parts) => {
            let mut out = Vec::new();
            for part in parts {
                for iv in node_entries(part, ucp) {
                    push_interval(&mut out, iv);
                }
            }
            pool_intervals(&mut out, total_lo, total_hi);
            out
        }
        HirKind::Concat(parts) => slice_entries(parts, total_lo, total_hi, ucp),
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return vec![CutInterval {
                    lo: total_lo,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            };
            if n == 0 {
                return vec![CutInterval::ZERO];
            }
            let (sub_lo, sub_hi) = widths(&sub, 0);
            if n == 1 {
                let mut out = node_entries(&sub, ucp);
                if min == 0 {
                    push_interval(&mut out, CutInterval::ZERO);
                }
                return out;
            }
            if sub_lo == 0 {
                return vec![CutInterval {
                    lo: 0,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            }
            let mut out = Vec::new();
            if min == 0 {
                push_interval(&mut out, CutInterval::ZERO);
            }
            let add_lo = u64::from(min.saturating_sub(1)) * sub_lo;
            let add_hi = u64::from(n - 1) * sub_hi;
            for iv in node_entries(&sub, ucp) {
                if !iv.is_zero() {
                    push_interval(
                        &mut out,
                        CutInterval {
                            lo: iv.lo + add_lo,
                            hi: iv.hi + add_hi,
                            word: iv.word,
                        },
                    );
                }
            }
            pool_intervals(&mut out, total_lo, total_hi);
            out
        }
    }
}

// Exit-vertex distances from the start of `hir` in the Glushkov NFA
// (plus `(0, 0)` when `hir` can be bypassed).
fn node_exits(hir: &Hir, ucp: bool) -> Vec<CutInterval> {
    let hir = strip_captures(hir);
    let (total_lo, total_hi) = widths(hir, 0);
    if total_hi == u64::MAX || has_line_look(hir) {
        return vec![CutInterval {
            lo: total_lo,
            hi: total_hi,
            word: BOTH_MASK,
        }];
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![CutInterval::ZERO],
        HirKind::Literal(l) => {
            let len = l.0.len() as u64;
            let word = l.0.last().map_or(BOTH_MASK, |&b| byte_word_mask(b, ucp));
            vec![CutInterval {
                lo: len,
                hi: len,
                word,
            }]
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut word = 0u8;
            for r in c.iter() {
                for b in r.start()..=r.end() {
                    word |= byte_word_mask(b, ucp);
                }
            }
            vec![CutInterval {
                lo: 1,
                hi: 1,
                word: if word == 0 { BOTH_MASK } else { word },
            }]
        }
        HirKind::Class(Class::Unicode(_)) => unicode_intervals(hir, ucp),
        HirKind::Capture(_) => vec![CutInterval {
            lo: total_lo,
            hi: total_hi,
            word: BOTH_MASK,
        }],
        HirKind::Alternation(parts) => {
            let mut out = Vec::new();
            for part in parts {
                for iv in node_exits(part, ucp) {
                    push_interval(&mut out, iv);
                }
            }
            pool_intervals(&mut out, total_lo, total_hi);
            out
        }
        HirKind::Concat(parts) => slice_exits(parts, total_lo, total_hi, ucp),
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return vec![CutInterval {
                    lo: total_lo,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            };
            if n == 0 {
                return vec![CutInterval::ZERO];
            }
            let (sub_lo, sub_hi) = widths(&sub, 0);
            if n == 1 {
                let mut out = node_exits(&sub, ucp);
                if min == 0 {
                    push_interval(&mut out, CutInterval::ZERO);
                }
                return out;
            }
            if sub_lo == 0 {
                return vec![CutInterval {
                    lo: 0,
                    hi: total_hi,
                    word: BOTH_MASK,
                }];
            }
            let mut out = Vec::new();
            if min == 0 {
                push_interval(&mut out, CutInterval::ZERO);
            }
            // ComponentRepeat::last connects the first/mandatory copy
            // and the final copy directly to the following subgraph;
            // wireRepeats feeds optLasts directly into every later copy.
            let first = min.max(1);
            let sub_exits = node_exits(&sub, ucp);
            let f_lo = u64::from(first - 1) * sub_lo;
            let f_hi = u64::from(first - 1) * sub_hi;
            for &iv in &sub_exits {
                if !iv.is_zero() {
                    push_interval(
                        &mut out,
                        CutInterval {
                            lo: f_lo + iv.lo,
                            hi: f_hi + iv.hi,
                            word: iv.word,
                        },
                    );
                }
            }
            if first < n {
                let b_lo = u64::from(first) * sub_lo;
                let b_hi = u64::from(n - 1) * sub_hi;
                for &iv in &sub_exits {
                    if !iv.is_zero() {
                        push_interval(
                            &mut out,
                            CutInterval {
                                lo: b_lo + iv.lo,
                                hi: b_hi + iv.hi,
                                word: iv.word,
                            },
                        );
                    }
                }
            }
            pool_intervals(&mut out, total_lo, total_hi);
            out
        }
    }
}

fn boundary_allows(left: u8, right: u8, boundary: Option<bool>) -> bool {
    match boundary {
        None => true,
        // \b: word <-> non-word
        Some(true) => {
            (left & WORD_MASK != 0 && right & NON_WORD_MASK != 0)
                || (left & NON_WORD_MASK != 0 && right & WORD_MASK != 0)
        }
        // \B: word <-> word or non-word <-> non-word
        Some(false) => (left & right) != 0,
    }
}

fn concat_boundary_after(parts: &[Hir], j: usize) -> Option<bool> {
    let mut k = j + 1;
    let mut boundary = None;
    while k < parts.len() && parts[k].properties().maximum_len() == Some(0) {
        let looks = parts[k].properties().look_set();
        if looks.contains(Look::WordAscii) || looks.contains(Look::WordUnicode) {
            boundary = Some(true);
        } else if looks.contains(Look::WordAsciiNegate) || looks.contains(Look::WordUnicodeNegate) {
            boundary = Some(false);
        }
        k += 1;
    }
    boundary
}

// 4-state word-boundary transfer matrix matching ng_asserts.cpp.
// States encode (left_cls, right_cls) across a cut: 0=(W,W), 1=(W,NW),
// 2=(NW,W), 3=(NW,NW), where W=0 and NW=1.
#[derive(Clone, Copy)]
struct WMat([[Option<(u64, u64)>; 4]; 4]);

impl WMat {
    const EMPTY: Self = Self([[None; 4]; 4]);

    fn identity() -> Self {
        let mut m = Self::EMPTY;
        for i in 0..4 {
            m.0[i][i] = Some((0, 0));
        }
        m
    }

    fn diag(mask: u8) -> Self {
        let mut m = Self::EMPTY;
        for i in 0..4 {
            if mask & (1 << i) != 0 {
                m.0[i][i] = Some((0, 0));
            }
        }
        m
    }

    fn atom(first_word: u8, last_word: u8, lo: u64, hi: u64) -> Self {
        let mut m = Self::EMPTY;
        for i in 0..4 {
            let r_in = if i & 1 == 0 { WORD_MASK } else { NON_WORD_MASK };
            if first_word & r_in == 0 {
                continue;
            }
            for j in 0..4 {
                let l_out = if j < 2 { WORD_MASK } else { NON_WORD_MASK };
                if last_word & l_out != 0 {
                    m.0[i][j] = Some((lo, hi));
                }
            }
        }
        m
    }

    fn union(self, other: Self) -> Self {
        let mut out = self;
        for i in 0..4 {
            for j in 0..4 {
                out.0[i][j] = match (out.0[i][j], other.0[i][j]) {
                    (Some((a0, a1)), Some((b0, b1))) => Some((a0.min(b0), a1.max(b1))),
                    (a, b) => a.or(b),
                };
            }
        }
        out
    }

    fn mul(self, other: Self) -> Self {
        let mut out = Self::EMPTY;
        for i in 0..4 {
            for k in 0..4 {
                let Some((a0, a1)) = self.0[i][k] else {
                    continue;
                };
                for j in 0..4 {
                    let Some((b0, b1)) = other.0[k][j] else {
                        continue;
                    };
                    let lo = a0.saturating_add(b0);
                    let hi = a1.saturating_add(b1);
                    out.0[i][j] = match out.0[i][j] {
                        Some((c0, c1)) => Some((c0.min(lo), c1.max(hi))),
                        None => Some((lo, hi)),
                    };
                }
            }
        }
        out
    }

    fn pow(mut base: Self, mut exp: u32) -> Self {
        let mut acc = Self::identity();
        while exp > 0 {
            if exp & 1 != 0 {
                acc = acc.mul(base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.mul(base);
            }
        }
        acc
    }

    fn sum_pows(base: Self, min: u32, max: u32) -> Self {
        // Compute union_{k=min..=max} base^k using O(log(max-min)) steps.
        let count = u64::from(max) - u64::from(min) + 1;
        let start = Self::pow(base, min);
        let mut sum = Self::EMPTY;
        let mut pow_s = Self::identity();
        let mut block_sum = Self::identity();
        let mut block_pow = base;
        let mut rem = count;
        while rem > 0 {
            if rem & 1 != 0 {
                sum = sum.union(pow_s.mul(block_sum));
                pow_s = pow_s.mul(block_pow);
            }
            rem >>= 1;
            if rem > 0 {
                block_sum = block_sum.union(block_pow.mul(block_sum));
                block_pow = block_pow.mul(block_pow);
            }
        }
        start.mul(sum)
    }

    fn bounds(self, anchored: bool) -> Option<(u64, u64)> {
        // At byte 0 (anchored), left_in must be NW (states 2, 3).
        let rows = if anchored { 2..4 } else { 0..4 };
        let mut out: Option<(u64, u64)> = None;
        for i in rows {
            for j in 0..4 {
                if let Some((lo, hi)) = self.0[i][j] {
                    out = match out {
                        Some((a0, a1)) => Some((a0.min(lo), a1.max(hi))),
                        None => Some((lo, hi)),
                    };
                }
            }
        }
        out
    }

    fn col_bounds(self, anchored: bool, col: usize) -> Option<(u64, u64)> {
        let rows = if anchored { 2..4 } else { 0..4 };
        let mut out: Option<(u64, u64)> = None;
        for i in rows {
            if let Some((lo, hi)) = self.0[i][col] {
                out = match out {
                    Some((a0, a1)) => Some((a0.min(lo), a1.max(hi))),
                    None => Some((lo, hi)),
                };
            }
        }
        out
    }

    fn row_bounds(self, row: usize) -> Option<(u64, u64)> {
        let mut out: Option<(u64, u64)> = None;
        for j in 0..4 {
            if let Some((lo, hi)) = self.0[row][j] {
                out = match out {
                    Some((a0, a1)) => Some((a0.min(lo), a1.max(hi))),
                    None => Some((lo, hi)),
                };
            }
        }
        out
    }
}

fn wmat_hir(hir: &Hir, ucp: bool) -> Option<WMat> {
    let hir = strip_captures(hir);
    if has_end_line_look(hir) || has_eod_capture(hir) {
        return None;
    }
    match hir.kind() {
        HirKind::Empty => Some(WMat::identity()),
        HirKind::Look(look) => match look {
            Look::Start | Look::StartLF | Look::StartCRLF => Some(WMat::diag(0b1100)),
            Look::End => Some(WMat::diag(0b1010)),
            Look::WordAscii | Look::WordUnicode => Some(WMat::diag(0b0110)),
            Look::WordAsciiNegate | Look::WordUnicodeNegate => Some(WMat::diag(0b1001)),
            _ => None,
        },
        HirKind::Literal(l) => {
            let len = l.0.len() as u64;
            let first = l.0.first().map_or(BOTH_MASK, |&b| byte_word_mask(b, ucp));
            let last = l.0.last().map_or(BOTH_MASK, |&b| byte_word_mask(b, ucp));
            Some(WMat::atom(first, last, len, len))
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut m = WMat::EMPTY;
            for r in c.iter() {
                for b in r.start()..=r.end() {
                    let w = byte_word_mask(b, ucp);
                    m = m.union(WMat::atom(w, w, 1, 1));
                }
            }
            Some(m)
        }
        HirKind::Class(Class::Unicode(_)) => {
            let mut m = WMat::EMPTY;
            for iv in unicode_intervals(hir, ucp) {
                if iv.lo == 1 {
                    if iv.word & WORD_MASK != 0 {
                        m = m.union(WMat::atom(WORD_MASK, WORD_MASK, 1, 1));
                    }
                    if iv.word & NON_WORD_MASK != 0 {
                        m = m.union(WMat::atom(NON_WORD_MASK, NON_WORD_MASK, 1, 1));
                    }
                } else {
                    m = m.union(WMat::atom(iv.word, iv.word, iv.lo, iv.hi));
                }
            }
            Some(m)
        }
        HirKind::Capture(_) => None,
        HirKind::Alternation(parts) => {
            let mut m = WMat::EMPTY;
            for p in parts {
                m = m.union(wmat_hir(p, ucp)?);
            }
            Some(m)
        }
        HirKind::Concat(parts) => {
            let mut m = WMat::identity();
            for p in parts {
                m = m.mul(wmat_hir(p, ucp)?);
            }
            Some(m)
        }
        HirKind::Repetition(r) => {
            let (sub, min, n) = repeat_structure(r)?;
            let s = wmat_hir(&sub, ucp)?;
            Some(WMat::sum_pows(s, min, n))
        }
    }
}

fn wmat_entries(hir: &Hir, suf: WMat, ucp: bool) -> Vec<WMat> {
    wmat_entries_inner(hir, suf, ucp, true)
}

fn wmat_entries_inner(hir: &Hir, suf: WMat, ucp: bool, include_bypass: bool) -> Vec<WMat> {
    let hir = strip_captures(hir);
    let fallback = || {
        wmat_hir(hir, ucp)
            .map(|m| vec![m.mul(suf)])
            .unwrap_or_default()
    };
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {
            if !include_bypass {
                Vec::new()
            } else {
                wmat_hir(hir, ucp)
                    .map(|m| vec![m.mul(suf)])
                    .unwrap_or_default()
            }
        }
        HirKind::Class(Class::Unicode(_)) => {
            let mats = unicode_atom_mats(hir, ucp);
            if mats.is_empty() {
                fallback()
            } else {
                mats.into_iter().map(|m| m.mul(suf)).collect()
            }
        }
        HirKind::Alternation(parts) => {
            let mut out = Vec::new();
            for p in parts {
                out.extend(wmat_entries_inner(p, suf, ucp, include_bypass));
                if out.len() > 16 {
                    return fallback();
                }
            }
            out
        }
        HirKind::Concat(parts) => {
            let Ok(mats) = parts
                .iter()
                .map(|p| wmat_hir(p, ucp).ok_or(()))
                .collect::<Result<Vec<_>, _>>()
            else {
                return Vec::new();
            };
            let mut suffix = vec![suf; parts.len() + 1];
            for j in (0..parts.len()).rev() {
                suffix[j] = mats[j].mul(suffix[j + 1]);
            }
            let mut out = Vec::new();
            let mut prefix_look = WMat::identity();
            let mut all_nullable = true;
            for (j, part) in parts.iter().enumerate() {
                if part.properties().maximum_len() == Some(0) {
                    prefix_look = prefix_look.mul(mats[j]);
                    continue;
                }
                for e in wmat_entries_inner(part, suffix[j + 1], ucp, false) {
                    out.push(prefix_look.mul(e));
                    if out.len() > 16 {
                        return fallback();
                    }
                }
                if widths(part, 0).0 > 0 {
                    all_nullable = false;
                    break;
                }
            }
            if all_nullable && include_bypass {
                out.push(prefix_look.mul(suf));
            }
            out
        }
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return fallback();
            };
            if n == 0 {
                return if include_bypass {
                    vec![suf]
                } else {
                    Vec::new()
                };
            }
            let Some(s) = wmat_hir(&sub, ucp) else {
                return Vec::new();
            };
            let rest = WMat::sum_pows(s, min.saturating_sub(1), n - 1).mul(suf);
            let mut out = wmat_entries_inner(&sub, rest, ucp, false);
            if min == 0 && include_bypass {
                out.push(suf);
            }
            if out.len() > 16 {
                return fallback();
            }
            out
        }
        _ => fallback(),
    }
}

fn unicode_atom_mats(hir: &Hir, ucp: bool) -> Vec<WMat> {
    let mut out = Vec::new();
    for iv in unicode_intervals(hir, ucp) {
        if iv.lo == 1 {
            if iv.word & WORD_MASK != 0 {
                out.push(WMat::atom(WORD_MASK, WORD_MASK, 1, 1));
            }
            if iv.word & NON_WORD_MASK != 0 {
                out.push(WMat::atom(NON_WORD_MASK, NON_WORD_MASK, 1, 1));
            }
        } else {
            out.push(WMat::atom(iv.word, iv.word, iv.lo, iv.hi));
        }
    }
    out
}

// Check word-boundary-constrained widths, 4-state cuts, and Glushkov repeat
// exits using WMat when the branch contains \b or \B.
#[allow(clippy::too_many_arguments)]
fn wmat_misses(
    hir: &Hir,
    pre: WMat,
    suf: WMat,
    other_min: u64,
    other_max: u64,
    anchored: bool,
    low: u64,
    high: u64,
    ucp: bool,
    depth: u8,
) -> bool {
    let overlaps = |lo: u64, hi: u64| {
        other_max.saturating_add(hi) >= low && other_min.saturating_add(lo) <= high
    };
    let state_cut_misses = |left: WMat, right: WMat| {
        !(0..4).any(|s| {
            let Some((l0, l1)) = left.col_bounds(anchored, s) else {
                return false;
            };
            let Some((r0, r1)) = right.row_bounds(s) else {
                return false;
            };
            overlaps(l0.saturating_add(r0), l1.saturating_add(r1))
        })
    };
    let Some(m) = wmat_hir(hir, ucp) else {
        return false;
    };
    let total = pre.mul(m).mul(suf);
    let Some((t_lo, t_hi)) = total.bounds(anchored) else {
        return true;
    };
    if !overlaps(t_lo, t_hi) {
        return true;
    }
    if !anchored || depth > 3 {
        return false;
    }
    let hir = strip_captures(hir);
    match hir.kind() {
        HirKind::Class(Class::Unicode(_)) => unicode_atom_mats(hir, ucp).into_iter().all(|am| {
            pre.mul(am)
                .mul(suf)
                .bounds(anchored)
                .is_none_or(|(lo, hi)| !overlaps(lo, hi))
        }),
        HirKind::Alternation(parts) => parts.iter().all(|p| {
            wmat_misses(
                p, pre, suf, other_min, other_max, anchored, low, high, ucp, depth,
            )
        }),
        HirKind::Concat(parts) => {
            let Ok(mats) = parts
                .iter()
                .map(|p| wmat_hir(p, ucp).ok_or(()))
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            let mut prefix = Vec::with_capacity(parts.len() + 1);
            prefix.push(pre);
            for &pm in &mats {
                prefix.push(prefix.last().unwrap().mul(pm));
            }
            let mut suffix = vec![suf; parts.len() + 1];
            for j in (0..parts.len()).rev() {
                suffix[j] = mats[j].mul(suffix[j + 1]);
            }
            // Check 4-state boundary cuts between adjacent subexpressions.
            for j in 0..parts.len().saturating_sub(1) {
                if state_cut_misses(prefix[j + 1], suffix[j + 1]) {
                    return true;
                }
            }
            for j in 0..parts.len() {
                if parts[j].properties().maximum_len() == Some(0) {
                    continue;
                }
                if wmat_misses(
                    &parts[j],
                    prefix[j],
                    suffix[j + 1],
                    other_min,
                    other_max,
                    anchored,
                    low,
                    high,
                    ucp,
                    depth + 1,
                ) {
                    return true;
                }
                // Single-pass boundary cut: check edges from each ComponentRepeat::last()
                // exit bucket (bypass, copy `first`, pooled `(first+1)..=n`) into every
                // entry vertex of `tail_hir`, without recomputing depths inside `tail_hir`.
                if j + 1 < parts.len() && depth < 2 {
                    if let HirKind::Repetition(r) = strip_captures(&parts[j]).kind() {
                        if let Some((sub, min, n)) = repeat_structure(r) {
                            if let Some(s) = wmat_hir(&sub, ucp) {
                                let tail_hir = Hir::concat(parts[j + 1..].to_vec());
                                let tail_entries = wmat_entries(&tail_hir, suf, ucp);
                                let mut buckets = Vec::with_capacity(3);
                                if min == 0 {
                                    buckets.push(prefix[j]);
                                }
                                if n > 0 {
                                    let first = min.max(1);
                                    buckets.push(prefix[j].mul(WMat::pow(s, first)));
                                    if first < n {
                                        buckets.push(prefix[j].mul(WMat::sum_pows(
                                            s,
                                            first + 1,
                                            n,
                                        )));
                                    }
                                }
                                if !tail_entries.is_empty()
                                    && buckets.iter().all(|&b| {
                                        tail_entries.iter().all(|&e| state_cut_misses(b, e))
                                    })
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            false
        }
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return false;
            };
            if n == 0 {
                return pre
                    .mul(suf)
                    .bounds(anchored)
                    .is_none_or(|(lo, hi)| !overlaps(lo, hi));
            }
            let Some(s) = wmat_hir(&sub, ucp) else {
                return false;
            };
            // Mirror ComponentRepeat::last() / wireRepeats:
            // 1. bypass (if min == 0)
            if min == 0
                && pre
                    .mul(suf)
                    .bounds(anchored)
                    .is_some_and(|(lo, hi)| overlaps(lo, hi))
            {
                return false;
            }
            let first = min.max(1);
            // 2. exit from copy `first` (direct edge to suffix)
            let first_pre = pre.mul(WMat::pow(s, first - 1));
            if !wmat_misses(
                &sub,
                first_pre,
                suf,
                other_min,
                other_max,
                anchored,
                low,
                high,
                ucp,
                depth + 1,
            ) {
                return false;
            }
            if first == n {
                return true;
            }
            // 3. exit from copy `n`: either jump copy `first` -> copy `n`
            //    (exact `first + 1` copies) or via copy `(first+1)..=(n-1)`
            //    (at least `first + 2` copies).
            let jump_dead = wmat_misses(
                &sub,
                first_pre,
                s.mul(suf),
                other_min,
                other_max,
                anchored,
                low,
                high,
                ucp,
                depth + 1,
            );
            if !jump_dead {
                return false;
            }
            if first + 1 == n {
                return true;
            }
            // Paths with >= first + 2 copies cross copy `first` -> copy `first + 1`
            // and finish at copy `n`.
            let long_mat = pre.mul(WMat::sum_pows(s, first + 2, n)).mul(suf);
            long_mat
                .bounds(anchored)
                .is_none_or(|(lo, hi)| !overlaps(lo, hi))
                || state_cut_misses(
                    pre.mul(WMat::pow(s, first)),
                    WMat::sum_pows(s, 2, n - first).mul(suf),
                )
        }
        _ => false,
    }
}

// Per-exit WMat unmatchable check matching pruneVacuousEdges + pruneUnmatchable
// when the branch contains \b or \B and min_length > 0.
#[allow(clippy::too_many_arguments)]
fn wmat_misses_unmatchable(
    hir: &Hir,
    pre: WMat,
    suf: WMat,
    head_tail: u64,
    max_other: u64,
    anchored: bool,
    ml: u64,
    limit: u64,
    suffix_delayed: bool,
    ucp: bool,
) -> bool {
    if ml == 0 || max_other == u64::MAX {
        return false;
    }
    let hir = strip_captures(hir);
    if has_end_line_look(hir) || has_eod_capture(hir) {
        return false;
    }
    // Check each exit wordness state separately (resolveAsserts splits
    // word vs non-word lookahead accept vertices).
    let check_bounds = |m: WMat, eff_hi: u64| {
        (0..4).all(|col| {
            let Some((lo, hi)) = m.col_bounds(anchored, col) else {
                return true;
            };
            let min = head_tail.saturating_add(lo);
            let max = max_other.saturating_add(hi);
            (min == 0 && max == 0) || min > eff_hi || max < ml
        })
    };
    let eff_hi = limit.saturating_add(u64::from(suffix_delayed || delayed(hir)));
    let Some(whole) = wmat_hir(hir, ucp) else {
        return false;
    };
    if check_bounds(pre.mul(whole).mul(suf), eff_hi) {
        return true;
    }
    match hir.kind() {
        HirKind::Alternation(parts) => parts.iter().all(|p| {
            wmat_misses_unmatchable(
                p,
                pre,
                suf,
                head_tail,
                max_other,
                anchored,
                ml,
                limit,
                suffix_delayed,
                ucp,
            )
        }),
        HirKind::Concat(parts) => {
            let Some(last_idx) = parts
                .iter()
                .rposition(|p| p.properties().maximum_len() != Some(0))
            else {
                return check_bounds(pre.mul(whole).mul(suf), eff_hi);
            };
            let trail_hir = Hir::concat(parts[last_idx + 1..].to_vec());
            let Some(trail_m) = wmat_hir(&trail_hir, ucp) else {
                return false;
            };
            let trail_suf = trail_m.mul(suf);
            let prefix_hir = Hir::concat(parts[..last_idx].to_vec());
            let Some(pre_m) = wmat_hir(&prefix_hir, ucp) else {
                return false;
            };
            let last = &parts[last_idx];
            if widths(last, 0).0 == 0 {
                // Bypass: prefix followed directly by trailing zero-width assertions.
                let bypass_hir = Hir::concat(
                    parts[..last_idx]
                        .iter()
                        .chain(&parts[last_idx + 1..])
                        .cloned()
                        .collect(),
                );
                let bypass_delayed = suffix_delayed || delayed(&bypass_hir);
                let bypass_dead = wmat_misses_unmatchable(
                    &prefix_hir,
                    pre,
                    trail_suf,
                    head_tail,
                    max_other,
                    anchored,
                    ml,
                    limit,
                    bypass_delayed && delayed(&trail_hir),
                    ucp,
                );
                // If trailing \z cleared a prefix \b delay, recheck with the true bypass delay.
                let bypass_dead = bypass_dead
                    || check_bounds(
                        pre.mul(pre_m).mul(trail_suf),
                        limit.saturating_add(u64::from(bypass_delayed)),
                    );
                if !bypass_dead {
                    return false;
                }
                // Non-empty exits of `last` followed by `trail_hir`.
                let base_pre = pre.mul(pre_m);
                let last_and_trail = Hir::concat(parts[last_idx..].to_vec());
                let last_hi =
                    limit.saturating_add(u64::from(suffix_delayed || delayed(&last_and_trail)));
                match strip_captures(last).kind() {
                    HirKind::Repetition(r) => {
                        let Some((sub, _, n)) = repeat_structure(r) else {
                            return false;
                        };
                        if n == 0 {
                            return true;
                        }
                        let Some(s) = wmat_hir(&sub, ucp) else {
                            return false;
                        };
                        let c1_dead = check_bounds(base_pre.mul(s).mul(trail_suf), last_hi);
                        if !c1_dead {
                            return false;
                        }
                        if n == 1 {
                            return true;
                        }
                        check_bounds(
                            base_pre.mul(WMat::sum_pows(s, 2, n)).mul(trail_suf),
                            last_hi,
                        )
                    }
                    _ => {
                        let Some(lm) = wmat_hir(last, ucp) else {
                            return false;
                        };
                        check_bounds(base_pre.mul(lm).mul(trail_suf), last_hi)
                    }
                }
            } else {
                let last_and_trail = Hir::concat(parts[last_idx..].to_vec());
                let last_delayed = suffix_delayed || delayed(&last_and_trail);
                wmat_misses_unmatchable(
                    last,
                    pre.mul(pre_m),
                    trail_suf,
                    head_tail,
                    max_other,
                    anchored,
                    ml,
                    limit,
                    last_delayed,
                    ucp,
                )
            }
        }
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return false;
            };
            if n == 0 {
                return check_bounds(pre.mul(suf), eff_hi);
            }
            let Some(s) = wmat_hir(&sub, ucp) else {
                return false;
            };
            let bypass_dead = min > 0 || check_bounds(pre.mul(suf), eff_hi);
            if !bypass_dead {
                return false;
            }
            let first = min.max(1);
            let first_dead = check_bounds(pre.mul(WMat::pow(s, first)).mul(suf), eff_hi);
            if !first_dead {
                return false;
            }
            if first == n {
                return true;
            }
            check_bounds(pre.mul(WMat::sum_pows(s, first + 1, n)).mul(suf), eff_hi)
        }
        _ => false,
    }
}

// Mirror pruneVacuousEdges + pruneUnmatchable (ng_extparam.cpp) when
// min_length > 0: remove trailing exits whose SOM match length falls
// outside [min_length, max_offset], returning None if all exits die.
fn prune_unmatchable_hir(hir: &Hir, pre_lo: u64, pre_hi: u64, ml: u64, hi: u64) -> Option<Hir> {
    let (h_lo, h_hi) = widths(hir, 0);
    let total_lo = pre_lo.saturating_add(h_lo);
    let total_hi = pre_hi.saturating_add(h_hi);
    if total_lo > hi || total_hi < ml {
        return None;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {
            if pre_lo > hi || pre_hi < ml {
                None
            } else {
                Some(hir.clone())
            }
        }
        HirKind::Capture(g) => {
            let sub = prune_unmatchable_hir(&g.sub, pre_lo, pre_hi, ml, hi)?;
            Some(Hir::capture(regex_syntax::hir::Capture {
                index: g.index,
                name: g.name.clone(),
                sub: Box::new(sub),
            }))
        }
        HirKind::Alternation(parts) => {
            let kept: Vec<Hir> = parts
                .iter()
                .filter_map(|p| prune_unmatchable_hir(p, pre_lo, pre_hi, ml, hi))
                .collect();
            if kept.is_empty() {
                None
            } else {
                Some(Hir::alternation(kept))
            }
        }
        HirKind::Concat(parts) => {
            let Some(last_idx) = parts
                .iter()
                .rposition(|p| p.properties().maximum_len() != Some(0))
            else {
                return if pre_lo > hi || pre_hi < ml {
                    None
                } else {
                    Some(hir.clone())
                };
            };
            let (p_lo, p_hi) = slice_widths(&parts[..last_idx]);
            let base_lo = pre_lo.saturating_add(p_lo);
            let base_hi = pre_hi.saturating_add(p_hi);
            let last = &parts[last_idx];
            let (l_lo, _) = widths(last, 0);
            if l_lo > 0 {
                let pruned = prune_unmatchable_hir(last, base_lo, base_hi, ml, hi)?;
                let mut new_parts = parts.clone();
                new_parts[last_idx] = pruned;
                Some(Hir::concat(new_parts))
            } else {
                // Nullable tail: either take a non-empty path of `last` or bypass it.
                let bypass_ok = base_lo <= hi && base_hi >= ml;
                let nonempty = prune_unmatchable_nonempty(last, base_lo, base_hi, ml, hi);
                match (bypass_ok, nonempty) {
                    (false, None) => None,
                    (true, None) => {
                        let prefix = Hir::concat(parts[..last_idx].to_vec());
                        let pruned_prefix = prune_unmatchable_hir(&prefix, pre_lo, pre_hi, ml, hi)?;
                        let mut new_parts = vec![pruned_prefix];
                        new_parts.extend_from_slice(&parts[last_idx + 1..]);
                        Some(Hir::concat(new_parts))
                    }
                    (false, Some(p)) => {
                        let mut new_parts = parts.clone();
                        new_parts[last_idx] = p;
                        Some(Hir::concat(new_parts))
                    }
                    (true, Some(_)) => Some(hir.clone()),
                }
            }
        }
        HirKind::Repetition(r) => {
            let Some((sub, min, n)) = repeat_structure(r) else {
                return Some(hir.clone());
            };
            let (sub_lo, sub_hi) = widths(&sub, 0);
            if sub_lo == 0 || sub_hi == u64::MAX {
                return Some(hir.clone());
            }
            if n == 0 {
                return if pre_lo <= hi && pre_hi >= ml {
                    Some(Hir::empty())
                } else {
                    None
                };
            }
            // Mirror ComponentRepeat::last(): exits come from bypass (if min == 0),
            // copy `first = min.max(1)`, and copy `n` (pooling copies (first+1)..=n).
            let copy0_ok = min == 0 && pre_lo <= hi && pre_hi >= ml;
            let first = min.max(1);
            let f_pre_lo = pre_lo.saturating_add(u64::from(first - 1) * sub_lo);
            let f_pre_hi = pre_hi.saturating_add(u64::from(first - 1) * sub_hi);
            let tail1 = prune_unmatchable_hir(&sub, f_pre_lo, f_pre_hi, ml, hi);
            let tailn = if first < n {
                let n_pre_lo = pre_lo.saturating_add(u64::from(first) * sub_lo);
                let n_pre_hi = pre_hi.saturating_add(u64::from(n - 1) * sub_hi);
                prune_unmatchable_hir(&sub, n_pre_lo, n_pre_hi, ml, hi)
            } else {
                None
            };
            match (copy0_ok, tail1, tailn) {
                (false, None, None) => None,
                (true, None, None) => Some(Hir::empty()),
                (false, Some(t1), None) => {
                    if first == 1 {
                        Some(t1)
                    } else {
                        let head = Hir::repetition(regex_syntax::hir::Repetition {
                            min: first - 1,
                            max: Some(first - 1),
                            greedy: r.greedy,
                            sub: Box::new(sub.clone()),
                        });
                        Some(Hir::concat(vec![head, t1]))
                    }
                }
                (true, Some(_), None) => Some(Hir::repetition(regex_syntax::hir::Repetition {
                    min: 0,
                    max: Some(first),
                    greedy: r.greedy,
                    sub: Box::new(sub.clone()),
                })),
                (false, None, Some(tn)) => {
                    let head = Hir::repetition(regex_syntax::hir::Repetition {
                        min: first,
                        max: Some(n - 1),
                        greedy: r.greedy,
                        sub: Box::new(sub.clone()),
                    });
                    Some(Hir::concat(vec![head, tn]))
                }
                (_, _, Some(_)) => Some(hir.clone()),
            }
        }
        _ => Some(hir.clone()),
    }
}

fn prune_unmatchable_nonempty(
    hir: &Hir,
    pre_lo: u64,
    pre_hi: u64,
    ml: u64,
    hi: u64,
) -> Option<Hir> {
    let hir = strip_captures(hir);
    match hir.kind() {
        HirKind::Repetition(r) => {
            let (sub, _, n) = flatten_repeat(r)?;
            if n == 0 {
                return None;
            }
            let forced = Hir::repetition(regex_syntax::hir::Repetition {
                min: 1,
                max: Some(n),
                greedy: r.greedy,
                sub: Box::new(sub.clone()),
            });
            prune_unmatchable_hir(&forced, pre_lo, pre_hi, ml, hi)
        }
        HirKind::Alternation(parts) => {
            let kept: Vec<Hir> = parts
                .iter()
                .filter(|p| p.properties().maximum_len() != Some(0))
                .filter_map(|p| prune_unmatchable_hir(p, pre_lo, pre_hi, ml, hi))
                .collect();
            if kept.is_empty() {
                None
            } else {
                Some(Hir::alternation(kept))
            }
        }
        _ => prune_unmatchable_hir(hir, pre_lo, pre_hi, ml, hi),
    }
}

fn has_eod_capture(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Capture(c) => c.name.as_deref() == Some("__kfv_eod") || has_eod_capture(&c.sub),
        HirKind::Concat(parts) => parts.last().is_some_and(has_eod_capture),
        _ => false,
    }
}

// Check whether every exit vertex's SOM distance misses [min_length, max_offset],
// matching pruneVacuousEdges + pruneUnmatchable (works for unanchored and delayed reports).
#[allow(clippy::too_many_arguments)]
fn misses_unmatchable_exits(
    hir: &Hir,
    head: u64,
    tail: u64,
    max_other: u64,
    ml: u64,
    limit: u64,
    suffix_delayed: bool,
    ucp: bool,
) -> bool {
    if ml == 0 || max_other == u64::MAX {
        return false;
    }
    let (_, h_hi) = widths(hir, 0);
    if h_hi == u64::MAX {
        return false;
    }
    let hir = strip_captures(hir);
    let props = hir.properties();
    if props.look_set_suffix().contains(Look::EndLF)
        || props.look_set_suffix().contains(Look::EndCRLF)
        || has_eod_capture(hir)
    {
        return false;
    }
    if let HirKind::Alternation(parts) = hir.kind() {
        return parts.iter().all(|p| {
            misses_unmatchable_exits(p, head, tail, max_other, ml, limit, suffix_delayed, ucp)
        });
    }
    if let HirKind::Concat(parts) = hir.kind() {
        let Some(last_idx) = parts
            .iter()
            .rposition(|p| p.properties().maximum_len() != Some(0))
        else {
            let eff_hi = limit.saturating_add(u64::from(suffix_delayed || delayed(hir)));
            let lo = head + tail;
            return (lo == 0 && max_other == 0) || lo > eff_hi || max_other < ml;
        };
        let trail = Hir::concat(parts[last_idx + 1..].to_vec());
        let trail_delayed = suffix_delayed || delayed(&trail);
        let last = &parts[last_idx];
        if widths(last, 0).0 == 0 {
            let prefix = Hir::concat(parts[..last_idx].to_vec());
            let bypass_dead = misses_unmatchable_exits(
                &prefix,
                head,
                tail,
                max_other,
                ml,
                limit,
                trail_delayed,
                ucp,
            );
            if !bypass_dead {
                return false;
            }
            let (p_lo, p_hi) = slice_widths(&parts[..last_idx]);
            let eff_hi = limit.saturating_add(u64::from(trail_delayed || delayed(last)));
            return node_exits(last, ucp).iter().all(|iv| {
                if iv.is_zero() {
                    return true;
                }
                let lo = head + p_lo + tail + iv.lo;
                let max = max_other + p_hi + iv.hi;
                lo > eff_hi || max < ml
            });
        }
    }
    let eff_hi = limit.saturating_add(u64::from(suffix_delayed || delayed(hir)));
    // Strip leading StartLF/Start and trailing looks so node_exits isn't
    // pooled by (?m:^) or $ when computing SOM match lengths.
    let body = match hir.kind() {
        HirKind::Concat(parts) => {
            let start = parts
                .iter()
                .position(|p| p.properties().maximum_len() != Some(0))
                .unwrap_or(parts.len());
            let end = parts
                .iter()
                .rposition(|p| p.properties().maximum_len() != Some(0))
                .map_or(start, |i| i + 1);
            if start >= end {
                let lo = head + tail;
                return (lo == 0 && max_other == 0) || lo > eff_hi || max_other < ml;
            }
            Hir::concat(parts[start..end].to_vec())
        }
        _ => hir.clone(),
    };
    let exits = node_exits(&body, ucp);
    exits.iter().all(|iv| {
        let lo = head + tail + iv.lo;
        let max = max_other + iv.hi;
        // Vacuous (0, 0) exits are removed by pruneVacuousEdges when ml > 0.
        (lo == 0 && max == 0) || lo > eff_hi || max < ml
    })
}

// pruneExtUnreachable tests each edge (u, v) with calcBidiDepths before
// deleting dead edges. For a finite anchored branch, check whether any
// cut of Glushkov edges between subexpressions has all intervals outside
// [low, high].
fn misses_edge_cuts(
    hir: &Hir,
    other_min: u64,
    other_max: u64,
    low: u64,
    high: u64,
    ucp: bool,
) -> bool {
    let overlaps = |lo: u64, hi: u64| hi >= low && lo <= high;
    let cut_misses = |left: &[CutInterval],
                      right: &[CutInterval],
                      o_min: u64,
                      o_max: u64,
                      boundary: Option<bool>| {
        for &l in left {
            for &r in right {
                if boundary_allows(l.word, r.word, boundary)
                    && overlaps(o_min + l.lo + r.lo, o_max + l.hi + r.hi)
                {
                    return false;
                }
            }
        }
        true
    };
    fn is_dead(
        hir: &Hir,
        o_min: u64,
        o_max: u64,
        ucp: bool,
        overlaps: &impl Fn(u64, u64) -> bool,
        cut_misses: &impl Fn(&[CutInterval], &[CutInterval], u64, u64, Option<bool>) -> bool,
    ) -> bool {
        let hir = strip_captures(hir);
        let (lo, hi) = widths(hir, 0);
        if hi == u64::MAX || has_line_look(hir) {
            return false;
        }
        if !overlaps(o_min + lo, o_max + hi) {
            return true;
        }
        if cut_misses(
            &[CutInterval::ZERO],
            &node_entries(hir, ucp),
            o_min,
            o_max,
            None,
        ) || cut_misses(
            &node_exits(hir, ucp),
            &[CutInterval::ZERO],
            o_min,
            o_max,
            None,
        ) {
            return true;
        }
        match hir.kind() {
            HirKind::Alternation(parts) => parts
                .iter()
                .all(|p| is_dead(p, o_min, o_max, ucp, overlaps, cut_misses)),
            HirKind::Concat(parts) => {
                for j in 0..parts.len() {
                    let (p_lo, p_hi) = widths(&parts[j], 0);
                    if parts[j].properties().maximum_len() != Some(0)
                        && is_dead(
                            &parts[j],
                            o_min + (lo - p_lo),
                            o_max + (hi - p_hi),
                            ucp,
                            overlaps,
                            cut_misses,
                        )
                    {
                        return true;
                    }
                    if j + 1 < parts.len() {
                        let (l_lo, l_hi) = slice_widths(&parts[..=j]);
                        let (r_lo, r_hi) = (lo - l_lo, hi - l_hi);
                        let boundary = concat_boundary_after(parts, j);
                        if cut_misses(
                            &slice_exits(&parts[..=j], l_lo, l_hi, ucp),
                            &slice_entries(&parts[j + 1..], r_lo, r_hi, ucp),
                            o_min,
                            o_max,
                            boundary,
                        ) {
                            return true;
                        }
                    }
                }
                false
            }
            HirKind::Repetition(r) => {
                let Some((sub, min, n)) = repeat_structure(r) else {
                    return false;
                };
                if n == 0 {
                    return !overlaps(o_min, o_max);
                }
                if min == 0 && overlaps(o_min, o_max) {
                    return false;
                }
                if n == 1 {
                    return is_dead(&sub, o_min, o_max, ucp, overlaps, cut_misses);
                }
                let (sub_lo, sub_hi) = widths(&sub, 0);
                if sub_lo == 0 {
                    return false;
                }
                let sub_exits = node_exits(&sub, ucp);
                let sub_entries = node_entries(&sub, ucp);
                if min < 2 {
                    // Copy 1 vertices can still continue to copies 2..=n,
                    // so their max distance to accept includes (n - 1) copies.
                    let copy1_dead = is_dead(
                        &sub,
                        o_min,
                        o_max + u64::from(n - 1) * sub_hi,
                        ucp,
                        overlaps,
                        cut_misses,
                    );
                    if copy1_dead {
                        return true;
                    }
                    // Single-copy exit can survive without entering copy 2.
                    if !cut_misses(&sub_exits, &[CutInterval::ZERO], o_min, o_max, None) {
                        return false;
                    }
                    // Paths reaching copy n either jump copy 1 -> copy n (2 copies)
                    // or take >= 3 copies (min length o_min + 3 * sub_lo).
                    if n == 2
                        || !overlaps(o_min.saturating_add(3u64.saturating_mul(sub_lo)), u64::MAX)
                    {
                        return cut_misses(&sub_exits, &sub_entries, o_min, o_max, None)
                            || (n == 2
                                && is_dead(
                                    &sub,
                                    o_min + sub_lo,
                                    o_max + sub_hi,
                                    ucp,
                                    overlaps,
                                    cut_misses,
                                ));
                    }
                    return false;
                }
                // min >= 2: every path crosses copy 1 -> copy 2 with
                // (min - 2)..=(n - 2) remaining copies.
                let rem_lo = u64::from(min - 2) * sub_lo;
                let rem_hi = u64::from(n - 2) * sub_hi;
                cut_misses(
                    &sub_exits,
                    &sub_entries,
                    o_min + rem_lo,
                    o_max + rem_hi,
                    None,
                ) || is_dead(
                    &sub,
                    o_min + u64::from(min - 1) * sub_lo,
                    o_max + u64::from(n - 1) * sub_hi,
                    ucp,
                    overlaps,
                    cut_misses,
                )
            }
            _ => false,
        }
    }
    is_dead(hir, other_min, other_max, ucp, &overlaps, &cut_misses)
}

impl Branch {
    // pruneExtUnreachable checks each edge from a bounded repeat
    // into the suffix. An overall width interval can span a gap
    // between two exits, e.g. ^(?:ab){1,3} cannot end at byte 3.
    fn misses_exits(&self, hir: &Hir, c: Ext, flags: Flag) -> bool {
        let Some(limit) = c.max_offset else {
            return false;
        };
        let ucp = flags.contains(Flag::PREFILTER | Flag::UCP);
        let pruned = if c.min_length != 0 && self.tail == 0 {
            let Some(p) = prune_unmatchable_hir(hir, self.head, self.max, c.min_length, limit)
            else {
                return true;
            };
            Some(p)
        } else {
            None
        };
        let hir = pruned.as_ref().unwrap_or(hir);
        let (lo, hi) = widths(hir, 0);
        let min = lo.saturating_add(self.head).saturating_add(self.tail);
        let max = hi.saturating_add(self.max);
        if min > limit || (self.anchored && max < c.min_offset) {
            return true;
        }
        let has_word = hir.properties().look_set().contains_word();
        if has_word && max != u64::MAX {
            let low = if self.anchored { c.min_offset } else { 0 };
            if wmat_misses(
                hir,
                WMat::identity(),
                WMat::identity(),
                self.head + self.tail,
                self.max,
                self.anchored,
                low,
                limit,
                ucp,
                0,
            ) {
                return true;
            }
        }
        if c.min_offset <= min || limit >= max || max == u64::MAX {
            return false;
        }
        if !self.anchored {
            // After a newline an empty match cannot start at absolute
            // end. When the offset excludes byte zero, at least one
            // optional part must consume input before the end assertion.
            let props = hir.properties();
            let HirKind::Concat(parts) = hir.kind() else {
                return false;
            };
            if !(min == 0
                && self.max == 0
                && props.look_set_prefix().contains(Look::StartLF)
                && props.look_set_suffix().contains(Look::End))
            {
                return false;
            }
            return parts.iter().enumerate().all(|(idx, part)| {
                if part.properties().maximum_len() == Some(0) {
                    return true;
                }
                let HirKind::Repetition(r) = strip_captures(part).kind() else {
                    return false;
                };
                let sub = repeat_structure(r).map_or_else(|| r.sub.as_ref().clone(), |(s, _, _)| s);
                if widths(&sub, 0).0 > limit {
                    return true;
                }
                if !has_word {
                    return false;
                }
                let Some(sub_m) = wmat_hir(&sub, ucp) else {
                    return false;
                };
                let mut suf = WMat::identity();
                for tail_part in &parts[idx + 1..] {
                    let Some(tm) = wmat_hir(tail_part, ucp) else {
                        return false;
                    };
                    suf = suf.mul(tm);
                }
                sub_m
                    .mul(suf)
                    .bounds(false)
                    .is_none_or(|(w_lo, _)| w_lo > limit)
            });
        }
        if misses_edge_cuts(
            hir,
            self.head + self.tail,
            self.max,
            c.min_offset,
            limit,
            ucp,
        ) {
            return true;
        }
        let misses = |mut part: &Hir| {
            while let HirKind::Capture(g) = part.kind() {
                part = &g.sub;
            }
            let HirKind::Repetition(r) = part.kind() else {
                return false;
            };
            let Some((sub, r_min, count)) = flatten_repeat(r) else {
                return false;
            };
            let (step_min, step_max) = widths(sub, 0);
            if step_min <= 1 || step_max == u64::MAX {
                return false;
            }
            // Subtract the repeat contribution to get the interval
            // for the rest of this branch. The first copy able to
            // reach min_offset must still fit within max_offset.
            let other_min = min.saturating_sub(u64::from(r_min).saturating_mul(step_min));
            let other_max = max.saturating_sub(u64::from(count).saturating_mul(step_max));
            c.min_offset.saturating_sub(other_max).div_ceil(step_max)
                > (limit - other_min) / step_min
        };
        match strip_captures(hir).kind() {
            HirKind::Concat(parts) => parts.iter().any(misses),
            HirKind::Repetition(_) => misses(hir),
            _ => false,
        }
    }

    fn viable(mut self, hir: &Hir, c: Ext, flags: Flag, lf: &mut FinalLf) -> bool {
        let props = hir.properties();
        self.anchored |= props.look_set_prefix().contains(Look::Start);
        let shared_end_lf = self.suffix.is_some_and(|s| s.eod_only && s.delayed);
        if self.tail == 0
            && !shared_end_lf
            && c.min_length != 0
            && c.edit_distance == 0
            && c.hamming_distance == 0
        {
            if let Some(limit) = c.max_offset {
                let ucp = flags.contains(Flag::PREFILTER | Flag::UCP);
                let suffix_delayed = self.suffix.is_some_and(|s| s.delayed);
                if misses_unmatchable_exits(
                    hir,
                    self.head,
                    self.tail,
                    self.max,
                    c.min_length,
                    limit,
                    suffix_delayed,
                    ucp,
                ) {
                    return false;
                }
                if props.look_set().contains_word()
                    && wmat_misses_unmatchable(
                        hir,
                        WMat::identity(),
                        WMat::identity(),
                        self.head.saturating_add(self.tail),
                        self.max,
                        self.anchored,
                        c.min_length,
                        limit,
                        suffix_delayed,
                        ucp,
                    )
                {
                    return false;
                }
            }
        }
        if self.prune_offsets && self.misses_exits(hir, c, flags) {
            return false;
        }
        match hir.kind() {
            HirKind::Capture(group) if group.name.as_deref() != Some("__kfv_eod") => {
                return self.viable(&group.sub, c, flags, lf)
            }
            HirKind::Alternation(parts) => {
                return parts.iter().any(|part| self.viable(part, c, flags, lf))
            }
            HirKind::Concat(parts) if self.suffix.is_none() => {
                // HIR can factor a common prefix out of alternatives,
                // e.g. ^a|^abc becomes ^(?:a|abc). Split one branch
                // at a time, sharing the prefix and suffix analysis.
                if let Some(i) = parts.iter().rposition(alternative) {
                    for part in &parts[..i] {
                        let (lo, hi) = widths(part, 0);
                        self.head = self.head.saturating_add(lo);
                        self.max = self.max.saturating_add(hi);
                    }
                    for part in &parts[i + 1..] {
                        let (lo, hi) = widths(part, 0);
                        self.tail = self.tail.saturating_add(lo);
                        self.max = self.max.saturating_add(hi);
                        let reports = self.suffix.unwrap_or_else(|| Reports::after(EITHER));
                        self.suffix = Some(reports.advance(part));
                    }
                    return self.viable(&parts[i], c, flags, &mut FinalLf::default());
                }
            }
            _ => {}
        }
        let (lo, hi) = widths(hir, 0);
        let max = self
            .max
            .saturating_add(hi)
            .saturating_add(c.edit_distance.into());
        let mut min = self
            .head
            .saturating_add(lo)
            .saturating_add(self.tail)
            .saturating_sub(c.edit_distance.into());
        let limit = c.max_offset.unwrap_or(u64::MAX);
        let end = self.suffix.is_some_and(|s| self.tail == 0 && s.eod_only);
        let reports = Reports::after(EITHER).advance(hir);
        let delayed = match self.suffix {
            None => reports.delayed,
            Some(s) => s.delayed && (self.tail != 0 || !reports.eod_only || reports.delayed),
        };
        // A required neighbour costs an extra byte on a floating
        // path. A forced absolute end permits only non-word exits.
        if props.look_set().contains_word() && (end || self.head == 0 && !delayed && min == limit) {
            let ucp = flags.contains(Flag::PREFILTER | Flag::UCP);
            let Some(bounds) = parser::graph::depth::bounds(hir, ucp) else {
                return false;
            };
            if end {
                if bounds.min_non_word_end == u32::MAX {
                    return false;
                }
                min = self.head.saturating_add(bounds.min_non_word_end.into());
            } else {
                min = if self.tail == 0 {
                    bounds.min_physical
                } else {
                    bounds.min_leading.saturating_add(self.tail)
                };
            }
        }
        // updateReportBounds adjusts the upper bound for reports
        // delayed by a byte. Such reports disable the final
        // pruneExtUnreachable pass that checks anchored offsets.
        let within_offset = min <= limit.saturating_add(u64::from(delayed));
        if end && delayed {
            lf.within_offset |= within_offset;
            lf.long_enough |= max >= c.min_length;
            return lf.within_offset && lf.long_enough;
        }
        // A consuming suffix has a common accept vertex, whose
        // length constraint was checked globally in Analysis.
        if self.tail == 0 && max < c.min_length {
            return false;
        }
        if delayed {
            return within_offset;
        }
        min <= limit && (!self.anchored || max >= c.min_offset)
    }
}

fn validate_fuzzy(hir: &Hir, mut bytes: &[u8], flags: Flag, c: Ext) -> Result<(), &'static str> {
    let distance = c.edit_distance.max(c.hamming_distance);
    if distance == 0 {
        return Ok(());
    }
    if distance > 16 {
        return Err("Edit distance is too big.");
    }
    while let Some(rest) = bytes.strip_prefix(b"(*UCP)") {
        bytes = rest;
    }
    if flags.contains(Flag::UTF8) || bytes.starts_with(b"(*UTF8)") || bytes.starts_with(b"(*UTF)") {
        return Err("UTF-8 is disallowed for approximate matching.");
    }
    if hir.properties().look_set().contains_word() {
        return Err("Zero-width assertions are disallowed for approximate matching.");
    }
    if c.edit_distance != 0 && widths(hir, c.edit_distance).0 == 0 {
        return Err(
            "Approximate matching patterns that reduce to vacuous patterns are disallowed.",
        );
    }
    Ok(())
}

impl Ext {
    /// Verify the consistency of the parameters before applying them.
    pub fn validate(&self) -> Result<(), &'static str> {
        let max_offset = self.max_offset.unwrap_or(u64::MAX);
        if self.min_offset > max_offset {
            return Err("In hs_expr_ext, min_offset must be less than or equal to max_offset.");
        }
        if self.min_length > max_offset {
            return Err("In hs_expr_ext, min_length must be less than or equal to max_offset.");
        }
        if self.edit_distance != 0 && self.hamming_distance != 0 {
            return Err("In hs_expr_ext, cannot have both edit distance and Hamming distance.");
        }
        Ok(())
    }
}

// ng_extparam.cpp constrains graph widths before report offset
// adjustments, but compares min_length with the actual match length.
// A required lookahead may cost one extra byte on the shortest path.
struct Analysis {
    min: u64,
    max: u64,
    min_non_word: u64,
    reports: Reports,
    min_physical: u64,
    max_adjusted: u64,
    floating_empty: bool,
    delayed_empty: bool,
    anchored: bool,
    max_unadjusted: u64,
}

impl Analysis {
    fn new(hir: &Hir, flags: Flag, c: Ext) -> Result<Self, String> {
        let props = hir.properties();
        let mut reports = Reports::after(EITHER).advance(hir);
        if !props.look_set().is_empty() && c.edit_distance == 0 && c.hamming_distance == 0 {
            let bounds =
                parser::graph::depth::bounds(hir, flags.contains(Flag::UCP | Flag::PREFILTER))
                    .ok_or("Pattern can never match.")?;
            // A later repeat can supply a predecessor that the
            // single-pass Reports walk never visits. Optional groups
            // can also retain an independent end or line report.
            reports.eod = bounds.at_end;
            reports.eod_only |= reports.eod && !bounds.before_end;
            reports.delayed =
                bounds.max_adjusted != 0 && (reports.delayed || bounds.resolved_lookahead);
            let max_adjusted = if reports.delayed {
                bounds.max_adjusted
            } else {
                0
            };
            Ok(Self {
                min: bounds.min,
                max: bounds.max,
                min_non_word: bounds.min_non_word_end.into(),
                min_physical: bounds.min_physical,
                max_adjusted,
                reports,
                floating_empty: bounds.floating_empty,
                delayed_empty: bounds.delayed_empty,
                // A multiline start directly at absolute end can
                // only occur at offset zero. A final LF alone cannot
                // start an empty line after the subject.
                anchored: bounds.anchored
                    || (bounds.max == 0
                        && reports.eod_only
                        && !reports.delayed
                        && props.look_set_prefix().contains(Look::StartLF)),
                max_unadjusted: if flags.contains(Flag::UTF8) && bounds.empty_non_word_end {
                    bounds.max_non_word_end.max(3)
                } else {
                    bounds.max_non_word_end
                },
            })
        } else {
            let (min, max) = widths(hir, c.edit_distance);
            Ok(Self {
                min,
                max,
                min_non_word: min,
                min_physical: min,
                max_adjusted: if reports.delayed {
                    max.saturating_add(1)
                } else {
                    0
                },
                reports,
                floating_empty: min == 0,
                delayed_empty: false,
                anchored: props.look_set_prefix().contains(Look::Start),
                max_unadjusted: max,
            })
        }
    }

    fn check(&self, c: Ext) -> Result<(), String> {
        let max = self.max.max(self.max_adjusted);
        let min = self.min_physical;
        let max_offset = c.max_offset.unwrap_or(u64::MAX);
        if self.anchored && c.min_offset > max {
            return Err(format!(
                "Expression is anchored and cannot satisfy min_offset={} as it can only produce matches of length {max} bytes at most.",
                c.min_offset
            ));
        }
        if min > max_offset {
            return Err(format!(
                "Expression has max_offset={max_offset} but requires {min} bytes to match."
            ));
        }
        let max = self.max;
        if c.min_length > max {
            return Err(format!(
                "Expression has min_length={} but can only produce matches of length {max} bytes at most.",
                c.min_length
            ));
        }
        Ok(())
    }
}

/// Check whether extended constraints admit a match before building a database.
pub(super) fn validate_hir(hir: &Hir, bytes: &[u8], flags: Flag, mut c: Ext) -> Result<(), String> {
    c.validate()?;
    if flags.contains(Flag::PREFILTER) {
        c.min_length = 0;
    }
    validate_fuzzy(hir, bytes, flags, c)?;
    if c.min_offset == 0 && c.max_offset.is_none() && c.min_length == 0 {
        return Ok(());
    }
    let (_, flags) = parser::control_verbs(bytes, flags);
    let analysis = Analysis::new(hir, flags, c)?;
    analysis.check(c)?;
    // A redundant min_length is removed before report pruning.
    if c.min_length <= analysis.min {
        c.min_length = 0;
    }
    let mut prune_offsets =
        !analysis.reports.delayed && c.edit_distance == 0 && c.hamming_distance == 0;
    // pruneUnmatchable runs before hasOffsetAdjustments(rm, g): if all
    // delayed top-level arms are pruned by min_length, pruneExtUnreachable
    // still runs on the surviving undelayed arms.
    if !prune_offsets && c.min_length != 0 && c.edit_distance == 0 && c.hamming_distance == 0 {
        if let Some(limit) = c.max_offset {
            if let HirKind::Alternation(parts) = strip_captures(hir).kind() {
                let ucp = flags.contains(Flag::PREFILTER | Flag::UCP);
                let any_delayed_survives = parts.iter().any(|p| {
                    delayed(p)
                        && !misses_unmatchable_exits(p, 0, 0, 0, c.min_length, limit, false, ucp)
                });
                if !any_delayed_survives {
                    prune_offsets = true;
                }
            }
        }
    }
    let branch = Branch {
        prune_offsets,
        ..Branch::default()
    };
    if (c.min_length != 0 || !analysis.reports.delayed && c.min_offset != 0)
        && !branch.viable(hir, c, flags, &mut FinalLf::default())
    {
        return Err("Extended parameter constraints can not be satisfied for any match from this expression.".into());
    }
    Ok(())
}

/// Analyze an expression, allowing empty matches even if ALLOWEMPTY is absent.
pub fn expression_info(bytes: &[u8], flags: Flag, mut c: Ext) -> Result<ExpressionInfo, Error> {
    let invalid = |msg: &str| Error::HyperscanCompile(msg.to_owned(), -1);
    let impossible = |msg| Error::HyperscanCompile(msg, 0);
    if flags.contains(Flag::COMBINATION) {
        return Err(invalid(
            "Invalid parameter: unsupported logical combination expression",
        ));
    }
    if bytes.len() > MAX_LENGTH {
        return Err(invalid("Pattern length exceeds limit."));
    }
    if !Flag::all().contains(flags) {
        return Err(invalid("Unrecognised flag."));
    }
    c.validate().map_err(invalid)?;
    if flags.contains(Flag::PREFILTER) {
        c.min_length = 0;
    }
    // Prefilter reductions use the same grammar. Expression metadata
    // must still resolve anchors before full compilation simplifies
    // repeated start positions.
    let hir = parser::parse_info(bytes, flags).map_err(|msg| {
        if msg == "Pattern can never match." {
            impossible(msg)
        } else {
            invalid(&msg)
        }
    })?;
    validate_fuzzy(&hir, bytes, flags, c).map_err(invalid)?;
    let (_, effective) = parser::control_verbs(bytes, flags);
    let analysis = Analysis::new(&hir, effective, c).map_err(impossible)?;
    analysis.check(c).map_err(impossible)?;
    let Analysis {
        mut min,
        mut max,
        min_non_word,
        reports,
        mut max_adjusted,
        floating_empty,
        delayed_empty,
        max_unadjusted,
        ..
    } = analysis;
    let props = hir.properties();
    // ensureCodePointStart replaces floating empty accepts with one
    // to four virtual UTF-8 positions. Depth calculation removes the
    // first position, leaving up to three bytes in the maximum.
    if effective.contains(Flag::UTF8)
        && min == 0
        && floating_empty
        && !props.look_set_prefix().contains(Look::Start)
        && !reports.eod_only
    {
        max = max.max(3);
        // A delayed report on a consuming alternative has its own
        // width. Add a lookahead here only for the virtual start.
        if reports.delayed && delayed_empty {
            max_adjusted = max_adjusted.max(4);
        }
    }
    // Empty matches directly from a start vertex are always width zero.
    const DEPTH_INFINITY: u64 = i32::MAX as u64;
    if min_non_word != 0 && c.min_length < DEPTH_INFINITY {
        min = min.max(c.min_length);
    }
    if c.max_offset == Some(0) && reports.delayed {
        // A zero limit is ignored on ordinary and EOD reports. Only
        // the adjusted offset has a nonzero bound in this case.
        max = max.min(max_unadjusted.max(1));
    } else if let Some(limit) = c.max_offset.filter(|&n| n != 0 && n < DEPTH_INFINITY) {
        // propagateExtendedParams subtracts the negative adjustment
        // from a report's max offset before depth analysis.
        max = max.min(limit + u64::from(max_adjusted.saturating_sub(1) > limit));
    }
    Ok(ExpressionInfo {
        min_width: min.try_into().unwrap_or(u32::MAX),
        max_width: max.try_into().unwrap_or(u32::MAX),
        unordered_matches: reports.delayed,
        matches_at_eod: reports.eod,
        matches_only_at_eod: reports.eod_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_word_assertions() {
        let reports = |expr: &str| {
            let info = expression_info(expr.as_bytes(), Flag::UTF8, Ext::default()).unwrap();
            (info.unordered_matches, info.matches_at_eod)
        };
        assert_eq!(reports(r"a(?:\b|)"), (false, false));
        assert_eq!(reports(r"\B|x?"), (false, false));
        assert_eq!(reports(r"\b|\B"), (false, false));
        assert_eq!(reports(r"\B|x"), (true, true));
    }

    #[test]
    fn virtual_utf8_start_widths() {
        let width = |expr: &str, extra| {
            let ext = Ext {
                max_offset: Some(1),
                ..Ext::default()
            };
            expression_info(expr.as_bytes(), Flag::UTF8 | Flag::ALLOWEMPTY | extra, ext)
                .unwrap()
                .max_width
        };
        assert_eq!(width(r"\b", Flag::empty()), 2);
        assert_eq!(width(r"\b", Flag::UCP | Flag::PREFILTER), 1);
        assert_eq!(width("(?:|a$)", Flag::empty()), 1);
        assert_eq!(width("(?:|ab$)", Flag::empty()), 2);
    }

    #[test]
    fn ucp_lookahead_limits() {
        let flags = Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
        let width = |expr: &str, limit| {
            let ext = Ext {
                max_offset: Some(limit),
                ..Ext::default()
            };
            expression_info(expr.as_bytes(), flags, ext)
                .unwrap()
                .max_width
        };
        // Two four-byte digits followed by an ASCII digit can still
        // trigger lookahead. A longer match must end in a high byte.
        assert_eq!(width(r"\d{3}\b", 8), 9);
        assert_eq!(width(r"\d{3}\b", 9), 9);
        assert_eq!(width(r"\d{3}\B", 10), 10);
        assert_eq!(width(r"\d{3}$", 10), 11);
        assert_eq!(width(r"\d{3}(?:\b|$)", 10), 11);
        assert_eq!(width(r"\w+\b", 10), 11);
        let ext = Ext {
            min_offset: 5,
            ..Ext::default()
        };
        assert!(matches!(
            expression_info(br"^\w\b", flags, ext),
            Err(Error::HyperscanCompile(_, 0))
        ));
    }

    #[test]
    fn ucp_reports_depend_on_reachable_predecessors() {
        let reports = |expr: &str| {
            let flags = Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
            let info = expression_info(expr.as_bytes(), flags, Ext::default()).unwrap();
            (info.unordered_matches, info.matches_at_eod)
        };
        assert_eq!(reports(r"^\B\d?\b"), (false, false));
        assert_eq!(reports(r"^\B\d{0,3}\b"), (true, true));
        assert_eq!(reports(r"^\B[!-ÿ]\b"), (true, false));
        assert_eq!(reports(r"^\B[éa]\b\z"), (false, true));
        assert_eq!(reports(r"^\bé?(?:\B|!)+"), (false, false));
        assert_eq!(reports(r"^\bé?(?:\B|!){1,2}"), (false, false));
        assert_eq!(reports(r"^\bé?(?:\B|!){1,3}"), (true, true));
    }

    #[test]
    fn repeated_word_reports_survive_intermediate_skips() {
        let reports = |expr: &str| {
            let flags = Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
            let info = expression_info(expr.as_bytes(), flags, Ext::default()).unwrap();
            (info.unordered_matches, info.matches_at_eod)
        };
        // A mandatory first copy has only the high-byte predecessor.
        // Later copies can consume ASCII and supply the word assertion.
        assert_eq!(reports(r"é(?:\b|a){1,2}"), (false, false));
        assert_eq!(reports(r"é(?:\b|a){1,3}"), (true, true));
        assert_eq!(reports(r"é(?:\B|a){1,3}"), (true, false));
        // A nullable body has a direct skip. Only an intermediate
        // copy lacks this edge and may report a trailing assertion.
        assert_eq!(reports(r"(?:\b|a?){2}"), (false, false));
        assert_eq!(reports(r"(?:\b|a?){3}"), (true, true));
        assert_eq!(reports(r"(?:\b|a?){2,}"), (false, false));
        assert_eq!(reports(r"(?:\b|a?){3,}"), (true, true));
        assert_eq!(reports(r"(?:\b|\B|a?){3}"), (false, false));
        assert_eq!(reports(r"(?:\b|(?:\B|a)?){3}"), (false, false));
        assert_eq!(reports(r"(?:\b|$)?"), (true, true));
        assert_eq!(reports(r"(?:\B|\z)?"), (false, true));
    }

    #[test]
    fn anchored_word_edges_and_eligible_depths() {
        let flags = Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
        let reports = |expr: &str| {
            let info = expression_info(expr.as_bytes(), flags, Ext::default()).unwrap();
            (info.unordered_matches, info.matches_at_eod)
        };
        assert_eq!(reports(r"^\b|é?"), (false, false));
        assert_eq!(reports(r"\A\B|\A"), (false, false));
        assert_eq!(reports(r"^\b|a\b"), (true, true));
        assert_eq!(reports(r"(?m:^)\B|"), (true, false));
        assert_eq!(reports(r"\b|\A"), (true, true));
        let limited = |expr: &str, limit| {
            let ext = Ext {
                max_offset: Some(limit),
                ..Ext::default()
            };
            expression_info(expr.as_bytes(), flags, ext)
                .unwrap()
                .max_width
        };
        // A second ASCII byte can supply a delayed word report after
        // a four-byte character. The longest all-high path cannot.
        assert_eq!(limited(r"\A.{1,2}(?:\B|!)+", 5), 5);
        assert_eq!(limited(r"\A.{1,2}(?:\B|!)+", 4), 5);
        assert_eq!(limited(r"\A.{1,2}$", 5), 6);
        assert_eq!(limited(r"(?m:^)|🙂(?:\B|!)+", 1), 1);
    }
}
