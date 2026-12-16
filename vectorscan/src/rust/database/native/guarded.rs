// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! One literal split across an anchored McClellan, an exact-distance
//! infix and a floating Noodle, optionally followed by one repeated
//! byte. No native offsets survive import.

use super::{
    mcsheng::{self, Machine},
    noodle, report, u32_at, CompiledDatabase, Ext, Flag, Pattern, ScanMode, ROSE_HEADER,
    SQUASH_GROUPS,
};
use crate::rust::repeat::{Layout, Model};

mod suffix;

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let once = h[6] == 1;
    let anchor = u32_at(h, 88)? as usize;
    let floating = u32_at(h, 96)? as usize;
    let size = u32_at(h, 392)? as usize;
    let min = u32_at(h, 232)?;
    let first = u32_at(h, 224)? as usize;
    let last = u32_at(h, 212)? as usize;
    let max = u32_at(h, 220)?;
    let left = u32_at(h, 176)? as usize;
    let queue = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    // Without a suffix, the literal reports directly. With one, queue
    // zero holds that suffix and the infix moves to queue one.
    let output = match u32_at(h, 156)? {
        1 => None,
        2 => Some(suffix::Suffix::read(code, h, queue, init)?),
        _ => return None,
    };
    let linked = output.is_some();
    let qi = u32::from(linked);
    let chained = linked && once;
    // Check the native queue region, scratch offset of the infix
    // and the complete initial group and active-queue scatter.
    let (queue_bytes, scratch, scatter): (usize, u32, &[u64]) = match (linked, once) {
        (false, _) => (32, 0, &[1, 2]),
        (true, false) => (96, 24, &[1, 3, 2]),
        (true, true) => (88, 64, &[1, 3, 2]),
    };
    let extra = output.as_ref().map_or(0, |s| s.width);
    let report_min = min.checked_add(extra)?;
    // The MPV is scheduled after the floating literal. The native
    // matcher minimum stops there even though the report comes later.
    let full_min = if chained { min } else { report_min };
    if h[..6] != [0, 1, 0, u8::from(chained), 0, 0]
        || h[6] > 1
        || h[7] != 0
        || u32_at(h, 20)? != u32::from(once)
        || h[24..48] != [0; 24]
        || h[52..60] != [0; 8]
        || u32_at(h, 64)? != 1
        || u32_at(h, 68)? != 1
        || u32_at(h, 76)? != 0
        || u32_at(h, 84)? != 0
        || u32_at(h, 92)? != 0
        || h[100..108] != [0; 8]
        || u32_at(h, 112)? != full_min
        || u32_at(h, 116)? != full_min
        || h[120..132] != [255; 12]
        || (!linked && h[132..152] != [0; 20])
        || u32_at(h, 152)? != 1
        || h[164..172] != [0; 8]
        || u32_at(h, 180)? != 1
        || h[184..200] != [0; 16]
        || u32_at(h, 200)? != report_min
        || u32_at(h, 204)? != report_min
        || u32_at(h, 208)? != u32::MAX
        || u32_at(h, 216)? != 0
        || h[240..248] != [0; 8]
        || h[248..256] != 2u64.to_le_bytes()
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[276..284] != [0; 8]
        || h[376..388] != [0; 12]
        || u32_at(h, 388)? != 2
        || (!linked && h[396..408] != [0; 12])
        || u32_at(h, 408)? != u32::MAX
        || u32_at(h, 412)? != 0
        || h[420..460] != [0; 40]
        || u32_at(h, 460)? != 2 + qi
        || !(1..=63).contains(&last)
        || !(1..=last).contains(&first)
        || !anchor.is_multiple_of(64)
        || !floating.is_multiple_of(64)
        || code.get(anchor..floating)?.len() != size
        || code.get(floating..queue)?.len() != 256 + 32 + 8 * usize::from(chained)
        || code.get(queue..init)?.len() != queue_bytes
        || code.get(init..)?.len() != std::mem::size_of_val(scatter)
        || code
            .get(init..)?
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from_le_bytes(*w))
            .ne(scatter.iter().copied())
    {
        return None;
    }

    let info = code.get(anchor..floating)?;
    let lead = u32_at(info, 8)? as usize;
    if lead >= first || info.get(..8)? != [0; 8] {
        return None;
    }
    let nfa = info.get(64..)?;
    let size = u32_at(nfa, 4)? as usize;
    if size < 64 || nfa.len() != size.checked_add(63)? & !63 {
        return None;
    }
    let nfa = nfa.get(..size)?;
    let bytes = match nfa[8] {
        6 => 1,
        7 if *nfa.get(64 + 35)? == 1 => 4,
        7 => 2,
        _ => return None,
    };
    if u32_at(h, 72)? != bytes || nfa[9..16] != [0; 7] {
        return None;
    }
    let trigger = u32_at(nfa, 64 + 292)? as usize;
    let q = code.get(queue..init)?.get(20 * usize::from(linked)..)?;
    let base = u32_at(h, 368)?;
    let at = u32_at(q, 0)? as usize;
    let state = u32_at(q, 4)?;
    let history = u32_at(h, 16)?;
    if at < 512
        || !at.is_multiple_of(64)
        || !trigger.is_multiple_of(8)
        || u32_at(q, 8)? != scratch
        || q[12..19] != [0; 7]
        || state != base.checked_add(output.as_ref().map_or(0, |s| s.state_size))?
        || u32_at(h, 288)? != u32_at(h, 284)?.checked_add(history)?
        || u32_at(h, 292)? != u32::from(once)
        || base != u32_at(h, 288)?.checked_add(u32::from(once))?
    {
        return None;
    }

    // TRIGGER_INFIX without cancellation, SET_GROUPS(2),
    // SET_STATE(0), END. The same PC must be used by every DFA accept.
    let head = code.get(trigger..left)?;
    let event = u32_at(head, 8)?;
    if head
        .get(..40)?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|x| u32::from_le_bytes(*x))
        .ne([26, qi, event, 0, 42, 0, 2, 0, 41, 0])
        || head.get(40)? != &0
    {
        return None;
    }
    let suffix = tail(code, h, trigger + 41, left, floating, min, output.as_ref())?;
    if first + suffix.literal.len() != min as usize || last + suffix.literal.len() != max as usize {
        return None;
    }
    let gap = suffix.literal.len().checked_sub(suffix.lag)?;
    let is_block = mode == ScanMode::BLOCK;
    let lag = suffix.lag as u32;
    let l = code.get(left..anchor)?;
    if !left.is_multiple_of(8)
        || l.len() < 48
        || u32_at(h, 416)? as usize != left + 32
        || l[32..48] != 1u128.to_le_bytes()
        || u32_at(l, 0)? != u32::MAX
        || u32_at(l, 4)? != lag
        || u32_at(l, 8)? != if is_block { u32::MAX } else { 0 }
        || u32_at(l, 16)? != 256
        || u32_at(l, 20)? != 0
        || l[24..32] != [255; 8]
        || history < lag
        || (is_block && (history != lag || u32_at(h, 108)? != 0))
    {
        return None;
    }

    let n = code.get(at..trigger)?;
    let stop = u32_at(l, 12)? as usize;
    let size = if gap == 0 {
        // MQE_TOP_FIRST sets the only accepting state. The stop table
        // recognizes that no input byte can leave a prior top alive.
        if linked || event != 4
            || u32_at(h, 80)? != 4
            || n.len() != 768 + 256
            || stop != at + 768
            || n[768..] != [255; 256]
            || u32_at(h, 108)? != 0
            // rose_build_bytecode.cpp requests lag + 1 plus the
            // 16-byte miracle history bonus, capped by grey.cpp.
            || (!is_block && history != (lag + 17).min(110))
        {
            return None;
        }
        adjacent(&n[..768])?;
        1
    } else {
        // MQE_TOP starts an exact, positive-length dot repeat.
        if event != 2
            || lag > 127
            || u32_at(h, 80)? != 24 + scratch
            || n.len() != 136
            || stop != 0
            || history as usize >= suffix.literal.len()
            || (!is_block && u32_at(h, 108)? == 0 && history as usize + 1 != suffix.literal.len())
        {
            return None;
        }
        infix(n, gap, qi)?
    };
    if u32_at(h, 372)? != state.checked_add(size)? {
        return None;
    }

    let dfa = mcsheng::trigger(code, anchor, nfa, trigger)?;
    let mut literal = prefix(
        &dfa,
        nfa.get(64 + 36..64 + 292)?,
        first - lead,
        last - lead,
        suffix.nocase,
    )?;
    literal.extend_from_slice(suffix.literal);
    if literal.len() + extra as usize > super::super::MAX_LENGTH {
        return None;
    }
    literal.resize(literal.len() + extra as usize, suffix.byte);
    let mut flags = Flag::empty();
    flags.set(Flag::CASELESS, suffix.nocase);
    flags.set(Flag::SINGLEMATCH, once);
    let pattern = Pattern::new(literal, flags, Some(suffix.id));
    let ext = Ext {
        min_offset: report_min.into(),
        max_offset: Some(max.checked_add(extra)?.into()),
        ..Ext::default()
    };
    CompiledDatabase::compile(vec![pattern], vec![ext], mode, true).ok()
}

struct Tail<'a> {
    literal: &'a [u8],
    nocase: bool,
    id: u32,
    lag: usize,
    byte: u8,
}

// Noodle verifies the last eight bytes. The full suffix must be checked
// before testing the role, the end offset and the exact infix report.
fn tail<'a>(
    code: &'a [u8],
    h: &[u8],
    start: usize,
    left: usize,
    floating: usize,
    min: u32,
    output: Option<&suffix::Suffix>,
) -> Option<Tail<'a>> {
    let once = h[6] == 1;
    let hw = code.get(floating..)?;
    if *hw.first()? != 16 {
        return None;
    }
    let f = noodle(hw.get(256..)?)?;
    let table = u32_at(h, 108)? as usize;
    let limit = if table == 0 {
        left
    } else {
        if table >= left {
            return None;
        }
        table
    };
    let p = code.get(f.entry..limit)?;
    let op = *p.first()?;
    let nocase = matches!(op, 52 | 54);
    let literal = u32_at(p, 4)? as usize;
    let len = u32_at(p, 8)? as usize;
    let look = output.map_or(0, suffix::Suffix::look);
    let infix = p.get(48 + look as usize..)?;
    let lag = u32_at(infix, 8)? as usize;
    let squash = once && output.is_none();
    let skip = if squash { 104 } else { 88 + look };
    let end = if squash { 120 } else { skip };
    // CHECK_(LONG|MED)_LIT, CHECK_LIT_EARLY, CHECK_STATE(0),
    // optional lookahead, CHECK_INFIX, one report or suffix trigger.
    if !matches!(op, 51..=54)
        || (op <= 52) != (table != 0)
        || literal < start
        || !f.entry.is_multiple_of(8)
        || f.value.len() != 8
        || !(9..=super::super::MAX_LENGTH).contains(&len)
        || lag > len
        || u32_at(p, 12)? != end
        || u32_at(p, 16)? != 2
        || u32_at(p, 20)? != min
        || u32_at(p, 24)? != end - 16
        || u32_at(p, 32)? != 44
        || u32_at(p, 36)? != 0
        || u32_at(p, 40)? != skip - 32
        || u32_at(infix, 0)? != 16
        || u32_at(infix, 4)? != u32::from(output.is_some())
        || u32_at(infix, 12)? != 1
        || u32_at(infix, 16)? != skip - 48 - look
        || *p.get(end as usize)? != 0
        || (squash
            && (*p.get(104)? != SQUASH_GROUPS || p.get(112..120)? != (u64::MAX - 2).to_le_bytes()))
    {
        return None;
    }
    f.check_mask(nocase)?;
    let literal = code.get(literal..f.entry)?.get(..len)?;
    if !literal.ends_with(f.value) {
        return None;
    }
    if let Some(out) = output {
        if lag != 0 {
            return None;
        }
        return Some(Tail {
            literal,
            nocase,
            lag,
            byte: out.check(p, nocase)?,
            id: out.id,
        });
    }
    let r = report(p.get(72..)?, 0)?;
    if r.bytes + 72 != skip as usize
        || r.exhaustion != once.then_some(0)
        || !matches!(p[72], super::FINAL_REPORT | super::CHECK_EXHAUSTED)
    {
        return None;
    }
    Some(Tail {
        literal,
        nocase,
        id: r.id,
        lag,
        byte: 0,
    })
}

// The zero-distance infix in limex_internal.h has one LimEx32
// position, no initialized states and no successors. Top zero
// sets the accepting bit; its sole report is one. No repeats,
// exceptions, acceleration plans or end-of-data reports are allowed.
fn adjacent(n: &[u8]) -> Option<()> {
    if u32_at(n, 0)? != 0
        || u32_at(n, 4)? != 768
        || n[8..20] != [0; 12]
        || u32_at(n, 20)? != 1
        || u32_at(n, 24)? != 4
        || u32_at(n, 28)? != 1
        || n[32..44] != [0; 12]
    {
        return None;
    }
    let m = &n[64..];
    if m[..256] != [0; 256]
        || u32_at(m, 256)? != 1
        || u32_at(m, 260)? != 0
        || u32_at(m, 268)? != 0
        || u32_at(m, 276)? != 1
        || u32_at(m, 280)? != 672
        || u32_at(m, 284)? != 0
        || u32_at(m, 292)? != 0
        || u32_at(m, 300)? != 0
        || u32_at(m, 312)? != 0
        || u32_at(m, 316)? != 1
        || u32_at(m, 320)? != 644
        || u32_at(m, 324)? != 1
        || m[328..340] != [0; 12]
        || u32_at(m, 340)? != 1
        || m[344..352] != [0; 8]
        || m[368..412] != [0; 44]
        || u32_at(m, 412)? != 1
        || m[416..424] != [0; 8]
        || u32_at(m, 640)? != 1
        || u32_at(m, 644)? != 1
        || u32_at(m, 672)? != 1
        || u32_at(m, 676)? != 1
        || u32_at(m, 680)? != 700
        || u32_at(m, 700)? != 0
    {
        return None;
    }
    Some(())
}

// LBR_NFA_DOT, TOP at prefix end, queried lag bytes before the
// suffix ends. Only the prefix immediately adjoining it can pass.
fn infix(n: &[u8], gap: usize, qi: u32) -> Option<u32> {
    if !(1..=super::super::MAX_LENGTH).contains(&gap) {
        return None;
    }
    let gap = gap as u32;
    let meta = n.get(64..)?;
    let size = exact_repeat(meta.get(8..)?, gap)?;
    if u32_at(n, 0)? != 0
        || u32_at(n, 4)? != 136
        || n[8] != 11
        || n[9..16] != [0; 7]
        || u32_at(n, 16)? != qi
        || u32_at(n, 20)? != gap
        || u32_at(n, 24)? != 24
        || u32_at(n, 28)? != size
        || u32_at(n, 32)? != gap
        || u32_at(n, 36)? != gap
        || u32_at(n, 40)? != 0
        || u32_at(meta, 0)? != 8
        || u32_at(meta, 4)? != 1
    {
        return None;
    }
    Some(size)
}

// The dot infix and a literal suffix use identical RepeatInfo records.
fn exact_repeat(info: &[u8], gap: u32) -> Option<u32> {
    let (model, horizon) = match u32_at(info, 0)? {
        0 => (Model::Ring, gap * 2 + 1),
        4 if gap < 64 => (Model::Bitmap, 0),
        // An exact width of 64 needs 65 bitmap bits. Native
        // repeatcompile.cpp uses a seven-bit lag and a 64-bit trailer.
        6 if gap == 64 && u32_at(info, 28)? == 7 && u32_at(info, 32)? == gap => {
            (Model::Trailer, gap + 1)
        }
        _ => return None,
    };
    let (layout, _) = Layout::build(model, gap, gap, 0);
    let size = layout.state_size + layout.packed_size;
    if info.len() != 64
        || u32_at(info, 4)? != gap
        || u32_at(info, 8)? != gap
        || u32_at(info, 12)? != horizon
        || u32_at(info, 16)? != layout.packed_size
        || u32_at(info, 20)? != layout.state_size
    {
        return None;
    }
    Some(size)
}

// Recover a shortest accepted word, then prove its exact language.
// For every state q and remaining length r, compute if the accepted
// continuations are empty, exactly the required r-byte suffix (with
// arbitrary leading bytes for r>width), or something else. At the start
// all lengths below width must be empty, and every subsequent length
// up to the native anchored scan cutoff must have the exact suffix.
fn prefix(
    dfa: &Machine,
    remap: &[u8],
    width: usize,
    limit: usize,
    nocase: bool,
) -> Option<Vec<u8>> {
    let (n, start) = match dfa {
        Machine::Byte(d) => (d.states(), usize::from(d.start)),
        Machine::Word(d) => (d.states(), usize::from(d.start)),
    };
    let mut first = [None; 256];
    for (b, &c) in remap.iter().enumerate() {
        first[c as usize].get_or_insert(b as u8);
    }
    let alphabet: Vec<_> = first.iter().flatten().copied().collect();
    // Bound the number of edges visited in each of at most 63 rounds.
    let stride = alphabet.len();
    if stride == 0 || n * stride > 65536 {
        return None;
    }
    let mut edges = Vec::with_capacity(n * stride);
    let mut accept = vec![false; n];
    for q in 0..n {
        for &b in &alphabet {
            let (to, hit) = match dfa {
                Machine::Byte(d) => d.imported_edge(q, b),
                Machine::Word(d) => d.imported_edge(q, b),
            };
            edges.push(to);
            accept[to] = hit;
        }
    }
    let mut parents = vec![None; n];
    parents[start] = Some((start, 0));
    let mut queue = std::collections::VecDeque::from([start]);
    let mut at = loop {
        let q = queue.pop_front()?;
        if accept[q] {
            break q;
        }
        for (&b, &next) in alphabet.iter().zip(&edges[q * stride..]) {
            if parents[next].is_none() {
                parents[next] = Some((q, b));
                queue.push_back(next);
            }
        }
    };
    let mut literal = Vec::new();
    while at != start {
        let (prev, b) = parents[at]?;
        literal.push(b);
        at = prev;
    }
    if literal.len() != width {
        return None;
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Set {
        Empty,
        Exact,
        Other,
    }
    use Set::*;
    let mut old: Vec<_> = accept
        .into_iter()
        .map(|hit| if hit { Exact } else { Empty })
        .collect();
    let mut new = vec![Other; n];
    let mut needed = vec![true; stride];
    for r in 0..limit {
        let matches = |b: u8| {
            literal.get(r).is_none_or(|want| {
                if nocase {
                    b.eq_ignore_ascii_case(want)
                } else {
                    b == *want
                }
            })
        };
        // Every byte sharing a McClellan column must agree on this test.
        for (b, &col) in remap.iter().enumerate() {
            if matches(b as u8) != matches(first[col as usize]?) {
                return None;
            }
        }
        for (yes, &b) in needed.iter_mut().zip(&alphabet) {
            *yes = matches(b);
        }
        for (slot, row) in new.iter_mut().zip(edges.chunks_exact(stride)) {
            *slot = if row.iter().all(|&to| old[to] == Empty) {
                Empty
            } else if row
                .iter()
                .zip(&needed)
                .all(|(&to, &yes)| old[to] == if yes { Exact } else { Empty })
            {
                Exact
            } else {
                Other
            };
        }
        if new[start] != if r + 1 < width { Empty } else { Exact } {
            return None;
        }
        std::mem::swap(&mut old, &mut new);
    }
    literal.reverse();
    Some(literal)
}
