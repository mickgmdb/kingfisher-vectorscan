// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Small tagged DFAs based on nfagraph/ng_haig.cpp and nfa/gough*. Each
//! state groups enabled positions by their start register, oldest first.
//! The first predecessor of each destination wins, so MIN instructions
//! are resolved during determinisation. Runtime programs only need MOV
//! (compact surviving registers leftwards) and NEW (append this offset).
//! Compilation is optional. Wide or expensive graphs stay on LimEx.

use super::{
    accel::{self, Accel},
    flood, Active, Limex, State, ACCEPT, SOM,
};
use std::{collections::HashMap, mem::size_of_val};

const REGISTERS: usize = 16;
const STATES: usize = 128;
const TRANSITIONS: usize = 2048;
const NEW: u8 = 31;
const REPORT: u8 = 32;
const ACCEL: u8 = 64;
const FLOOD: u8 = 128;

// General programs use the high bit of the destination to select an
// out-of-line MOV. Compact programs use 11 bits for the destination row,
// two for register updates and three for report, acceleration and flood.
const MOVE: u8 = 128;
const REPLACE: u16 = 1 << 11;
const PROMOTE: u16 = 1 << 12;
const ROW: u16 = REPLACE - 1;
const _: () = assert!(STATES <= MOVE as usize && TRANSITIONS <= REPLACE as usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Registers {
    Single,
    Pair,
    General,
}

#[derive(Clone, Copy, Debug)]
struct Transition {
    next: u8,
    flags: u8,
    program: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Move {
    flags: u8,
    program: u16,
}

impl Move {
    #[inline]
    fn apply(self, slots: &mut [u64; REGISTERS], offset: u64) {
        let mut sources = self.program;
        let mut i = 0;
        while sources != 0 {
            slots[i] = slots[sources.trailing_zeros() as usize];
            sources &= sources - 1;
            i += 1;
        }
        let new = self.flags & NEW;
        if new != 0 {
            slots[new as usize - 1] = offset;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Report {
    // A bit per accepted pattern, four bits per register number.
    report_slots: u32,
    reports: u8,
}

#[derive(Clone, Debug)]
struct Node {
    // Fast rejection before checking all 64 positions and their ages.
    low_bits: u16,
    groups: u16,
    count: u8,
    // Zero is an ordinary state. Reports and accelerators are mutually
    // exclusive. Their one-based indices occupy opposite halves.
    action: u8,
}

fn intern<T: PartialEq>(list: &mut Vec<T>, entry: T) -> Option<u8> {
    if let Some(id) = list.iter().position(|e| e == &entry) {
        return Some(id as u8);
    }
    let index = u8::try_from(list.len()).ok()?;
    list.push(entry);
    Some(index)
}

#[derive(Clone, Debug)]
pub(super) struct Gough {
    map: Box<[u8]>,
    columns: u16,
    required: [u8; 4],
    required_len: u8,
    registers: Registers,
    states: Box<[Node]>,
    table: Box<[u16]>,
    reports: Box<[Report]>,
    details: Box<Details>,
}

// Keep the Gough variant within the memory already reserved for the
// McClellan variant. A larger DFA enum would bloat unrelated databases.
#[derive(Clone, Debug)]
struct Details {
    groups: Box<[u8]>,
    accelerators: Box<[Accel]>,
    moves: Box<[Move]>,
}

impl Gough {
    pub(super) fn compile(nfa: &Limex) -> Option<Self> {
        if nfa.words.len() != 1 || nfa.looks != 0 || nfa.reports > 8 || nfa.guarded.is_empty() {
            return None;
        }
        let mut roots = 0;
        for &edge in &nfa.guarded {
            if edge.guard != 0 || edge.dest & (ACCEPT | SOM) != SOM {
                return None;
            }
            roots |= 1u64 << (edge.dest & !SOM);
        }
        let mut follow = [0u64; 64];
        let mut accepts = [0u64; 8];
        for (pos, targets) in follow.iter_mut().enumerate().take(nfa.positions()) {
            for &edge in nfa.outgoing(pos) {
                if edge.guard != 0 || edge.dest & SOM == 0 {
                    return None;
                }
                let dest = edge.dest & !SOM;
                if dest & ACCEPT == 0 {
                    *targets |= 1 << dest;
                } else {
                    accepts[(dest & !ACCEPT) as usize] |= 1 << pos;
                }
            }
        }
        let map = nfa.reach_maps[nfa.words[0].reach_map as usize];
        let columns = nfa.reach_table.len();
        let mut pending = vec![Vec::<u64>::new()];
        let mut ids = HashMap::from([(Vec::new(), 0u8)]);
        let mut states = Vec::new();
        let mut all_groups = Vec::new();
        let mut accelerators = Vec::new();
        let mut actions = Vec::new();
        let mut table = Vec::new();
        let mut next = Vec::with_capacity(REGISTERS);
        while states.len() < pending.len() {
            let id = states.len();
            let groups = std::mem::take(&mut pending[id]);
            let mut successors = [0u64; REGISTERS];
            for (slot, &group) in groups.iter().enumerate() {
                let mut positions = group;
                while positions != 0 {
                    successors[slot] |= follow[positions.trailing_zeros() as usize];
                    positions &= positions - 1;
                }
            }
            let mut reports = 0u8;
            let mut report_slots = 0u32;
            for (i, &mask) in accepts[..nfa.reports].iter().enumerate() {
                if let Some(slot) = groups.iter().position(|group| group & mask != 0) {
                    reports |= 1 << i;
                    report_slots |= (slot as u32) << (4 * i);
                }
            }
            let start = table.len();
            for &reach in &nfa.reach_table {
                next.clear();
                let mut remaining = reach;
                let mut moves = 0u16;
                for (slot, &dest) in successors[..groups.len()].iter().enumerate() {
                    let positions = remaining & dest;
                    if positions != 0 {
                        next.push(positions);
                        remaining &= !positions;
                        moves |= 1 << slot;
                    }
                }
                // A prefix of the old registers needs no moves.
                if moves & moves.wrapping_add(1) == 0 {
                    moves = 0;
                }
                let mut new = 0;
                if roots & remaining != 0 {
                    if next.len() == REGISTERS {
                        return None;
                    }
                    next.push(roots & remaining);
                    new = next.len() as u8;
                }
                let target = if let Some(&target) = ids.get(&next) {
                    target
                } else {
                    let n = pending.len();
                    if n >= STATES || (n + 1) * columns > TRANSITIONS {
                        return None;
                    }
                    pending.push(next.clone());
                    ids.insert(next.clone(), n as u8);
                    n as u8
                };
                table.push(Transition {
                    next: target,
                    flags: new,
                    program: moves,
                });
            }
            let action = if reports != 0 {
                intern(
                    &mut actions,
                    Report {
                        reports,
                        report_slots,
                    },
                )? + 1
            } else if id != 0 {
                Self::accelerate(id as u8, &map, &table[start..]).map_or(0, |a| {
                    accelerators.push(a);
                    128 | accelerators.len() as u8
                })
            } else {
                0
            };
            states.push(Node {
                low_bits: groups.iter().fold(0, |a, b| a | b) as u16,
                groups: all_groups.len() as u16,
                count: groups.len() as u8,
                action,
            });
            // Enabled positions are disjoint between registers, so each
            // state uses at most 64 bytes. A high bit closes a register.
            for mut bits in groups {
                while bits != 0 {
                    let p = bits.trailing_zeros() as u8;
                    bits &= bits - 1;
                    all_groups.push(if bits == 0 { p | 128 } else { p });
                }
            }
        }
        // Annotate the edges once, so a non-reporting byte need only
        // touch the transition table and the live slots.
        for (i, edge) in table.iter_mut().enumerate() {
            let dest = edge.next as usize;
            let node = &states[dest];
            if (1..128).contains(&node.action) {
                edge.flags |= REPORT;
                continue;
            }
            if edge.flags == 0 && edge.program == 0 && dest == i / columns {
                edge.flags |= FLOOD;
            }
            if node.action >= 128 || (dest == 0 && nfa.accel.is_some()) {
                edge.flags |= ACCEL;
            }
        }
        // All bytes at or above the last change share one reach mask.
        // Typical ASCII alphabets fit in half of a full byte table.
        let map_len = map
            .windows(2)
            .rposition(|pair| pair[0] != pair[1])
            .map_or(1, |p| p + 2);
        let needles = Self::required(
            nfa,
            roots,
            &follow,
            accepts.iter().fold(0, |bits, positions| bits | positions),
        );
        let mut required = [0; 4];
        required[..needles.len()].copy_from_slice(&needles);
        let registers = if nfa.reports != 1
            || actions.iter().any(|s| s.report_slots != 0)
            || states.iter().any(|node| node.count > 2)
        {
            Registers::General
        } else if table.iter().all(|edge| {
            edge.program == 0 && (states[edge.next as usize].count < 2 || edge.flags & NEW == 2)
        }) {
            // The second start, when present, always belongs to the last byte.
            Registers::Single
        } else {
            Registers::Pair
        };
        let mut moves = Vec::new();
        let mut packed = Vec::with_capacity(table.len());
        for edge in table {
            let entry = if registers != Registers::General {
                let row = edge.next as u16 * columns as u16;
                // A pair can only keep both starts, append a new one,
                // promote the younger one, or start afresh. Promotion can
                // always append this offset as the second start, since
                // otherwise the second slot is dead in the destination.
                let update = if edge.program != 0 {
                    debug_assert_eq!(edge.program, 2);
                    PROMOTE
                } else {
                    match edge.flags & NEW {
                        1 if registers == Registers::Pair => REPLACE | PROMOTE,
                        1 => REPLACE,
                        2 if registers == Registers::Pair => REPLACE,
                        _ => 0,
                    }
                };
                row | update | (u16::from(edge.flags & !NEW) << 8)
            } else if edge.program == 0 {
                u16::from_le_bytes([edge.next, edge.flags])
            } else {
                // If an unusually large graph exceeds 256 distinct MOV
                // programs, keep the original LimEx graph instead.
                let index = intern(
                    &mut moves,
                    Move {
                        flags: edge.flags,
                        program: edge.program,
                    },
                )?;
                u16::from_le_bytes([edge.next | MOVE, index])
            };
            packed.push(entry);
        }
        Some(Self {
            map: map[..map_len].into(),
            columns: columns as u16,
            required,
            required_len: needles.len() as u8,
            registers,
            states: states.into_boxed_slice(),
            table: packed.into_boxed_slice(),
            reports: if registers != Registers::General {
                Box::new([])
            } else {
                actions.into_boxed_slice()
            },
            details: Box::new(Details {
                groups: all_groups.into_boxed_slice(),
                moves: moves.into_boxed_slice(),
                accelerators: accelerators.into_boxed_slice(),
            }),
        })
    }

    // A mandatory literal may lie in the middle of a chain of unbounded
    // gaps. Removing all its single-byte positions disconnects every
    // accept from the roots. This also works for alternatives with
    // different orderings and disjoint positions for the same literal.
    fn required(nfa: &Limex, roots: u64, follow: &[u64; 64], accepts: u64) -> Box<[u8]> {
        if nfa.mandatory.is_some() {
            return Box::new([]);
        }
        let mut seen = 0;
        let mut broad = 0;
        let mut labels = [0u8; 64];
        for b in 0..=u8::MAX {
            let reach = nfa.reach(0, b);
            broad |= seen & reach;
            let mut bits = reach & !seen;
            seen |= reach;
            while bits != 0 {
                labels[bits.trailing_zeros() as usize] = b;
                bits &= bits - 1;
            }
        }
        let mut candidates = seen & !broad;
        let mut required = Vec::new();
        while candidates != 0 && required.len() < 4 {
            let byte = labels[63 - candidates.leading_zeros() as usize];
            let removed = nfa.reach(0, byte) & !broad;
            candidates &= !removed;
            let mut visited = removed;
            let mut work = roots & !visited;
            while work != 0 && work & accepts == 0 {
                let pos = work.trailing_zeros() as usize;
                visited |= 1 << pos;
                work = (work | follow[pos]) & !visited;
            }
            if work == 0 {
                required.push(byte);
            }
        }
        required.into_boxed_slice()
    }

    pub(super) fn possible(&self, data: &[u8]) -> bool {
        self.required[..self.required_len as usize]
            .iter()
            .all(|&byte| contains(data, byte))
    }

    fn accelerate(id: u8, map: &[u8; 256], row: &[Transition]) -> Option<Accel> {
        let mut stops = Vec::new();
        for (byte, &column) in map.iter().enumerate() {
            let edge = row[column as usize];
            if edge.next != id || edge.program != 0 || edge.flags != 0 {
                if stops.len() >= 32 {
                    return None;
                }
                stops.push(byte as u8);
            }
        }
        Some(Accel::single(&stops))
    }

    pub(super) fn bytes(&self) -> usize {
        self.map.len()
            + size_of_val(&*self.details)
            + size_of_val(&*self.details.groups)
            + size_of_val(&*self.table)
            + size_of_val(&*self.states)
            + size_of_val(&*self.reports)
            + size_of_val(&*self.details.accelerators)
            + size_of_val(&*self.details.moves)
    }

    fn accel(&self, id: usize) -> Option<&Accel> {
        let action = self.states[id].action;
        if action >= 128 {
            Some(&self.details.accelerators[(action - 129) as usize])
        } else {
            None
        }
    }

    // One visit per live position. The caller can stop on the first
    // inconsistent register without reading unrelated positions.
    #[inline]
    fn positions(&self, node: &Node, mut visit: impl FnMut(usize, usize, bool) -> bool) -> bool {
        let mut index = node.groups as usize;
        let mut slot = 0;
        let mut first = true;
        while slot < node.count as usize {
            let byte = self.details.groups[index];
            index += 1;
            if !visit(slot, usize::from(byte & 63), first) {
                return false;
            }
            first = byte >= 128;
            slot += usize::from(first);
        }
        true
    }

    // Persist normal LimEx position masks and starts. Validate all ages
    // and every bit of a candidate before accepting a resumed state.
    fn restore(&self, active: &Active, slots: &mut [u64; REGISTERS]) -> Option<usize> {
        let bits = active.bits[0];
        if bits == 0 {
            return Some(0);
        }
        for (id, node) in self.states.iter().enumerate().skip(1) {
            if node.low_bits != bits as u16 {
                continue;
            }
            let mut remaining = bits;
            let matched = self.positions(node, |slot, pos, first| {
                let bit = 1 << pos;
                if remaining & bit == 0 {
                    return false;
                }
                remaining &= !bit;
                let start = active.origins.get(pos);
                if !first {
                    return slots[slot] == start;
                }
                slots[slot] = start;
                slot == 0 || slots[slot - 1] < start
            });
            if matched && remaining == 0 {
                return Some(id);
            }
        }
        None
    }

    pub(super) fn accepts(&self, active: &Active, offset: u64) -> bool {
        let mut slots = [0; REGISTERS];
        self.restore(active, &mut slots).is_some_and(|id| {
            let count = self.states[id].count as usize;
            count == 0 || slots[count - 1] < offset
        })
    }

    pub(super) fn scan(
        &self,
        state: &mut State,
        data: &[u8],
        initial: Option<&Accel>,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        match self.registers {
            Registers::Single => self.execute::<true, false>(state, data, initial, report),
            Registers::Pair => self.execute::<true, true>(state, data, initial, report),
            Registers::General => self.execute::<false, false>(state, data, initial, report),
        }
    }

    fn execute<const COMPACT: bool, const PAIR: bool>(
        &self,
        state: &mut State,
        data: &[u8],
        initial: Option<&Accel>,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut slots = [0; REGISTERS];
        let mut id = self
            .restore(&state.current, &mut slots)
            .expect("valid Gough state");
        let mut oldest = slots[0];
        let mut younger = slots[1];
        let mut pos = 0;
        let mut next = 0;
        let mut stopped = false;
        if data.len() >= accel::MIN_LEN {
            if let Some(a) = if id == 0 { initial } else { self.accel(id) } {
                pos += a.skip(data, pos, &mut next);
            }
        }
        let mut row = id * self.columns as usize;
        'scan: while pos < data.len() {
            let b = data[pos];
            let column = self.map[(b as usize).min(self.map.len() - 1)] as usize;
            let edge = self.table[row + column];
            let flags;
            if COMPACT {
                row = (edge & ROW) as usize;
                if PAIR {
                    let at = state.offset + pos as u64;
                    if edge & REPLACE != 0 {
                        younger = at;
                    }
                    if edge & PROMOTE != 0 {
                        oldest = younger;
                        younger = at;
                    }
                } else if edge & REPLACE != 0 {
                    oldest = state.offset + pos as u64;
                }
                flags = (edge >> 8) as u8;
            } else {
                let [dest, action] = edge.to_le_bytes();
                id = usize::from(dest & !MOVE);
                row = id * self.columns as usize;
                if dest & MOVE != 0 {
                    let instruction = self.details.moves[action as usize];
                    instruction.apply(&mut slots, state.offset + pos as u64);
                    flags = instruction.flags;
                } else {
                    flags = action;
                    let new = flags & NEW;
                    if new != 0 {
                        slots[new as usize - 1] = state.offset + pos as u64;
                    }
                }
            }
            pos += 1;
            if flags & REPORT != 0 {
                if COMPACT {
                    if state.selection.as_ref().is_none_or(|s| s.enabled[0])
                        && report(0, oldest, state.offset + pos as u64)
                    {
                        stopped = true;
                        break;
                    }
                    continue;
                }
                let current = &self.reports[(self.states[id].action - 1) as usize];
                let mut reports = current.reports;
                while reports != 0 {
                    let key = reports.trailing_zeros() as usize;
                    let slot = (current.report_slots >> (4 * key)) & 15;
                    if state.selection.as_ref().is_none_or(|s| s.enabled[key])
                        && report(key, slots[slot as usize], state.offset + pos as u64)
                    {
                        stopped = true;
                        break 'scan;
                    }
                    reports &= reports - 1;
                }
            } else if pos & 15 == 0 && data.len() - pos >= accel::MIN_LEN {
                // Throttle speculative acceleration and flood probes on
                // inputs that repeatedly enter and leave the same state.
                if flags & ACCEL != 0 && pos >= next {
                    if COMPACT {
                        id = row / self.columns as usize;
                    }
                    if let Some(a) = if id == 0 { initial } else { self.accel(id) } {
                        pos += a.skip(data, pos, &mut next);
                    }
                } else if flags & FLOOD != 0 && data[pos..pos + 8] == [b; 8] {
                    pos += flood::span(&data[pos..], [b; 8]);
                }
            }
        }
        if COMPACT {
            id = row / self.columns as usize;
            slots[0] = oldest;
            slots[1] = if PAIR {
                younger
            } else {
                state.offset + pos as u64 - 1
            };
        }
        state.current.clear();
        let node = &self.states[id];
        let mut bits = 0;
        self.positions(node, |slot, pos, _| {
            bits |= 1 << pos;
            state.current.origins.write(pos, slots[slot], false);
            true
        });
        state.current.insert(0, bits);
        state.offset += pos as u64;
        state.previous = Some(data[pos - 1]);
        stopped
    }
}

// A mandatory-byte rejection test needs no offset. Reduce comparisons
// over an entire block so LLVM can issue parallel vector compares before
// the first branch. Keep the partial tail within the original slice.
#[inline]
fn contains(data: &[u8], needle: u8) -> bool {
    // For long scans let the literal accelerator use the widest available
    // comparisons. The block reduction below stays cheap on short input.
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 512 && std::arch::is_x86_feature_detected!("avx512bw") {
        return crate::rust::shufti::Vermicelli::byte(needle, false, false)
            .find(data)
            .is_some();
    }
    let (blocks, tail) = data.as_chunks::<128>();
    for block in blocks {
        let mut found = 0u8;
        for &byte in block {
            found |= u8::from(byte == needle);
        }
        if found != 0 {
            return true;
        }
    }
    tail.contains(&needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust::{limex::dfa::Dfa, parser::parse_source};
    use crate::Flag;

    #[test]
    fn mandatory_byte_at_unaligned_vector_boundaries() {
        let mut buf = [0x9b; 1152];
        for start in [0, 1, 15, 31, 63] {
            for len in [0, 1, 127, 128, 129, 511, 512, 513, 575, 576, 1025] {
                let data = &mut buf[start..start + len];
                for needle in [0x00, 0x41, 0x80, 0xff] {
                    assert!(!contains(data, needle));
                    for pos in 0..len {
                        data[pos] = needle;
                        assert!(contains(data, needle), "start={start} len={len} pos={pos}");
                        data[pos] = 0x9b;
                    }
                }
            }
        }
    }

    #[test]
    fn pair_promotes_a_surviving_start_across_checkpoints() {
        use crate::rust::checkpoint::Reader;
        let pattern = parse_source(b"(?:ab|ba)+c", Flag::empty()).unwrap();
        let engine = Limex::compile(&[(&pattern, true)]).unwrap();
        let Some(Dfa::Gough(table)) = engine.dfa.as_deref() else {
            panic!("expected a tagged DFA")
        };
        assert_eq!(table.registers, Registers::Pair);
        assert!(table.details.moves.is_empty() && table.reports.is_empty());
        // The younger start survives several bytes and wins on the final c.
        let data = b"babababc";
        for split in 1..data.len() {
            let mut state = engine.start();
            assert!(!engine.scan(&mut state, &data[..split], false, |_, _, _| panic!()));
            let mut storage = Vec::new();
            state.pack(&mut storage);
            let mut resumed = engine.start();
            engine
                .unpack(&mut resumed, &mut Reader(&storage), state.offset, false)
                .unwrap();
            assert!(
                engine.scan(&mut resumed, &data[split..], true, |id, from, to| {
                    assert_eq!((id, from, to), (0, 1, data.len() as u64));
                    true
                })
            );
            assert!(table.accepts(&resumed.current, resumed.offset));
        }
    }

    #[test]
    fn packed_rows_keep_positions_registers_and_report_numbers() {
        let mut data = b"ababcbbba112c_ababbacaa__bababbabc".repeat(4);
        data.extend_from_slice(&[b'a'; 64]);
        data.extend_from_slice(b"bc1");
        data.extend_from_slice(&[b'z'; 62]);
        data.push(b'!');
        data.extend(0..=255);
        for patterns in [
            vec!["[0-9]z{62}!"], // position 63
            vec!["a{16}b"],      // register 15
            vec!["(?:ab|ba)+c"],
            vec!["(?:ba|ac)+b"],
            vec![
                "[ab]c", "[ab]{2}c", "[ab]{3}c", "[ab]{4}c", "[ab]{5}c", "[ab]{6}c", "[ab]{7}c",
                "[ab]{8}c",
            ],
            vec!["(?:ab|ba)+c", "[ab]+[0-9]*c", "(?:a|ba)+b"],
        ] {
            let parsed: Vec<_> = patterns
                .iter()
                .map(|s| parse_source(s.as_bytes(), Flag::empty()).unwrap())
                .collect();
            let refs: Vec<_> = parsed.iter().map(|p| (p, true)).collect();
            let engine = Limex::compile(&refs).unwrap();
            let Some(Dfa::Gough(table)) = engine.dfa.as_deref() else {
                panic!("expected tagged table for {patterns:?}")
            };
            let reference = Limex::compile_ext(&refs, &vec![(0, 0); refs.len()]).unwrap();
            assert!(reference.dfa.is_none());
            let mut expected = Vec::new();
            reference.scan(&mut reference.start(), &data, true, |id, from, to| {
                expected.push((id, from, to));
                false
            });
            expected.sort_unstable();
            assert!(!expected.is_empty());
            for step in [1, 2, 3, 7, 15, 16, 17, 63, 64, 65, 256] {
                let mut state = engine.start();
                let mut actual = Vec::new();
                for part in data.chunks(step) {
                    engine.scan(&mut state, part, false, |id, from, to| {
                        actual.push((id, from, to));
                        false
                    });
                    assert!(table.accepts(&state.current, state.offset));
                }
                actual.sort_unstable();
                assert_eq!(actual, expected, "{patterns:?} step {step}");
            }
        }
    }
}
