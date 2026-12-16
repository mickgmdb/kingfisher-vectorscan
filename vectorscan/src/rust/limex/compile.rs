// Rust adaptation of Vectorscan parser/Component{Sequence,Repeat}.cpp,
// parser/buildstate.cpp and nfa/limex_compile.cpp.
// Copyright (c) 2015-2020, Intel Corporation. See LICENSE-VECTORSCAN (BSD-3-Clause).

mod fuzzy;
mod utf8;
use super::{Edge, Limex, Word, ACCEPT, FINAL_LF, SOM};
use regex_syntax::{
    hir::{Class, Hir, HirKind, Look},
    utf8::Utf8Sequences,
};
use std::collections::{HashMap, HashSet};

type Result<T> = std::result::Result<T, &'static str>;
const TOO_LARGE: &str = "Pattern is too large";
// ComponentRepeat.cpp limits. Bound intermediate work and arcs too: a
// nullable sequence can have quadratically many position successors.
const MAX_REPEAT: u32 = 32_767;
pub(super) const MAX_POSITIONS: usize = 500_000;
pub(super) const MAX_WORK: usize = 8_000_000;

#[derive(Default)]
struct Reach([u64; 4]);

impl Reach {
    fn range(&mut self, start: u8, end: u8) {
        for b in start..=end {
            self.0[b as usize / 64] |= 1 << (b % 64);
        }
    }

    fn single(start: u8, end: u8) -> Self {
        let mut reach = Self::default();
        reach.range(start, end);
        reach
    }
}

// Only the compiler sees splits and guards. The executable graph has one
// vertex per consuming position and assertions on edges, no epsilon VM.
#[derive(Clone, Copy)]
enum Node {
    Position(u32),
    Accept,
    Assert(u32, usize),
    Split(usize, usize),
}

struct Graph<'a> {
    budget: &'a mut usize,
    limit: usize,
    nodes: Vec<Node>,
    positions: Vec<(Reach, usize)>,
    looks: u32,
}

impl Graph<'_> {
    fn node(&mut self, node: Node) -> Result<usize> {
        if self.nodes.len() >= 2 * MAX_POSITIONS {
            return Err(TOO_LARGE);
        }
        self.nodes.push(node);
        Ok(self.nodes.len() - 1)
    }

    fn position(&mut self, reach: Reach, next: usize) -> Result<usize> {
        let id = self.positions.len();
        if id >= self.limit {
            return Err(TOO_LARGE);
        }
        self.positions.push((reach, next));
        self.node(Node::Position(id as u32))
    }

    fn assertion(&mut self, mask: u32, next: usize) -> Result<usize> {
        self.looks |= mask;
        self.node(Node::Assert(mask, next))
    }

    fn build(&mut self, hir: &Hir, next: usize, depth: usize) -> Result<usize> {
        if depth > 256 {
            return Err(TOO_LARGE);
        }
        *self.budget = self.budget.checked_sub(1).ok_or(TOO_LARGE)?;
        let mut entry = next;
        match hir.kind() {
            HirKind::Empty => {}
            HirKind::Literal(lit) => {
                for &b in lit.0.iter().rev() {
                    entry = self.position(Reach::single(b, b), entry)?;
                }
            }
            HirKind::Class(Class::Bytes(class)) => {
                let mut reach = Reach::default();
                for range in class.iter() {
                    reach.range(range.start(), range.end());
                }
                entry = self.position(reach, next)?;
            }
            HirKind::Class(Class::Unicode(class)) if class.ranges().len() >= 8 => {
                entry = self.shared_utf8(class, next)?;
            }
            HirKind::Class(Class::Unicode(class)) => {
                // A scalar range decomposes into a union of byte-range paths.
                // Coalesce all one-byte ranges into a single position.
                let mut ascii = Reach::default();
                let mut first = None;
                for range in class.iter() {
                    for seq in Utf8Sequences::new(range.start(), range.end()) {
                        if let [r] = seq.as_slice() {
                            ascii.range(r.start, r.end);
                            continue;
                        }
                        let mut path = next;
                        for r in seq.as_slice().iter().rev() {
                            path = self.position(Reach::single(r.start, r.end), path)?;
                        }
                        first = Some(match first {
                            Some(prev) => self.node(Node::Split(prev, path))?,
                            None => path,
                        });
                    }
                }
                entry = match first {
                    None => self.position(ascii, next)?,
                    Some(id) if ascii.0 == [0; 4] => id,
                    Some(id) => {
                        let one = self.position(ascii, next)?;
                        self.node(Node::Split(one, id))?
                    }
                };
            }
            HirKind::Look(look) => entry = self.assertion(*look as u32, next)?,
            HirKind::Capture(capture) => {
                entry = if capture
                    .name
                    .as_deref()
                    .is_some_and(|n| n.starts_with("__kfv_eod"))
                    && matches!(capture.sub.kind(), HirKind::Look(Look::End))
                {
                    self.assertion(FINAL_LF, next)?
                } else if capture.name.as_deref() == Some("__kfv_utf8_nonword") {
                    self.assertion(super::UTF8_BOUNDARY | Look::WordAsciiNegate as u32, next)?
                } else if capture.name.as_deref() == Some("__kfv_ucp_boundary") {
                    self.assertion(super::UTF8_BOUNDARY | super::UCP_WORD, next)?
                } else if capture.name.as_deref() == Some("__kfv_ucp_nonword") {
                    self.assertion(super::UTF8_BOUNDARY | super::UCP_NONWORD, next)?
                } else {
                    self.build(&capture.sub, next, depth + 1)?
                };
            }
            HirKind::Concat(parts) => {
                for part in parts.iter().rev() {
                    entry = self.build(part, entry, depth + 1)?;
                }
            }
            HirKind::Alternation(parts) => {
                let mut parts = parts.iter();
                if let Some(first) = parts.next() {
                    entry = self.build(first, next, depth + 1)?;
                    for part in parts {
                        let alt = self.build(part, next, depth + 1)?;
                        entry = self.node(Node::Split(entry, alt))?;
                    }
                }
            }
            HirKind::Repetition(rep) => {
                if rep.min > MAX_REPEAT || rep.max.is_some_and(|n| n > MAX_REPEAT) {
                    return Err("Bounded repeat is too large.");
                }
                let required = if let Some(max) = rep.max {
                    // Exit straight to the continuation after any optional
                    // copy. A chain of independently optional copies would
                    // add redundant edges to every later copy.
                    for _ in rep.min..max {
                        let body = self.build(&rep.sub, entry, depth + 1)?;
                        entry = self.node(Node::Split(body, next))?;
                    }
                    rep.min
                } else {
                    let cycle = self.node(Node::Accept)?;
                    let body = self.build(&rep.sub, cycle, depth + 1)?;
                    self.nodes[cycle] = Node::Split(body, next);
                    entry = if rep.min == 0 { cycle } else { body };
                    rep.min.saturating_sub(1)
                };
                for _ in 0..required {
                    entry = self.build(&rep.sub, entry, depth + 1)?;
                }
            }
        }
        Ok(entry)
    }
}

// Keep the full 256-column matrix only while constructing the graph.
// The executable shares equal masks within each 64-position LimEx word
// and identical exception lists across all states.
#[derive(Default)]
struct Tables {
    reaches: Vec<[u64; 256]>,
    edge_sets: HashMap<Box<[Edge]>, u32>,
}

impl Limex {
    pub(in super::super) fn from_castle(
        castle: std::sync::Arc<super::super::castle::Castle>,
        reports: usize,
    ) -> Self {
        Self {
            castle: Some(castle),
            reports,
            ..Self::default()
        }
    }

    pub(in super::super) fn compile(
        patterns: &[(&Hir, bool)],
    ) -> std::result::Result<Self, (usize, &'static str)> {
        Self::compile_ext(patterns, &[])
    }

    pub(in super::super) fn compile_ext(
        patterns: &[(&Hir, bool)],
        distances: &[(u32, u32)],
    ) -> std::result::Result<Self, (usize, &'static str)> {
        // One pure byte-class repeat has a closed form for all live tops.
        // Detect it before expanding counted repeats into NFA positions.
        if let [(hir, _)] = patterns {
            if distances.is_empty() {
                if let Some(run) = super::super::repeat::ClassRepeat::compile(hir) {
                    return Ok(Self {
                        run_class: Some(Box::new(super::fixed::Run::Class(run))),
                        reports: 1,
                        ..Self::default()
                    });
                }
            }
        }
        if distances.is_empty() {
            if let Some(mpv) = super::super::mpv::Mpv::compile(patterns) {
                return Ok(Self {
                    mpv: Some(mpv),
                    reports: patterns.len(),
                    ..Self::default()
                });
            }
            if let Some(castle) = super::super::castle::Castle::compile(patterns) {
                return Ok(Self::from_castle(castle, patterns.len()));
            }
        }
        let mut engine = Self::position_graph(patterns, distances)?;
        engine.accel = engine.build_accel(None);
        if let [(hir, _)] = patterns {
            if distances.is_empty()
                && engine.looks & super::UTF8_BOUNDARY == 0
                && engine.words.len() < 8
            {
                engine.mandatory =
                    super::super::groups::Mandatory::build(hir, engine.accel.is_some());
            }
        }
        engine.dfa = super::dfa::Dfa::compile(&engine, patterns, distances.is_empty());
        if engine.dfa.is_some() {
            // The deterministic table now contains all transitions and reports.
            // Retain the original position count for stream checkpoints.
            engine.alphabet = None;
            engine.words = Vec::new();
            engine.reach_maps = Vec::new();
            engine.exceptions = Vec::new();
            engine.edge_sets = Vec::new();
            engine.edges = Vec::new();
            engine.reach_table = Vec::new();
            engine.starts = Vec::new();
            engine.guarded = Vec::new();
            engine.guarded_accepts = false;
            engine.tables_verified = false;
            engine.first = 0;
        }
        Ok(engine)
    }

    pub(super) fn position_graph(
        patterns: &[(&Hir, bool)],
        distances: &[(u32, u32)],
    ) -> std::result::Result<Self, (usize, &'static str)> {
        let mut engine = Self {
            edge_sets: vec![0, 0], // set 0 is empty
            ends: Vec::with_capacity(patterns.len()),
            reports: patterns.len(),
            ..Self::default()
        };
        let mut budget = MAX_WORK;
        let mut tables = Tables::default();
        for (index, &(hir, som)) in patterns.iter().enumerate() {
            engine
                .add(
                    hir,
                    index,
                    som,
                    distances.get(index).copied().unwrap_or_default(),
                    &mut budget,
                    &mut tables,
                )
                .map_err(|e| (index, e))?;
        }

        // An adjusted fuzzy report can be suppressed by a match at the
        // previous end. The cached subset does not record that history,
        // so even a transition learned as silent may need to report.
        if engine.words.len() >= 8
            && !engine.som
            && engine.looks & (super::UNICODE | super::REPORT_BACK) == 0
        {
            engine.alphabet = Some(super::mcclellan::Alphabet::build(&tables.reaches));
        }
        let mut maps = super::ReachMaps::new(engine.words.len());
        let mut codes = HashMap::new();
        for (word, reach) in engine.words.iter_mut().zip(tables.reaches) {
            word.reach_base = engine.reach_table.len() as u32;
            let mut reach_map = [0; 256];
            codes.clear();
            for (code, mask) in reach_map.iter_mut().zip(reach) {
                *code = *codes.entry(mask).or_insert_with(|| {
                    let index = engine.reach_table.len() - word.reach_base as usize;
                    engine.reach_table.push(mask);
                    index as u8
                });
            }
            word.reach_map = maps.intern(&mut engine.reach_maps, reach_map);
        }
        engine.reach_maps.shrink_to_fit();
        engine.words.shrink_to_fit();
        engine.exceptions.shrink_to_fit();
        engine.edge_sets.shrink_to_fit();
        engine.edges.shrink_to_fit();
        engine.reach_table.shrink_to_fit();
        for row in &mut engine.starts {
            row.shrink_to_fit();
        }
        engine.verify_tables();
        Ok(engine)
    }

    fn add(
        &mut self,
        hir: &Hir,
        index: usize,
        som: bool,
        distance: (u32, u32),
        budget: &mut usize,
        tables: &mut Tables,
    ) -> Result<()> {
        let base = self.exceptions.len();
        let mut graph = Graph {
            budget,
            limit: MAX_POSITIONS - base,
            nodes: vec![Node::Accept],
            positions: Vec::new(),
            looks: 0,
        };
        let root = graph.build(hir, 0, 0)?;
        let root = graph.approximate(root, distance.0, distance.1)?;
        let total = base + graph.positions.len();
        self.words.resize_with(total.div_ceil(64), Word::default);
        tables.reaches.resize(self.words.len(), [0; 256]);
        self.ends.push(total);
        self.looks |= graph.looks;
        self.som |= som;
        let tag = if som { SOM } else { 0 };
        let mut stack = Vec::new();
        let mut visited = HashSet::new();
        // Reverse construction order makes the dominant transition i -> i+1.
        // Compile the root and each followpos set into shift masks or explicit
        // exception arcs. The stack also closes nullable repetition cycles.
        let mut initial = Vec::new();
        for src in base..=total {
            let lo = self.edges.len();
            let mut unconditional = false;
            let root = if src == total {
                root
            } else {
                let (reach, next) = &graph.positions[total - 1 - src];
                let bit = 1 << (src % 64);
                let masks = &mut tables.reaches[src / 64];
                for (chunk, &mask) in reach.0.iter().enumerate() {
                    let mut bits = mask;
                    while bits != 0 {
                        let b = chunk * 64 + bits.trailing_zeros() as usize;
                        masks[b] |= bit;
                        bits &= bits - 1;
                    }
                }

                *next
            };
            visited.clear();
            stack.push((root, 0));
            while let Some((node, guard)) = stack.pop() {
                *graph.budget = graph.budget.checked_sub(1).ok_or(TOO_LARGE)?;
                let dest = match graph.nodes[node] {
                    Node::Accept => ACCEPT | index as u32,
                    Node::Position(id) => total as u32 - 1 - id,
                    Node::Assert(cond, out) => {
                        stack.push((out, guard | cond));
                        continue;
                    }
                    Node::Split(a, b) => {
                        if visited.insert((node, guard)) {
                            stack.push((a, guard));
                            stack.push((b, guard));
                        }
                        continue;
                    }
                };
                let edge = Edge {
                    dest: dest | tag,
                    guard,
                };
                if src == total {
                    if !som && guard == 0 && dest & ACCEPT == 0 {
                        initial.push(dest);
                    } else {
                        self.guarded_accepts |= dest & ACCEPT != 0;
                        self.guarded.push(edge);
                    }
                    continue;
                }
                let word = &mut self.words[src / 64];
                let bit = 1 << (src % 64);
                if !som && guard == 0 && dest as usize == src + 1 {
                    word.shift |= bit;
                } else if !som && guard == 0 && dest as usize == src {
                    word.stay |= bit;
                } else {
                    word.exception |= bit;
                    unconditional |= dest & ACCEPT != 0 && guard == 0;
                    self.edges.push(edge);
                }
            }
            if src != total {
                // A direct accept already subsumes word-boundary accepts
                // from the same position (ng_asserts.cpp). Unlike EOD
                // accepts, these are not independent close-time reports.
                if unconditional && self.edges.len() > lo + 1 {
                    let words = Look::WordAscii as u32
                        | Look::WordAsciiNegate as u32
                        | super::UCP_WORD
                        | super::UCP_NONWORD
                        | super::UNICODE;
                    let mut keep = lo;
                    for i in lo..self.edges.len() {
                        let edge = self.edges[i];
                        if edge.dest & ACCEPT != 0
                            && edge.guard & words != 0
                            && edge.guard & !(words | super::UTF8_BOUNDARY) == 0
                        {
                            continue;
                        }
                        self.edges[keep] = edge;
                        keep += 1;
                    }
                    self.edges.truncate(keep);
                }
                let index = if lo == self.edges.len() {
                    0
                } else if let Some(&index) = tables.edge_sets.get(&self.edges[lo..]) {
                    self.edges.truncate(lo);
                    index
                } else {
                    let index = (self.edge_sets.len() - 1) as u32;
                    tables.edge_sets.insert(self.edges[lo..].into(), index);
                    self.edge_sets.push(self.edges.len() as u32);
                    index
                };
                self.exceptions.push(index);
            }
        }
        // Avoid constructing a 256-row vector for an anchored/SOM graph
        // or a single expression starting entirely in its first word.
        if initial.is_empty() {
            return Ok(());
        }
        if self.reports == 1 && initial.iter().all(|&p| p < 64) {
            self.first = initial.into_iter().fold(0, |bits, p| bits | 1 << p);
            return Ok(());
        }
        // Pre-filter unconditional start positions once at compile time.
        self.starts.resize_with(256, Vec::new);
        initial.sort_unstable();
        initial.dedup();
        for pos in initial {
            let word = (pos / 64) as usize;
            let bit = 1 << (pos % 64);
            for (row, &reach) in self.starts.iter_mut().zip(&tables.reaches[word]) {
                if reach & bit != 0 {
                    if let Some((w, bits)) = row.last_mut() {
                        if *w == word {
                            *bits |= bit;
                            continue;
                        }
                    }
                    row.push((word, bit));
                }
            }
        }
        Ok(())
    }
}
