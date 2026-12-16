//! Order a block with both ordinary classes and independent suffixes.
//! Keep this separate from the direct class table, which represents
//! every report with a single input position.
use super::super::{
    fixed::Run,
    selection::{Prior, Roots},
    Reports, ACCEPT,
};
use super::Limex;
use crate::rust::report::ClassRole;

// See fdr/teddy_engine_description.cpp. The packed engines allow six
// strings per bucket. AVX2 targets can also use the sixteen-bucket
// variant. This predicts queue order only, never which matches exist.
fn teddy_capacity() -> usize {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        return 16 * 6;
    }
    8 * 6
}
const WEAK_LIMIT: usize = 20;

// A floating literal followed by a variable length run of a single
// byte class is eligible for a separate, repeatedly accepting queue.
// Short masks and single reports instead use a Rose lookaround.
fn suffix(p: &crate::Pattern) -> Option<(usize, u32)> {
    use regex_syntax::hir::{Class, HirKind};

    let Ok(h) = crate::rust::parser::parse_info(&p.expression, p.flags) else {
        return None;
    };
    let HirKind::Concat(parts) = h.kind() else {
        return None;
    };
    let (last, prefix) = parts.split_last()?;
    let HirKind::Repetition(run) = last.kind() else {
        return None;
    };
    let max = run.max?;
    if max <= 8 || max == run.min || run.min == 0 {
        return None;
    }
    match run.sub.kind() {
        HirKind::Class(Class::Bytes(_)) => (),
        HirKind::Class(Class::Unicode(set)) => {
            // ASCII ranges may gain Kelvin sign and long s during
            // Unicode folding. Exclude arbitrary multibyte runs.
            if set.iter().any(|r| {
                !r.end().is_ascii() && !(r.start() == r.end() && matches!(r.start(), 'K' | 'ſ'))
            }) || !set.iter().any(|r| r.start().is_ascii())
            {
                return None;
            }
        }
        _ => return None,
    }
    let mut len = 0;
    for part in prefix {
        match part.kind() {
            HirKind::Literal(l) if l.0.is_ascii() => len += l.0.len(),
            HirKind::Class(Class::Bytes(b)) if matches!(b.ranges(), [lo, hi] if lo.start() == lo.end() && hi.start() == hi.end() && lo.start().is_ascii_uppercase() && lo.start().eq_ignore_ascii_case(&hi.start())) => {
                len += 1
            }
            HirKind::Class(Class::Unicode(u)) if matches!(u.ranges(), [lo, hi] if lo.start() == lo.end() && hi.start() == hi.end() && lo.start().is_ascii_uppercase() && lo.start().eq_ignore_ascii_case(&hi.start())) => {
                len += 1
            }
            _ => return None,
        }
    }
    (len >= 3).then_some((len, run.min))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Other,
    Class,
    Leading,
    Literal,
    Short,
    Once,
    Suffix,
    Plain,
    Trailing,
    LineLiteral,
    Word,
}

#[derive(Clone, Debug)]
pub(in crate::rust::limex) struct Mixed {
    lanes: Box<[Lane]>,
    cutoff: u8,
    teddy: bool,
    // Report index and sole terminal position of an anchored loop.
    projected: Option<(u16, u32)>,
    // Fixed-width reports preceding a word assertion in a combined DFA.
    fixed: Box<[u16]>,
    // Literal delivery on the previous byte can advance a new suffix
    // ahead of the outfix. Retain just the affected report words.
    literals: Box<[super::super::Replay]>,
}
impl Mixed {
    pub(in crate::rust::limex) fn bytes(&self) -> usize {
        self.lanes.len()
            + std::mem::size_of_val(&*self.fixed)
            + std::mem::size_of_val(&*self.literals)
    }
}
impl Limex {
    pub(super) fn plan_mixed(
        &mut self,
        patterns: &[crate::Pattern],
        indices: &[crate::rust::report::Index],
        roots: Option<&Roots>,
    ) {
        use Lane::*;
        if self.run_class.is_some() || patterns.len() > u16::MAX as usize {
            return;
        }
        let once = patterns
            .iter()
            .all(|p| p.flags.contains(crate::Flag::SINGLEMATCH));
        let mut projected = None;
        let mut count = 0;
        let mut guarded = vec![0u64; self.words.len()];
        for edge in &self.guarded {
            let pos = edge.dest as usize;
            guarded[pos / 64] |= 1 << (pos % 64);
        }
        let mut lanes = Vec::with_capacity(patterns.len());
        let mut rival = false;
        let capacity = teddy_capacity();
        let mut literal_count = 0;
        for (i, (index, p)) in indices.iter().zip(patterns).enumerate() {
            let stop = self.ends[i];
            let begin = if i == 0 { 0 } else { self.ends[i - 1] };
            // Leading assertions such as a word boundary keep a single
            // position in the outfix even for narrow character classes.
            let lane = if stop == begin + 1
                && !index.literal_class()
                && self.words[begin / 64].exception & (1 << (begin % 64)) != 0
                && self.words[begin / 64].stay & (1 << (begin % 64)) == 0
                && matches!(self.outgoing(begin), [edge] if edge.guard == 0 && edge.dest == (ACCEPT | i as u32))
                && guarded[begin / 64] & (1 << (begin % 64)) != 0
            {
                Leading
            } else if index.wide_class() || index.role() == ClassRole::Narrow {
                Class
            } else if index.role() == ClassRole::Word {
                Word
            } else if index.role() == ClassRole::Line
                && stop == begin + 1
                && self.words[begin / 64].stay & (1 << (begin % 64)) == 0
                && self.spellings(begin) <= WEAK_LIMIT
            {
                // A narrow multiline end can be delivered by a literal
                // ending in LF, with the reported end adjusted back.
                LineLiteral
            } else if index.guarded_class() {
                Trailing
            } else if index.literal_class() {
                literal_count += self.spellings(begin);
                Literal
            } else if let Some(guard) = self.accept_guard(i) {
                if guard == 0 {
                    rival = true;
                    if let Some(pos) = self.anchor_terminal(i, p) {
                        count += 1;
                        projected = Some((i as u16, pos as u32));
                    }
                    if let Some((len, min)) = suffix(p) {
                        if p.flags.contains(crate::Flag::SINGLEMATCH) {
                            if literal_count <= capacity {
                                literal_count += self.once_cost(begin, stop, len, min);
                            }
                            Once
                        } else {
                            Suffix
                        }
                    } else if let Some(n) = self.short_set(i, begin, stop) {
                        literal_count += n;
                        Short
                    } else {
                        Plain
                    }
                } else if guard == super::Look::EndLF as u32 {
                    Trailing
                } else {
                    Other
                }
            } else {
                Other
            };
            // Only floating triggers take a slot. Wide outfixes and
            // assertions on their own have no confirming literal.
            if lane == Class && stop > begin + 1 && literal_count <= capacity {
                // UTF-8 case folding can introduce multibyte paths.
                literal_count += (begin..stop)
                    .take(8)
                    .filter(|&pos| {
                        self.words[pos / 64].exception & (1 << (pos % 64)) != 0
                            && self.spellings(pos) == 1
                            && self.outgoing(pos).iter().any(|e| e.dest & ACCEPT != 0)
                    })
                    .count();
            }
            if stop > begin + 1
                && literal_count <= capacity
                && (matches!(lane, Suffix | Trailing | Other)
                    || lane == Plain && self.spellings(begin) == 1)
            {
                literal_count +=
                    self.literal_cost(begin, stop, p.flags.contains(crate::Flag::UTF8));
            }
            lanes.push(lane);
        }
        if !rival {
            return;
        }
        if count != 1 {
            projected = None;
        }
        let cutoff = if once || self.exceeds_small_write(roots, patterns) {
            0
        } else {
            70
        };
        let mut fixed = Vec::new();
        if cutoff != 0 {
            if let Some(last) = lanes.iter().rposition(|&lane| lane == Word) {
                for (i, &lane) in lanes[..last].iter().enumerate() {
                    if matches!(lane, Plain | Short) && self.fixed_terminal(i, &patterns[i]) {
                        fixed.push(i as u16);
                    }
                }
            }
        }
        let literals = if lanes.contains(&Suffix) {
            let literal_ids: Vec<_> = lanes
                .iter()
                .enumerate()
                .filter_map(|(i, &lane)| (lane == Literal).then_some(i))
                .collect();
            super::super::Replay::pack(&literal_ids)
        } else {
            Box::default()
        };
        self.run_class = Some(Box::new(Run::Mixed(Mixed {
            literals,
            fixed: fixed.into_boxed_slice(),
            projected,
            teddy: literal_count <= capacity,
            lanes: lanes.into_boxed_slice(),
            cutoff,
        })));
    }

    pub(super) fn combined(&self, len: usize) -> bool {
        matches!(self.run_class.as_deref(), Some(Run::Mixed(m)) if len < usize::from(m.cutoff))
    }
    // The two report indices are distinct and smaller than u16::MAX.
    // Equal values encode the initial queue order or a combined write.
    pub(in crate::rust::limex) fn start_mixed(&self, state: &mut super::super::State, len: usize) {
        if let Some(Run::Mixed(m)) = self.run_class.as_deref() {
            state.reports.prior = if len >= usize::from(m.cutoff) {
                Prior::ClassPair(0, 0)
            } else {
                Prior::ClassPair(u16::MAX, u16::MAX)
            };
        }
    }

    // A literal at this end runs after Rose has caught up its outfix and
    // suffix queues. Two queues tied again on the next byte exchange
    // priority. Complete the transition before dispatching its first
    // callback, without examining input past the current byte.
    #[inline(never)]
    pub(in crate::rust::limex) fn order_mixed(
        &self,
        reports: &mut Reports,
        at: u64,
        on_byte: bool,
    ) {
        use Lane::*;
        let Some(Run::Mixed(m)) = self.run_class.as_deref() else {
            return;
        };
        let Prior::ClassPair(x, y) = reports.prior else {
            return;
        };
        let keys = &mut reports.ready;
        let role = |key: usize| m.lanes[key >> 1];
        if x == u16::MAX {
            if keys.len() <= 8 && keys.iter().all(|&k| role(k) != Other) {
                keys.sort_unstable_by_key(|&k| {
                    (matches!(role(k), Trailing | LineLiteral | Word), k)
                });
            }
            return;
        }
        reports.prior = Prior::ClassPair(0, 0);
        // Insertion order within each phase is significant. Keep
        // unclassified or larger heaps on the generic path.
        if keys.len() > 8 || keys.iter().any(|&k| role(k) == Other) {
            return;
        }
        let phase = |key| match role(key) {
            Class | Plain | Suffix | Leading => 0,
            Once => 1,
            Short if !m.teddy => 1,
            Literal | Short => 2,
            // Only a consumed newline can deliver a later literal.
            // At end of data the same assertion joins the other guards.
            LineLiteral if on_byte => 4,
            Trailing | Word | LineLiteral => 3,
            Other => unreachable!(),
        };
        let rank = |key| (phase(key), if phase(key) == 2 && m.teddy { key } else { 0 });
        for i in 1..keys.len() {
            let mut j = i;
            while j > 0 && rank(keys[j]) < rank(keys[j - 1]) {
                keys.swap(j, j - 1);
                j -= 1;
            }
        }
        // Leading assertions join the class outfix. Ties there follow
        // expression order, even when the guard was tested separately.
        let count = keys.iter().take_while(|&&k| phase(k) == 0).count();
        if count >= 2
            && keys[..count].iter().any(|&k| role(k) == Leading)
            && keys[..count]
                .iter()
                .all(|&k| matches!(role(k), Leading | Class))
        {
            keys[..count].sort_unstable();
        }
        if count < 2 {
            return;
        }
        let mut suffix = None;
        for (i, &key) in keys[..count].iter().enumerate() {
            match role(key) {
                Class => (),
                Suffix if suffix.is_none() => suffix = Some(i),
                _ => return,
            }
        }
        let Some(slot) = suffix else { return };
        keys[slot..count].rotate_left(1);
        let class = keys[0] >> 1;
        let suffix = keys[count - 1] >> 1;
        let previous = |i: usize| {
            let last = reports.last[i / 64][(at as usize & 1) ^ 1];
            last.offset == at - 1 && last.bits & (1 << (i % 64)) != 0
        };
        let first = at > 0
            && !previous(suffix)
            && m.literals.iter().any(|g| {
                let prev = reports.last[g.base as usize / 64][(at as usize & 1) ^ 1];
                prev.offset == at - 1 && prev.bits & (u64::from(g.bits) << (g.base & 32)) != 0
            });
        if first
            || class == x as usize
                && suffix == y as usize
                && at > 0
                && previous(class)
                && previous(suffix)
        {
            keys[..count].rotate_right(1);
        } else {
            reports.prior = Prior::ClassPair(class as u16, suffix as u16);
        }
    }
}

impl Limex {
    fn spellings(&self, p: usize) -> usize {
        let bit = 1 << (p % 64);
        let accepts = |b| self.reach(p / 64, b) & bit != 0;
        (0..=255u8)
            .filter(|&b| {
                accepts(b) && (!b.is_ascii_lowercase() || !accepts(b.to_ascii_uppercase()))
            })
            .take(31)
            .count()
    }

    // A short linear chain can be enumerated as a set of literals.
    // Use the weak-period limit of twenty, counting ASCII case pairs once.
    fn short_set(&self, index: usize, begin: usize, stop: usize) -> Option<usize> {
        if !(2..=3).contains(&(stop - begin)) {
            return None;
        }
        let mut total = 1;
        for p in begin..stop {
            let mask = &self.words[p / 64];
            let bit = 1 << (p % 64);
            if mask.stay & bit != 0 {
                return None;
            }
            if p + 1 < stop {
                if mask.shift & bit == 0 || mask.exception & bit != 0 {
                    return None;
                }
            } else if mask.exception & bit == 0
                || !matches!(self.outgoing(p), [edge] if edge.guard == 0 && edge.dest == (ACCEPT | index as u32))
            {
                return None;
            }
            total *= self.spellings(p);
            if total > WEAK_LIMIT {
                return None;
            }
        }
        Some(total)
    }

    // A SINGLEMATCH floating repeat only needs the minimum run.
    // Try to enumerate this entire literal set before falling back
    // to a prefix followed by a mask.
    fn once_cost(&self, begin: usize, end: usize, len: usize, min: u32) -> usize {
        let Some(pos) = begin.checked_add(len).filter(|&n| n < end) else {
            return 1;
        };
        let n = self.spellings(pos);
        if n < 2 {
            return 1;
        }
        let all = n.saturating_pow(min);
        if all <= 30 {
            // Mixed sensitivity in a small literal set may require
            // listing its case-sensitive spellings separately.
            let mut folded = 0;
            let mut sensitive = false;
            // The prefix is sampled at compile time. Bound the work
            // for long expressions just as in literal_cost below.
            for i in (begin..pos).take(8) {
                let bit = 1 << (i % 64);
                for c in b'A'..=b'Z' {
                    let a = self.reach(i / 64, c) & bit != 0;
                    let b = self.reach(i / 64, c.to_ascii_lowercase()) & bit != 0;
                    if a || b {
                        folded += usize::from(a && b);
                        sensitive |= a != b;
                        break;
                    }
                }
                if folded >= 6 {
                    break;
                }
            }
            if folded != 0 && !sensitive {
                // A case-sensitive class can make an otherwise folded
                // literal mixed, even with no sensitive prefix bytes.
                let bit = 1 << (pos % 64);
                sensitive = (b'A'..=b'Z').any(|c| {
                    (self.reach(pos / 64, c) ^ self.reach(pos / 64, c.to_ascii_lowercase())) & bit
                        != 0
                });
            }
            return if sensitive { all << folded } else { all };
        }
        // ng_literal_analysis.cpp caps expansion at eleven paths.
        // Approximate the lower fan-out selected for longer masks.
        // This estimate affects only the scheduling of tied reports.
        let budget = if len >= 8 {
            6
        } else if len >= 6 {
            9
        } else {
            11
        };
        let mut paths = 1;
        while paths * n <= budget {
            paths *= n;
        }
        paths
    }

    // Estimate the number of trigger strings. A mixed-sensitivity
    // prefix can expand into its ASCII case variants. A short byte
    // loop can instead stay entirely inside the outfix.
    fn literal_cost(&self, begin: usize, end: usize, utf8: bool) -> usize {
        let mut folded = 0;
        let mut sensitive = false;
        for pos in (begin..end).take(8) {
            let bit = 1 << (pos % 64);
            let word = &self.words[pos / 64];
            if word.stay & bit != 0 {
                if pos == begin && !utf8 && end - begin < 3 {
                    return 0;
                }
                break;
            }
            let n = self.spellings(pos);
            if n != 1 {
                if pos == begin {
                    return usize::from(
                        (begin..end)
                            .rev()
                            .take(8)
                            .any(|pos| self.spellings(pos) == 1),
                    );
                }
                break;
            }
            for c in b'A'..=b'Z' {
                let a = self.reach(pos / 64, c) & bit != 0;
                let b = self.reach(pos / 64, c.to_ascii_lowercase()) & bit != 0;
                if a && b {
                    folded += 1;
                    break;
                }
                if a || b {
                    sensitive = true;
                    break;
                }
            }
            if word.shift & bit == 0 {
                break;
            }
        }
        if sensitive {
            1 << folded.min(6)
        } else {
            1
        }
    }

    // Only an independent anchored loop ending in one ordinary
    // position can be projected before a later word assertion. Require
    // that the complete graph has already advanced to that position.
    fn anchor_terminal(&self, index: usize, p: &crate::Pattern) -> Option<usize> {
        let lo = if index == 0 { 0 } else { self.ends[index - 1] };
        let hi = self.ends[index];
        if !(lo..hi).any(|pos| self.words[pos / 64].stay & (1 << (pos % 64)) != 0) {
            return None;
        }
        let h = crate::rust::parser::parse_info(&p.expression, p.flags).ok()?;
        if !h
            .properties()
            .look_set_prefix()
            .contains(super::Look::Start)
            || h.properties().maximum_len().is_some()
        {
            return None;
        }
        let mut found = None;
        for pos in lo..hi {
            if self.words[pos / 64].exception & (1 << (pos % 64)) != 0
                && matches!(self.outgoing(pos), [edge] if edge.dest == (ACCEPT | index as u32) && edge.guard == 0)
            {
                if found.is_some() {
                    return None;
                }
                found = Some(pos);
            }
        }
        found
    }
    // In a short write a consuming report and an earlier-end word
    // assertion can fire on the same DFA transition. Only project an
    // unconditional accept reached by the actual next-state bits.
    fn fixed_terminal(&self, index: usize, p: &crate::Pattern) -> bool {
        let pos = self.ends[index] - 1;
        if self.words[pos / 64].exception & (1 << (pos % 64)) == 0
            || !matches!(self.outgoing(pos), [edge] if edge.dest == (ACCEPT | index as u32) && edge.guard == 0)
        {
            return false;
        }
        crate::rust::parser::parse_info(&p.expression, p.flags).is_ok_and(|hir| {
            let props = hir.properties();
            props.minimum_len().is_some() && props.minimum_len() == props.maximum_len()
        })
    }

    pub(in crate::rust::limex) fn projects_guard(&self, index: usize) -> bool {
        matches!(self.run_class.as_deref(), Some(Run::Mixed(m)) if matches!(m.lanes[index], Lane::Word | Lane::LineLiteral))
    }

    pub(in crate::rust::limex) fn project_before_guard(
        &self,
        next: &super::super::Active,
        index: usize,
        combined: bool,
        mut report: impl FnMut(usize) -> bool,
    ) -> bool {
        let Some(Run::Mixed(m)) = self.run_class.as_deref() else {
            return false;
        };
        if m.lanes[index] == Lane::LineLiteral && (combined || m.teddy) {
            // Earlier literals in this table have consumed the LF.
            // Look only at verified, unconditional accepting positions.
            for (i, &lane) in m.lanes[..index].iter().enumerate() {
                if matches!(lane, Lane::Short | Lane::Literal) {
                    let pos = self.ends[i] - 1;
                    if next.bits[pos / 64] & (1 << (pos % 64)) != 0 && report(i) {
                        return true;
                    }
                }
            }
            return false;
        }
        if m.lanes[index] != Lane::Word {
            return false;
        }
        let Some(source) = self.projected(m, next, index, combined) else {
            return false;
        };
        // Emit confirmed ordinary one-byte accepts in the same report
        // range first. Their later visits use the usual deduplication.
        if combined {
            let mut start = 0;
            for (i, &lane) in m.lanes[..source].iter().enumerate() {
                if matches!(lane, Lane::Class | Lane::Literal)
                    && self.ends[i] == start + 1
                    && next.bits[start / 64] & (1 << (start % 64)) != 0
                    && report(i)
                {
                    return true;
                }
                start = self.ends[i];
            }
        }
        report(source)
    }

    fn projected(
        &self,
        m: &Mixed,
        next: &super::super::Active,
        index: usize,
        combined: bool,
    ) -> Option<usize> {
        let ready = |pos: usize| next.bits[pos / 64] & (1 << (pos % 64)) != 0;
        if let Some((i, pos)) = m.projected {
            if usize::from(i) < index && ready(pos as usize) {
                return Some(usize::from(i));
            }
        }
        if !combined {
            return None;
        }
        let mut hits = m
            .fixed
            .iter()
            .map(|&i| usize::from(i))
            .take_while(|&i| i < index)
            .filter(|&i| ready(self.ends[i] - 1));
        let first = hits.next()?;
        hits.next().is_none().then_some(first)
    }
}
