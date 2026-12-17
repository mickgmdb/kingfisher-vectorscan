//! Block and stream groups. Store trigger lists and class checks
//! for each subscriber. The local HWLM backend and lookahead probes are
//! built from checked literals. Neither offsets nor SIMD layouts are saved.
use super::*;
use crate::rust::{
    checkpoint::Reader,
    limex::{selection::Entry, Limex},
};

const HAS_ENTRY: u16 = 1 << 15;
const _: () = assert!(REWIND < HAS_ENTRY as usize);

impl ByteSet {
    fn store(&self, out: &mut Vec<u8>) {
        for bits in self.0 {
            out.extend_from_slice(&bits.to_le_bytes());
        }
    }

    fn restore(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self([r.u64()?, r.u64()?, r.u64()?, r.u64()?]))
    }
}

impl Groups {
    pub(in crate::rust) fn always_on(&self) -> &[bool] {
        &self.always
    }

    pub(in crate::rust) fn snapshot_tag(&self) -> u8 {
        if self.roots.is_some() {
            2
        } else {
            1
        }
    }

    pub(in crate::rust) fn snapshot_size(&self) -> usize {
        // Three table lengths. Each report has a requirement mask and
        // a run length, with an optional span and 256-bit byte class.
        12 + 10 * self.requirements.len()
            + 34 * self.gates.iter().filter(|g| g.is_some()).count()
            + 36 * self.anchors.len()
            + 32 * self.classes.len()
            + 4 * self.checks.len()
            + self
                .triggers
                .iter()
                .map(|t| 5 + t.width as usize + 6 * t.range().len())
                .sum::<usize>()
            + self.matcher.partition_size()
            + self.roots.as_ref().map_or(0, |roots| {
                roots.snapshot_size()
                    + self
                        .consumers
                        .iter()
                        .map(|c| {
                            2 + 2 * usize::from(c.depth == 0)
                                + c.entry.as_deref().map_or(0, Entry::snapshot_size)
                        })
                        .sum::<usize>()
            })
    }

    pub(in crate::rust) fn write_snapshot(&self, out: &mut Vec<u8>) {
        for (&req, gate) in self.requirements.iter().zip(self.gates.iter()) {
            out.extend_from_slice(&req.to_le_bytes());
            if let Some(gate) = gate {
                gate.write_snapshot(out);
            } else {
                out.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.anchors.len() as u32).to_le_bytes());
        for &(index, bytes) in self.anchors.iter() {
            out.extend_from_slice(&(index as u32).to_le_bytes());
            bytes.store(out);
        }
        out.extend_from_slice(&(self.classes.len() as u32).to_le_bytes());
        for class in self.classes.iter() {
            class.store(out);
        }
        out.extend_from_slice(&(self.triggers.len() as u32).to_le_bytes());
        for t in self.triggers.iter() {
            out.push(t.width);
            out.extend_from_slice(t.literal());
            out.extend_from_slice(&(t.range().len() as u32).to_le_bytes());
            for c in self.consumers[t.range()].iter() {
                out.extend_from_slice(&c.index.to_le_bytes());
                out.extend([c.before, c.after]);
                if self.roots.is_some() {
                    let field = c.depth | if c.entry.is_some() { HAS_ENTRY } else { 0 };
                    out.extend_from_slice(&field.to_le_bytes());
                    if c.depth == 0 {
                        out.extend_from_slice(&c.rewind.to_le_bytes());
                    }
                    if let Some(entry) = &c.entry {
                        entry.write_snapshot(out);
                    }
                }
                let count = (c.before + c.after) as usize;
                for check in &self.checks[c.start as usize..][..count] {
                    out.extend_from_slice(&check.bytes.to_le_bytes());
                    out.extend([check.min, check.max]);
                }
            }
        }
        self.matcher.write_partition(out);
        if let Some(roots) = &self.roots {
            roots.write_snapshot(out);
        }
    }

    pub(in crate::rust) fn read_snapshot(
        r: &mut Reader<'_>,
        reports: usize,
        nfa: &mut Limex,
        rooted: bool,
        stream: bool,
    ) -> Option<Self> {
        let positions = nfa.positions();
        // Every subscribed expression contributes consuming positions.
        // Keep all group allocations within the graph's position budget,
        // even for an archive that claims millions of nullable reports.
        let selected = if stream { 0 } else { reports };
        if reports < 32
            || (stream && reports < 128)
            || reports / 2 > positions
            || selected > r.0.len() / 10
        {
            return None;
        }
        // Build the direct transitions before allocating trigger tables,
        // so their temporary set index is no longer live at peak usage.
        if rooted {
            nfa.pack_exceptions();
        }
        let mut requirements = Vec::with_capacity(selected);
        let mut gates = Vec::with_capacity(selected);
        for _ in 0..selected {
            let req = r.u64()?;
            if req.to_le_bytes().iter().any(|x| x & x.wrapping_add(1) != 0) {
                return None;
            }
            requirements.push(req);
            let length = r.u16()? as usize;
            gates.push(if length == 0 {
                None
            } else {
                Some(runs::Gate::read_snapshot(r, length)?)
            });
        }
        let mut anchors = Vec::new();
        for _ in 0..r.count(selected, 36)? {
            let index = r.u32()? as usize;
            if index >= reports || anchors.last().is_some_and(|&(i, _)| i >= index) {
                return None;
            }
            anchors.push((index, ByteSet::restore(r)?));
        }
        let count = r.count(1 << 16, 32)?;
        let mut classes = Vec::with_capacity(count);
        for _ in 0..count {
            classes.push(ByteSet::restore(r)?);
        }
        let mut subscribers = vec![0usize; reports];
        let mut seen = vec![false; if rooted { positions.div_ceil(64) } else { 0 }];
        let mut max_depth = 0;
        // Separate class alternatives can share a leading literal, so charge
        // each class position for all of its pairs. Rooted groups can
        // expand each pair into two spellings around an optional byte.
        let spellings = if rooted { 2 } else { 1 };
        let mut remaining = reports
            .checked_mul(MAX_ALTERNATIVES)?
            .min(positions * MAX_PAIR_EXPANSION * spellings);
        let count = r.count(remaining, 13)?;
        let mut triggers = Vec::<Trigger>::with_capacity(count);
        let mut consumers = Vec::new();
        let mut checks = Vec::new();
        for _ in 0..count {
            let width = r.u8()?;
            if width == 0 || ((!rooted || stream) && width == 1) || width as usize > WIDTH {
                return None;
            }
            let literal = r.take(width as usize)?;
            if literal.iter().any(u8::is_ascii_uppercase)
                || triggers.last().is_some_and(|t| t.literal() >= literal)
            {
                return None;
            }
            let count = r.count(remaining, 6)?;
            if count == 0 {
                return None;
            }
            remaining -= count;
            let begin = consumers.len();
            consumers.reserve(count);
            for _ in 0..count {
                let index = r.u32()? as usize;
                let before = r.u8()?;
                let after = r.u8()?;
                let slots = subscribers.get_mut(index)?;
                if *slots >= MAX_ALTERNATIVES || before.max(after) as usize > LOOKS {
                    return None;
                }
                let field = if rooted { r.u16()? } else { 0 };
                let depth = field & !HAS_ENTRY;
                if stream && depth == 0 {
                    return None;
                }
                let rewind = if rooted && depth == 0 {
                    let class = r.u16()?;
                    classes.get(usize::from(class))?;
                    class
                } else {
                    if rooted && !(width as usize..=REWIND).contains(&(depth as usize)) {
                        return None;
                    }
                    max_depth = max_depth.max(depth as usize);
                    0
                };
                let entry = if field & HAS_ENTRY != 0 {
                    if width == 1 || !(u16::from(width)..=u16::from(width) + 1).contains(&depth) {
                        return None;
                    }
                    Some(Box::new(Entry::read_snapshot(
                        r, nfa, index, literal, &mut seen,
                    )?))
                } else {
                    None
                };
                *slots += 1;
                let start = checks.len();
                for _ in 0..before + after {
                    let bytes = r.u16()?;
                    let min = r.u8()?;
                    let max = r.u8()?;
                    if bytes as usize >= classes.len()
                        || min > max
                        || max == 0
                        || max as usize > RANGE
                    {
                        return None;
                    }
                    checks.push(Check { bytes, min, max });
                }
                let probe = Probe::new(&checks[start..], before as usize, width, &classes);
                consumers.push(Consumer {
                    depth,
                    rewind,
                    entry,
                    probe,
                    index: u32::try_from(index).ok()?,
                    start: u32::try_from(start).ok()?,
                    before,
                    after,
                });
            }
            triggers.push(Trigger::new(literal, begin, consumers.len())?);
        }
        let inactive = subscribers.iter().filter(|&&n| n > 0).count();
        if inactive < reports / 2 || (stream && !(1..=64).contains(&(reports - inactive))) {
            return None;
        }
        let literals: Vec<_> = triggers.iter().map(Trigger::literal).collect();
        let matcher = Triggers::from_partition(&literals, r)?;
        let always: Box<[_]> = subscribers.into_iter().map(|n| n == 0).collect();
        let roots = if rooted {
            Some(Box::new(Roots::read_snapshot(r, nfa, &always, max_depth)?))
        } else {
            None
        };
        if stream {
            nfa.enable_boundary_replay_with(|_| true, |_| None, roots.as_deref());
        }
        let spans = if rooted {
            classes
                .iter()
                .map(|set| Shufti::new(&std::array::from_fn(|b| set.contains(b as u8))))
                .collect()
        } else {
            Box::default()
        };
        let mut groups = Self {
            roots,
            pair_batches: Box::default(),
            spans,
            matcher,
            triggers: triggers.into_boxed_slice(),
            consumers: consumers.into_boxed_slice(),
            anchors: anchors.into_boxed_slice(),
            anchor_table: None,
            anchor_indices: Box::default(),
            anchor_always_mask: 0,
            always_non_anchor: false,
            classes: classes.into_boxed_slice(),
            checks: checks.into_boxed_slice(),
            requirements: requirements.into_boxed_slice(),
            req_indices: Box::default(),
            gates: gates.into_boxed_slice(),
            always,
            inactive,
        };
        groups.init_fast_tables();
        if rooted {
            groups.prepare_triggers();
            groups.prepare_suffixes(nfa, stream);
        }
        Some(groups)
    }
}
