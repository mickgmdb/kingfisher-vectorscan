//! A block can replay a variable-width prefix directly from the caller's
//! input. Consume confirmed triggers in end-offset order, injecting their
//! positions immediately before the last byte of each literal. Expressions
//! without a trigger keep their ordinary start edges between injections.

mod batch;
use super::*;
use crate::rust::limex::{selection::Activation, Limex, State};

// Each native suffix queue has room for eight top events between
// MQE_START and MQE_END (MAX_MQE_LEN in nfa_api_queue.h). On the
// ninth, roseTriggerSuffix catches up all queues. Only the ordering
// hint needs this information. Long bursts with more than 64 distinct
// activations conservatively stop using the hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CatchUp {
    None,
    Full,
    Paired,
}

#[derive(Clone, Debug)]
struct Pending {
    queues: [u32; 64],
    depths: [u8; 64],
    occupied: u64,
    full: bool,
    // A rejected raw hit need not have reached Rose's suffix queue.
    // After that, depth alone no longer proves a batch boundary.
    rejected: bool,
    // A raw cutoff may count a rejected hit or just one spelling of
    // a shared trigger. Do not assume its active starts are retired.
    carried: bool,
}

impl Pending {
    fn new() -> Self {
        Self {
            queues: [0; 64],
            depths: [0; 64],
            occupied: 0,
            full: false,
            rejected: false,
            carried: false,
        }
    }

    #[inline]
    fn reset(&mut self) {
        let mut occ = self.occupied;
        if occ != 0 {
            self.occupied = 0;
            while occ != 0 {
                let s = occ.trailing_zeros() as usize;
                occ &= occ - 1;
                self.depths[s] = 0;
            }
        }
        self.full = false;
        self.rejected = false;
        self.carried = false;
    }

    const TOPS: u8 = 8;
    const UNPAIRED: u8 = 0x80;
    const CONFIRMED: u8 = 0x40;
    // Only opening and renewed pairs need this count. Avoid a second
    // counter in the hot loop on unrelated blocks.
    fn distinct(&self) -> u8 {
        let mut count = 0u8;
        let mut occ = self.occupied;
        while occ != 0 {
            let s = occ.trailing_zeros() as usize;
            occ &= occ - 1;
            count += u8::from(self.depths[s] & Self::CONFIRMED != 0);
        }
        count
    }

    #[cfg(test)]
    fn activate(&mut self, id: u32, active: bool) -> CatchUp {
        self.activate_with(id, active, |_| false)
    }

    #[inline]
    fn activate_with(
        &mut self,
        id: u32,
        active: bool,
        mixed: impl FnOnce(&Self) -> bool,
    ) -> CatchUp {
        // A trigger can recur inside its own mandatory suffix. Track
        // whether confirmed starts and rejected inner hits alternate,
        // using the spare high bit of the raw activation count.
        self.rejected |= !active;
        if self.full {
            return CatchUp::Full;
        }
        // Check the full trigger ID. A collision must not count as
        // an extra activation of another queue.
        let first = id as usize & (self.queues.len() - 1);
        let mut slot = first;
        while self.depths[slot] != 0 && self.queues[slot] != id {
            slot = (slot + 1) & (self.queues.len() - 1);
            if slot == first {
                self.full = true;
                return CatchUp::Full;
            }
        }
        let old = self.depths[slot] & !Self::CONFIRMED;
        let caught_up = old & !Self::UNPAIRED == Self::TOPS;
        if caught_up {
            self.carried = self.depths[slot] & Self::CONFIRMED != 0 || mixed(self);
            self.depths.fill(0);
            self.occupied = 0;
            slot = first;
        }
        self.occupied |= 1u64 << slot;
        self.queues[slot] = id;
        let depth = &mut self.depths[slot];
        // Four paired starts can carry over once. Extending another
        // paired group would let a ninth confirmed start through.
        if old == Self::TOPS || active != (*depth & 1 == 0) {
            *depth |= Self::UNPAIRED;
        }
        *depth |= u8::from(active) * Self::CONFIRMED;
        *depth += 1;
        if !caught_up {
            CatchUp::None
        } else if old == Self::TOPS && active {
            CatchUp::Paired
        } else {
            CatchUp::Full
        }
    }
}

/// Reusable per-scanner block launch state for root-split literal groups.
#[derive(Clone, Debug)]
pub(in crate::rust) struct BlockScratch {
    pending: Pending,
    batch: batch::Batch,
    cursors: Vec<((usize, usize), Option<usize>)>,
}

impl BlockScratch {
    pub(in crate::rust) fn new() -> Self {
        Self {
            pending: Pending::new(),
            batch: batch::Batch::new(0, false),
            cursors: Vec::new(),
        }
    }

    pub(in crate::rust) fn heap_bytes(&self) -> usize {
        size_of::<Self>() + self.cursors.capacity() * size_of::<((usize, usize), Option<usize>)>()
    }
}

impl Groups {
    // Rose can choose a later copy of the trigger or validate the
    // surrounding suffix before enqueuing it. Check the consumer's
    // right context only when interpreting an apparent catch-up.
    fn repeats_trigger(&self, t: &Trigger, c: &Consumer, paired: bool) -> bool {
        let start = c.start as usize + c.before as usize;
        let right = &self.checks[start..start + c.after as usize];
        let literal = t.literal();
        // Use the wide-reach cutoff in rose_build_lookaround.cpp.
        // For a paired catch-up, a wildcard between copies gives
        // no evidence of a filter ahead of the queue. When checking
        // for separate starts, even a wide gap can repeat the literal.
        const LOOKAROUND_WIDE_REACH: u32 = 200;
        (!paired
            || right.first().is_some_and(|ch| {
                ch.min != 0
                    && self.classes[ch.bytes as usize]
                        .0
                        .iter()
                        .map(|bits| bits.count_ones())
                        .sum::<u32>()
                        < LOOKAROUND_WIDE_REACH
            }))
            && right.windows(literal.len()).any(|window| {
                window.iter().zip(literal).all(|(ch, &b)| {
                    ch.min == 1
                        && ch.max == 1
                        && self.classes[ch.bytes as usize].folded_literal() == Some(b)
                })
            })
    }

    // A common literal can open two nested suffixes in one Rose
    // queue. Require identical checks except for the upper limit of
    // one fixed run. Context is truncated, so also verify that this
    // one extension accounts for all additional graph positions.
    fn nested_suffix(&self, nfa: &Limex, t: &Trigger, long: u32, pending: &Pending) -> Option<u16> {
        let list = &self.consumers[t.range()];
        let first = list.first()?;
        let second = list.iter().find(|c| c.index == long)?;
        if first.index >= long
            || first.after != second.after
            || first.after as usize == LOOKS
            || [first, second]
                .iter()
                .any(|c| c.before != 0 || c.depth as usize != t.width as usize)
        {
            return None;
        }
        let context = |c: &Consumer| &self.checks[c.start as usize..][..c.after as usize];
        let mut delta = 0;
        for (a, b) in context(first).iter().zip(context(second)) {
            if a == b {
                continue;
            }
            if delta != 0
                || a.bytes != b.bytes
                || a.min == 0
                || a.min != a.max
                || a.min != b.min
                || b.max <= a.max
                || b.max as usize == RANGE
            {
                return None;
            }
            delta = usize::from(b.max - a.max);
        }
        if delta == 0 || !nfa.nested_suffix(first.index(), second.index(), second.depth, delta) {
            return None;
        }
        // Alternatives may all target the same queue. A ninth top
        // on their union can end the batch before either literal
        // reaches its own capacity. Treat that case as ambiguous.
        if pending.carried || pending.full {
            return None;
        }
        let mut tops = 0;
        for (&id, &depth) in pending.queues.iter().zip(&pending.depths) {
            if depth == 0 {
                continue;
            }
            let trigger = &self.triggers[id as usize];
            let subs = &self.consumers[trigger.range()];
            if subs.first().is_some_and(|c| c.index == first.index)
                || subs.iter().any(|c| c.index == long)
            {
                tops += usize::from(depth & !(Pending::UNPAIRED | Pending::CONFIRMED));
                if tops > usize::from(Pending::TOPS) {
                    return None;
                }
            }
        }
        u16::try_from(first.index).ok()
    }

    // A variable span followed by a literal and a consuming class
    // cannot use a fixed lookaround or a sole repeat engine. Estimate
    // the vertex budget for a simple chain, including its separator.
    // The context widths saturate at RANGE, so only use this estimate
    // for queue priority, never as an exact bound on a match.
    fn chain_positions(&self, c: &Consumer) -> Option<usize> {
        let start = c.start as usize + c.before as usize;
        let [gap, separator, tail] = &self.checks[start..start + c.after as usize] else {
            return None;
        };
        (gap.min < gap.max
            && separator.min == 1
            && separator.max == 1
            && self.classes[separator.bytes as usize]
                .folded_literal()
                .is_some()
            && tail.min > 0
            && tail.min == tail.max
            && self.classes[tail.bytes as usize].folded_literal().is_none())
        .then_some(gap.max as usize + 1 + tail.max as usize)
    }

    // assignSuffixQueues in rose_build_bytecode.cpp numbers shared
    // suffixes by the first role triggering them. Keep sparse aliases
    // for roles with one common trigger. Multiple triggers may lead
    // to different queues, so leave those report indices independent.
    pub(super) fn prepare_suffixes(&mut self, nfa: &mut Limex, stream: bool) {
        if stream {
            if !nfa.track_first_byte() || !(1..=64).contains(&(self.always.len() - self.inactive)) {
                return;
            }
        } else {
            self.restrict_singletons();
        }
        let mut counts = vec![0u8; self.always.len()];
        // Rose can merge small acyclic suffixes or share an exclusive
        // queue between simple repeats (Tamarama). Do not infer a
        // priority for a short suffix or a leading mandatory run.
        // Keep one eligibility bit per role only for a streaming bank.
        let mut eligible = if stream {
            vec![0u64; self.always.len().div_ceil(64)]
        } else {
            Vec::new()
        };
        for c in self.consumers.iter() {
            let role = c.index();
            counts[role] = counts[role].saturating_add(1);
            if stream
                && c.after > 1
                && (self
                    .chain_positions(c)
                    .is_some_and(Limex::outside_small_merge)
                    || (self.checks[c.start as usize + c.before as usize].min <= 1
                        && nfa.wide_suffix(role, c.depth)))
            {
                eligible[role / 64] |= 1u64 << (role % 64);
            }
        }
        {
            // A role must have one source of activations, including
            // after deserialization. Bound class inspections for large
            // banks. All other cases retain ordinary sparse execution.
            let mut budget = 2048;
            for c in self.consumers.iter_mut() {
                let role = c.index();
                if budget != 0 && counts[role] == 1 {
                    if let Some(entry) = &mut c.entry {
                        entry.plan_gap(nfa, role, &mut budget);
                    }
                }
            }
            for t in self.triggers.iter() {
                let list = &mut self.consumers[t.range()];
                if list.len() == 1
                    || !list
                        .iter()
                        .any(|c| c.entry.as_ref().is_some_and(|e| e.has_gap()))
                {
                    continue;
                }
                if let [left, right] = &*list {
                    if let (Some(a), Some(b)) = (&left.entry, &right.entry) {
                        if a.independent(b, nfa) {
                            continue;
                        }
                    }
                }
                for c in list {
                    if let Some(e) = &mut c.entry {
                        e.disable_gap();
                    }
                }
            }
        }
        // Consider only runs long enough to repay a second dispatch.
        // Recheck the graph on both compilation and snapshot reload.
        if !self.spans.is_empty() {
            let mut budget = 4096usize;
            for c in &mut self.consumers {
                if c.after < 4 {
                    continue;
                }
                let mid = c.start as usize + c.before as usize;
                let check = &self.checks[mid + 1];
                let role = c.index();
                let count = check.max as usize;
                if check.min != 0 || count < 12 || count > budget {
                    continue;
                }
                if let Some(entry) = &mut c.entry {
                    budget -= count;
                    entry.plan_repeat(nfa, role, &self.classes[check.bytes as usize].0, check.max);
                }
            }
        }
        let mut aliases = Vec::new();
        let mut pairs = Vec::new();
        for t in self.triggers.iter() {
            let list = &self.consumers[t.range()];
            if let Some(first) = list.first().filter(|_| !stream) {
                pairs.extend(
                    list.iter()
                        .filter(|c| counts[c.index()] > 1 && c.index() > first.index())
                        .map(|c| (c.index, first.index)),
                );
            }
            let mut roles = self.consumers[t.range()]
                .iter()
                .filter(|c| counts[c.index()] == 1)
                .map(|c| c.index);
            if let Some(first) = roles.next() {
                aliases.extend(
                    roles
                        .filter(|&role| {
                            !stream || eligible[role as usize / 64] & (1u64 << (role % 64)) != 0
                        })
                        .map(|role| (role, first)),
                );
            }
        }
        if stream {
            // Rose folds two small equal suffix graphs under distinct
            // tops into one queue. Keep only unambiguous pairs from
            // unique triggers. Its reports are in reverse role order.
            let mut small = Vec::new();
            for trigger in &self.triggers {
                let [c] = &self.consumers[trigger.range()] else {
                    continue;
                };
                if c.before != 0
                    || counts[c.index()] != 1
                    || self
                        .chain_positions(c)
                        .is_none_or(Limex::outside_small_merge)
                {
                    continue;
                }
                let start = c.start as usize;
                small.push((&self.checks[start..start + c.after as usize], c.index));
            }
            small.sort_unstable();
            for group in small.chunk_by(|a, b| a.0 == b.0) {
                if let [(_, a), (_, b)] = group {
                    pairs.push((*a, *b));
                }
            }
        }
        nfa.set_suffix_queues(aliases, pairs, eligible);
    }

    // Single-byte block triggers require a preceding match. When every
    // consumer needs a run just before the trigger, compile the union of
    // their classes and the shortest required run into the FDR masks.
    // Keep each consumer's original checks for exact confirmation.
    fn restrict_singletons(&mut self) {
        let mut count = 0;
        let mut width = u8::MAX;
        let mut allowed = ByteSet::NONE;
        for trigger in self.triggers.iter().filter(|t| t.width == 1) {
            count += 1;
            for c in self.consumers[trigger.range()].iter() {
                if c.before == 0 {
                    return;
                }
                let check = self.checks[c.start as usize];
                if check.min == 0 {
                    return;
                }
                width = width.min(check.min);
                for (a, b) in allowed
                    .0
                    .iter_mut()
                    .zip(self.classes[check.bytes as usize].0)
                {
                    *a |= b;
                }
            }
        }
        if count != 0 && allowed != ByteSet::ANY {
            self.matcher
                .restrict_singletons(count, width, |b| allowed.contains(b));
        }
    }

    pub(in crate::rust) fn has_roots(&self) -> bool {
        self.roots.is_some()
    }

    pub(in crate::rust) fn block(
        &self,
        nfa: &Limex,
        state: &mut State,
        data: &[u8],
        enabled: &mut Vec<bool>,
        block_scratch: &mut BlockScratch,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let roots = self.roots.as_ref().unwrap();
        if roots.unfiltered.is_empty() {
            return self.launch::<false>(nfa, state, data, block_scratch, report);
        }
        if enabled.len() != self.always.len() {
            enabled.clear();
            enabled.resize(self.always.len(), false);
        }
        for &i in &roots.unfiltered {
            enabled[i] = true;
        }
        for &(index, mask) in &*self.anchors {
            if enabled[index] && !data.iter().take(RANGE).all(|&b| mask.contains(b)) {
                enabled[index] = false;
            }
        }
        let mut live = 0usize;
        let mut need_runs = 0usize;
        for &i in &roots.unfiltered {
            if enabled[i] {
                live += 1;
                need_runs += usize::from(self.requirements[i] != 0);
            }
        }
        if live == 0 {
            return self.launch::<false>(nfa, state, data, block_scratch, report);
        }
        // Share the run scan on large banks of surviving unconditional patterns.
        let observed = (need_runs > 4).then(|| runs::observed(data));
        let mut required = false;
        for &i in &roots.unfiltered {
            if enabled[i] {
                let need = self.requirements[i];
                enabled[i] = need == 0
                    || observed
                        .map_or_else(|| runs::permits(data, need), |found| need & !found == 0);
                required |= enabled[i];
            }
        }
        if required {
            nfa.enable(state, enabled);
            self.launch::<true>(nfa, state, data, block_scratch, report)
        } else {
            self.launch::<false>(nfa, state, data, block_scratch, report)
        }
    }

    fn launch<const REQUIRED: bool>(
        &self,
        nfa: &Limex,
        state: &mut State,
        data: &[u8],
        block_scratch: &mut BlockScratch,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let roots = self.roots.as_ref().unwrap();

        let handoff = nfa.handoff();
        let mut consumed = 0;
        let pending = &mut block_scratch.pending;
        pending.reset();
        let mut gaps = crate::rust::limex::selection::Pending::default();
        let mut delayed = crate::rust::limex::selection::Delayed::default();
        // Deadlines are 16-bit offsets. Limit only the lookahead,
        // leaving the whole block available to ordinary matching.
        let view = &data[..data.len().min(u16::MAX as usize)];
        let batch = &mut block_scratch.batch;
        if handoff {
            batch.reset(data.len(), nfa.buffered_handoff());
        }
        let mut caught_up = false;
        let cached = if REQUIRED {
            0
        } else {
            nfa.cached_prefix(state, data)
        };
        // Branches of the same expression can have different prefix
        // alphabets. Only an earlier hit of this exact consumer proves
        // its starts have already been considered. Reuse sorted storage.
        let cursors = &mut block_scratch.cursors;
        cursors.clear();
        let stopped = self.matcher.candidates(data, |id, end| {
            let t = &self.triggers[id];
            let len = t.width as usize;
            if end < len || !t.confirms(&data[end - len..]) {
                return false;
            }
            let consumers = &self.consumers[t.range()];
            let mut members = t.shared_mask;
            let (mut rejected, shared) = if t.filters != 0 {
                self.shared_filters::<false>(t, data, end)
            } else {
                (0, (0, 0))
            };
            let literal_start = end - len;
            let mut renewals = 0;
            let mut last = None;
            let mut leading = false;
            for (subscriber, c) in consumers.iter().enumerate() {
                let reuse = members & 1 != 0;
                members >>= 1;
                let reject = rejected & 1 != 0;
                rejected >>= 1;
                if reject {
                    continue;
                }
                // A complete block cannot acquire more context later.
                // Check both bounds before consulting any class tables.
                if end < c.probe.left as usize
                    || data.len() - end < c.probe.right as usize
                    || !c.probe.permits(&self.classes, data, end)
                    || c.entry.as_ref().is_some_and(|entry| {
                        !entry.permits(
                            literal_start.checked_sub(1).map(|i| data[i]),
                            &data[literal_start..end],
                        )
                    })
                {
                    continue;
                }
                if !c.probe.pair.permits(&data[end..]) {
                    continue;
                }
                let start = c.start as usize;
                let mid = start + c.before as usize;
                let (skip, mut range) = if reuse {
                    (t.shared_len(), shared)
                } else {
                    (0, (0, 0))
                };
                let right = &self.checks[mid + skip..mid + c.after as usize];
                if (c.before != 0
                    && !permits::<true>(
                        &self.checks[start..mid],
                        &self.classes,
                        data,
                        literal_start,
                    ))
                    || !run_context::<false, false, false>(
                        right,
                        &self.classes,
                        data,
                        end,
                        &self.spans,
                        &mut range,
                    )
                {
                    continue;
                }
                let mut depth = c.depth as usize;
                let at = end - 1;
                if depth == 0 {
                    let key = (id, subscriber);
                    let slot = match cursors.binary_search_by_key(&key, |&(k, _)| k) {
                        Ok(pos) => &mut cursors[pos].1,
                        Err(pos) => {
                            let need = self.requirements[c.index()];
                            let init = (need == 0 || runs::permits(data, need)).then_some(0);
                            cursors.insert(pos, (key, init));
                            &mut cursors[pos].1
                        }
                    };
                    let Some(prev) = slot else {
                        continue;
                    };
                    if *prev >= at {
                        continue;
                    }
                    // The prefix cannot cross a byte outside the union
                    // of its consuming classes. Stop at the last cursor
                    // even if every preceding byte is allowed.
                    let mask = self.classes[c.rewind as usize];
                    depth = len.min(end - *prev);
                    while depth < end - *prev && mask.contains(data[end - depth - 1]) {
                        depth += 1;
                    }
                    *prev = at;
                }
                debug_assert!(at >= consumed);
                // A later start inside the run must see every original
                // position. Past the delimiter, materialize just the
                // proven destination, after advancing the older queues.
                if !REQUIRED && delayed.active() && at > consumed {
                    let until = consumed + delayed.len;
                    if until <= at {
                        if run_fragment::<false>(
                            nfa,
                            state,
                            &data[consumed..until],
                            false,
                            false,
                            handoff,
                            batch,
                            report,
                        ) {
                            return true;
                        }
                        consumed = until;
                    }
                    delayed.apply(state, until <= at);
                }
                if at > consumed
                    && run_fragment::<REQUIRED>(
                        nfa,
                        state,
                        &data[consumed..at],
                        false,
                        consumed < cached,
                        handoff,
                        batch,
                        report,
                    )
                {
                    return true;
                }
                if gaps.due(at) {
                    gaps.retire(state, at);
                }
                if let Some(entry) = &c.entry {
                    // Retire the unreachable positions only. The raw
                    // activation still affects catch-up and report ties.
                    let skip = entry.has_gap()
                        && at >= cached
                        && end <= view.len()
                        && gaps.skip(nfa, state, entry, view, end);
                    // Never split a learned window. A required root
                    // could enter the skipped words without a trigger.
                    if !skip
                        && (REQUIRED
                            || !entry.has_repeat()
                            || at < cached
                            || !delayed.defer(
                                nfa,
                                state,
                                None,
                                entry,
                                &self.spans[self.checks[mid + 1].bytes as usize],
                                &data[at..],
                            ))
                    {
                        if !REQUIRED && delayed.active() {
                            delayed.apply(state, false);
                        }
                        entry.inject(state);
                    }
                } else {
                    if !REQUIRED && delayed.active() {
                        delayed.apply(state, false);
                    }
                    nfa.inject(state, c.index(), roots, depth, &data[..at]);
                }
                renewals |= state.suffix_flags(c.index(), last.is_some());
                last = Some(c.index);
                leading |= subscriber == 0;
                consumed = at;
            }
            if handoff
                && last.is_none()
                && consumers.len() == 1
                && batch.reject_raw(id as u32, report)
            {
                return true;
            }
            if handoff {
                batch.activation(self, id as u32, data, end, last.is_some());
            }
            // Count raw hits even when context checks reject them. A
            // ninth hit still resets all counters. Only a run of four
            // paired occurrences can qualify for the one-tie exception.
            let flush = pending.activate_with(id as u32, last.is_some(), |old| {
                consumers.len() > 1
                    && old.queues.iter().zip(&old.depths).any(|(&key, &depth)| {
                        key as usize != id
                            && depth & Pending::CONFIRMED != 0
                            && self.consumers[self.triggers[key as usize].range()]
                                .first()
                                .is_some_and(|c| c.index == consumers[0].index)
                    })
            });
            let paired = flush == CatchUp::Paired
                && !caught_up
                && handoff
                && consumers.len() == 1
                && self.repeats_trigger(t, &consumers[0], true);
            if handoff && flush != CatchUp::None {
                batch.cut(last);
                batch.after_cut(self, nfa, state, data, last.is_none().then_some(id), end);
            }
            caught_up |= flush != CatchUp::None;
            if let Some(role) = last {
                if handoff && batch.retire(self, nfa, id as u32, role, consumers.len() == 1, report)
                {
                    return true;
                }
                if handoff
                    && batch.seen(
                        id as u32,
                        role,
                        consumers.len() == 1,
                        || nfa.buffered_handoff() && self.broad_start(t, &consumers[0]),
                        report,
                    )
                {
                    return true;
                }
                state.suffix_trigger(
                    Activation {
                        flags: renewals,
                        role,
                        trigger: id,
                        single: consumers.len() == 1,
                        leading,
                        caught_up,
                        confirmed: flush == CatchUp::Full && !pending.full && !pending.rejected,
                        paired,
                    },
                    handoff,
                    || pending.distinct(),
                    || self.nested_suffix(nfa, t, role, pending),
                    || {
                        consumers
                            .iter()
                            .any(|c| c.index == role && self.repeats_trigger(t, c, false))
                    },
                    |previous| self.consumers[self.triggers[previous as usize].range()][0].index,
                );
                caught_up = false;
            }
            if handoff && batch.awaiting_companion() {
                batch.companion(self, nfa, state, (id, last.is_some()), data, end);
            }
            false
        });
        if !REQUIRED && !stopped && delayed.active() {
            let until = consumed + delayed.len;
            if run_fragment::<false>(
                nfa,
                state,
                &data[consumed..until],
                false,
                false,
                handoff,
                batch,
                report,
            ) {
                return true;
            }
            consumed = until;
            delayed.apply(state, true);
        }
        stopped
            || ((REQUIRED || consumed > 0)
                && run_fragment::<REQUIRED>(
                    nfa,
                    state,
                    &data[consumed..],
                    true,
                    consumed < cached,
                    handoff,
                    batch,
                    report,
                ))
            || (handoff && batch.finish(report))
    }
}

// Share one callback closure type across all fragment calls in `Groups::launch`
// so LLVM does not emit four separate monomorphizations of `Limex::fragment`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn run_fragment<const REQUIRED: bool>(
    nfa: &Limex,
    state: &mut State,
    data: &[u8],
    end: bool,
    cached: bool,
    handoff: bool,
    batch: &mut batch::Batch,
    report: &mut impl FnMut(usize, u64, u64) -> bool,
) -> bool {
    nfa.fragment::<REQUIRED>(state, data, end, cached, &mut |id, from, end| {
        if handoff {
            batch.push(nfa, id, from, end, report)
        } else {
            report(id, from, end)
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::{BlockDatabase, Flag, Pattern, Scan};

    fn repeated_token_fixture() -> (Vec<Pattern>, String, String) {
        let mut patterns = [
            r"\blo[A-Za-z]{17,}\.lo[A-Za-z]{17,}\.[A-Za-z]{10,}!",
            r"\blow[A-Za-z]{17,}\.[A-Za-z]{12,}#",
            r"middle[A-Za-z]{18,42}!",
            r"before[A-Z]{18,40}!",
            r"higher.{0,32}low[A-Za-z]{16,128}\.low[A-Za-z]{16,150}\.[A-Za-z]{32,128}!",
            r"future[A-Z]{18,145}!",
            r"later[A-Z]{18,156}!",
            r"rej[A-Z]{18,135}#",
            r"rej[B-Z]{18,153}#",
        ]
        .map(str::to_owned)
        .to_vec();
        patterns.extend((10..164).map(|i| format!("junk{i:03}[0-9]{{16,72}}!")));
        let patterns = patterns
            .into_iter()
            .enumerate()
            .map(|(i, p)| Pattern::new(p.into_bytes(), Flag::empty(), Some(i as u32)))
            .collect();
        let prefix = format!("{}middle{}rejAAA! ", "rej? ".repeat(16), "A".repeat(20));
        let pair = format!("higher low{0}.low{0}.{1}! ", "A".repeat(21), "A".repeat(35));
        (patterns, prefix, pair)
    }

    #[test]
    fn repeated_tokens_keep_the_second_pair_only_until_the_next_queue_can_enter() {
        let (patterns, prefix, pair) = repeated_token_fixture();
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            // The low literal occurs twice at each endpoint. The
            // longer literal at both positions fails full confirmation.
            // A fifth pair fills its queue before the future rival can
            // participate. An intervening shared hit breaks that run.
            for (ties, interrupted) in [(5, false), (2, false), (4, false), (5, true), (5, false)] {
                let mut data = format!("{prefix}{}", pair.repeat(ties));
                if interrupted {
                    data.insert_str(
                        prefix.len() + 4 * pair.len(),
                        &format!("rej{}# ", "A".repeat(23)),
                    );
                } else {
                    data.push_str(&format!("future{}! ", "A".repeat(23)));
                }
                for which in [2, 4] {
                    if which > ties {
                        continue;
                    }
                    let target = (prefix.len() + which * pair.len() - 1) as u64;
                    for limit in [1, usize::MAX] {
                        let mut got = Vec::new();
                        scanner
                            .scan(data.as_bytes(), |id, _, end, _| {
                                if end == target {
                                    got.push(id);
                                    if got.len() == limit {
                                        return Scan::Terminate;
                                    }
                                }
                                Scan::Continue
                            })
                            .unwrap();
                        let expected = if ties == 5 && !interrupted {
                            [0, 4]
                        } else {
                            [4, 0]
                        };
                        assert_eq!(got, &expected[..limit.min(2)]);
                    }
                }
            }
        }
    }

    #[test]
    fn rejected_pair_batch_cannot_interrupt_queue_renewal() {
        let (mut patterns, prefix, pair) = repeated_token_fixture();
        for (i, ch) in ('a'..='e').enumerate() {
            patterns.push(Pattern::new(
                format!(r"keyxyz[a-z]{{0,7}}x{ch}").into_bytes(),
                Flag::empty(),
                Some(9000 + i as u32),
            ));
        }
        // The context interval admits x at 0 and a at 2, but none
        // of the five adjacent pairs occurs in this complete window.
        let miss = "keyxyzxyaaaaaaa ";
        let data = format!(
            "{prefix}{}{miss}{}future{}! ",
            pair.repeat(2),
            pair.repeat(3),
            "A".repeat(23)
        );
        let second = (prefix.len() + 2 * pair.len() - 1) as u64;
        let fourth = (prefix.len() + 4 * pair.len() + miss.len() - 1) as u64;
        let db = BlockDatabase::new(patterns).unwrap();
        let restored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &restored] {
            let groups = db.0.groups.as_ref().unwrap();
            let t = groups
                .triggers
                .iter()
                .find(|t| t.literal() == b"keyxyz")
                .unwrap();
            assert_eq!(t.range().len(), 5);
            assert_ne!(t.filters >> 4, 0);
            let table = &groups.pair_batches[usize::from(t.filters >> 4) - 1];
            assert_eq!(
                table.rejects(&miss.as_bytes()[t.literal().len()..]),
                0b11111
            );
            assert_eq!(table.rejects(b"xaaaaaabb"), 0b11110);
            let mut scanner = db.create_scanner().unwrap();
            for limit in [1, 3, usize::MAX] {
                let mut got = Vec::new();
                scanner
                    .scan(data.as_bytes(), |id, _, end, _| {
                        assert!(id < 9000);
                        if end == second || end == fourth {
                            got.push((id, end));
                            if got.len() == limit {
                                return Scan::Terminate;
                            }
                        }
                        Scan::Continue
                    })
                    .unwrap();
                let expected = [(0, second), (4, second), (0, fourth), (4, fourth)];
                assert_eq!(got, &expected[..limit.min(expected.len())]);
            }
        }
    }

    #[test]
    fn rejected_shared_hits_only_count_when_the_same_wide_queue_can_start() {
        let mut patterns = vec![
            r"lower[a-zA-Z]{18,145}!".to_owned(),
            r"higher[a-zA-Z]{18,155}!".to_owned(),
            r"before[A-Z]{18,149}!".to_owned(),
            r"future[A-Z]{18,149}!".to_owned(),
            r"rej[0-9]{18,146}#".to_owned(),
            r"rej[A-Z]{18,156}#".to_owned(),
            r"rej[B-Z]{18,179}#".to_owned(),
        ];
        patterns.extend((10..164).map(|i| format!(r"junk{i:03}[0-9]{{16,72}}!")));
        let db = BlockDatabase::new(
            patterns
                .into_iter()
                .enumerate()
                .map(|(i, p)| Pattern::new(p.into_bytes(), Flag::empty(), Some(i as u32)))
                .collect(),
        )
        .unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for n in [7, 8, 9] {
                let mut data = format!("before{}! ", "A".repeat(23)).repeat(9);
                data.push_str(&format!("rej{}? ", "A".repeat(22)).repeat(n));
                data.push_str(&"rej? ".repeat(9 - n));
                data.push_str(&format!("lower{}! ", "A".repeat(23)));
                data.push_str(&format!("lower{}? ", "A".repeat(152)).repeat(2));
                data.push_str(&"rej? ".repeat(6));
                data.push_str(&format!(
                    "higherlower{}rej{}! ",
                    "A".repeat(23),
                    "A".repeat(22)
                ));
                data.push_str(&format!("higherlowerlower{}rej! ", "A".repeat(23)));
                let end = data.len() as u64 - 1;
                data.push_str(&format!("lower{}! ", "A".repeat(23)));
                let mut tied = Vec::new();
                scanner
                    .scan(data.as_bytes(), |id, _, to, _| {
                        if to == end {
                            tied.push(id);
                        }
                        Scan::Continue
                    })
                    .unwrap();
                assert_eq!(tied, if n == 8 { [0, 1] } else { [1, 0] });
                let mut stopped = None;
                scanner
                    .scan(data.as_bytes(), |id, _, to, _| {
                        if to == end {
                            stopped = Some(id);
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(stopped, Some(tied[0]));
            }
        }
    }

    #[test]
    fn delayed_run_in_a_block_handles_intervening_triggers_and_reload() {
        let rules = (0..160)
            .map(|id| {
                let expr = match id {
                    0 => r"start[a-z][a-z0-9-]{0,61}[a-z][.!]end".to_owned(),
                    1 => "inner".to_owned(),
                    2 => "ending".to_owned(),
                    _ => format!("word{id:03}[a-z]+!"),
                };
                Pattern::new(expr.into_bytes(), Flag::empty(), Some(id))
            })
            .collect();
        let db = BlockDatabase::new(rules).unwrap();
        let bytes = db.serialize().unwrap();
        let loaded = BlockDatabase::deserialize(&bytes).unwrap();
        for program in [&db, &loaded] {
            let g = program.0.groups.as_ref().unwrap();
            let c = g
                .consumers
                .iter()
                .find(|c| c.entry.as_ref().is_some_and(|e| e.has_repeat()))
                .unwrap();
            let middle = &g.checks[c.start as usize + c.before as usize + 1];
            let span = &g.spans[middle.bytes as usize];
            let crate::rust::Engine::Limex(nfa) = &program.0.engine else {
                panic!("expected a grouped position graph")
            };
            let state = nfa.start();
            let mut deferred = crate::rust::limex::selection::Delayed::default();
            assert!(deferred.defer(
                nfa,
                &state,
                None,
                c.entry.as_ref().unwrap(),
                span,
                b"ta-123-b.end"
            ));
            let mut scanner = program.create_scanner().unwrap();
            for (body, inside) in [
                ("a-123-b", false),
                ("a-inner-b", true),
                ("ab", false),
                ("a----------b", false),
            ] {
                let mut input = format!("start{body}.ending").into_bytes();
                let mut want = vec![];
                if inside {
                    want.push((1, 12));
                }
                want.extend([(0, input.len() as u64 - 3), (2, input.len() as u64)]);
                input.resize(5000, b' ');
                for limit in [usize::MAX, 1, 2, usize::MAX] {
                    let mut seen = vec![];
                    let status = scanner
                        .scan(&input, |id, _, to, _| {
                            seen.push((id, to));
                            if seen.len() == limit {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(matches!(status, Scan::Terminate), limit <= want.len());
                    assert_eq!(seen, want[..limit.min(want.len())]);
                }
            }
        }
    }

    #[test]
    fn suffix_queue_collisions_do_not_alias_or_lose_a_catch_up() {
        let mut q = super::Pending::new();
        for _ in 0..8 {
            assert_eq!(q.activate(63, true), super::CatchUp::None);
            assert_eq!(q.activate(127, true), super::CatchUp::None);
        }
        assert_eq!(q.activate(127, true), super::CatchUp::Full);
        assert_eq!(q.activate(63, true), super::CatchUp::None);
        for i in 0..62 {
            assert_eq!(q.activate(i, true), super::CatchUp::None);
        }
        assert_eq!(q.activate(62, true), super::CatchUp::Full);
        assert_eq!(q.activate(63, true), super::CatchUp::Full);
    }

    #[test]
    fn paired_hits_reset_counters_and_preserve_collisions() {
        use super::{CatchUp, Pending};
        let mut q = Pending::new();
        for _ in 0..4 {
            assert_eq!(q.activate(63, true), CatchUp::None);
            assert_eq!(q.activate(127, true), CatchUp::None);
            assert_eq!(q.activate(63, false), CatchUp::None);
            assert_eq!(q.activate(127, true), CatchUp::None);
        }
        assert_eq!(q.distinct(), 2);
        assert_eq!(q.activate(63, true), CatchUp::Paired);
        assert_eq!(q.distinct(), 1);
        // The paired ninth hit still clears the other full queue.
        assert_eq!(q.activate(127, true), CatchUp::None);
        for i in 0..7 {
            assert_eq!(q.activate(63, i % 2 == 1), CatchUp::None);
        }
        assert_eq!(q.activate(63, true), CatchUp::Full);
    }

    #[test]
    fn grouped_blocks_retire_only_proven_delimited_loops() {
        // Include a variable prefix so this bank uses grouped triggers
        // instead of the independent fixed-prefix engine.
        let mut patterns = [
            r"\bsend\b(?:[^\n]*|[^\n]*(?:[\r\n]{1,2}[^\n]*){1,3})[ \t\r\n](?:-x|--extra)[0-9]{0,70}\b",
            r"load[^;]*(?:;[^;]*){0,3}[: ]end[a-z]{0,72}",
            r"[a-z]{3}outer.{0,36}[A-Z]{24,96}!",
            r"inner.{0,36}[A-Z]{24,96}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(id, s)| Pattern::new(s.into(), Flag::empty(), Some(id as u32)))
        .collect::<Vec<_>>();
        patterns.extend((4..150).map(|id| {
            let s = format!("word{id:03}[a-z]{{16,72}}!");
            Pattern::new(s.into_bytes(), Flag::empty(), Some(id))
        }));
        let db = BlockDatabase::new(patterns.clone()).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut control = BlockDatabase::new(patterns).unwrap();
        let groups = std::sync::Arc::get_mut(&mut control.0)
            .unwrap()
            .groups
            .as_mut()
            .unwrap();
        for c in groups.consumers.iter_mut() {
            if let Some(e) = &mut c.entry {
                e.disable_gap();
            }
        }
        let mut data = b"send xx\nword005ab!\n2\n3\n4 -x\nload a; b; c; d:end; e:end ".to_vec();
        data.extend_from_slice(b"send -x send -x12 word009ok!\n1\n2\n3\n4 --extra\n");
        data.extend_from_slice(b"send -x -x -x -x -x -x -x -x -x -x -x -x -x\n1\n2\n3\n");
        data.resize(1024, b'.');
        let mut large = data.clone();
        large.resize(usize::from(u16::MAX) - 6, b'.');
        large.extend_from_slice(b"load :end; a; b; c; d; send -x\n");
        large.extend_from_slice(&data);
        let scan = |worker: &mut crate::BlockScanner<'_>, bytes: &[u8], limit| {
            let mut hits = Vec::new();
            let stopped = worker
                .scan(bytes, |id, from, to, flags| {
                    hits.push((id, from, to, flags));
                    if hits.len() == limit {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    }
                })
                .unwrap();
            (matches!(stopped, Scan::Terminate), hits)
        };
        for db in [&db, &loaded] {
            let g = db.0.groups.as_ref().unwrap();
            assert!(g
                .consumers
                .iter()
                .any(|c| c.entry.as_ref().is_some_and(|e| e.has_gap())));
            let mut candidate = db.create_scanner().unwrap();
            let mut reference = control.create_scanner().unwrap();
            for input in [&data, &large] {
                for limit in [usize::MAX, 2, usize::MAX] {
                    let wanted = scan(&mut reference, input, limit);
                    assert!(wanted.1.len() >= 2);
                    assert_eq!(scan(&mut candidate, input, limit), wanted);
                }
            }
        }
    }

    #[test]
    fn independently_renewed_opening_ties_change_owners() {
        let mut patterns = [r"outer.{0,36}[A-Z]{24,96}!", r"inner.{0,36}[A-Z]{24,96}!"]
            .into_iter()
            .enumerate()
            .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
            .collect::<Vec<_>>();
        patterns.extend((2..150).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let text = format!("inner.outer{}! ", "A".repeat(30)).repeat(4);
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let expected = [
            (1, 42),
            (0, 42),
            (0, 85),
            (1, 85),
            (1, 128),
            (0, 128),
            (0, 171),
            (1, 171),
        ];
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for limit in [3, usize::MAX] {
                let mut got = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, end, _| {
                        got.push((id, end));
                        if got.len() == limit {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(got, &expected[..limit.min(expected.len())]);
            }
        }
    }

    #[test]
    fn a_later_queue_changes_the_earlier_heap_tie() {
        let mut patterns = [
            r"before[A-Z]{8,142}!",
            r"lower[A-Z]{24,135}!",
            r"center.{0,48}[A-Z]{24,135}!",
            r"higher.{0,40}[A-Z]{24,127}!",
            r"later[A-Z]{24,135}!",
            r"more[A-Z]{8,135}!",
            r"noise[0-9]{5,128}!",
            r"after[A-Z]{9,132}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((10..168).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let tail = format!("{}!{}", "A".repeat(29), " ".repeat(105));
        let head = format!(
            "noise12345! {}center.higher.lower{tail}",
            format!("center{tail}").repeat(8)
        );
        // The ninth center top catches up the first eight starts. Queues
        // 1, 2 and 3 all accept at 1189. Queue 4 will report later. If
        // queue 0 also reports it changes the heap's equal children.
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for (pairs, fifth) in [(0, false), (0, true), (3, false)] {
                let mut text = format!(
                    "{head}{}later{tail}",
                    format!("higher.lower{tail}").repeat(pairs)
                );
                let mut want = vec![(6, 11)];
                want.extend((0..8).map(|i| (2, 48 + i * 141)));
                want.push((3, 1189));
                if fifth {
                    text.push_str(&format!("before{tail}"));
                    want.extend([(2, 1189), (1, 1189), (4, 1329), (0, 1470)]);
                } else {
                    want.extend([(1, 1189), (2, 1189)]);
                    if pairs == 0 {
                        want.push((4, 1329));
                    } else {
                        want.extend([
                            (3, 1336),
                            (1, 1336),
                            (1, 1483),
                            (3, 1483),
                            (3, 1630),
                            (1, 1630),
                            (4, 1770),
                        ]);
                    }
                }
                for limit in [10, 11, want.len()] {
                    let mut got = Vec::new();
                    scanner
                        .scan(text.as_bytes(), |id, from, end, _| {
                            assert_eq!(from, 0);
                            got.push((id, end));
                            if got.len() == limit && limit < want.len() {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(got, want[..limit]);
                }
            }
        }
    }

    #[test]
    fn earlier_queue_retirement_precedes_a_later_three_way_tie() {
        let mut patterns = [
            r"lower.{0,28}[A-Z]{18,129}!",
            r"middle[A-Z]{18,53}!",
            r"higher.{0,52}[A-Z]{18,157}!",
            r"later[A-Z]{18,149}!",
            r"before[A-Z]{18,147}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((10..164).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i - 5),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let tail = format!("{}!{}", "A".repeat(23), " ".repeat(76));
        let text = format!(
            "{}{}higher.lower.later{tail}{}",
            format!("middle{tail}").repeat(4),
            format!("higher.lower{tail}").repeat(3),
            format!("higher{tail}").repeat(5),
        );
        // Queue 1 has already delivered its four earlier reports.
        // Removing its head brings queue 0 forward before queue 2.
        // The fourth queue's first report is tied with both at 802.
        let expected = [
            (1, 30),
            (1, 136),
            (1, 242),
            (1, 348),
            (0, 460),
            (2, 460),
            (2, 572),
            (0, 572),
            (0, 684),
            (2, 684),
            (2, 802),
            (3, 802),
            (0, 802),
            (2, 908),
            (2, 1014),
            (2, 1120),
            (2, 1226),
            (2, 1332),
        ];
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for limit in [4, 5, 6, 11, 12, expected.len()] {
                let mut got = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, from, end, _| {
                        assert_eq!(from, 0);
                        got.push((id, end));
                        if got.len() == limit && limit < expected.len() {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(got, expected[..limit]);
            }
        }
    }

    #[test]
    fn a_live_middle_queue_runs_through_two_shared_ties() {
        let mut patterns = [
            r"(?:lower|small)[0-9]{18,135}!",
            r"(?:middletop|centertop)[0-9]{18,132}!",
            r"higher[0-9]{18,134}!",
            r"(?:lower|small)[A-Z]{18,138}!",
            r"(?:middletop|centertop)[A-Z]{18,149}!",
            r"(?:higher|second).{0,44}[A-Z]{18,153}!",
            r"early[A-Z]{18,140}!",
            r"after[A-Z]{18,142}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((10..164).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i - 2),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let tail = format!("{}!{}", "A".repeat(23), " ".repeat(76));
        let middle = format!("middletop{tail}");
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for prefix in [
                middle.repeat(9),
                format!(
                    "{}{}{}",
                    middle.repeat(4),
                    format!("centertop{tail}").repeat(4),
                    middle
                ),
            ] {
                // The ninth top starts another catch-up. Queue 4
                // reports on both sides of the two intervening ties.
                let text = format!("{prefix}higher.lower{tail}second.lower{tail}{middle}");
                let mut expected: Vec<(u32, u64)> = (0..9).map(|i| (4, 33 + i * 109)).collect();
                expected.extend([(3, 1017), (5, 1017), (5, 1129), (3, 1129), (4, 1238)]);
                for limit in [9, 10, 11, 12, expected.len()] {
                    let mut got = Vec::new();
                    scanner
                        .scan(text.as_bytes(), |id, from, end, _| {
                            assert_eq!(from, 0);
                            got.push((id, end));
                            if got.len() == limit && limit < expected.len() {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(got, expected[..limit]);
                }

                // Keep the first literal but invalidate its context.
                // The eighth surviving start cannot open a new batch.
                let mut rejected = text.into_bytes();
                rejected[9] = 0;
                let mut prefix = expected[1..9].to_vec();
                prefix.extend([(5, 1017), (3, 1017)]);
                let mut got = Vec::new();
                scanner
                    .scan(&rejected, |id, _, end, _| {
                        got.push((id, end));
                        if got.len() == prefix.len() {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(got, prefix);
            }
        }
    }

    #[test]
    fn nested_run_delivers_its_whole_queue_before_a_rival() {
        let mut patterns = [
            r"(?:alpha|betaxy)[_.]{0,40}[:;][A-Z]{30}!",
            r"(?:alpha|betaxy)[_.]{0,40}[:;][A-Z]{30,96}!",
            r"outer.{0,36}[A-Z]{24,96}!",
            r"prior[A-Z]{24,96}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((4..150).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let short = format!("{}! ", "A".repeat(30));
        let long = format!("alpha:{}! ", "B".repeat(40));
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            // The two spellings compete for the same eight TOP slots.
            // A ninth activation opens a new batch with the rival first.
            for (n, order) in [(1, [1, 0, 2]), (8, [2, 1, 0])] {
                let text = format!("prior{short}{}outer.betaxy;{short}", long.repeat(n));
                let mut want = vec![(3, 36)];
                want.extend((1..=n).map(|i| (1, 36 + 48 * i as u64)));
                want.extend(order.map(|id| (id, (text.len() - 1) as u64)));
                for limit in [n + 2, n + 4] {
                    let mut actual = Vec::new();
                    scanner
                        .scan(text.as_bytes(), |id, _, end, _| {
                            actual.push((id, end));
                            if actual.len() == limit {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(actual, want[..limit]);
                }
            }
        }
    }

    #[test]
    fn independently_renewed_pairs_alternate_after_queue_catch_up() {
        // The ninth inner activation catches up all earlier reports.
        // The next two ordinary queues open the new heap at equal ends.
        let mut patterns = [
            r"outer.{0,36}[A-Z]{24,96}!",
            r"inner.{0,36}[A-Z]{24,96}!",
            r"other[A-Z]{24,96}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((3..150).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{16,72}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let tail = format!("{}! ", "A".repeat(30));
        let text = format!(
            "other{tail}{}{}",
            format!("inner{tail}").repeat(8),
            format!("inner.outer{tail}").repeat(3),
        );
        let mut expected = vec![(2, 36)];
        expected.extend((1..=8).map(|i| (1, 36 + i * 37)));
        expected.extend([(1, 375), (0, 375), (0, 418), (1, 418), (1, 461), (0, 461)]);
        let db = BlockDatabase::new(patterns).unwrap();
        let restored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &restored] {
            let mut scanner = db.create_scanner().unwrap();
            for limit in [12, expected.len()] {
                let mut got = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, end, _| {
                        got.push((id, end));
                        if got.len() == limit {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(got, expected[..limit]);
            }
        }
    }

    #[test]
    fn repeated_inner_trigger_retains_one_tie_across_a_raw_catch_up() {
        // Each confirmed suffix contains another occurrence of zz.
        // Four starts account for eight raw triggers before the rival.
        let mut patterns = [
            r"zz[A-Z0-9]{17,64}[;:]zz[a-z]{17,36}!",
            r"rival.{0,48}[a-z]{16,64}!",
            r"other[A-Z]{16,64}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((3..280).map(|i| {
            Pattern::new(
                format!("junk{i:03}[0-9]{{3,24}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let token = "zzABCDEFGHIJKLMNOPQRST:zzabcdefghijklmnopqr! ";
        let text = format!(
            "otherABCDEFGHIJKLMNOPQRST! {}rival{token}rival{token}",
            token.repeat(4)
        );
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let expected = [
            (2, 26),
            (0, 71),
            (0, 116),
            (0, 161),
            (0, 206),
            (0, 256),
            (1, 256),
            (1, 306),
            (0, 306),
        ];
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for limit in [6, usize::MAX] {
                let mut got = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, end, _| {
                        got.push((id, end));
                        if got.len() == limit {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(got, &expected[..limit.min(expected.len())]);
            }
        }
    }

    #[test]
    fn shared_lookaround_keeps_distinct_tails_and_unshared_roles() {
        // The final role is beyond the shared mask. All paths must retain
        // their own terminal checks even on short or truncated inputs.
        let mut patterns = (0..20)
            .map(|i| {
                let suffix = char::from(b'A' + i as u8);
                let re = if i == 3 {
                    "stem[!]{3}".to_string()
                } else {
                    format!("stem[a-z]{{0,4}}[,:][ ]{{0,2}}[0-9]{{8}}{suffix}")
                };
                Pattern::new(re.into_bytes(), Flag::empty(), Some(i))
            })
            .collect::<Vec<_>>();
        patterns.extend((20..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for (text, want) in [
                ("stem:12345678A", vec![0]),
                ("stemabcd,  12345678J", vec![9]),
                ("stem!!!", vec![3]),
                ("stema: 12345678T", vec![19]),
                ("stemabcd", vec![]),
                ("stem:12345678", vec![]),
                ("stemx: 12345678D", vec![]),
                ("stem:12345678B stem!!! stem:12345678R", vec![1, 3, 17]),
            ] {
                let mut got = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, _, _| {
                        got.push(id);
                        Scan::Continue
                    })
                    .unwrap();
                assert_eq!(got, want, "{text}");
            }
        }
    }

    #[test]
    fn consuming_suffixes_precede_word_boundary_reports_at_the_same_end() {
        let mut patterns = [
            r"outer.{0,16}[A-Z]{24,128}!",
            r"inner[A-Z]{24,128}!\B",
            r"cross[A-Z]{24,128}!\b",
            r"mixed[A-Z]{24,128}(?:!\B|!)",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((4..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            // Rose's pending queues advance to 45 for the consuming
            // suffix and 46 for the assertion, which then reports 45.
            for (literal, tail, expected) in [
                ("inner", ".", vec![0, 1]),
                ("cross", "x", vec![0, 2]),
                ("inner", "", vec![0, 1]),
                ("cross", "", vec![0]),
                ("inner", "z", vec![0]),
                ("cross", "!", vec![0]),
                ("mixed", ".", vec![3, 0]),
            ] {
                for padding in [0, 256] {
                    let mut text = format!("outer..{literal}{}!{tail}", "A".repeat(32));
                    if !tail.is_empty() {
                        text.push_str(&"-".repeat(padding));
                    }
                    for stop in [false, false, false, true] {
                        let mut got = Vec::new();
                        scanner
                            .scan(text.as_bytes(), |id, _, end, _| {
                                assert_eq!(end, 45);
                                got.push(id);
                                if stop {
                                    Scan::Terminate
                                } else {
                                    Scan::Continue
                                }
                            })
                            .unwrap();
                        let count = if stop { 1 } else { expected.len() };
                        assert_eq!(got, &expected[..count]);
                    }
                }
            }
        }
    }

    #[test]
    fn renewed_suffix_keeps_priority_until_the_next_catch_up() {
        let mut patterns = [
            r"outer.{0,16}[A-Z]{24,128}!",
            r"inner.{0,8}[A-Z]{24,128}!",
            r"prior[A-Z]{24,128}!",
            r"tail[A-Z]{24,128}!",
            r"later[A-Z]{24,128}!",
            r"post[A-Z]{24,128}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((6..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let word = format!("{}!..", "A".repeat(32));
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            // Vectorscan 5.4.13. The "outer" queue runs through the
            // tied end except when its next trigger first forces a
            // catch-up, after each batch of eight queued triggers.
            for n in [0, 1, 2, 7, 8, 9, 15, 16, 17] {
                let prefix = format!("prior{word}{}", format!("outer{word}").repeat(n));
                let text = format!("{prefix}outer..inner{word}");
                let end = text.len() as u64 - 2;
                let mut expected = vec![(2, 38)];
                expected.extend((1..=n).map(|j| (0, 38 + j as u64 * 40)));
                if n % 8 == 0 {
                    expected.extend([(1, end), (0, end)]);
                } else {
                    expected.extend([(0, end), (1, end)]);
                }
                for limit in [n + 2, 1, n + 3] {
                    let mut hits = Vec::new();
                    scanner
                        .scan(text.as_bytes(), |id, _, to, _| {
                            hits.push((id, to));
                            if hits.len() == limit {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(hits, expected[..limit]);
                }
            }
            // After a renewal runs through the third endpoint, the other
            // queue owns the fourth. The fifth changes owner again.
            let text = [
                "outer..inner",
                "prior..outer",
                "inner..outer",
                "inner..tail",
                "outer..inner",
            ]
            .into_iter()
            .map(|prefix| format!("{prefix}{word}"))
            .collect::<String>();
            let expected = [
                (1, 45),
                (0, 45),
                (0, 92),
                (0, 139),
                (1, 139),
                (1, 185),
                (3, 185),
                (1, 232),
                (0, 232),
            ];
            for limit in 1..=expected.len() {
                let mut hits = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, to, _| {
                        hits.push((id, to));
                        if hits.len() == limit {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(hits, expected[..limit]);
            }
        }
    }

    #[test]
    fn heap_pop_changes_a_later_burst() {
        let mut patterns = [
            r"outer.{0,24}[A-Z]{24,128}!",
            r"prior[A-Z]{16,64}:",
            r"inner.{0,12}[A-Z]{24,128}!",
            r"deep[A-Z]{24,128}!",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((4..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            let first = format!("prior{}:", "A".repeat(22));
            for (prefix, want) in [
                (first.clone(), vec![1, 0, 2, 3]),
                (String::new(), vec![3, 2, 0]),
                (format!("{first}x"), vec![1, 0, 2, 3]),
                (first.repeat(2), vec![1, 1, 0, 2, 3]),
                // The earlier owner can run through the tied end.
                (format!("outer{}!", "A".repeat(32)), vec![0, 0, 3, 2]),
            ] {
                let text = format!("{prefix}outer..inner..deep{}!", "A".repeat(32));
                let mut events = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, _, _| {
                        events.push(id);
                        Scan::Continue
                    })
                    .unwrap();
                assert_eq!(events, want);
            }
        }
    }

    #[test]
    fn final_lf_consuming_accepts_run_before_delayed_dollar() {
        let mut patterns = [
            r"root[A-Z]{24,128}(?:[\s!]|$)",
            r"root[A-Z]{24,128}(?:[\s!]|\z)",
            r"root[A-Z]{24,128}$",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((3..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            for (tail, want) in [
                ("\n", vec![(0, 37), (1, 37), (0, 36), (2, 36)]),
                ("!", vec![(0, 37), (1, 37)]),
                ("", vec![(0, 36), (1, 36), (2, 36)]),
            ] {
                let text = format!("root{}{tail}", "A".repeat(32));
                let mut events = Vec::new();
                scanner
                    .scan(text.as_bytes(), |id, _, end, _| {
                        events.push((id, end));
                        Scan::Continue
                    })
                    .unwrap();
                assert_eq!(events, want);
            }
        }
    }

    #[test]
    fn tied_suffixes_select_the_same_first_report_after_reload() {
        let mut patterns = [
            r"(?i)\brooter.{0,24}(?:owner|name|holder)[_.-]?(?:label|kind)[ _=]{1,16}[A-Za-z0-9_]{24,128}(?:[!=]|\z)",
            r"(?:\A|[^A-Za-z])tag[A-Z]{24,128}(?:[^A-Za-z]|\z)",
            r"(?i)\brooter(?:.{0,24}project.{0,16}(?:label|kind)|[_.-]?(?:access[_.-]?)?(?:label|kind))[ _=]{1,16}[A-Za-z0-9_]{24,128}(?:[!=]|\z)",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, re)| Pattern::new(re.into(), Flag::empty(), Some(i as u32)))
        .collect::<Vec<_>>();
        patterns.extend((3..131).map(|i| {
            Pattern::new(
                format!("other{i:03}[0-9]{{1,32}}!").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        }));
        let db = BlockDatabase::new(patterns).unwrap();
        let loaded = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for db in [&db, &loaded] {
            let mut scanner = db.create_scanner().unwrap();
            // Vectorscan 5.4.13 places both "rooter" roles in queue
            // zero. The separate "tag" suffix is visited second.
            for (prefix, other) in [("rooter_owner_label=", 0), ("rooter_label=", 2)] {
                for tail in ["!", "!."] {
                    let text = format!("{prefix}tag{}{tail}", "A".repeat(32));
                    for stop in [true, false] {
                        let mut ids = Vec::new();
                        scanner
                            .scan(text.as_bytes(), |id, _, _, _| {
                                ids.push(id);
                                if stop {
                                    Scan::Terminate
                                } else {
                                    Scan::Continue
                                }
                            })
                            .unwrap();
                        assert_eq!(ids, if stop { vec![1] } else { vec![1, other] });
                    }
                }
            }
        }
    }
}
