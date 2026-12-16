//! A ninth independent suffix activation can start another catch-up.
//! If its first three queues tie, how they are removed from the heap
//! depends on whether another queue contributes a later match.
//! Keep a bounded piece of that batch. A fourth queue's later report
//! rules out direct delivery of the highest tied queue. A fifth queue
//! could still change the heap, so wait for a cut or block end.
//!
//! When a middle-ranked queue has just finished reporting, its
//! removal from the heap can also affect a later pair. Keep its
//! last report as an already-delivered marker in that case.
//!
//! A middle queue that survives through two ties has the opposite
//! effect. When its next report is later, the earlier of the two
//! equal children runs first after replacement of the root.
//!
//! This approximates the original compiler's queue assignment. On any
//! unsupported shape, emit the original reports unchanged. No inference
//! can add or remove a report, change its end or cross a stream write.
use super::{Consumer, Groups, Limex, Pending, Trigger};

// Limits bound stack usage only. Overflow invalidates this attempt.
const QUEUES: usize = 8;
const REPORTS: usize = Pending::TOPS as usize * 2;

type Event = (u32, u32);
#[derive(Clone, Debug, Default)]
pub(super) struct Batch {
    renewal: Renewal,
    companion: Companion,
    trigger: u32,
    count: u8,
    // Shared triggers can fill a different queue before this run
    // reaches its ninth top. Stop inferring a fresh start as soon
    // as a full set of competing activations is possible.
    competing: u8,
    // A shared queue can already hold tops when a singleton run
    // starts. Retain the immediately preceding run of confirmed
    // starts on that role, including alternate trigger spellings.
    prior_shared: u32,
    prior_count: u8,
    // A different trigger cannot prove that an earlier top retired.
    // Retain interrupted and rejected singleton IDs for this block.
    // Collisions conservatively leave the original order intact.
    interrupted: u128,
    limit: usize,
    active: bool,
    // While idle, log[0] tracks the end of a run of solo reports.
    // When replaying such a run, keep the next singleton trigger ID.
    streak: u8,
    retiring: Option<u32>,
    // An earlier high activation can advance the next cut by one.
    // More than one, or an earlier report from that queue, makes
    // even the trailing two solo reports insufficient evidence.
    repeated: u128,
    reported: u32,
    // Confirmed roles in the current and preceding inferred batches.
    // A single raw cut can be premature when context was rejected.
    recent: u64,
    continuing: bool,
    // Flushing the temporary log cannot prove that the native
    // queues were emptied. Never infer a second start from the
    // subsequently cleared activation slots.
    sampled: bool,
    // Reset tracking: `dirty` records any state mutation in this block;
    // `heavy` records rare cut/active/retiring transitions requiring a full
    // zeroing reset; `starts_dirty` tracks touched slots in `starts`.
    dirty: bool,
    heavy: bool,
    starts_dirty: u8,
    // While idle, sample long literals by role to recognize alternative
    // spellings of one queue. When active, keep one count per confirmed
    // subscriber since the ninth start, as in the ordinary replay.
    starts: [(u32, u8); QUEUES],
    witness: Option<u32>,
    low_trigger: u32,
    projected: u8,
    through: Option<usize>,
    log: [Event; REPORTS],
    len: usize,
}

impl Batch {
    pub(super) fn new(len: usize, buffered: bool) -> Self {
        Self {
            limit: len.saturating_sub(1),
            // Only buffered queues can continue across a handoff.
            sampled: !buffered,
            ..Self::default()
        }
    }

    #[inline]
    pub(super) fn reset(&mut self, len: usize, buffered: bool) {
        if self.heavy {
            *self = Self::new(len, buffered);
            return;
        }
        if self.dirty {
            self.trigger = 0;
            self.count = 0;
            self.competing = 0;
            self.prior_shared = 0;
            self.prior_count = 0;
            self.interrupted = 0;
            self.streak = 0;
            self.repeated = 0;
            self.reported = 0;
            self.recent = 0;
            self.log[0] = (0, 0);
            self.log[1] = (0, 0);
            let mut s = self.starts_dirty;
            if s != 0 {
                self.starts_dirty = 0;
                while s != 0 {
                    let i = s.trailing_zeros() as usize;
                    s &= s - 1;
                    self.starts[i] = (0, 0);
                }
            }
            self.dirty = false;
        }
        self.limit = len.saturating_sub(1);
        self.sampled = !buffered;
    }

    pub(super) fn reject(&mut self, id: u32) {
        self.dirty = true;
        let mask = 1u128 << (id % 128);
        self.repeated |= self.interrupted & mask;
        self.interrupted |= mask;
    }
    pub(super) fn cut(&mut self, current: Option<u32>) {
        self.dirty = true;
        self.heavy = true;
        if self.companion.phase < 6 || current != Some(u32::from(self.companion.low)) {
            self.companion.phase = 0;
        }
        self.recent <<= 32;
        if self.continuing {
            self.through = Some(0);
        } else if !self.active && !self.sampled {
            // An intervening confirmed cut empties all the other
            // queues. Only the queue causing the cut can use this
            // very activation as evidence for its ninth start.
            if let Some(role) = current {
                let i = role as usize % QUEUES;
                let slot = self.starts[i];
                self.starts.fill((0, 0));
                self.log[1] = (0, 0);
                if slot.0 == role && slot.1 & 15 == Pending::TOPS + 1 {
                    self.starts[i] = slot;
                }
            }
        }
    }

    pub(super) fn reject_raw(
        &mut self,
        id: u32,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.reject(id);
        self.retiring == Some(id) && self.flush(report)
    }

    // A series of earlier, solo reports on the middle queue can be
    // represented by its final one. All of them precede the other
    // queues' heads, so they are removed in the same heap step.
    pub(super) fn retire(
        &mut self,
        groups: &Groups,
        nfa: &Limex,
        id: u32,
        role: u32,
        single: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.dirty = true;
        let bit = 1u64 << (role % 32);
        let occupied = self.recent & (bit | (bit << 32)) != 0;
        self.recent |= bit;
        if self.continuing {
            let [(middle, m), (high, h), (low, l), ..] = self.starts;
            // Confirm independent activations before each tie. The
            // low role can renew under a second spelling before both
            // queues start again. The original low literal closes
            // the pair. Only the middle queue can then resume.
            let valid = match self.len {
                0 => l == 0 && !single && role < middle,
                2 if h == 1 && role == high => single,
                2 if h == 1 => l == 1 && role == low && !single && id != self.low_trigger,
                2 => h == 2 && l <= 2 && role == low && !single && id == self.low_trigger,
                4 => m == 1 && role == middle && !single,
                _ => false,
            };
            return !valid && self.flush(report);
        }
        if !self.active && self.log[1].1 != 0 {
            let (middle, _) = std::mem::take(&mut self.log[1]);
            if !single && middle < role && nfa.buffered_handoff() {
                let list = &groups.consumers[groups.triggers[id as usize].range()];
                if list[0].index < role && !list.iter().any(|c| c.index == middle) {
                    self.sampled = true;
                    self.continuing = true;
                    self.active = true;
                    self.heavy = true;
                    self.starts.fill((0, 0));
                    self.starts[0] = (middle, 1);
                    return false;
                }
            }
        }
        if let Some(top) = self.retiring {
            // Require the new high queue's ninth confirmed activation.
            // Any earlier cut, reactivation of the middle queue, or
            // fifth queue leaves the previous callback order intact.
            let [(middle, _), (high, n), (low, m), (_, fourth), ..] = self.starts;
            if id == top {
                if n != Pending::TOPS {
                    return false;
                }
                if self.through.is_none() && self.complete_run(nfa) {
                    self.witness = Some(self.starts[3].0);
                    return self.finish(report);
                }
            } else if (m == 0
                && role < middle
                && !occupied
                && (!single || self.interrupted & (1u128 << (id % 128)) == 0))
                || (m != 0 && role == low && id == self.low_trigger)
                || (m != 0 && role > high && single && fourth == 0)
            {
                return false;
            }
            return self.flush(report);
        }
        if self.active || !single || self.trigger == id {
            return false;
        }
        let streak = std::mem::take(&mut self.streak);
        if streak < 2
            || !(2..=Pending::TOPS).contains(&self.count)
            || self.competing != 0
            || self.repeated & (1u128 << (id % 128)) != 0
            || self.reported & (1u32 << (role % 32)) != 0
            || !nfa.buffered_handoff()
        {
            return false;
        }
        let previous = &groups.triggers[self.trigger as usize];
        let middle = self.log[0].0;
        if middle < role
            && groups.consumers[previous.range()][0].index == middle
            && nfa.retiring_queue(middle as usize)
        {
            self.active = true;
            self.heavy = true;
            self.starts.fill((0, 0));
            self.starts[0] = (middle, self.count);
            self.retiring = Some(id);
            self.len = 1;
        }
        false
    }

    // Require a later three-way tie on the two wide queues and
    // a fourth higher queue. A following solo high report keeps
    // that queue live through removal of the other two. Require
    // two solo reports so an adjacent cut in the tail is harmless.
    fn complete_run(&self, nfa: &Limex) -> bool {
        let [_, (high, _), (low, _), (k, 1), ..] = self.starts else {
            return false;
        };
        let entries = &self.log[..self.len];
        let Some(&(_, end)) = entries.iter().find(|&&(i, _)| i == k) else {
            return false;
        };
        let first = entries.partition_point(|&(_, e)| e < end);
        let [a, b, c, tail @ ..] = &entries[first..] else {
            return false;
        };
        let tied = [*a, *b, *c];
        tied.contains(&(low, end))
            && tied.contains(&(high, end))
            && tied.contains(&(k, end))
            && tail.len() >= 2
            && tail.iter().all(|&(i, e)| i == high && e > end)
            && [low, high, k]
                .into_iter()
                .all(|i| nfa.plain_queue(i as usize, true))
    }

    // The low queue may receive a top even when a later part of
    // the suffix fails confirmation. The ninth such top closes the
    // previous batch before this trigger. Wait for the NFA to drain
    // the intervening bytes before committing any pending reports.
    pub(super) fn activation(
        &mut self,
        groups: &Groups,
        id: u32,
        data: &[u8],
        end: usize,
        confirmed: bool,
    ) {
        if self.active {
            self.renewal.phase = 0;
        } else if confirmed && self.renewal.phase >= 4 {
            let subscribers = &groups.consumers[groups.triggers[id as usize].range()];
            self.renewal.confirmed(if let [one] = subscribers {
                Some(one.index)
            } else {
                None
            });
        }
        if !self.active {
            // Count possible starts across same-role literals. Limit
            // bookkeeping to long words with small subscriber lists.
            // The low nibble saturates beyond the ninth activation.
            // A different role in this slot restarts the observation.
            let t = &groups.triggers[id as usize];
            if !self.sampled && t.width >= 8 && t.range().len() <= 3 {
                self.dirty = true;
                for c in &groups.consumers[t.range()] {
                    let idx = c.index() % QUEUES;
                    self.starts_dirty |= 1u8 << idx;
                    let slot = &mut self.starts[idx];
                    if slot.0 != c.index {
                        *slot = (c.index, 0);
                    }
                    // An entirely rejected literal cannot establish
                    // when the queue filled. Invalidate the whole
                    // observation instead of resetting it to zero.
                    if !confirmed {
                        slot.1 = Pending::TOPS + 2;
                    } else if slot.1 & 15 <= Pending::TOPS + 1 {
                        slot.1 += 1;
                    }
                }
            }
            return;
        }
        if self.through.is_some() || self.projected == 0 || self.low_trigger != id {
            return;
        }
        let t = &groups.triggers[id as usize];
        let Some(c) = groups.consumers[t.range()]
            .iter()
            .find(|c| c.index == self.starts[2].0)
        else {
            return;
        };
        if groups.right_projection(t, c, data, end) {
            self.projected += 1;
            if self.projected > Pending::TOPS {
                self.through = Some(end - 1);
            }
        }
    }

    #[inline]
    pub(super) fn seen(
        &mut self,
        id: u32,
        role: u32,
        single: bool,
        eligible: impl FnOnce() -> bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.dirty = true;
        if self.through.is_some() && self.finish(report) {
            return true;
        }
        // Require an uninterrupted run on one subscriber's literal.
        // Repeated raw hits alone are insufficient if context failed.
        if !single {
            self.competing = self.competing.saturating_add(1);
            if self.prior_shared != role {
                self.prior_shared = role;
                self.prior_count = 0;
            }
            self.prior_count = self.prior_count.saturating_add(1);
        } else {
            if self.count == 0 || id != self.trigger {
                if self.count != 0 {
                    self.reject(self.trigger);
                    if self.count > 1 {
                        self.repeated |= 1u128 << (self.trigger % 128);
                    }
                }
                self.trigger = id;
                self.count = 0;
                self.competing = self.prior_count;
            }
            self.prior_count = 0;
            self.count = self.count.saturating_add(1);
            if self.count == Pending::TOPS + 1
                && self.competing < Pending::TOPS
                && self.interrupted & (1u128 << (id % 128)) == 0
            {
                if self.finish(report) {
                    return true;
                }
                if eligible() {
                    self.active = true;
                    self.heavy = true;
                    self.starts.fill((0, 0));
                }
            }
        }
        if !self.active {
            return false;
        }
        let Some(s) = self.starts.iter_mut().find(|s| s.1 == 0 || s.0 == role) else {
            return self.flush(report);
        };
        if s.1 == Pending::TOPS {
            return self.finish(report);
        }
        *s = (role, s.1 + 1);
        if self.projected == 0 && self.starts[2].1 != 0 {
            self.projected = 1;
            self.low_trigger = id;
        }
        false
    }
    // Ambiguous queues, delayed reports and exhausted storage all
    // return to the original order, including callback termination.
    fn flush(&mut self, report: &mut impl FnMut(usize, u64, u64) -> bool) -> bool {
        self.active = false;
        self.streak = 0;
        self.through = None;
        self.projected = 0;
        self.witness = None;
        let skip = usize::from(self.retiring.take().is_some());
        let stopped = self.log[skip..std::mem::take(&mut self.len)]
            .iter()
            .any(|&(k, e)| report(k as usize, 0, e as u64));
        self.continuing = false;
        self.starts.fill((0, 0));
        self.log[1] = (0, 0);
        stopped
    }

    #[inline]
    pub(super) fn finish(&mut self, report: &mut impl FnMut(usize, u64, u64) -> bool) -> bool {
        if !self.heavy {
            return false;
        }
        let Some(k) = self.witness.take() else {
            return self.flush(report);
        };
        self.active = false;
        self.streak = 0;
        self.through = None;
        self.projected = 0;
        let [(middle, _), (high, _), (low, _), ..] = self.starts;
        let retired = self.retiring.take().is_some();
        let entries = &self.log[..std::mem::take(&mut self.len)];
        // The accepted identities below are disjoint. Each report
        // therefore belongs to exactly one of the four iterators.
        let mut queues = [low, middle, high, k].map(|r| {
            entries
                .iter()
                .filter_map(move |&(i, z)| (r == i).then_some((z as usize, i)))
                .peekable()
        });
        let stopped = crate::rust::rose::merge_queues(
            &mut queues,
            entries.last().unwrap().1 as usize,
            &mut |i, z| (!retired || i != middle) && report(i as usize, 0, z as u64),
        );
        self.starts.fill((0, 0));
        self.log[1] = (0, 0);
        stopped
    }
    #[inline]
    pub(super) fn push(
        &mut self,
        nfa: &Limex,
        role: usize,
        from: u64,
        end: u64,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.dirty = true;
        if self.active || from != 0 || end >= self.limit as u64 {
            self.renewal.phase = 0;
            self.companion.phase = 0;
        } else {
            if self.companion.phase != 0 {
                self.companion.pushed(role, end);
            }

            // Another shape after the rejected cut is a retiring
            // middle queue followed by two independent tied queues.
            if self.renewal.phase == 3
                && role < self.renewal.low.0 as usize
                && end == self.renewal.high.1 as u64
                && self.renewal.high.0 <= u16::MAX as u32
            {
                self.companion.high = self.renewal.high.0 as u16;
                self.companion.middle = self.renewal.low.0 as u16;
                self.companion.low = role as u16;
                self.companion.phase = 1;
            }
            self.renewal.pushed(role, end);
        }
        self.reported |= 1u32 << (role % 32);
        if !self.active {
            // A raw ninth hit is insufficient. Require at least
            // two earlier delivered reports from that same queue
            // and a real report after the shared ninth activation.
            self.log[1] = (0, 0);
            let slot = &mut self.starts[role % QUEUES];
            if !self.sampled
                && slot.0 as usize == role
                && slot.1 != 0
                && from == 0
                && end < self.limit as u64
                && end <= u32::MAX as u64
            {
                if slot.1 & 15 == Pending::TOPS + 1 {
                    if slot.1 >= 2 << 4
                        && self.prior_count != 0
                        && self.prior_shared as usize == role
                    {
                        self.log[1] = (role as u32, end as u32);
                    }
                    slot.1 += 1;
                } else if slot.1 < 2 << 4 {
                    slot.1 += 1 << 4;
                }
            }
            if self.count != 0
                && self.competing == 0
                && from == 0
                && end < self.limit as u64
                && end <= u32::MAX as u64
                && role <= u32::MAX as usize
            {
                let (prev, z) = self.log[0];
                self.streak = if end <= z as u64 {
                    0
                } else if prev == role as u32 {
                    self.streak.saturating_add(1)
                } else {
                    1
                };
                self.log[0] = (role as u32, end as u32);
            } else {
                self.streak = 0;
            }
            return report(role, from, end);
        }
        if self.through.is_some_and(|pos| end > pos as u64) {
            return self.finish(report) || report(role, from, end);
        }
        // At the final two boundaries an EOD assertion can also accept.
        if end >= self.limit as u64
            || from != 0
            || role > u32::MAX as usize
            || end > u32::MAX as u64
            || self.len == REPORTS
        {
            return self.flush(report) || report(role, from, end);
        }
        let k = role as u32;
        let e = end as u32;
        let [(middle, _), (high, _), (low, _), ..] = self.starts;
        // With an already delivered middle marker, require a later
        // pair from the high and low queues. Otherwise require the
        // opening three-way tie. In both cases the fourth queue must
        // have an observed start and report strictly after the tie.
        let valid = match self.len {
            0 if self.continuing => self.starts[2].1 == 1 && k == high,
            1 if self.continuing => k == low && e == self.log[0].1,
            2 if self.continuing => {
                k == high
                    && e > self.log[0].1
                    && self.starts[1].1 == 2
                    && self.starts[2].1 >= 2
                    && self.prior_count != 0
                    && self.prior_shared == low
            }
            3 if self.continuing => k == low && e == self.log[2].1,
            _ if self.continuing => {
                // The middle queue is still pending after both ties.
                // Its next head lies strictly beyond the two equal
                // children. pq_replace_top takes the left (lower)
                // child, then the higher child advances through the
                // next tie. Leave the latter and the witness intact.
                if k == middle
                    && self.starts[0].1 == 2
                    && e > self.log[2].1
                    && [middle, high, low]
                        .into_iter()
                        .all(|i| nfa.plain_queue(i as usize, true))
                {
                    self.log.swap(0, 1);
                }
                return self.flush(report) || report(role, from, end);
            }
            1 if self.retiring.is_some() => {
                self.starts[1].1 == 1
                    && self.starts[2].1 == 1
                    && self.starts[3].1 == 0
                    && k == high
                    && e > self.log[0].1
            }
            2 if self.retiring.is_some() => k == low && e == self.log[1].1,
            n if self.retiring.is_some() => {
                e > self.log[1].1
                    && e >= self.log[n - 1].1
                    && (k == high || k == low || (k, 1) == self.starts[3])
                    && self.log[n - 1] != (k, e)
            }
            0 => {
                self.starts[2].1 != 0
                    && self.starts[3].1 == 0
                    && high > middle
                    && middle > low
                    && (k == high || k == middle)
            }
            1 => (k == middle || k == high) && self.log[0].0 != k && self.log[0].1 == e,
            2 => {
                k == low
                    && self.log[0].1 == e
                    && [middle, high, low]
                        .into_iter()
                        .all(|i| nfa.plain_queue(i as usize, true))
            }
            n if e < self.log[n - 1].1 => false,
            n if self.witness.is_some() => self.witness == Some(k) && e > self.log[n - 1].1,
            // A renewal of the queue that caused the cut can change
            // how the remaining equal children are removed.
            _ if k == high || k == low => e > self.log[0].1,
            n if k > high
                && e > self.log[n - 1].1
                && self.starts[3..].iter().any(|&(r, d)| d != 0 && r == k)
                && nfa.plain_queue(role, false) =>
            {
                self.witness = Some(k);
                true
            }
            _ => false,
        };
        if !valid {
            return self.flush(report) || report(role, from, end);
        }
        self.log[self.len] = (k, e);
        self.len += 1;
        false
    }
}

impl Groups {
    // During a bounded replay, exclude another start whose left
    // and right contexts both survive. Even an eventual miss on
    // that suffix could force the queues to catch up sooner.
    fn other_start(&self, t: &Trigger, c: &Consumer, data: &[u8], end: usize) -> bool {
        let left = c.start as usize;
        let mid = left + c.before as usize;
        let start = end - t.width as usize;
        end >= c.probe.left as usize
            && data.len() - end >= c.probe.right as usize
            && c.probe.permits(&self.classes, data, end)
            && c.probe.pair.permits(&data[end..])
            && c.entry.as_ref().is_none_or(|entry| {
                entry.permits(start.checked_sub(1).map(|i| data[i]), &data[start..end])
            })
            && super::permits::<true>(&self.checks[left..mid], &self.classes, data, start)
            && super::check_context::<false, false>(
                &self.checks[mid..mid + c.after as usize],
                &self.classes,
                data,
                end,
                &self.spans,
            )
    }

    // Project all possible classes at each position in the common
    // prefix of the suffix. This deliberately loses correlation
    // between positions, as in Rose's forward lookaround check.
    fn right_projection(&self, t: &Trigger, c: &Consumer, data: &[u8], end: usize) -> bool {
        let start = end - t.width as usize;
        let required = c.probe.right as usize;
        if c.before != 0
            || c.depth as usize != t.width as usize
            || c.after as usize == super::LOOKS
            || !(1..=32).contains(&required)
            || data.len() - end < required
            || !c.entry.as_ref().is_some_and(|entry| {
                entry.permits(start.checked_sub(1).map(|i| data[i]), &data[start..end])
            })
        {
            return false;
        }
        let mut ok = 0u32;
        let (mut min, mut max) = (0, 0);
        let tail = &data[end..end + required];
        for test in &self.checks[c.start as usize..][..c.after as usize] {
            max += test.max as usize;
            let class = self.classes[test.bytes as usize];
            for (i, &byte) in tail.iter().enumerate().take(max).skip(min) {
                if class.contains(byte) {
                    ok |= 1u32 << i;
                }
            }
            min += test.min as usize;
        }
        ok.count_ones() as usize == required
    }

    // A leading broad gap can cover the required right context.
    // Use Rose's wide reach threshold before treating the repeated
    // literal itself as evidence of a top.
    pub(super) fn broad_start(&self, t: &Trigger, c: &Consumer) -> bool {
        if c.before != 0 || c.depth as usize != t.width as usize || c.after == 0 {
            return false;
        }
        let first = self.checks[c.start as usize];
        first.min == 0
            && first.max >= c.probe.right
            && self.classes[first.bytes as usize]
                .0
                .iter()
                .map(|v| v.count_ones())
                .sum::<u32>()
                >= 200
    }
}

// A rejected shared literal can be the ninth raw hit even when some
// earlier occurrences failed Rose's forward lookaround. Keep the last
// two cuts and a prospective renewal only within this block.
#[derive(Clone, Debug, Default)]
struct Renewal {
    cut: u32,
    trigger: u32,
    start: u32,
    low: Event,
    high: Event,
    phase: u8,
}

impl Renewal {
    // Ignore reports collected before the cut but committed on a
    // later activation. The remaining evidence is a solo low report,
    // then an ordinary tie with the high queue reporting first.
    fn pushed(&mut self, role: usize, end: u64) {
        if self.phase == 0 || end <= self.cut as u64 {
            return;
        }
        let (Ok(key), Ok(z)) = (u32::try_from(role), u32::try_from(end)) else {
            self.phase = 0;
            return;
        };
        self.phase = match self.phase {
            1 => {
                self.low = (key, z);
                2
            }
            2 if key > self.low.0 && z > self.low.1 => {
                self.high = (key, z);
                3
            }
            3 if key == self.low.0 && z == self.high.1 => 4,
            _ => 0,
        };
    }

    // Both queues must renew independently. A second low activation
    // leaves the lower queue live beyond the next tied report.
    fn confirmed(&mut self, one: Option<u32>) {
        if self.phase < 4 {
            return;
        }
        let role = if self.phase == 4 {
            self.high.0
        } else {
            self.low.0
        };
        if self.phase < 7 && one == Some(role) {
            self.phase += 1;
        } else {
            self.phase = 0;
        }
    }

    // Verify that the same subscriber could fill a queue, with its
    // ninth start after the low queue's solo report and before the
    // first pair. Recheck only two consecutive raw batches. Counting
    // every literal as a real top reverses ties after a context miss.
    fn projected(&self, g: &Groups, nfa: &Limex, t: &Trigger, data: &[u8]) -> bool {
        let start = self.start as usize;
        let end = self.high.1 as usize;
        if end <= start || end - start > 2048 || t.range().len() > 16 {
            return false;
        }
        let mut common = u16::MAX;
        let mut count = 0;
        let mut raw = 0;
        for z in (start + 1).max(t.width as usize)..=end {
            if !t.confirms(&data[z - t.width as usize..]) {
                continue;
            }
            raw += 1;
            if raw > 2 * Pending::TOPS + 1 {
                return false;
            }
            let mut hits = 0;
            for (i, c) in g.consumers[t.range()].iter().enumerate() {
                if g.right_projection(t, c, data, z) {
                    hits |= 1 << i;
                }
            }
            if hits != 0 {
                common &= hits;
                count += 1;
                if common == 0 || (count > Pending::TOPS && z <= self.low.1 as usize) {
                    return false;
                }
            }
        }
        // A small suffix can be implemented entirely by lookaround,
        // so its literal provides no evidence of a queue cut.
        count == Pending::TOPS + 1
            && g.consumers[t.range()]
                .iter()
                .enumerate()
                .any(|(i, c)| common & (1 << i) != 0 && nfa.wide_suffix(c.index(), c.depth))
    }
}

// The literal starting the lower queue can occur again inside
// its own suffix. A longer literal at both positions may be
// rejected by right context, or select a third suffix which never
// reports. Count the two nested starts as one renewal only for a
// verified run of ordinary pairs. The resulting change is confined
// to the second and fourth pairs, where the low queue runs first.
#[derive(Clone, Debug, Default)]
struct Companion {
    high: u16,
    middle: u16,
    low: u16,
    outer: u16,
    confirmed: bool,
    short: u16,
    long: u16,
    start: u32,
    fourth: u32,
    last: u32,
    // 1..=5 collect the outer start and both nested starts.
    // 6..=9 verify four reports. 10 waits for the last renewal.
    phase: u8,
}

impl Companion {
    // Follow the same two queues through the next two exact pairs
    // only. The correction has to have been delivered in full before
    // the following ordinary tie can pass the head back again.
    fn pushed(&mut self, role: usize, end: u64) {
        let Ok(end) = u32::try_from(end) else {
            self.phase = 0;
            return;
        };
        let high = role == usize::from(self.high);
        let low = role == usize::from(self.low);
        self.phase = match self.phase {
            6 if low && end > self.last => 7,
            7 if high && end == self.last => 8,
            8 if high && end > self.last => 9,
            9 if low && end == self.last => 10,
            _ => 0,
        };
        self.last = end;
    }

    // If the companion can itself start a queue, two tops per pair
    // fill it on the fifth run. Otherwise require a separate shared
    // queue reaching its ninth projected start across the raw cut.
    // An unrelated queue before that point can reverse both ties.
    fn complete(&mut self, g: &Groups, nfa: &Limex, r: &Renewal, data: &[u8], end: usize) -> bool {
        let begin = r.start as usize;
        let cut = r.cut as usize;
        let stop = data.len().min(begin.saturating_add(2048));
        if end > stop || cut >= end || stop > u32::MAX as usize {
            return false;
        }
        let long = &g.triggers[self.long as usize];
        let owner = &g.consumers[long.range()][0];
        let simple = owner.before == 0
            && owner.after as usize != super::LOOKS
            && owner.depth as usize == long.width as usize
            && !nfa.retiring_queue(owner.index())
            && nfa.plain_queue(owner.index(), false);
        let mut carriers = [(0u32, 0u8); QUEUES];
        let mut carried = false;
        let mut outer = false;
        let mut nested = 0;
        let mut finished = false;
        let mut valid = true;
        g.matcher.candidates(&data[begin..stop], |id, pos| {
            let z = pos + begin;
            let t = &g.triggers[id];
            if pos < t.width as usize || !t.confirms(&data[z - t.width as usize..]) {
                return false;
            }
            let subs = &g.consumers[t.range()];
            if subs.len() > 16 {
                valid = false;
                return true;
            }
            if z > cut && !finished {
                if id == self.outer as usize {
                    outer = true;
                } else if id == self.long as usize {
                    if !outer
                        || (z == end && nested != 3)
                        || (simple && !g.right_projection(t, owner, data, z))
                    {
                        valid = false;
                        return true;
                    }
                    nested += 1;
                    if nested == Pending::TOPS {
                        self.fourth = z as u32;
                    }
                    if nested & 1 == 0 {
                        outer = false;
                    }
                    finished = nested == Pending::TOPS + 2;
                    if finished && simple {
                        return true;
                    }
                } else if z > end && id != self.short as usize && {
                    // A compiled pair batch replaces scalar pair probes.
                    // Replay its rejection bits before testing each subscriber.
                    let (rejected, _) = g.shared_filters::<false>(t, data, z);
                    subs.iter()
                        .enumerate()
                        .any(|(i, c)| rejected & (1 << i) == 0 && g.other_start(t, c, data, z))
                } {
                    valid = false;
                    return true;
                }
            }
            if !simple && subs.len() > 1 {
                for c in subs {
                    if !g.right_projection(t, c, data, z) {
                        continue;
                    }
                    let Some(slot) = carriers.iter_mut().find(|s| s.1 == 0 || s.0 == c.index)
                    else {
                        continue;
                    };
                    if slot.1 == 0 && z > cut {
                        continue;
                    }
                    *slot = (c.index, slot.1.saturating_add(1));
                    if slot.1 == Pending::TOPS + 1
                        && finished
                        && nfa.wide_suffix(c.index(), c.depth)
                    {
                        carried = true;
                        return true;
                    }
                }
            }
            false
        });
        finished && valid && (simple || carried)
    }
}

impl Batch {
    #[inline]
    pub(super) fn awaiting_companion(&self) -> bool {
        self.companion.phase != 0
    }

    #[cold]
    pub(super) fn companion(
        &mut self,
        g: &Groups,
        nfa: &Limex,
        state: &mut super::State,
        (id, confirmed): (usize, bool),
        data: &[u8],
        end: usize,
    ) {
        let c = &mut self.companion;
        if c.phase >= 6 {
            let matched = id == c.long as usize;
            if end < c.fourth as usize {
                if confirmed && !matched && id != c.short as usize && id != c.outer as usize {
                    c.phase = 0;
                }
                return;
            }
            if end == c.fourth as usize && matched && c.phase == 10 && confirmed == c.confirmed {
                let last = if confirmed { c.long } else { c.short };
                nfa.reopen_after_companion(state, c.high, c.low, last, c.middle);
            }
            c.phase = 0;
            return;
        }
        // Ignore unrelated failed context checks. A nested literal
        // at the expected offset still identifies the same start.
        if !confirmed {
            let t = &g.triggers[id];
            match c.phase {
                3 if end - t.width as usize == c.start as usize => {}
                4 if id == c.short as usize => {}
                5 if id == c.long as usize => {}
                _ => return,
            }
        }
        let phase = std::mem::take(&mut c.phase);
        let t = &g.triggers[id];
        let [one] = &g.consumers[t.range()] else {
            return;
        };
        if self.active || id > u16::MAX as usize || end > u32::MAX as usize {
            return;
        }
        let start = (end - t.width as usize) as u32;
        let key = id as u16;
        match phase {
            1 if one.index == u32::from(c.high) => c.outer = key,
            2 if one.index == u32::from(c.low) && g.repeats_trigger(t, one, true) => {
                c.short = key;
                c.start = start;
            }
            3 if start == c.start
                && one.index > u32::from(c.low)
                && one.index < u32::from(c.high)
                && one.index != u32::from(c.middle)
                && t.width > g.triggers[c.short as usize].width =>
            {
                c.long = key;
                c.confirmed = confirmed;
            }
            4 if key == c.short && start > c.start && confirmed == c.confirmed => c.start = start,
            5 if key == c.long && start == c.start && confirmed == c.confirmed => {
                if c.complete(g, nfa, &self.renewal, data, end) {
                    let last = if confirmed { c.long } else { c.short };
                    nfa.reopen_after_companion(state, c.high, c.low, last, c.middle);
                    c.phase = 6;
                    c.last = self.renewal.high.1;
                }
                return;
            }
            _ => return,
        }
        c.phase = phase + 1;
    }

    pub(super) fn after_cut(
        &mut self,
        groups: &Groups,
        nfa: &Limex,
        state: &mut super::State,
        data: &[u8],
        rejected: Option<usize>,
        end: usize,
    ) {
        self.dirty = true;
        self.heavy = true;
        let old = std::mem::take(&mut self.renewal);
        if end > u32::MAX as usize {
            return;
        }
        self.renewal.cut = end as u32;
        let Some(id) = rejected else {
            return;
        };
        let t = &groups.triggers[id];
        if self.active || t.range().len() < 2 || old.cut == 0 {
            return;
        }
        self.renewal.trigger = id as u32;
        self.renewal.start = old.cut;
        self.renewal.phase = 1;
        if old.phase == 7 && old.trigger == id as u32 && old.projected(groups, nfa, t, data) {
            nfa.reopen_after_projection(state, old.high.0, old.low.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Batch;

    #[test]
    fn rejected_or_interrupted_starts_cannot_open_a_batch() {
        let start = |batch: &mut Batch, id| {
            assert!(!batch.seen(id, id, true, || true, &mut |_, _, _| unreachable!()));
        };
        for interruption in [0, 1, 2, 3, 4] {
            let mut batch = Batch::new(100, true);
            if interruption == 4 {
                for id in [5, 6, 5, 6, 5, 6, 5] {
                    assert!(!batch.seen(id, 5, false, || false, &mut |_, _, _| unreachable!()));
                }
            }
            for _ in 0..8 {
                start(&mut batch, 4);
            }
            assert!(!batch.active);
            match interruption {
                1 => batch.reject(4),
                2 => start(&mut batch, 5),
                3 => {
                    for _ in 0..8 {
                        assert!(!batch.seen(5, 5, false, || false, &mut |_, _, _| unreachable!()));
                    }
                }
                4 => assert!(!batch.seen(5, 5, false, || false, &mut |_, _, _| unreachable!())),
                _ => {}
            }
            start(&mut batch, 4);
            assert_eq!(batch.active, interruption == 0);
            if interruption == 2 {
                for _ in 0..8 {
                    start(&mut batch, 4);
                }
                assert!(!batch.active);
            }
        }
    }
}
