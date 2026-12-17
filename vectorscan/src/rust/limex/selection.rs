//! A block's literal matches select a subset of unanchored NFA starts.
//! No graph rewrite is needed: positions from different expressions
//! are disjoint, so a disabled expression can never become active.

mod gap;
pub(in crate::rust) use gap::{Delayed, Pending};
mod snapshot;

use super::{assertions, bytes, Edge, Limex, State, Step, ACCEPT, EDGE_BITS, EDGE_MASK, SOM};

// Zero denotes the ordinary edge-set lookup. All other codes store a
// relative position from -4095 to +4095, biased to be positive.
pub(super) const BIAS: usize = 1 << (u32::BITS - EDGE_BITS - 1);

// A short graph can use one mask per position word against the
// immutable start rows. Keep filtered rows for large graphs, where
// retaining a complete mask could cost more than the starts themselves.
type Row = Vec<(usize, u64)>;
#[derive(Clone, Debug)]
enum Starts {
    Mask(Box<[u64]>),
    Rows(Box<[Row]>),
}
impl Default for Starts {
    fn default() -> Self {
        // A residual or a guarded prefix has no autonomous starts.
        Self::Rows(Box::default())
    }
}

impl Starts {
    fn update(&mut self, starts: &[Row], limex: &Limex, enabled: &[bool]) {
        self.update_with(starts, limex.words.len(), |mask| {
            limex.fill_position_mask(enabled, mask);
        });
    }

    fn update_with(&mut self, starts: &[Row], words: usize, fill: impl FnOnce(&mut [u64])) {
        let mask_bytes = words * std::mem::size_of::<u64>();
        if mask_bytes <= std::mem::size_of_val(starts) {
            if let Self::Mask(existing) = self {
                if existing.len() == words {
                    existing.fill(0);
                    fill(existing);
                    return;
                }
            }
            let mut mask = vec![0u64; words].into_boxed_slice();
            fill(&mut mask);
            *self = Self::Mask(mask);
            return;
        }
        let mut mask = vec![0u64; words];
        fill(&mut mask);
        if !matches!(self, Self::Rows(rows) if rows.len() == starts.len()) {
            *self = Self::Rows(vec![Vec::new(); starts.len()].into_boxed_slice());
        }
        let Self::Rows(rows) = self else {
            unreachable!()
        };
        for (dest, src) in rows.iter_mut().zip(starts) {
            dest.clear();
            for &(word, bits) in src {
                let active = bits & mask[word];
                if active != 0 {
                    dest.push((word, active));
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Selection {
    pub(super) enabled: Vec<bool>,
    starts: Starts,
    pub(super) guarded: Vec<Edge>,
    pub(super) accel: Option<super::accel::Accel>,
}

impl Selection {
    // Whole-expression selection masks contain every position a selected
    // rule can visit, not just its starts. Never infer a bound from rows.
    pub(super) fn fits_words(&self, limit: usize) -> bool {
        matches!(&self.starts, Starts::Mask(mask) if mask.iter().filter(|&&bits| bits != 0).count() <= limit)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        bytes(&self.enabled)
            + bytes(&self.guarded)
            + match &self.starts {
                Starts::Mask(mask) => std::mem::size_of_val(&**mask),
                Starts::Rows(rows) => {
                    std::mem::size_of_val(&**rows) + rows.iter().map(bytes).sum::<usize>()
                }
            }
    }
}

impl Limex {
    #[inline]
    pub(super) fn insert_starts(
        &self,
        sel: Option<&Selection>,
        byte: u8,
        next: &mut super::Active,
    ) {
        let rows = match sel.map(|s| &s.starts) {
            Some(Starts::Mask(mask)) => {
                if let Some(row) = self.starts.get(byte as usize) {
                    for &(w, bits) in row {
                        next.insert(w, bits & mask[w]);
                    }
                }
                return;
            }
            Some(Starts::Rows(rows)) => &**rows,
            None => &self.starts[..],
        };
        if let Some(row) = rows.get(byte as usize) {
            for &(w, bits) in row {
                next.insert(w, bits);
            }
        }
    }

    pub(super) fn collect_starts(&self, sel: Option<&Selection>, first: &mut [u64]) {
        let rows = match sel.map(|s| &s.starts) {
            Some(Starts::Rows(rows)) => &**rows,
            _ => &self.starts[..],
        };
        for row in rows {
            for &(w, bits) in row {
                first[w] |= bits;
            }
        }
        if let Some(Starts::Mask(mask)) = sel.map(|s| &s.starts) {
            for (bits, &on) in first.iter_mut().zip(&**mask) {
                *bits &= on;
            }
        }
    }

    // A whole-block selector can admit false positives. Keep earlier
    // candidates in short blocks so a narrower filter does not discard
    // the worker's learned DFA rows. All positions still have to match
    // the current input. This is only for whole-expression selection,
    // never for suffix injection, stream state or DFA report masking.
    pub(in crate::rust) fn enable_block(
        &self,
        state: &mut State,
        enabled: &mut [bool],
        len: usize,
    ) {
        // Keep the same cache policy on blocks that select every rule.
        // In that case enable() drops the selection mask to save work.
        state.prefer_compact_cache();
        if len <= 512 && self.reports < 128 && state.cache.has_accepting_rows() {
            if let Some(previous) = &state.selection {
                let mut changed = false;
                for (on, &active) in enabled.iter_mut().zip(&previous.enabled) {
                    if *on && !active {
                        changed = true;
                    }
                    *on |= active;
                }
                if !changed {
                    return;
                }
            }
        }
        self.enable(state, enabled);
    }

    pub(in super::super) fn enable(&self, state: &mut State, enabled: &[bool]) {
        assert_eq!(enabled.len(), self.reports);
        if state
            .selection
            .as_ref()
            .is_some_and(|s| s.enabled == enabled)
        {
            return;
        }
        if enabled.iter().all(|&on| on) {
            if state.selection.take().is_some() {
                state.cache.invalidate();
            }
            return;
        }
        state.cache.invalidate();
        let selected = state.selection.get_or_insert_with(Selection::default);
        selected.enabled.clear();
        selected.enabled.extend_from_slice(enabled);
        if self.dfa.is_some() {
            // The DFA shares states across rules. Filter the output instead.
            return;
        }
        selected.starts.update(&self.starts, self, enabled);
        selected.guarded.clear();
        if !self.guarded.is_empty() {
            let mask_ref;
            let owned_mask;
            let mask: &[u64] = match &selected.starts {
                Starts::Mask(m) => {
                    mask_ref = &**m;
                    mask_ref
                }
                Starts::Rows(_) => {
                    owned_mask = self.position_mask(enabled);
                    &owned_mask
                }
            };
            selected
                .guarded
                .extend(self.guarded.iter().copied().filter(|edge| {
                    let pos = (edge.dest & !(ACCEPT | SOM)) as usize;
                    if edge.dest & ACCEPT != 0 {
                        enabled[pos]
                    } else {
                        mask[pos / 64] & (1 << (pos % 64)) != 0
                    }
                }));
        }
        selected.accel = self.build_accel(Some(selected));
    }
}

#[derive(Debug)]
pub(in crate::rust) struct Roots {
    pub(in crate::rust) history: usize,
    pub(in crate::rust) unfiltered: Vec<usize>,
    pub(super) start: Box<[Box<[Edge]>]>,
}

impl Roots {
    pub(in crate::rust) fn size(&self) -> usize {
        bytes(&self.unfiltered)
            + std::mem::size_of_val(&*self.start)
            + self
                .start
                .iter()
                .map(|s| std::mem::size_of_val(&**s))
                .sum::<usize>()
    }
}

// Within a write, only the first suffix hit still starts with an empty
// priority queue. A block additionally tracks the last queue owner.
#[derive(Clone, Copy, Debug)]
pub(super) enum Prior {
    Empty,
    ClassPair(u16, u16),
    Write,
    StreamPair {
        first: u16,
        second: u16,
        merged: bool,
    },
    One(u32),
    Many,
    Recent(u32, Triggers),
    // Two subscribers of the owner's trigger report a nested run.
    Shared {
        owner: u16,
        sibling: u16,
    },
    // Both roles are retained only when their indices fit. The last
    // field preserves the previous two-way hint independently.
    Split(u16, u16, Turn, Option<Triggers>),
    // Observe successive confirmed activations around a catch-up.
    // A third activation or intervening report discards the pair.
    Candidate {
        first: u16,
        trigger: u16,
        fresh: bool,
    },
    Reopened(u16, u16),
    // The ordinary candidate remains available if a different
    // report or activation arrives before the projected tie.
    Projected(u16, u16, u16),
    // Two distinct suffixes opened the batch with ordinary accepts.
    // Keep the order of the pair and a mask of independent renewals.
    Opening {
        peer: u16,
        owner: u16,
        seen: u8,
        split: bool,
    },
}
const _: () = assert!(std::mem::size_of::<Prior>() <= 8);

#[derive(Clone, Copy, Debug)]
pub(super) enum Triggers {
    None,
    Owner,
    Rival,
    OwnerFirst,
    RivalFirst,
    // A raw catch-up may have counted two occurrences for one
    // activation. Preserve the owner at the next two-way tie only.
    Paired,
}

// A shared literal is one activation for the two-way hint. A three-way
// handoff needs the peer and the new arrival to be unambiguous, so do
// not follow it through a trigger with several confirmed subscribers.
const OWNER: u8 = 1;
const PEER: u8 = 2;
const MULTIPLE: u8 = 4;
const BOTH: u8 = OWNER | PEER;

#[derive(Debug, Clone, Copy)]
pub(super) enum Turn {
    Start,
    Peer,
    New,
    PeerThenOwner,
    NewThenOwner,
    PeerThenOwnerThenNew,
}

impl Triggers {
    #[inline]
    fn advance(self, owner: bool, handoff: bool) -> Option<Self> {
        match (self, owner) {
            (Self::None | Self::Owner, true) => Some(Self::Owner),
            (Self::None, false) => Some(Self::Rival),
            (Self::Rival, true) => Some(Self::RivalFirst),
            (Self::Owner | Self::OwnerFirst, false) => Some(Self::OwnerFirst),
            (Self::RivalFirst, false) if handoff => Some(Self::OwnerFirst),
            _ => None,
        }
    }
}

impl Prior {
    // A shared queue can own just this ordinary report group. Do not
    // carry both subscribers into an assertion or the next activation.
    #[inline]
    fn single(self) -> Self {
        match self {
            Self::Shared { owner, .. } => Self::Recent(owner as u32, Triggers::RivalFirst),
            Self::Projected(_, first, trigger) => Self::Candidate {
                first,
                trigger,
                fresh: false,
            },
            _ => self,
        }
    }
    fn ordinary(self) -> Self {
        match self.single() {
            Self::Split(_, i, _, Some(t)) => Self::Recent(i as u32, t),
            Self::Split(..) => Self::Many,
            other => other,
        }
    }

    #[inline]
    pub(super) fn observe(&mut self, role: u32) {
        match *self {
            Self::Empty => *self = Self::One(role),
            Self::One(old) if old == role => {}
            _ => *self = Self::Recent(role, Triggers::None),
        }
    }

    #[inline]
    fn advance(self, flags: u8, caught_up: bool, handoff: bool, distinct: u8) -> Self {
        let renewed = flags & OWNER != 0;
        match self {
            Self::Candidate { .. } | Self::Reopened(..) => Self::Many,
            Self::Recent(..) | Self::Split(..) | Self::Opening { .. } if caught_up => Self::Many,
            Self::Opening {
                peer,
                owner,
                seen: 0,
                split: true,
            } if flags == 0 => {
                // Preserve a split suffix's existing three-way path
                // when another queue starts before either renewal.
                Self::Split(peer, owner, Turn::New, None)
            }
            Self::Opening {
                peer,
                owner,
                seen,
                split,
            } => {
                let role = flags & BOTH;
                // A third trigger or a single trigger shared by both
                // queues makes their relative progress ambiguous.
                if distinct != 2 || role == 0 || role == BOTH {
                    return Self::Many;
                }
                Self::Opening {
                    peer,
                    owner,
                    seen: seen | role,
                    split,
                }
            }
            Self::Recent(i, seen) => seen
                .advance(renewed, handoff)
                .map_or(Self::Many, |s| Self::Recent(i, s)),
            Self::Split(peer, owner, turn, normal) => {
                let next = normal.and_then(|s| s.advance(renewed, handoff));
                let step = match (turn, flags) {
                    (Turn::Start, PEER) => Turn::Peer,
                    (Turn::Start, 0) => Turn::New,
                    (Turn::New, OWNER) => Turn::NewThenOwner,
                    (Turn::Peer, OWNER) => Turn::PeerThenOwner,
                    (Turn::PeerThenOwner, 0) if next.is_some() => Turn::PeerThenOwnerThenNew,
                    _ => return next.map_or(Self::Many, |s| Self::Recent(owner as u32, s)),
                };
                Self::Split(peer, owner, step, next)
            }
            _ => self,
        }
    }
}

// The last confirmed role is sufficient. Only a single-subscriber
// trigger can open a pair. If a later trigger has multiple subscribers,
// keep a single candidate and verify both roles at the reporting end.
pub(in crate::rust) struct Activation {
    pub(in crate::rust) flags: u8,
    pub(in crate::rust) role: u32,
    pub(in crate::rust) trigger: usize,
    pub(in crate::rust) single: bool,
    pub(in crate::rust) leading: bool,
    pub(in crate::rust) caught_up: bool,
    pub(in crate::rust) confirmed: bool,
    pub(in crate::rust) paired: bool,
}

impl State {
    #[inline]
    pub(in crate::rust) fn suffix_flags(&self, role: usize, multiple: bool) -> u8 {
        match self.reports.prior.single() {
            Prior::Recent(i, _) => (i as usize == role) as u8 * OWNER,
            Prior::Split(peer, owner, _, _) | Prior::Opening { peer, owner, .. } => {
                let mut flags = if multiple { MULTIPLE } else { 0 };
                if owner as usize == role {
                    flags |= OWNER;
                }
                if peer as usize == role {
                    flags |= PEER;
                }
                flags
            }
            _ => 0,
        }
    }

    #[inline]
    pub(in crate::rust) fn suffix_trigger(
        &mut self,
        hit: Activation,
        handoff: bool,
        distinct: impl FnOnce() -> u8,
        nested: impl FnOnce() -> Option<u16>,
        repeats: impl FnOnce() -> bool,
        subscriber: impl FnOnce(u16) -> u32,
    ) {
        if matches!(self.reports.prior, Prior::ClassPair(..)) {
            return;
        }
        if hit.paired && hit.flags == OWNER {
            if let Prior::Recent(i, Triggers::Rival) = self.reports.prior {
                // Unlike RivalFirst, Paired cannot pass the ordering
                // hint on to the second queue or another activation.
                self.reports.prior = Prior::Recent(i, Triggers::Paired);
                return;
            }
        }
        // A projected pair may have been confirmed by a longer
        // overlapping literal. Recover the actual single subscriber
        // if another activation supersedes it before delivery.
        let prior = match self.reports.prior {
            Prior::Projected(_, _, trigger) => Prior::Candidate {
                first: subscriber(trigger) as u16,
                trigger,
                fresh: false,
            },
            other => other.single(),
        };
        let count = if matches!(
            prior,
            Prior::Opening { .. } | Prior::Candidate { fresh: true, .. }
        ) {
            distinct()
        } else {
            0
        };
        let next = prior.advance(hit.flags, hit.caught_up, handoff, count);
        if let Prior::Recent(owner, Triggers::RivalFirst) = next {
            if handoff && hit.leading && !hit.single && owner == hit.role {
                if let (Ok(owner), Some(sibling)) = (u16::try_from(owner), nested()) {
                    self.reports.prior = Prior::Shared { owner, sibling };
                    return;
                }
            }
        }
        self.reports.prior = next;
        if !handoff || !matches!(next, Prior::Many) {
            return;
        }
        let Ok(second) = u16::try_from(hit.role) else {
            return;
        };
        let mut renewed = false;
        if let Prior::Candidate {
            first,
            trigger,
            fresh,
        } = prior
        {
            // roseCatchUpNfas rebuilds its heap. The first queue can
            // survive the cut or start after it. Require the second
            // trigger to cause the cut itself or immediately follow
            // the first on a distinct literal. An inner copy of the
            // same literal can make a raw cut occur too soon.
            let opening = hit.confirmed || (fresh && !hit.caught_up && count == 2);
            // A shared literal's first subscriber sets the queue
            // number. If it failed confirmation, the split queue
            // delivering this role can have a different priority.
            if opening && hit.leading && second < first && !repeats() {
                self.reports.prior = Prior::Reopened(first, second);
                return;
            }
            renewed = first == second && trigger as usize == hit.trigger;
        }
        if hit.single {
            if let Ok(trigger) = u16::try_from(hit.trigger) {
                // When context has rejected a raw hit, also require
                // this same trigger to renew on both sides of the cut.
                self.reports.prior = Prior::Candidate {
                    first: second,
                    trigger,
                    fresh: hit.confirmed || (renewed && hit.caught_up),
                };
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Queues {
    aliases: Box<[(u32, u32)]>,
    mode: QueueMode,
}

#[derive(Clone, Debug)]
enum QueueMode {
    Direct(Box<[(u16, u16, bool)]>),
    Block {
        handoff: bool,
        buffer: bool,
        split: Box<[(u32, u32)]>,
        // Two bits per role: bit 2*r = non_repeating, bit 2*r+1 = plain_queue(r, false).
        flags: Box<[u64]>,
    },
    // One eligibility bit per role followed by sorted pairs of
    // roles sharing a small suffix. Reuse the allocation for both.
    Stream {
        entries: Box<[u64]>,
        words: u32,
    },
}

impl Queues {
    pub(super) fn size(&self) -> usize {
        std::mem::size_of::<Self>()
            + std::mem::size_of_val(&*self.aliases)
            + match &self.mode {
                QueueMode::Direct(pairs) => std::mem::size_of_val(&**pairs),
                QueueMode::Block { split, flags, .. } => {
                    std::mem::size_of_val(&**split) + std::mem::size_of_val(&**flags)
                }
                QueueMode::Stream { entries, .. } => std::mem::size_of_val(&**entries),
            }
    }

    fn first(list: &[(u32, u32)], role: u32) -> u32 {
        list.binary_search_by_key(&role, |&(i, _)| i)
            .map_or(role, |i| list[i].1)
    }

    fn queue(&self, key: usize) -> u32 {
        Self::first(&self.aliases, (key >> 1) as u32)
    }

    fn order(&self, ready: &mut [usize], prior: Prior, final_fragment: bool) {
        if ready.len() < 2 {
            return;
        }
        ready.sort_unstable_by_key(|&key| (std::cmp::Reverse(self.queue(key)), key));
        // findSecondPlace can leave the split suffix at the root,
        // advancing it through the next two equal queue positions.
        // If the old peer ran first and the new queue was inserted
        // last, that peer is second. Otherwise leave the two new
        // queues in their insertion order.
        if let Prior::Split(peer, owner, turn, _) = prior {
            if ready.len() == 3
                && ready[2] >> 1 == owner as usize
                && self.queue(ready[0]) != self.queue(ready[1])
                && self.queue(ready[1]) != self.queue(ready[2])
            {
                let old = ready[..2].iter().position(|&key| key >> 1 == peer as usize);
                match (turn, old) {
                    (Turn::NewThenOwner, None) => ready.rotate_right(1),
                    (Turn::PeerThenOwnerThenNew, Some(i)) => {
                        ready.swap(0, i);
                        ready.rotate_right(1);
                    }
                    _ => {}
                }
                return;
            }
        }
        if let Prior::Opening {
            peer, owner, seen, ..
        } = prior
        {
            // rose/catchup.c::findSecondPlace lets the second queue
            // run up to and including the first queue's next match.
            // If both renew independently and tie again, the old
            // second queue therefore reports first.
            if seen == BOTH
                && ready.len() == 2
                && ready[0] >> 1 == peer as usize
                && ready[1] >> 1 == owner as usize
            {
                ready.swap(0, 1);
            }
            return;
        }
        if let (Prior::Shared { owner, sibling }, [other, a, b]) = (prior, &ready[..]) {
            // One queue runs the entire report program before the rival.
            // Keep the queue's original internal order.
            if *a >> 1 == owner as usize
                && *b >> 1 == sibling as usize
                && self.queue(*other) != self.queue(*a)
                && self.queue(*a) != self.queue(*b)
            {
                ready.rotate_left(1);
            }
            return;
        }
        let role = match prior.ordinary() {
            Prior::One(i) => i,
            // findSecondPlace lets a running queue advance through the
            // rival's endpoint. With several rivals, the pending heap
            // can change the ordering between those other queues.
            Prior::Recent(i, Triggers::OwnerFirst | Triggers::RivalFirst | Triggers::Paired)
                if ready.len() == 2 =>
            {
                i
            }
            _ => return,
        };
        let queue = Self::first(&self.aliases, role);
        // When a single suffix owns the earlier reports, Rose advances
        // its queue through the next endpoint (findSecondPlace and
        // blast_queue). It can report that endpoint before the other
        // suffix queues even when their first match is tied there.
        if let Some(start) = ready.iter().position(|&key| self.queue(key) == queue) {
            let n = ready[start..]
                .iter()
                .take_while(|&&key| self.queue(key) == queue)
                .count();
            ready[..start + n].rotate_right(n);
            return;
        }
        if !final_fragment || ready.len() < 3 {
            return;
        }
        // buildSufPQ_final can advance the final queue directly.
        // A role with several triggers may also have an earlier
        // branch in a shared literal queue.
        let QueueMode::Block { split, .. } = &self.mode else {
            return;
        };
        if Self::first(split, queue) >= self.queue(ready[0])
            || ready
                .windows(2)
                .any(|p| self.queue(p[0]) == self.queue(p[1]))
        {
            return;
        }
        // util/pqueue.h promotes new equal ends on insertion, stopping
        // at the earlier hit. Treat its root as implicit. Popping it
        // leaves equal children, which drain in reverse array order.
        ready.reverse();
        for mut child in 2..ready.len() {
            while child >= 2 {
                let parent = (child - 2) / 2;
                ready.swap(child, parent);
                child = parent;
            }
        }
        ready.reverse();
    }
}

impl Limex {
    pub(in crate::rust) fn configure_final_lf(
        &mut self,
        patterns: &[crate::Pattern],
        slots: &[usize],
    ) {
        let Some(q) = &mut self.suffix_queues else {
            self.defer_final_lf = false;
            return;
        };
        let separate = slots.iter().enumerate().all(|(i, &slot)| i == slot)
            && patterns
                .iter()
                .all(|p| !p.flags.contains(crate::Flag::COMBINATION));
        let QueueMode::Block {
            handoff, buffer, ..
        } = &mut q.mode
        else {
            if !separate
                || patterns.iter().any(|p| {
                    p.flags
                        .intersects(crate::Flag::QUIET | crate::Flag::SINGLEMATCH)
                })
            {
                self.suffix_queues = None;
            }
            return;
        };
        // With shared or hidden keys a raw suffix hit may not reach
        // the user. A combination can exhaust before its final hit
        // is delivered. Keep the earlier immediate ordering there.
        *handoff = separate
            && patterns
                .iter()
                .all(|p| !p.flags.contains(crate::Flag::QUIET));
        // A single-match key can exhaust before its raw acceptances
        // reach the caller. Never buffer these reports for heap replay.
        *buffer = *handoff
            && patterns
                .iter()
                .all(|p| !p.flags.contains(crate::Flag::SINGLEMATCH));
        // Moving a report back one offset crosses the boundary used
        // for exhaustion, logical combinations and shared-key merging.
        self.defer_final_lf = separate
            && self.looks & super::FINAL_LF != 0
            && patterns
                .iter()
                .all(|p| !p.flags.contains(crate::Flag::SINGLEMATCH));
    }

    pub(in crate::rust) fn set_suffix_queues(
        &mut self,
        mut aliases: Vec<(u32, u32)>,
        mut pairs: Vec<(u32, u32)>,
        mut reaches: Vec<u64>,
    ) {
        aliases.sort_unstable();
        pairs.sort_unstable();
        let mode = if reaches.is_empty() {
            pairs.dedup_by_key(|p| p.0);
            let flags = self.build_block_role_flags(&aliases);
            QueueMode::Block {
                handoff: false,
                buffer: false,
                split: pairs.into_boxed_slice(),
                flags,
            }
        } else {
            // Roles are u32 indices. Their bitset needs at most 2^26 words.
            let words = reaches.len() as u32;
            reaches.extend(
                pairs
                    .into_iter()
                    .map(|(a, b)| (u64::from(a) << 32) | u64::from(b)),
            );
            QueueMode::Stream {
                entries: reaches.into_boxed_slice(),
                words,
            }
        };
        self.suffix_queues = Some(Box::new(Queues {
            mode,
            aliases: aliases.into_boxed_slice(),
        }));
    }

    fn build_block_role_flags(&self, aliases: &[(u32, u32)]) -> Box<[u64]> {
        const END_ONLY: u32 = regex_syntax::hir::Look::End as u32 | super::FINAL_LF;
        let roles = self.ends.len();
        let mut flags = vec![0u64; (roles * 2).div_ceil(64)];
        let mut begin = 0;
        for (i, &end) in self.ends.iter().enumerate() {
            if self.non_repeating(begin, end) {
                let bit = i * 2;
                flags[bit / 64] |= 1 << (bit % 64);
            }
            if end - begin > 32
                && Queues::first(aliases, i as u32) == i as u32
                && (begin..end).all(|p| {
                    self.outgoing(p)
                        .iter()
                        .all(|e| e.dest & ACCEPT == 0 || e.guard & !END_ONLY == 0)
                })
            {
                let bit = i * 2 + 1;
                flags[bit / 64] |= 1 << (bit % 64);
            }
            begin = end;
        }
        flags.into_boxed_slice()
    }

    #[inline]
    fn block_role_flag(&self, role: usize, plain: bool) -> Option<bool> {
        let QueueMode::Block { flags, .. } = &self.suffix_queues.as_deref()?.mode else {
            return None;
        };
        let bit = role * 2 + usize::from(plain);
        flags.get(bit / 64).map(|&w| (w >> (bit % 64)) & 1 != 0)
    }

    pub(in crate::rust) fn track_first_byte(&self) -> bool {
        self.alphabet.is_some()
    }

    // rose_build_merge.cpp limits small streaming suffix graphs to
    // fewer than 128 vertices, including four special vertices.
    pub(in crate::rust) fn outside_small_merge(positions: usize) -> bool {
        const MERGE_LIMIT: usize = 128;
        positions >= MERGE_LIMIT - 4
    }

    // Approximate the acyclic graph with the role positions beyond
    // the longest possible trigger prefix.
    #[inline]
    pub(in crate::rust) fn wide_suffix(&self, role: usize, depth: u16) -> bool {
        let begin = if role == 0 { 0 } else { self.ends[role - 1] };
        let end = self.ends[role];
        if !Self::outside_small_merge(end.saturating_sub(begin + depth as usize)) {
            return false;
        }
        self.block_role_flag(role, false)
            .unwrap_or_else(|| self.non_repeating(begin, end))
    }

    // An intermediate queue may retire after its last, earlier
    // report. Confine this case to bounded suffixes below the merge
    // threshold and above the lookaround bound, with a separate rank.
    #[inline]
    pub(in crate::rust) fn retiring_queue(&self, role: usize) -> bool {
        let begin = if role == 0 { 0 } else { self.ends[role - 1] };
        let end = self.ends[role];
        !Self::outside_small_merge(end - begin)
            && self
                .block_role_flag(role, false)
                .unwrap_or_else(|| self.non_repeating(begin, end))
            && self.plain_queue(role, false)
    }

    fn non_repeating(&self, begin: usize, end: usize) -> bool {
        // The acyclic merge threshold says nothing about a looping
        // suffix. An unbounded run can keep an older queue active.
        // Check the whole role, since alternatives can reach a loop
        // before the longest trigger prefix has finished.
        let mut start = begin;
        while start < end {
            let word = start / 64;
            let stop = end.min((word + 1) * 64);
            let bits = (u64::MAX << (start % 64)) & (u64::MAX >> (64 - (stop - word * 64)));
            if self.words[word].stay & bits != 0 {
                return false;
            }
            start = stop;
        }
        true
    }

    pub(in crate::rust) fn nested_suffix(
        &self,
        short: usize,
        long: usize,
        depth: u16,
        delta: usize,
    ) -> bool {
        let positions = |i: usize| self.ends[i] - if i == 0 { 0 } else { self.ends[i - 1] };
        positions(long).checked_sub(positions(short)) == Some(delta)
            && self.wide_suffix(long, depth)
    }

    // Rose can combine small acyclic suffixes or check a short
    // expression in its literal program. Use the full position
    // graphs as an upper bound. If either can fit in 32 lookaround
    // entries (rose_build_lookaround.cpp), or neither crosses the
    // acyclic merge limit, leave equal ends in their previous order.
    fn separate_suffixes(&self, a: usize, b: usize) -> bool {
        const MAX_LOOKAROUND_ENTRIES: usize = 32;
        let positions =
            |role: usize| self.ends[role] - if role == 0 { 0 } else { self.ends[role - 1] };
        positions(a) > MAX_LOOKAROUND_ENTRIES
            && positions(b) > MAX_LOOKAROUND_ENTRIES
            && (self.wide_suffix(a, 0) || self.wide_suffix(b, 0))
    }

    pub(in crate::rust) fn can_order_direct(&self) -> bool {
        self.looks == 0 && self.can_rewind()
    }
    pub(in crate::rust) fn set_direct_ties(&mut self, pairs: Vec<(u16, u16, bool)>) {
        if !pairs.is_empty() {
            self.suffix_queues = Some(Box::new(Queues {
                aliases: Box::default(),
                mode: QueueMode::Direct(pairs.into_boxed_slice()),
            }));
        }
    }
    #[inline]
    pub(super) fn direct_ties(&self) -> bool {
        self.suffix_queues
            .as_deref()
            .is_some_and(|q| matches!(q.mode, QueueMode::Direct(_)))
    }

    pub(in crate::rust) fn begin_suffix_write(&self, state: &mut State) {
        if self.stream_queues() && self.alphabet.as_ref().is_some_and(|a| a.seeded()) {
            state.reports.prior = Prior::Write;
            state.reports.resumed_at = state.offset;
        }
    }

    pub(super) fn stream_queues(&self) -> bool {
        self.suffix_queues
            .as_deref()
            .is_some_and(|q| matches!(q.mode, QueueMode::Stream { .. }))
    }

    // In catchup.c, runNewNfaToNextMatch delivers accepts at
    // report_ok_loc immediately, as buildSufPQ visits active queues.
    // Later ends go through the heap, where a new equal end wins.
    // Once a queue has reported it can also run through later ties.
    // Two independent queues run through the other queue's endpoint
    // inclusively. If they tie again with no intervening reports, the
    // queue that ran second can report the new endpoint first.
    #[inline]
    pub(super) fn order_first(&self, reports: &mut super::Reports, offset: u64, late: usize) {
        if reports.ready.is_empty() {
            return;
        }
        match reports.prior {
            Prior::Write => reports.prior = Prior::Many,
            Prior::StreamPair {
                first,
                second,
                merged,
            } => {
                reports.prior = Prior::Many;
                let [a, b] = &mut reports.ready[..] else {
                    return;
                };
                if late != 0 {
                    return;
                }
                let keys = (*a >> 1, *b >> 1);
                if keys == (second as usize, first as usize) {
                    std::mem::swap(a, b);
                } else if keys != (first as usize, second as usize) {
                    return;
                }
                // One merged queue emits reports in its internal order.
                // Two independent queues take turns at successive ties.
                reports.prior = if merged {
                    Prior::StreamPair {
                        first,
                        second,
                        merged,
                    }
                } else {
                    Prior::StreamPair {
                        first: second,
                        second: first,
                        merged,
                    }
                };
                return;
            }
            _ => return,
        }
        // Larger ties depend on the complete native heap shape. Keep
        // those in discovery order and bound work before early stop.
        if (2..=3).contains(&reports.ready.len()) {
            self.order_initial_tie(reports, offset, late);
        }
    }

    #[inline(never)]
    fn order_initial_tie(&self, reports: &mut super::Reports, offset: u64, late: usize) {
        let split = reports.ready.len() - late;
        // A trailing assertion consumes one more byte before reporting.
        // If both kinds are present only the ordinary queue runs first.
        let (ready, immediate) = if split == 0 {
            (&mut reports.ready[..], offset == reports.resumed_at)
        } else {
            (
                &mut reports.ready[..split],
                offset.checked_sub(1) == Some(reports.resumed_at),
            )
        };
        if ready.len() < 2 {
            return;
        }
        let Some(q) = self.suffix_queues.as_deref() else {
            return;
        };
        if let QueueMode::Direct(pairs) = &q.mode {
            if let [a, b] = ready {
                let x = (*a >> 1) as u16;
                let y = (*b >> 1) as u16;
                let key = (x.min(y), x.max(y));
                if let Ok(i) = pairs.binary_search_by_key(&key, |&(a, b, _)| (a, b)) {
                    let (lo, hi, merged) = pairs[i];
                    if merged || !immediate {
                        if x < y {
                            std::mem::swap(a, b);
                        }
                        let (first, second) = if merged { (hi, lo) } else { (lo, hi) };
                        reports.prior = Prior::StreamPair {
                            first,
                            second,
                            merged,
                        };
                    } else if x > y {
                        std::mem::swap(a, b);
                    }
                }
            }
            return;
        }
        let QueueMode::Stream { entries, words } = &q.mode else {
            return;
        };
        let (roles, pairs) = entries.split_at(*words as usize);
        if !pairs.is_empty() && ready.len() == 2 && late == 0 {
            let a = ready[0] >> 1;
            let b = ready[1] >> 1;
            let pair = ((a.min(b) as u64) << 32) | a.max(b) as u64;
            if pairs.binary_search(&pair).is_ok() {
                if a < b {
                    ready.swap(0, 1);
                }
                if let Ok(first) = u16::try_from(a.max(b)) {
                    reports.prior = Prior::StreamPair {
                        first,
                        second: a.min(b) as u16,
                        merged: true,
                    };
                }
                return;
            }
        }
        if !ready.iter().all(|&key| {
            let role = key >> 1;
            roles
                .get(role / 64)
                .is_some_and(|mask| mask & (1u64 << (role % 64)) != 0)
        }) {
            return;
        }
        // Compute each role's queue exactly once, even for an alias.
        let rank = |key| {
            let queue = q.queue(key);
            (if immediate { queue } else { !queue }, key)
        };
        let mut first = rank(ready[0]);
        let mut second = rank(ready[1]);
        if first > second {
            std::mem::swap(&mut first, &mut second);
        }
        if let Some(last) = ready.get_mut(2) {
            let third = rank(*last);
            if third < second {
                *last = second.1;
                second = first.max(third);
                first = first.min(third);
            }
        }
        ready[0] = first.1;
        ready[1] = second.1;
        if ready.len() == 2 && late == 0 && first.0 != second.0 && !immediate {
            if let (Ok(a), Ok(b)) = (u16::try_from(first.1 >> 1), u16::try_from(second.1 >> 1)) {
                reports.prior = Prior::StreamPair {
                    first: b,
                    second: a,
                    merged: false,
                };
            }
        }
    }

    #[inline]
    pub(super) fn order_suffixes(&self, reports: &mut super::Reports, final_fragment: bool) {
        self.order_accepts(reports, final_fragment, 0)
    }

    #[inline]
    pub(in crate::rust) fn reopen_after_projection(&self, state: &mut State, high: u32, low: u32) {
        if let Prior::Candidate {
            first,
            trigger,
            fresh: false,
        } = state.reports.prior
        {
            if u32::from(first) == low
                && high <= u16::MAX as u32
                && self.plain_queue(high as usize, true)
                && self.plain_queue(low as usize, true)
            {
                state.reports.prior = Prior::Projected(high as u16, first, trigger);
            }
        }
    }
    pub(in crate::rust) fn reopen_after_companion(
        &self,
        state: &mut State,
        high: u16,
        low: u16,
        companion: u16,
        middle: u16,
    ) {
        if let Prior::Candidate {
            trigger,
            fresh: false,
            ..
        } = state.reports.prior
        {
            if trigger == companion
                && self.retiring_queue(middle as usize)
                && self.plain_queue(high as usize, true)
                && self.plain_queue(low as usize, false)
            {
                state.reports.prior = Prior::Projected(high, low, trigger);
            }
        }
    }

    pub(super) fn order_accepts(
        &self,
        reports: &mut super::Reports,
        final_fragment: bool,
        delayed: usize,
    ) {
        if matches!(reports.prior, Prior::ClassPair(..)) {
            return;
        }
        match reports.ready[..] {
            [] => (),
            [key] => reports.prior.observe((key >> 1) as u32),
            _ => {
                if let Some(groups) = self.suffix_queues.as_deref() {
                    let QueueMode::Block { handoff, split, .. } = &groups.mode else {
                        return;
                    };
                    let prior = reports.prior;
                    // A trailing assertion can require the byte after the
                    // reported end. The native suffix queue reaches that
                    // position after the ordinary accepts at this end.
                    let ordinary = reports.ready.len() - delayed;
                    let (early, late) = reports.ready.split_at_mut(ordinary);
                    groups.order(early, prior, final_fragment);
                    groups.order(
                        late,
                        if ordinary == 0 && !matches!(prior, Prior::Opening { .. }) {
                            prior.single()
                        } else {
                            Prior::Many
                        },
                        final_fragment,
                    );
                    // If an earlier queue ran through this tie, the second
                    // queue now owns the head. Its next renewal can run
                    // through a later two-way tie before the first queue.
                    reports.prior = match (prior.ordinary(), early, late) {
                        (prior, [first, second], [])
                            if *handoff && groups.queue(*first) != groups.queue(*second) =>
                        {
                            let peer = (*first >> 1) as u32;
                            let owner = (*second >> 1) as u32;
                            let next = matches!(
                                prior,
                                Prior::Recent(i, Triggers::OwnerFirst | Triggers::RivalFirst)
                                    if i == peer
                            )
                            .then_some(Triggers::None);
                            // A role with an earlier shared-literal branch
                            // can still have another queue waiting.
                            let branched = peer <= u16::MAX as u32
                                && owner <= u16::MAX as u32
                                && Queues::first(split, owner) < owner;
                            // Only follow an opening pair. After a
                            // catch-up, require these exact two roles
                            // to have independently started again.
                            let reopened = matches!(
                                prior,
                                Prior::Reopened(a, b) if a as u32 == peer && b as u32 == owner
                            );
                            let opening = (matches!(prior, Prior::Empty) || reopened)
                                && owner < peer
                                && peer <= u16::MAX as u32
                                && self.separate_suffixes(peer as usize, owner as usize);
                            let repeated = matches!(
                                prior,
                                Prior::Opening { peer: a, owner: b, seen: BOTH, .. }
                                    if a as u32 == owner && b as u32 == peer
                            );
                            if opening || repeated {
                                Prior::Opening {
                                    peer: peer as u16,
                                    owner: owner as u16,
                                    seen: 0,
                                    split: branched,
                                }
                            } else if branched {
                                Prior::Split(peer as u16, owner as u16, Turn::Start, next)
                            } else {
                                next.map_or(Prior::Many, |seen| Prior::Recent(owner, seen))
                            }
                        }
                        _ => Prior::Many,
                    };
                    // The second queue can run inclusively through
                    // the next tied end (findSecondPlace).
                    if let Prior::Projected(high, low, _) = prior {
                        if !final_fragment
                            && delayed == 0
                            && reports.ready.as_slice()
                                == [usize::from(high) << 1, usize::from(low) << 1]
                        {
                            reports.ready.swap(0, 1);
                        }
                    }
                }
            }
        }
    }

    pub(in crate::rust) fn buffered_handoff(&self) -> bool {
        self.suffix_queues
            .as_deref()
            .is_some_and(|q| matches!(q.mode, QueueMode::Block { buffer: true, .. }))
    }
    #[inline]
    pub(in crate::rust) fn plain_queue(&self, i: usize, wide: bool) -> bool {
        if wide && !self.wide_suffix(i, 0) {
            return false;
        }
        if let Some(plain) = self.block_role_flag(i, true) {
            return plain;
        }
        // The caller excludes the last two boundaries. An alternative
        // requiring EOD or the final LF cannot fire at an interior end.
        const END_ONLY: u32 = regex_syntax::hir::Look::End as u32 | super::FINAL_LF;
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        let end = self.ends[i];
        // The three conflicting queues must clear the small merge
        // threshold. Even the final queue must exceed the maximum
        // lookaround size and keep its own unaliased priority.
        end - start > 32
            && self
                .suffix_queues
                .as_deref()
                .is_some_and(|q| q.queue(i << 1) == i as u32)
            && (start..end).all(|p| {
                self.outgoing(p)
                    .iter()
                    .all(|e| e.dest & ACCEPT == 0 || e.guard & !END_ONLY == 0)
            })
    }
    pub(in crate::rust) fn handoff(&self) -> bool {
        self.suffix_queues
            .as_deref()
            .is_some_and(|q| matches!(q.mode, QueueMode::Block { handoff: true, .. }))
    }

    pub(in crate::rust) fn can_rewind(&self) -> bool {
        self.can_select()
            && self.first == 0
            && self.dfa.is_none()
            && !self.som
            && self.looks & (super::UNICODE | super::UTF8_BOUNDARY | super::REPORT_BACK) == 0
    }

    // Each position belongs to exactly one expression. Collect the
    // guarded starts and union the byte-specific unconditional starts.
    // Only always-on starts participate in ordinary DFA transitions.
    pub(in crate::rust) fn split_roots(&mut self, always: &[bool], history: usize) -> Roots {
        self.pack_exceptions();
        let mut roots = vec![Vec::new(); always.len()];
        let mut initial = vec![0u64; self.words.len()];
        let key = |p: usize| self.ends.partition_point(|&end| end <= p);
        for row in &mut self.starts {
            row.retain_mut(|(w, mask)| {
                let mut bits = *mask;
                while bits != 0 {
                    let pos = bits.trailing_zeros() as usize;
                    let bit = 1u64 << pos;
                    bits -= bit;
                    if !always[key(*w * 64 + pos)] {
                        initial[*w] |= bit;
                        *mask ^= bit;
                    }
                }
                *mask != 0
            });
            row.shrink_to_fit();
        }
        for (w, mut mask) in initial.into_iter().enumerate() {
            while mask != 0 {
                let pos = w * 64 + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                roots[key(pos)].push(Edge {
                    dest: pos as u32,
                    guard: 0,
                });
            }
        }
        self.guarded.retain(|edge| {
            assert_eq!(edge.dest & ACCEPT, 0);
            let role = key(edge.dest as usize);
            if always[role] {
                true
            } else {
                roots[role].push(*edge);
                false
            }
        });
        self.guarded.shrink_to_fit();
        self.guarded_accepts = false;
        self.accel = self.build_accel(None);
        Roots {
            history,
            unfiltered: always
                .iter()
                .enumerate()
                .filter_map(|(i, v)| v.then_some(i))
                .collect(),
            start: roots.into_iter().map(Vec::into_boxed_slice).collect(),
        }
    }

    // Replay through the triggering expression alone. Keep the original
    // active set, offset and deduplication flags intact. Only the injected
    // expression's report word can change during this replay.
    pub(in crate::rust) fn inject(
        &self,
        state: &mut State,
        key: usize,
        roots: &Roots,
        width: usize,
        window: &[u8],
    ) {
        let start = (window.len() + 1).saturating_sub(width);
        let mut saved = std::mem::take(&mut state.saved);
        saved.clear();
        if !state.current.live.is_empty() {
            saved.extend(
                state
                    .current
                    .live
                    .iter()
                    .map(|&w| (w, state.current.bits[w])),
            );
            state.current.clear();
        }
        let before = state.reports.last[key / 64];
        let mut prev = start.checked_sub(1).and_then(|i| window.get(i).copied());
        state.next.clear();
        for (i, &b) in window.iter().enumerate().skip(start) {
            self.advance_residual::<true>(
                &mut state.current,
                &mut state.next,
                &mut state.reports,
                b,
                prev,
                state.offset - (window.len() - i) as u64,
            );
            for e in &*roots.start[key] {
                if e.guard != 0 && e.guard & !assertions(prev, Some(b), false, false, None) != 0 {
                    continue;
                }
                let pos = e.dest as usize;
                state
                    .next
                    .insert(pos / 64, self.reach(pos / 64, b) & (1 << (pos % 64)));
            }
            state.reports.ready.clear();
            std::mem::swap(&mut state.current, &mut state.next);
            prev = Some(b);
        }
        state.reports.last[key / 64] = before;
        for &(w, bits) in &saved {
            state.current.insert(w, bits);
        }
        saved.clear();
        state.saved = saved;
    }
}

// A trigger may enter a suffix at a known set of live positions. The
// byte before the literal and its internal letter case determine whether
// those positions are reachable. The last byte is consumed by the regular
// engine, including its assertions and any end-of-write probe.
#[derive(Debug)]
pub(in crate::rust) struct Entry {
    lanes: Box<[(usize, u64)]>,
    lower: u16,
    upper: u16,
    gap: gap::Gap,
    accepts_start: bool,
    accepts: [u64; 4],
}

impl Limex {
    // Record single unguarded arcs directly in the position table. The
    // original set index is retained for boundary replay and graph scans.
    pub(in crate::rust) fn pack_exceptions(&mut self) {
        if self.exceptions.len() >= 1024 && self.edge_sets.len() <= self.exceptions.len() / 4 {
            // Classify each repeated edge set once. ACCEPT, SOM and the
            // sentinel below are all too large to encode as a short jump.
            let targets: Vec<u32> = self
                .edge_sets
                .windows(2)
                .map(|span| {
                    if span[1] == span[0] + 1 {
                        let edge = &self.edges[span[0] as usize];
                        if edge.guard == 0 {
                            return edge.dest;
                        }
                    }
                    ACCEPT
                })
                .collect();
            for (pos, index) in self.exceptions.iter_mut().enumerate() {
                let dest = targets[*index as usize];
                let delta = dest.wrapping_add(BIAS as u32).wrapping_sub(pos as u32);
                if delta < (2 * BIAS) as u32 {
                    *index |= delta << EDGE_BITS;
                }
            }
            return;
        }
        for pos in 0..self.exceptions.len() {
            let index = self.exceptions[pos];
            assert!(index <= EDGE_MASK);
            if index == 0 {
                continue;
            }
            if let [edge] = self.outgoing(pos) {
                if edge.dest & (ACCEPT | SOM) == 0 && edge.guard == 0 {
                    let code = (edge.dest as usize + BIAS).wrapping_sub(pos);
                    if (1..2 * BIAS).contains(&code) {
                        self.exceptions[pos] = index | (code as u32) << EDGE_BITS;
                    }
                }
            }
        }
    }

    // An exception often has many successors, but only a handful can
    // consume a given byte. Compute this union once per shared edge set.
    // A report with no right-context requirement remains eligible at
    // every byte. End anchors cannot fire in the middle of a line.
    fn successor_classes(&self) -> Vec<[u64; 4]> {
        use regex_syntax::hir::Look;
        // Limit the expansion work for sparse graphs with high fan-out.
        // Once out of budget, retain all exits from the remaining sets.
        let mut budget = 100_000;
        self.edge_sets
            .windows(2)
            .map(|range| {
                let edges = &self.edges[range[0] as usize..range[1] as usize];
                if edges.len() > budget {
                    budget = 0;
                    return [u64::MAX; 4];
                }
                budget -= edges.len();
                let mut bytes = [0; 4];
                for edge in edges {
                    // Residual transitions always have a real next byte.
                    // Closing and final-newline probes use the ordinary graph.
                    if edge.guard & (Look::End as u32 | super::FINAL_LF | super::CLOSING) != 0 {
                        continue;
                    }
                    if edge.dest & (SOM | ACCEPT) != 0 {
                        if edge.guard & Look::EndLF as u32 != 0 {
                            bytes[0] |= 1 << b'\n';
                        } else if edge.guard & Look::EndCRLF as u32 != 0 {
                            bytes[0] |= (1 << b'\r') | (1 << b'\n');
                        } else {
                            return [u64::MAX; 4];
                        }
                        continue;
                    }
                    let dest = edge.dest as usize;
                    let target = &self.words[dest / 64];
                    let map = &self.reach_maps[target.reach_map as usize];
                    let table = &self.reach_table[target.reach_base as usize..];
                    let mask = 1 << (dest % 64);
                    for (part, cols) in bytes.iter_mut().zip(map.as_chunks::<64>().0) {
                        for (lane, &col) in cols.iter().enumerate() {
                            if table[col as usize] & mask != 0 {
                                *part |= 1u64 << lane;
                            }
                        }
                    }
                }
                bytes
            })
            .collect()
    }

    fn exception_reach(&self, w: usize, classes: &[[u64; 4]]) -> [u64; 256] {
        let mut gates = [0u64; 256];
        let mut bits = self.words[w].exception;
        let mut keep = 0;
        while bits != 0 {
            let pos = w * 64 + bits.trailing_zeros() as usize;
            let id = (self.exceptions[pos] & EDGE_MASK) as usize;
            let flag = bits & bits.wrapping_neg();
            bits &= bits - 1;
            if classes[id] == [u64::MAX; 4] {
                keep |= flag;
                continue;
            }
            for (part, mut valid) in gates.as_chunks_mut::<64>().0.iter_mut().zip(classes[id]) {
                while valid != 0 {
                    part[valid.trailing_zeros() as usize] |= flag;
                    valid &= valid - 1;
                }
            }
        }
        for slot in &mut gates {
            *slot |= keep;
        }
        gates
    }

    // Split byte columns only where they lead to a different set of
    // possible exceptions. Preserve the original reach masks for the
    // ordinary NFA, which shares the same table.
    pub(in crate::rust) fn filter_residuals(&mut self) {
        // An extra mask per existing column is the minimum cost. Stop if
        // splitting columns or losing map sharing would exceed the budget.
        const MAX_EXTRA: usize = 256 << 10;
        let original_size = bytes(&self.reach_table) + bytes(&self.reach_maps);
        if bytes(&self.reach_table) > MAX_EXTRA {
            return;
        }
        let allowed = self.successor_classes();
        let mut maps = super::ReachMaps::new(self.words.len());
        let mut remap = Vec::new();
        let mut cells = Vec::with_capacity(2 * self.reach_table.len());
        let mut classes = Vec::new();
        let mut words = self.words.clone();
        for (w, word) in words.iter_mut().enumerate() {
            let gate = self.exception_reach(w, &allowed);
            let old = &self.reach_table[word.reach_base as usize..];
            let original = &self.reach_maps[word.reach_map as usize];
            let mut map = [0; 256];
            word.reach_base = cells.len() as u32;
            classes.clear();
            for b in 0..256 {
                let key = (original[b], gate[b]);
                let id = classes
                    .iter()
                    .position(|&pair| pair == key)
                    .unwrap_or_else(|| {
                        cells.push(old[key.0 as usize]);
                        classes.push(key);
                        classes.len() - 1
                    });
                map[b] = id as u8;
            }
            word.reach_map = maps.intern(&mut remap, map);
            word.exception_offset = classes.len() as u16;
            cells.extend(classes.iter().map(|&(_, mask)| mask));
            let size =
                std::mem::size_of_val(cells.as_slice()) + std::mem::size_of_val(remap.as_slice());
            if size > original_size + MAX_EXTRA {
                return;
            }
        }
        cells.shrink_to_fit();
        remap.shrink_to_fit();
        self.words = words;
        self.reach_maps = remap;
        self.reach_table = cells;
        self.verify_tables();
    }

    // A trailing lookahead advances a Rose suffix queue one byte
    // beyond the end it reports. Keep these IDs at the back until
    // order_accepts orders the two queue positions independently.
    #[cold]
    fn queue_suffix(reports: &mut super::Reports, edge: Edge, offset: u64, delayed: &mut usize) {
        use regex_syntax::hir::Look;
        const RIGHT: u32 = Look::WordAscii as u32
            | Look::WordAsciiNegate as u32
            | Look::WordStartAscii as u32
            | Look::WordEndAscii as u32
            | Look::WordEndHalfAscii as u32
            | Look::EndLF as u32
            | Look::EndCRLF as u32;
        let index = (edge.dest & !ACCEPT) as usize;
        let before = reports.ready.len();
        reports.queue(index, 0, offset, false);
        let ready = &mut reports.ready;
        if edge.guard & RIGHT != 0 {
            *delayed += ready.len() - before;
        } else if *delayed != 0 {
            let split = before - *delayed;
            if ready.len() != before {
                ready.swap(split, before);
            } else if let Some(i) = ready[split..].iter().position(|&key| key >> 1 == index) {
                // Both an assertion and a consuming branch matched the
                // same rule. Its first ordinary accept takes precedence.
                ready.swap(split, split + i);
                *delayed -= 1;
            }
        }
    }

    // The seeded DFA consumes the unconditional and guarded starts. The
    // residual graph only advances already active positions, on interior
    // bytes, in non-SOM mode. can_rewind() excludes adjusted reports and
    // Unicode assertions. Most exception arcs have no guard, so defer the
    // left/right context test until an edge actually needs it.
    #[inline(always)]
    pub(super) fn advance_residual<const CLEAR: bool>(
        &self,
        current: &mut super::Active,
        next: &mut super::Active,
        reports: &mut super::Reports,
        byte: u8,
        prev: Option<u8>,
        offset: u64,
    ) {
        self.advance_words::<CLEAR, false>(current, next, reports, byte, prev, offset);
    }

    #[inline(always)]
    pub(super) fn advance_words<const CLEAR: bool, const ORDER: bool>(
        &self,
        current: &mut super::Active,
        next: &mut super::Active,
        reports: &mut super::Reports,
        byte: u8,
        prev: Option<u8>,
        offset: u64,
    ) -> usize {
        let n = self.words.len();
        if !self.tables_verified || current.bits.len() != n || next.bits.len() != n {
            return self
                .advance_words_checked::<CLEAR, ORDER>(current, next, reports, byte, prev, offset);
        }
        let mut delayed = 0;
        // The prefix compiler branches on letter case, so it must keep
        // the input words for a second transition. The streaming loop
        // consumes them once and leaves an empty set for the next byte.
        if CLEAR {
            debug_assert!(next.live.is_empty());
        } else {
            next.clear();
        }
        if current.live.is_empty() {
            return 0;
        }
        let words = self.words.as_ptr();
        // SAFETY: `!current.live.is_empty()` and `self.tables_verified` guarantee
        // `self.reach_maps.len() >= 1`, so adding `byte as usize < 256` stays in bounds.
        let reach_col = unsafe { self.reach_maps.as_ptr().cast::<u8>().add(byte as usize) };
        let reach_table = self.reach_table.as_ptr();
        let cur_bits = current.bits.as_mut_ptr();
        let reach_word = |target: usize| -> u64 {
            debug_assert!(target < n);
            unsafe {
                let tw = &*words.add(target);
                *reach_table.add(
                    tw.reach_base as usize + *reach_col.add((tw.reach_map as usize) << 8) as usize,
                )
            }
        };
        // SAFETY: `self.tables_verified` guarantees every `word.reach_map < reach_maps.len()`,
        // every `word.reach_base + map[byte] + word.exception_offset < reach_table.len()`,
        // `words[n - 1].shift >> 63 == 0` (so `forward >> 63 != 0` implies `w + 1 < n`),
        // and every reachable exception position, edge set, and non-accept target word `< n`.
        // Every `w` in `current.live` was inserted via `Active::insert*`, so `w < current.bits.len() == n == next.bits.len()`.
        for &w in &current.live {
            debug_assert!(w < n);
            let bits = unsafe {
                let slot = cur_bits.add(w);
                if CLEAR {
                    std::mem::replace(&mut *slot, 0)
                } else {
                    *slot
                }
            };
            let word = unsafe { &*words.add(w) };
            let forward = bits & word.shift;
            let idx = unsafe {
                word.reach_base as usize + *reach_col.add((word.reach_map as usize) << 8) as usize
            };
            let reach = unsafe { *reach_table.add(idx) };
            let gate = if word.exception_offset == 0 {
                word.exception
            } else {
                unsafe { *reach_table.add(idx + word.exception_offset as usize) }
            };
            let same = ((forward << 1) | (bits & word.stay)) & reach;
            // The x86-64 stream loop benefits from testing for one empty
            // transition before branching on the three possible outputs.
            // A carry into the next word can survive a zero local reach.
            if cfg!(target_arch = "x86_64")
                && CLEAR
                && ORDER
                && (forward >> 63) | same | (bits & gate) == 0
            {
                continue;
            }
            unsafe {
                next.insert_unchecked(w, same);
                if forward >> 63 != 0 {
                    next.insert_unchecked(w + 1, reach_word(w + 1) & 1);
                }
            }
            let mut special = bits & gate;
            while special != 0 {
                let pos = w * 64 + special.trailing_zeros() as usize;
                special &= special - 1;
                let (set, direct) = unsafe { self.exception_unchecked(pos) };
                if let Some(dest) = direct {
                    let target = dest / 64;
                    unsafe {
                        next.insert_unchecked(target, reach_word(target) & (1 << (dest % 64)));
                    }
                    continue;
                }
                let mut arcs = unsafe { self.edge_set_unchecked(set) };
                while let Some((&edge, rest)) = arcs.split_first() {
                    arcs = rest;
                    if edge.guard != 0
                        && edge.guard & !assertions(prev, Some(byte), false, false, None) != 0
                    {
                        continue;
                    }
                    if edge.dest & ACCEPT != 0 {
                        if !reports.probed(offset) || edge.guard & !super::UTF8_BOUNDARY != 0 {
                            if ORDER && (edge.guard != 0 || delayed != 0) {
                                Self::queue_suffix(reports, edge, offset, &mut delayed);
                            } else {
                                reports.queue((edge.dest & !ACCEPT) as usize, 0, offset, false);
                            }
                        }
                    } else {
                        let dest = edge.dest as usize;
                        let target = dest / 64;
                        // Multiple alternatives often fan out within one
                        // destination word. Combine consecutive unconditional
                        // arcs before fetching that word's reach mask. End
                        // the run at a guard, report or different word so
                        // active-word and callback order stay unchanged.
                        let mut mask = 1u64 << (dest % 64);
                        while let Some((&more, rest)) = arcs.split_first() {
                            if more.dest as usize / 64 != target || more.guard != 0 {
                                break;
                            }
                            mask |= 1u64 << (more.dest % 64);
                            arcs = rest;
                        }
                        unsafe {
                            next.insert_unchecked(target, reach_word(target) & mask);
                        }
                    }
                }
            }
        }
        if CLEAR {
            current.live.clear();
        }
        delayed
    }

    #[cold]
    #[inline(never)]
    fn advance_words_checked<const CLEAR: bool, const ORDER: bool>(
        &self,
        current: &mut super::Active,
        next: &mut super::Active,
        reports: &mut super::Reports,
        byte: u8,
        prev: Option<u8>,
        offset: u64,
    ) -> usize {
        let mut delayed = 0;
        if CLEAR {
            debug_assert!(next.live.is_empty());
        } else {
            next.clear();
        }
        for &w in &current.live {
            let bits = if CLEAR {
                std::mem::take(&mut current.bits[w])
            } else {
                current.bits[w]
            };
            let word = &self.words[w];
            let forward = bits & word.shift;
            let map = &self.reach_maps[word.reach_map as usize];
            let idx = word.reach_base as usize + map[byte as usize] as usize;
            let reach = self.reach_table[idx];
            let gate = if word.exception_offset == 0 {
                word.exception
            } else {
                self.reach_table[idx + word.exception_offset as usize]
            };
            let same = ((forward << 1) | (bits & word.stay)) & reach;
            next.insert(w, same);
            if forward >> 63 != 0 {
                next.insert(w + 1, self.reach(w + 1, byte) & 1);
            }
            let mut special = bits & gate;
            while special != 0 {
                let pos = w * 64 + special.trailing_zeros() as usize;
                special &= special - 1;
                let (set, direct) = self.exception(pos);
                if let Some(dest) = direct {
                    let target = dest / 64;
                    next.insert(target, self.reach(target, byte) & (1 << (dest % 64)));
                    continue;
                }
                let mut arcs = self.edge_set(set);
                while let Some((&edge, rest)) = arcs.split_first() {
                    arcs = rest;
                    if edge.guard != 0
                        && edge.guard & !assertions(prev, Some(byte), false, false, None) != 0
                    {
                        continue;
                    }
                    if edge.dest & ACCEPT != 0 {
                        if !reports.probed(offset) || edge.guard & !super::UTF8_BOUNDARY != 0 {
                            if ORDER && (edge.guard != 0 || delayed != 0) {
                                Self::queue_suffix(reports, edge, offset, &mut delayed);
                            } else {
                                reports.queue((edge.dest & !ACCEPT) as usize, 0, offset, false);
                            }
                        }
                    } else {
                        let dest = edge.dest as usize;
                        let target = dest / 64;
                        let mut mask = 1u64 << (dest % 64);
                        while let Some((&more, rest)) = arcs.split_first() {
                            if more.dest as usize / 64 != target || more.guard != 0 {
                                break;
                            }
                            mask |= 1u64 << (more.dest % 64);
                            arcs = rest;
                        }
                        next.insert(target, self.reach(target, byte) & mask);
                    }
                }
            }
        }
        if CLEAR {
            current.live.clear();
        }
        delayed
    }

    // Compile an entry only if every successful spelling and left context
    // reaches identical positions. A preceding byte can itself begin
    // the match. Include its successors alongside ordinary literal starts.
    pub(in crate::rust) fn prepare(
        &self,
        state: &mut State,
        key: usize,
        roots: &Roots,
        literal: &[u8],
        consume_previous: bool,
    ) -> Option<Entry> {
        let prefix = literal.get(..literal.len().checked_sub(1)?)?;
        if prefix.is_empty() || prefix.len() > u16::BITS as usize {
            return None;
        }
        let selected = Selection {
            guarded: roots.start[key].to_vec(),
            ..Default::default()
        };

        let contexts = [
            None,
            Some(b'a'),
            Some(b'!'),
            Some(b'\n'),
            Some(b'\r'),
            Some(0x80),
            Some(0xc0),
        ];
        let advance = |state: &mut State, prev: Option<u8>, b: u8, start: bool| {
            if start {
                self.advance(
                    &state.current,
                    Step {
                        selection: Some(&selected),
                        next: &mut state.next,
                        reports: &mut state.reports,
                        byte: Some(b),
                        mask: assertions(prev, Some(b), false, false, None),
                        offset: 0,
                        final_lf_only: false,
                    },
                );
            } else {
                self.advance_residual::<false>(
                    &mut state.current,
                    &mut state.next,
                    &mut state.reports,
                    b,
                    prev,
                    0,
                );
            }
            state.reports.ready.clear();
        };
        let lanes = |a: &super::Active| a.live.iter().map(|&w| (w, a.bits[w])).collect::<Vec<_>>();
        let mut all = None;
        let mut low = Vec::new();
        let mut test = |left: Option<u8>, mut prev: Option<u8>| {
            state.current.clear();
            if let Some(b) = prev.filter(|_| consume_previous) {
                advance(state, left, b, true);
                std::mem::swap(&mut state.current, &mut state.next);
            }
            let mut lower = 0u16;
            let mut upper = 0u16;
            for (j, &b) in prefix.iter().enumerate() {
                let start = j == 0;
                advance(state, prev, b.to_ascii_lowercase(), start);
                if b.is_ascii_alphabetic() {
                    // A case distinction is safe to precheck when exactly
                    // one spelling keeps the path alive. Distinct nonempty
                    // sets require the ordinary replay path.
                    low.clear();
                    low.extend(state.next.live.iter().map(|&w| (w, state.next.bits[w])));
                    advance(state, prev, b.to_ascii_uppercase(), start);
                    if low.is_empty() {
                        upper |= 1 << j;
                    } else if state.next.live.is_empty() {
                        lower |= 1 << j;
                        for &(w, bits) in &low {
                            state.next.insert(w, bits);
                        }
                    } else if low.len() != state.next.live.len()
                        || low.iter().any(|&(w, bits)| state.next.bits[w] != bits)
                    {
                        return None;
                    }
                }
                if state.next.live.is_empty() {
                    return Some(false);
                }
                std::mem::swap(&mut state.current, &mut state.next);
                prev = Some(b);
            }
            let outcome = (lanes(&state.current), lower, upper);
            if outcome.0.is_empty() {
                return Some(false);
            }
            if all.as_ref().is_some_and(|stored| *stored != outcome) {
                return None;
            }
            all = Some(outcome);
            Some(true)
        };
        // Reuse one result per assertion context, or per full reach
        // column if the preceding byte may itself be consumed.
        let accepts_start = test(None, None)?;
        let mut accepts = [0; 4];
        let mut known = [None; 256];
        for b in 0..=255u8 {
            let column = if consume_previous {
                self.alphabet.as_ref().map_or(b, |a| a.column(b))
            } else {
                super::mcclellan::context(b)
            };
            let yes = if let Some(yes) = known[column as usize] {
                yes
            } else {
                let yes = test(None, Some(b))?;
                // The byte before a consumed prefix could affect a root
                // assertion. All possible earlier contexts must agree.
                if consume_previous
                    && selected.guarded.iter().any(|edge| {
                        debug_assert_eq!(edge.dest & (ACCEPT | SOM), 0);
                        let dest = edge.dest as usize;
                        edge.guard != 0 && self.reach(dest / 64, b) & (1 << (dest % 64)) != 0
                    })
                {
                    for &left in &contexts[1..] {
                        if test(left, Some(b))? != yes {
                            return None;
                        }
                    }
                }
                known[column as usize] = Some(yes);
                yes
            };
            if yes {
                accepts[b as usize / 64] |= 1 << (b % 64);
            }
        }
        let (lanes, lower, upper) = all.unwrap_or_default();
        Some(Entry {
            gap: Default::default(),
            lanes: lanes.into_boxed_slice(),
            lower,
            upper,
            accepts_start,
            accepts,
        })
    }
}

impl Entry {
    pub(in crate::rust) fn size(&self) -> usize {
        std::mem::size_of_val(self) + std::mem::size_of_val(&*self.lanes)
    }

    pub(in crate::rust) fn case_masks(&self) -> (u16, u16) {
        (self.lower, self.upper)
    }

    // The caller has already compared the literal ignoring ASCII case.
    #[inline]
    pub(in crate::rust) fn permits(&self, previous: Option<u8>, spelling: &[u8]) -> bool {
        if !previous.map_or(self.accepts_start, |b| {
            self.accepts[b as usize / 64] & (1 << (b % 64)) != 0
        }) {
            return false;
        }
        let mut required = self.lower | self.upper;
        while required != 0 {
            let pos = required.trailing_zeros();
            if spelling[pos as usize].is_ascii_lowercase() != (self.lower & (1 << pos) != 0) {
                return false;
            }
            required &= required - 1;
        }
        true
    }
    #[inline]
    pub(in crate::rust) fn inject(&self, state: &mut State) {
        for &(w, bits) in self.lanes.iter() {
            state.current.insert(w, bits);
        }
    }
}
impl Limex {
    pub(super) fn fill_position_mask(&self, enabled: &[bool], mask: &mut [u64]) {
        let mut start = 0;
        for (&end, &on) in self.ends.iter().zip(enabled) {
            if on {
                while start < end {
                    let word = start / 64;
                    let extent = end.min((word + 1) * 64);
                    mask[word] |=
                        (u64::MAX << (start % 64)) & (u64::MAX >> (64 - (extent - word * 64)));
                    start = extent;
                }
            }
            start = end;
        }
    }

    pub(super) fn position_mask(&self, enabled: &[bool]) -> Vec<u64> {
        let mut mask = vec![0u64; self.words.len()];
        self.fill_position_mask(enabled, &mut mask);
        mask
    }
}

impl Limex {
    pub(in crate::rust) fn cached_prefix(&self, state: &mut State, data: &[u8]) -> usize {
        // Reserve the bounded transition table only after seeing a
        // recent repeat. A fresh block uses the sparse graph directly.
        if data.len() >= 256 && self.alphabet.is_some() {
            state.cache.reusable_prefix(data)
        } else {
            0
        }
    }

    // A few active words often advance independently between triggers.
    // Keep their bits and column maps local until an exception, carry,
    // or the loss of the last word. A retired word cannot acquire new
    // bits within this loop. Incoming edges and DFA spills always go
    // through the ordinary transition. Ask the DFA for a step only when
    // all the local shifts can commit.
    #[inline]
    pub(super) fn local_run<const N: usize>(
        &self,
        cur: &mut super::Active,
        data: &[u8],
        mut step: impl FnMut(u8) -> bool,
    ) -> usize {
        debug_assert_eq!(cur.live.len(), N);
        let mut bits: [u64; N] = std::array::from_fn(|i| cur.bits[cur.live[i]]);
        let mut count = 0;
        if self.tables_verified {
            let words: [_; N] = std::array::from_fn(|i| {
                let word = &self.words[cur.live[i]];
                let carry = word.shift & (1 << 63);
                (
                    word.shift,
                    word.stay,
                    carry,
                    carry | word.exception,
                    word.exception_offset as usize,
                    self.reach_maps[word.reach_map as usize].as_ptr(),
                    // SAFETY: `self.tables_verified` guarantees `word.reach_base < self.reach_table.len()`.
                    unsafe { self.reach_table.as_ptr().add(word.reach_base as usize) },
                )
            });
            'run: for &b in data {
                let mut updated = [0; N];
                for i in 0..N {
                    let (shift, stay, carry, static_gate, exc_off, map, reach) = words[i];
                    // SAFETY: `b as usize < 256` and `self.tables_verified` guarantees
                    // `max(map) + exc_off < reach_table.len() - reach_base`.
                    let (gate, mask) = unsafe {
                        let idx = *map.add(b as usize) as usize;
                        let gate = if exc_off == 0 {
                            static_gate
                        } else {
                            carry | *reach.add(idx + exc_off)
                        };
                        (gate, *reach.add(idx))
                    };
                    if bits[i] & gate != 0 {
                        break 'run;
                    }
                    updated[i] = (((bits[i] & shift) << 1) | (bits[i] & stay)) & mask;
                }
                if updated.iter().fold(0, |a, v| a | v) == 0 || !step(b) {
                    break;
                }
                bits = updated;
                count += 1;
            }
        } else {
            let words: [_; N] = std::array::from_fn(|i| {
                let word = &self.words[cur.live[i]];
                (
                    word,
                    &self.reach_maps[word.reach_map as usize],
                    &self.reach_table[word.reach_base as usize..],
                )
            });
            'run: for &b in data {
                let mut updated = [0; N];
                for i in 0..N {
                    let (word, map, reach) = words[i];
                    let idx = map[b as usize] as usize;
                    let gate = if word.exception_offset == 0 {
                        word.exception
                    } else {
                        reach[idx + word.exception_offset as usize]
                    };
                    if bits[i] & (gate | word.shift & (1 << 63)) != 0 {
                        break 'run;
                    }
                    updated[i] =
                        (((bits[i] & word.shift) << 1) | (bits[i] & word.stay)) & reach[idx];
                }
                if updated.iter().fold(0, |a, v| a | v) == 0 || !step(b) {
                    break;
                }
                bits = updated;
                count += 1;
            }
        }
        // No word changed if the first byte needed a full transition.
        // Leave the active set in place for the ordinary byte loop.
        if count == 0 {
            return 0;
        }
        // Compact only on exit. Keep the relative order of survivors
        // for tied reports and clear each retired word for reinsertion.
        let mut live = 0;
        for (i, value) in bits.into_iter().enumerate() {
            let w = cur.live[i];
            cur.bits[w] = value;
            cur.live[live] = w;
            live += usize::from(value != 0);
        }
        cur.live.truncate(live);
        count
    }

    // One remaining position can emit on every byte of a run. The only
    // exception must be its accepting edge. Check the ordinary shift too,
    // since an optional suffix can become live alongside the self-loop.
    // A single report in a non-SOM block needs only the ordinary claim
    // bit. None denotes immediate callback termination.
    #[inline(never)]
    fn terminal_run(
        &self,
        active: &super::Active,
        reports: &mut super::Reports,
        data: &[u8],
        mut previous: Option<u8>,
        offset: u64,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> Option<usize> {
        let w = active.live[0];
        let bits = active.bits[w];
        let word = &self.words[w];
        if bits & word.stay & word.exception == 0 || !bits.is_power_of_two() {
            return Some(0);
        }
        let forward = bits & word.shift;
        if forward >> 63 != 0 {
            return Some(0);
        }
        let [edge] = self.outgoing(w * 64 + bits.trailing_zeros() as usize) else {
            return Some(0);
        };
        if edge.dest & ACCEPT == 0 {
            return Some(0);
        }
        let id = (edge.dest & !ACCEPT) as usize;
        let running = bits | (forward << 1);
        let map = &self.reach_maps[word.reach_map as usize];
        let reach = &self.reach_table[word.reach_base as usize..];
        debug_assert!(reports.ready.is_empty() && !self.som);
        for (i, &b) in data.iter().enumerate() {
            if reach[map[b as usize] as usize] & running != bits {
                return Some(i);
            }
            let end = offset + i as u64;
            if (edge.guard == 0
                || edge.guard & !assertions(previous, Some(b), false, false, None) == 0)
                && (!reports.probed(end) || edge.guard & !super::UTF8_BOUNDARY != 0)
                && reports.claim(id, end)
            {
                reports.prior.observe(id as u32);
                if report(id, 0, end) {
                    return None;
                }
            }
            previous = Some(b);
        }
        Some(data.len())
    }

    // In a block, Rose drains consuming suffix reports before its
    // end-of-data program. A dollar assertion immediately before the
    // final LF belongs to that program, even though its end is earlier.
    fn finish_lf(
        &self,
        state: &mut State,
        required: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let offset = state.offset;
        let mask = assertions(state.previous, Some(b'\n'), false, false, None);
        // Emit ordinary accepts at this boundary, including word and
        // multiline assertions. Their claims survive the consuming step.
        self.probe_edge(
            &state.current,
            state.selection.as_ref(),
            &mut state.reports,
            mask,
            0,
            offset,
        );
        self.order_suffixes(&mut state.reports, true);
        if state.reports.emit(self, None, offset, report) {
            return true;
        }
        let mut delayed = Vec::new();
        self.consume(state, b'\n', None, true, true, &mut |id, _, _| {
            delayed.push(id);
            false
        });
        if !state.current.live.is_empty()
            && self.right_edge::<false>(state, true, false, required, report)
        {
            return true;
        }
        delayed.sort_unstable();
        delayed.into_iter().any(|id| report(id, 0, offset))
    }

    pub(in crate::rust) fn fragment<const REQUIRED: bool>(
        &self,
        state: &mut State,
        data: &[u8],
        end: bool,
        cached: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let last = end && self.looks & super::FINAL_LF != 0 && data.last() == Some(&b'\n');
        let len = data.len() - last as usize;
        if !REQUIRED && cached && !state.current.live.is_empty() {
            if self.determinized::<true>(state, &data[..len], end, 0, report) == Some(true) {
                return true;
            }
        } else {
            state.next.clear();
            let here = std::ptr::addr_of!(state.current);
            let mut cur = &mut state.current;
            let mut next = &mut state.next;
            let mut i = 0;
            while i < len {
                if !REQUIRED {
                    if cur.live.is_empty() {
                        break;
                    }
                    if len - i >= 8 {
                        i += match cur.live.len() {
                            1 => self.local_run::<1>(cur, &data[i..len], |_| true),
                            2 => self.local_run::<2>(cur, &data[i..len], |_| true),
                            3 => self.local_run::<3>(cur, &data[i..len], |_| true),
                            4 => self.local_run::<4>(cur, &data[i..len], |_| true),
                            _ => 0,
                        };
                        if cur.live.len() == 1 && len - i >= 4 {
                            let w = cur.live[0];
                            let bits = cur.bits[w];
                            let word = &self.words[w];
                            if bits & word.stay & word.exception != 0 && bits.is_power_of_two() {
                                let prev = i.checked_sub(1).map(|j| data[j]).or(state.previous);
                                let Some(done) = self.terminal_run(
                                    cur,
                                    &mut state.reports,
                                    &data[i..len],
                                    prev,
                                    state.offset + i as u64,
                                    report,
                                ) else {
                                    return true;
                                };
                                i += done;
                            }
                        }
                        if i == len {
                            break;
                        }
                    }
                }
                let b = data[i];
                let prev = i.checked_sub(1).map(|j| data[j]).or(state.previous);
                let off = state.offset + i as u64;
                let delayed =
                    self.advance_words::<true, true>(cur, next, &mut state.reports, b, prev, off);
                if REQUIRED {
                    let sel = state.selection.as_ref();
                    self.insert_starts(sel, b, next);
                    let guarded = sel.map_or(&self.guarded, |s| &s.guarded);
                    for e in guarded {
                        if e.guard != 0
                            && e.guard & !assertions(prev, Some(b), false, false, None) != 0
                        {
                            continue;
                        }
                        let pos = e.dest as usize;
                        next.insert(pos / 64, self.reach(pos / 64, b) & (1 << (pos % 64)));
                    }
                }
                if !state.reports.ready.is_empty() {
                    self.order_accepts(&mut state.reports, end, delayed);
                    if state.reports.emit(self, Some(next), off, report) {
                        return true;
                    }
                }
                std::mem::swap(&mut cur, &mut next);
                i += 1;
            }
            if !std::ptr::eq(cur, here) {
                std::mem::swap(&mut state.current, &mut state.next);
            }
            state.offset += len as u64;
            state.previous = len.checked_sub(1).map(|j| data[j]).or(state.previous);
        }
        if end {
            if last && self.defer_final_lf {
                return self.finish_lf(state, REQUIRED, report);
            }
            if last && self.consume(state, b'\n', None, true, true, report) {
                return true;
            }
            return !state.current.live.is_empty()
                && self.right_edge::<false>(state, true, false, REQUIRED, report);
        }
        false
    }
}
#[cfg(test)]
mod activation_tests {
    use super::{assertions, Limex, Selection, Step};

    #[test]
    fn compact_word_budget_counts_all_selected_positions() {
        // Only the first and last words can start a match. The middle
        // of each selected expression still contributes to the bound.
        let engine = Limex {
            starts: vec![vec![(0, 1), (44, 1)]; 256],
            words: vec![super::super::Word::default(); 45],
            ends: vec![21 * 64, 24 * 64, 45 * 64],
            ..Limex::default()
        };
        let mut s = Selection::default();
        s.starts
            .update(&engine.starts, &engine, &[true, false, true]);
        assert!(s.fits_words(42));
        assert!(!s.fits_words(41));
        s.starts.update(&engine.starts, &engine, &[true; 3]);
        assert!(!s.fits_words(42));
        // Filtered start rows alone cannot prove a whole-program bound.
        s.starts
            .update(&engine.starts[..1], &engine, &[true, false, true]);
        assert!(!s.fits_words(42));
        s.starts
            .update(&engine.starts, &engine, &[true, false, true]);
        assert!(s.fits_words(42));
    }

    #[test]
    fn filtered_start_rows_follow_reselection() {
        // Exercise both storage policies, including a first selection
        // from the empty rows used for a guarded prefix.
        for words in [1, 8] {
            let engine = Limex {
                starts: vec![vec![(words - 1, 0b1011)]],
                words: vec![super::super::Word::default(); words],
                ..Limex::default()
            };
            let mut selection = Selection::default();
            for (mask, expected) in [(0b1110, 0b1010), (0b0100, 0), (0b0001, 1)] {
                selection.starts.update_with(&engine.starts, words, |buf| {
                    buf.fill(mask);
                });
                let mut first = vec![0; words];
                engine.collect_starts(Some(&selection), &mut first);
                let mut active = engine.start().next;
                engine.insert_starts(Some(&selection), 0, &mut active);
                assert_eq!(first[words - 1], expected);
                assert_eq!(active.bits, first);
                assert_eq!(active.live.len(), usize::from(expected != 0));
            }
        }
    }

    #[test]
    fn stream_suffix_merge_bound_and_self_loops_respect_role_edges() {
        let mut nfa = Limex {
            ends: vec![17, 147, 151],
            words: vec![super::super::Word::default(); 3],
            ..Limex::default()
        };
        // Both neighboring roles have unbounded runs in the same
        // words as this role. Neither belongs to its position range.
        nfa.words[0].stay = 1 << 16;
        nfa.words[2].stay = 1 << (147 - 128);
        assert!(nfa.wide_suffix(1, 6));
        assert!(!nfa.wide_suffix(1, 7));
        for pos in [17, 63, 64, 127, 128, 146] {
            let bit = 1u64 << (pos % 64);
            nfa.words[pos / 64].stay |= bit;
            assert!(!nfa.wide_suffix(1, 6));
            nfa.words[pos / 64].stay &= !bit;
        }
    }

    #[test]
    fn stream_suffix_priority_is_local_to_one_small_tie() {
        // Role seven shares queue one. Role four has a short suffix,
        // so it cannot be ordered by its trigger's source index.
        let mut nfa = Limex::default();
        nfa.set_suffix_queues(vec![(7, 1)], Vec::new(), vec![0b1110_1111]);
        let mut state = nfa.start();
        let r = &mut state.reports;
        r.resumed_at = 10;
        let mut order = |roles: &[usize], offset, guarded| {
            r.prior = super::Prior::Write;
            r.ready = roles.iter().map(|i| i << 1).collect();
            nfa.order_first(r, offset, guarded);
            let first = r.ready.iter().map(|key| key >> 1).collect::<Vec<_>>();
            // Later ties in this write cannot assume a fresh heap.
            r.ready = vec![2, 4];
            nfa.order_first(r, offset + 2, 0);
            assert_eq!(r.ready, [2, 4]);
            first
        };
        assert_eq!(order(&[7, 5, 1], 11, 0), [1, 7, 5]);
        assert_eq!(order(&[7, 5, 1], 12, 0), [5, 1, 7]);
        assert_eq!(order(&[7, 5, 1], 10, 3), [1, 7, 5]);
        assert_eq!(order(&[7, 5, 1], 11, 3), [5, 1, 7]);
        assert_eq!(order(&[7, 5, 1], 12, 1), [5, 7, 1]);
        assert_eq!(order(&[1, 2, 4], 12, 0), [1, 2, 4]);
        assert_eq!(order(&[1, 2, 3, 5], 12, 0), [1, 2, 3, 5]);
    }

    #[test]
    fn opening_queue_ownership_requires_two_independent_renewals() {
        use super::{Prior, Queues, OWNER, PEER};
        let q = Queues {
            mode: super::QueueMode::Block {
                handoff: true,
                buffer: false,
                split: Box::default(),
                flags: Box::default(),
            },
            aliases: Box::default(),
        };
        let order = |roles: [usize; 2], activations: &[(u8, bool, u8)]| {
            let mut p = Prior::Opening {
                peer: 4,
                owner: 3,
                seen: 0,
                split: false,
            };
            for &(flags, flushed, distinct) in activations {
                p = p.advance(flags, flushed, true, distinct);
            }
            let mut keys = roles.map(|i| i << 1);
            q.order(&mut keys, p, true);
            keys.map(|key| key >> 1)
        };
        let a = (PEER, false, 2);
        let b = (OWNER, false, 2);
        assert_eq!(order([3, 4], &[a, b]), [3, 4]);
        assert_eq!(order([3, 4], &[b, a]), [3, 4]);
        assert_eq!(order([3, 4], &[b, b]), [4, 3]);
        assert_eq!(order([3, 4], &[a, (OWNER, true, 2)]), [4, 3]);
        assert_eq!(order([3, 4], &[a, (OWNER, false, 3)]), [4, 3]);
        assert_eq!(order([3, 4], &[(PEER | OWNER, false, 2)]), [4, 3]);
        assert_eq!(order([3, 4], &[a, (0, false, 2), b]), [4, 3]);
        assert_eq!(order([3, 5], &[a, b]), [5, 3]);
    }

    #[test]
    fn split_suffix_requires_distinct_renewals_before_a_three_way_handoff() {
        use super::{Prior, Queues, Triggers, Turn, MULTIPLE, OWNER, PEER};
        let q = Queues {
            mode: super::QueueMode::Block {
                handoff: true,
                buffer: false,
                split: Box::new([(3, 1)]),
                flags: Box::default(),
            },
            aliases: Box::default(),
        };
        // The earlier owner was role 4, followed by role 3. Match keys
        // reserve the low bit for an offset adjustment.
        let initial = Prior::Split(4, 3, Turn::Start, Some(Triggers::None));
        let order = |roles: [usize; 3], activations: &[(u8, bool)]| {
            let p = activations.iter().fold(initial, |p, &(flags, flushed)| {
                p.advance(flags, flushed, true, 3)
            });
            let mut keys = roles.map(|r| r << 1);
            q.order(&mut keys, p, true);
            keys.map(|k| k >> 1)
        };
        assert_eq!(
            order([3, 4, 6], &[(PEER, false), (OWNER, false), (0, false)]),
            [3, 4, 6]
        );
        assert_eq!(
            order([3, 4, 6], &[(PEER, false), (OWNER, true), (0, false)]),
            [6, 4, 3]
        );
        assert_eq!(order([3, 5, 6], &[(0, false), (OWNER, false)]), [3, 6, 5]);
        assert_eq!(
            order([3, 5, 6], &[(MULTIPLE, false), (OWNER, false)]),
            [6, 5, 3]
        );
    }

    #[test]
    fn repeated_edge_sets_match_individual_transition_packing() {
        use super::{Edge, ACCEPT, BIAS, SOM};
        let mut engine = Limex {
            exceptions: (0..4 * BIAS).map(|i| (i % 6) as u32).collect(),
            edge_sets: vec![0, 0, 1, 2, 3, 4, 6],
            edges: vec![
                Edge {
                    dest: (2 * BIAS) as u32,
                    guard: 0,
                },
                Edge { dest: 91, guard: 1 },
                Edge {
                    dest: ACCEPT,
                    guard: 0,
                },
                Edge {
                    dest: SOM | 45,
                    guard: 0,
                },
                Edge { dest: 0, guard: 0 },
                Edge { dest: 41, guard: 0 },
            ],
            ..Limex::default()
        };
        // Unreferenced sets force the individual lookup path.
        let mut plain = engine.clone();
        plain.edge_sets.resize(plain.exceptions.len(), 6);
        plain.pack_exceptions();
        engine.pack_exceptions();
        assert_eq!(engine.exceptions, plain.exceptions);
    }

    #[test]
    fn packed_displacements_keep_the_original_exception_sets() {
        use super::{Edge, ACCEPT, BIAS, EDGE_BITS, EDGE_MASK, SOM};
        let mut engine = Limex::default();
        let middle = BIAS + 7;
        engine.exceptions = vec![0; 2 * BIAS + 15];
        engine.edge_sets = vec![0, 0];
        let cases = [
            (middle, middle - BIAS, 0, 0, 0),
            (middle + 1, middle + 2 - BIAS, 0, 0, 1),
            (middle + 2, middle + 1, 0, 0, BIAS - 1),
            (middle + 3, middle + 4, 0, 0, BIAS + 1),
            (middle + 4, middle + 3 + BIAS, 0, 0, 2 * BIAS - 1),
            (middle + 5, middle + 5 + BIAS, 0, 0, 0),
            (middle + 6, middle, 1, 0, 0),
            (middle + 7, 0, 0, ACCEPT, 0),
            (middle + 8, middle, 0, SOM, 0),
        ];
        for (pos, target, guard, flag, _) in cases {
            engine.exceptions[pos] = (engine.edge_sets.len() - 1) as u32;
            engine.edges.push(Edge {
                dest: flag | target as u32,
                guard,
            });
            engine.edge_sets.push(engine.edges.len() as u32);
        }
        // The maximum graph index must survive a direct transition.
        let max = super::super::compile::MAX_POSITIONS;
        engine.edge_sets.resize(max + 1, engine.edges.len() as u32);
        engine.edges.push(Edge { dest: 1, guard: 0 });
        engine.edge_sets.push(engine.edges.len() as u32);
        engine.exceptions[0] = max as u32;
        let original = engine.exceptions.clone();
        engine.pack_exceptions();
        assert_eq!(engine.exceptions[0] & EDGE_MASK, max as u32);
        assert_eq!(engine.outgoing(0), [Edge { dest: 1, guard: 0 }]);
        for (pos, target, guard, flag, code) in cases {
            let packed = engine.exceptions[pos];
            assert_eq!(packed & EDGE_MASK, original[pos]);
            assert_eq!((packed >> EDGE_BITS) as usize, code);
            assert_eq!(
                engine.outgoing(pos),
                [Edge {
                    dest: flag | target as u32,
                    guard
                }]
            );
        }
    }

    #[test]
    fn exception_masks_cover_all_256_columns_and_respect_budget() {
        use super::super::Word;
        // Only the destination word distinguishes all 256 byte classes.
        // Each low source bit branches to its corresponding destination.
        let mut engine = Limex {
            words: vec![
                Word {
                    exception: 255,
                    ..Word::default()
                },
                Word {
                    reach_map: 1,
                    reach_base: 1,
                    ..Word::default()
                },
            ],
            reach_maps: vec![[0; 256], std::array::from_fn(|i| i as u8)],
            reach_table: std::iter::once(0).chain(0..256).collect(),
            exceptions: (1..=8).collect(),
            edges: (64..72)
                .map(|dest| super::Edge { dest, guard: 0 })
                .collect(),
            edge_sets: std::iter::once(0).chain(0..=8).collect(),
            ..Limex::default()
        };
        engine.pack_exceptions();
        let mut large = engine.clone();
        large.reach_table.resize(65536, 0);
        large.filter_residuals();
        assert_eq!(large.words[0].exception_offset, 0);
        engine.filter_residuals();
        let word = &engine.words[0];
        assert_eq!(word.exception_offset, 256);
        for byte in 0..=255 {
            let col = engine.reach_maps[word.reach_map as usize][byte];
            let index = word.reach_base as usize + col as usize + word.exception_offset as usize;
            assert_eq!(engine.reach_table[index], byte as u64);
            assert_eq!(engine.reach(0, byte as u8), 0);
            assert_eq!(engine.reach(1, byte as u8), byte as u64);
        }
    }

    #[test]
    fn residual_masks_omit_close_only_reports_but_keep_newlines() {
        use super::{Edge, ACCEPT};
        use regex_syntax::hir::Look;
        let mut engine = Limex {
            edge_sets: vec![0, 0],
            ..Limex::default()
        };
        for guard in [
            Look::End as u32,
            super::super::FINAL_LF,
            super::super::CLOSING,
            Look::EndLF as u32,
            Look::EndCRLF as u32,
            0,
        ] {
            engine.edges.push(Edge {
                dest: ACCEPT,
                guard,
            });
            engine.edge_sets.push(engine.edges.len() as u32);
        }
        let classes = engine.successor_classes();
        assert_eq!(&classes[1..4], &[[0; 4]; 3]);
        assert_eq!(classes[4], [1 << b'\n', 0, 0, 0]);
        assert_eq!(classes[5], [(1 << b'\r') | (1 << b'\n'), 0, 0, 0]);
        assert_eq!(classes[6], [u64::MAX; 4]);
    }

    #[test]
    fn local_runs_retire_words_until_a_spill_and_keep_survivors_in_order() {
        use super::super::Word;
        // The first step drops words 3 and 1. The next step would drop
        // word 2 too, but the accompanying DFA must spill on that byte.
        let mut map = [0; 256];
        map[b'b' as usize] = 1;
        let words = (0..4)
            .map(|n| Word {
                shift: u64::MAX,
                reach_base: (n * 2) as _,
                ..Word::default()
            })
            .collect();
        let engine = Limex {
            reach_maps: vec![map],
            reach_table: vec![2, 4, 0, 4, 2, 0, 0, 4],
            words,
            ..Limex::default()
        };
        for (spill, used, live, expected) in [
            (true, 1, vec![2, 0], [2, 0, 2, 0]),
            (false, 2, vec![0], [4, 0, 0, 0]),
        ] {
            let mut set = engine.start().current;
            for w in [3, 2, 1, 0] {
                set.insert(w, 1);
            }
            assert_eq!(
                engine.local_run::<4>(&mut set, b"ab", |b| !spill || b != b'b'),
                used
            );
            assert_eq!(set.live, live);
            assert_eq!(set.bits, expected);
            set.insert(3, 8);
            assert_eq!(set.live.last(), Some(&3));
            assert_eq!(set.bits[3], 8);
        }
    }

    #[test]
    fn local_runs_commit_only_before_an_exit() {
        use super::super::Word;
        let mut map = [0; 256];
        map[b'x' as usize] = 1;
        map[b'!' as usize] = 2;
        let shift = Word {
            shift: u64::MAX,
            exception: 1 << 9,
            exception_offset: 3,
            ..Word::default()
        };
        let stay = Word {
            stay: u64::MAX,
            ..Word::default()
        };
        let engine = Limex {
            reach_maps: vec![map],
            reach_table: vec![u64::MAX, u64::MAX, 0, 0, 1 << 9, 0],
            words: vec![shift.clone(), stay, shift],
            ..Limex::default()
        };
        for (input, bit, advanced) in [
            (&b"abcxabc"[..], 6, 3), // next byte must take an exception
            (b"abcdabc", 6, 7),      // the same position can also pass
            (b"abcd!bc", 6, 4),      // a word becomes empty
            (b"abcdeaa", 58, 5),     // shift carries to another word
            (b"x", 9, 0),            // no progress
        ] {
            let mut set = engine.start().current;
            set.insert(2, 1);
            set.insert(0, 1 << bit);
            set.insert(1, 7);
            let mut committed = Vec::new();
            let used = engine.local_run::<3>(&mut set, input, |byte| {
                committed.push(byte);
                true
            });
            assert_eq!(used, advanced);
            assert_eq!(committed, &input[..advanced]);
            assert_eq!(set.bits, [1 << (bit + advanced), 7, 1 << advanced]);
            assert_eq!(set.live, [2, 0, 1]);
        }
    }

    #[test]
    fn terminal_runs_preserve_guards_early_stop_and_optional_shift() {
        use super::super::Word;
        use super::{Edge, ACCEPT};
        use regex_syntax::hir::Look;

        let mut map = [0; 256];
        map[b'x' as usize] = 1;
        map[b'.' as usize] = 2;
        for guard in [
            0,
            Look::WordAscii as u32,
            Look::End as u32,
            Look::EndLF as u32,
        ] {
            // First position loops until '.', with 'x' also starting an
            // optional second position. Both can report at the same end.
            let mut engine = Limex {
                words: vec![Word {
                    stay: 1,
                    shift: 1,
                    exception: 3,
                    ..Word::default()
                }],
                reach_maps: vec![map],
                reach_table: vec![1, 3, 0],
                exceptions: vec![1, 1],
                edges: vec![Edge {
                    dest: ACCEPT,
                    guard,
                }],
                edge_sets: vec![0, 0, 1],
                reports: 1,
                ..Limex::default()
            };
            for filtered in [false, true] {
                if filtered {
                    engine.filter_residuals();
                }
                for stop in [1, 3, usize::MAX] {
                    for data in [
                        &b"aaaa!aaa\nxxxxaaaaaaa."[..],
                        b"aaaaa\naaaa",
                        b"xaaaaaa!aa.",
                    ] {
                        let run = |plain| {
                            let mut state = engine.start();
                            state.current.insert(0, 1);
                            state.offset = 11;
                            state.previous = Some(b'!');
                            let mut hits = Vec::new();
                            let mut report = |id, from, end| {
                                hits.push((id, from, end));
                                hits.len() == stop
                            };
                            // This graph has no starts. Enabling the ordinary
                            // start step forces byte-by-byte verification.
                            let stopped = if plain {
                                engine.fragment::<true>(&mut state, data, false, false, &mut report)
                            } else {
                                engine.fragment::<false>(
                                    &mut state,
                                    data,
                                    false,
                                    false,
                                    &mut report,
                                )
                            };
                            let saved = (!stopped).then_some((
                                state.current.bits,
                                state.previous,
                                state.offset,
                            ));
                            (hits, stopped, saved)
                        };
                        assert_eq!(run(false), run(true));
                    }
                }
            }
        }
    }

    #[test]
    fn residual_alternatives_stop_at_guards_reports_and_word_boundaries() {
        use super::{Edge, ACCEPT};
        use crate::rust::limex::Word;
        let plain = |dest| Edge { dest, guard: 0 };
        let guarded = Edge {
            dest: 66,
            guard: regex_syntax::hir::Look::StartLF as u32,
        };
        let edges = vec![
            plain(64),
            plain(65),
            guarded,
            plain(67),
            plain(67),
            plain(ACCEPT),
            plain(2),
            plain(63),
            plain(127),
        ];
        let graph = Limex {
            reports: 1,
            ends: vec![128],
            words: vec![
                Word {
                    exception: 1,
                    ..Word::default()
                },
                Word::default(),
            ],
            reach_maps: vec![[0; 256]],
            reach_table: vec![u64::MAX],
            exceptions: vec![1; 128],
            edge_sets: vec![0, 0, edges.len() as u32],
            edges,
            ..Limex::default()
        };
        for (prev, bits) in [(b'x', 0b1011), (b'\n', 0b1111)] {
            let mut state = graph.start();
            state.current.insert(0, 1);
            graph.advance_residual::<true>(
                &mut state.current,
                &mut state.next,
                &mut state.reports,
                b'x',
                Some(prev),
                1,
            );
            assert_eq!(state.next.live, [1, 0]);
            assert_eq!(state.next.bits, [(1 << 63) | 4, (1 << 63) | bits]);
            assert_eq!(state.reports.ready, [0]);
        }
    }

    #[test]
    fn residual_steps_match_the_graph_without_roots() {
        let expressions = [
            r"a",
            r"a\b|[a-z]+\B",
            r"(?m:a$|x\b!|[a-z]{17,129})",
            r"(?:foo|boo|\xff)+[a-z]*",
            r"(?:ab)+z",
            r"ab{1,63}end",
            r"\xff{511}",
        ];
        let hirs: Vec<_> = expressions
            .iter()
            .map(|expr| {
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(expr)
                    .unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        assert!(engine.can_rewind());
        engine.pack_exceptions();
        let original = engine.clone();
        engine.filter_residuals();
        for (w, word) in engine.words.iter().enumerate() {
            assert_ne!(word.exception_offset, 0);
            for byte in 0..=255 {
                assert_eq!(engine.reach(w, byte), original.reach(w, byte));
            }
        }
        assert!(engine.exceptions.iter().any(|&v| v > super::EDGE_MASK));
        let mut expected = original.start();
        let mut actual = engine.start();
        let mut ordered = engine.start();
        let none = Selection::default();
        let mut seed = 23u32;
        for &left in &[b'a', b'!', b'\n', b'\r', 0xff, 0x80] {
            for byte in 0..=255 {
                expected.reset();
                actual.reset();
                ordered.reset();
                let offset = 1 + u64::from(byte);
                if byte & 1 != 0 {
                    actual.reports.resumed_at = offset;
                    ordered.reports.resumed_at = offset;
                    expected.reports.resumed_at = offset;
                }
                for pos in 0..engine.positions() {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    if seed >> 30 == 0 {
                        expected.current.insert(pos / 64, 1 << (pos % 64));
                        actual.current.insert(pos / 64, 1 << (pos % 64));
                        ordered.current.insert(pos / 64, 1 << (pos % 64));
                    }
                }
                engine.advance_residual::<true>(
                    &mut actual.current,
                    &mut actual.next,
                    &mut actual.reports,
                    byte,
                    Some(left),
                    offset,
                );
                // Ordered delivery may defer a report, but it must consume
                // the same inputs and preserve the order of successor words.
                engine.advance_words::<true, true>(
                    &mut ordered.current,
                    &mut ordered.next,
                    &mut ordered.reports,
                    byte,
                    Some(left),
                    offset,
                );
                assert!(ordered.current.live.is_empty());
                assert!(ordered.current.bits.iter().all(|&bits| bits == 0));
                assert_eq!(ordered.next.live, actual.next.live);
                assert_eq!(ordered.next.bits, actual.next.bits);
                assert!(actual.current.live.is_empty());
                assert!(actual.current.bits.iter().all(|&bits| bits == 0));
                original.advance(
                    &expected.current,
                    Step {
                        selection: Some(&none),
                        next: &mut expected.next,
                        reports: &mut expected.reports,
                        byte: Some(byte),
                        mask: assertions(Some(left), Some(byte), false, false, None),
                        offset,
                        final_lf_only: false,
                    },
                );
                assert_eq!(actual.next.bits, expected.next.bits);
                assert_eq!(actual.reports.ready, expected.reports.ready);
            }
        }
    }

    #[test]
    fn prepared_entries_match_replay_for_case_and_left_context() {
        let expressions = [
            r"AbC[0-9]{2}",
            r"(?i:ab)C[^\n]{2}",
            r"\babcxy",
            r"(?:\A|[#_])AbC",
            r"_?abcxyz",
            r"(?m:^_)abc",
            r"\xff{600}",
        ];
        let hirs: Vec<_> = expressions
            .iter()
            .map(|expr| {
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(expr)
                    .unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        let roots = engine.split_roots(&[false; 7], 4);
        let mut replay = engine.start();
        let mut prepared = engine.start();
        for key in 0..6 {
            let consume_previous = key >= 3;
            let entry = engine.prepare(&mut prepared, key, &roots, b"abc", consume_previous);
            if key == 5 {
                // A line anchor before the consumed underscore must still
                // examine the byte to its left, so retain replay.
                assert!(entry.is_none());
                continue;
            }
            let entry = entry.unwrap();
            for prev in std::iter::once(None).chain((0..=255u8).map(Some)) {
                for spelling in [b"abc", b"Abc", b"aBc", b"ABc"] {
                    let mut window = vec![];
                    window.extend(prev);
                    window.extend_from_slice(&spelling[..2]);
                    replay.reset();
                    replay.offset = window.len() as u64;
                    engine.inject(
                        &mut replay,
                        key,
                        &roots,
                        3 + usize::from(consume_previous),
                        &window,
                    );
                    prepared.reset();
                    if entry.permits(prev, spelling) {
                        entry.inject(&mut prepared);
                    }
                    assert_eq!(
                        prepared.current.bits, replay.current.bits,
                        "pattern {key} left {prev:?} case {spelling:?}"
                    );
                }
            }
        }
    }
}
