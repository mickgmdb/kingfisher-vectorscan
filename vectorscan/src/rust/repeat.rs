// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Bounded repeat engines from nfa/repeatcompile.cpp, repeat.c and
//! limex_ring.h. A top at byte offset t enables matches in the inclusive
//! interval [t + min, t + max]. The history is bounded by the repeat,
//! independent of stream length. All offsets are absolute.

#[path = "repeat/class.rs"]
mod class;
pub use class::ClassRepeat;
pub(crate) use class::{single as byte_class, Pure};
#[path = "repeat/history.rs"]
mod history;
#[path = "repeat/lbr.rs"]
mod lbr;
pub(crate) use lbr::Escape;
pub use lbr::Lbr;

const INF: u32 = 65535;
const RANGE_MAX_SLOTS: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Model {
    Ring,
    First,
    Last,
    Range,
    Bitmap,
    SparseOptimal,
    Trailer,
    Always,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Match {
    NoMatch,
    Match,
    /// No future matches without a new top.
    Stale,
}

// The test adapter marshals this POD record from the original RepeatInfo
// fixture. No pointers or host-dependent offsets are stored here.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(8))]
pub(crate) struct Layout {
    pub(crate) model: Model,
    min: u32,
    max: u32,
    period: u32,
    pub(crate) packed_size: u32,
    pub(crate) state_size: u32,
    horizon: u32,
    fields: [u32; 2],
    patch_count: u32,
    pub(crate) patch_size: u32,
    encoding_size: u32,
    patches_offset: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(crate) struct Control {
    base: u64,
    data: u64,
}

fn packed_bits(values: u64) -> u32 {
    (64 - values.saturating_sub(1).leading_zeros()).max(1)
}

fn packed_bytes(values: u64) -> u32 {
    packed_bits(values).div_ceil(8)
}

fn slots(min: u32, max: u32) -> u32 {
    2 * (max / (max - min) + 1)
}

impl Layout {
    // repeatcompile.cpp chooseRepeatType. The reset guarantee is stronger
    // than a minimum trigger period: only the newest top can still be live.
    fn choose(min: u32, max: u32, period: u32, reset: bool, guard: bool) -> (Self, Vec<u64>) {
        use Model::*;
        let model = if max == INF {
            if guard && min == 0 {
                Always
            } else {
                First
            }
        } else if min == 0 || reset {
            Last
        } else if max < 64 {
            let bitmap = (max + 1).div_ceil(8);
            let trailer = (packed_bits(u64::from(max) + 2) + min).div_ceil(8);
            if bitmap <= trailer {
                Bitmap
            } else {
                Trailer
            }
        } else if min <= 64 {
            Trailer
        } else {
            let ranges = max > min && slots(min, max) <= RANGE_MAX_SLOTS;
            if period > 6 {
                let sparse = Self::build(SparseOptimal, min, max, period);
                if !ranges || sparse.0.state_size <= 2 * slots(min, max) {
                    return sparse;
                }
            }
            if ranges {
                Range
            } else {
                Ring
            }
        };
        Self::build(model, min, max, period)
    }

    pub(crate) fn build(model: Model, min: u32, max: u32, period: u32) -> (Self, Vec<u64>) {
        use Model::*;
        let mut info = Self {
            model,
            min,
            max,
            period,
            packed_size: 0,
            state_size: 0,
            horizon: 0,
            fields: [0; 2],
            patch_count: 0,
            patch_size: 0,
            encoding_size: 0,
            patches_offset: 0,
        };
        let mut table = Vec::new();
        match model {
            First => info.horizon = min,
            Last => info.horizon = max + 1,
            Ring => {
                info.horizon = max * 2 + 1;
                info.state_size = history::bitset_size(max + 1);
            }
            Range => {
                info.horizon = max * 2 + 1;
                info.state_size = 2 * slots(min, max);
            }
            Bitmap => info.packed_size = (max + 1).div_ceil(8),
            Trailer => {
                info.horizon = max + 1;
                info.fields = [packed_bits(u64::from(max) + 2), min];
                info.packed_size = (info.fields[0] + min).div_ceil(8);
            }
            SparseOptimal => table = info.sparse_layout(),
            Always => {}
        }
        let lag = packed_bytes(u64::from(info.horizon) + 1);
        match model {
            Ring | SparseOptimal => info.packed_size = lag + 2 * info.index_bytes(),
            First | Last => info.packed_size = lag,
            Range => info.packed_size = lag + 1,
            _ => {}
        }
        (info, table)
    }

    fn index_bytes(&self) -> u32 {
        let bound = if self.model == Model::Ring {
            self.max
        } else {
            self.patch_count
        };
        if bound < 254 {
            1
        } else {
            2
        }
    }

    pub(crate) fn store(
        &self,
        ctrl: &mut Control,
        buf: &mut [u8],
        table: &[u64],
        top: u64,
        alive: bool,
    ) {
        use Model::*;
        let min = u64::from(self.min);
        let max = u64::from(self.max);
        match self.model {
            First if alive => {}
            First | Last => ctrl.base = top,
            Always => {}
            Ring | SparseOptimal => self.store_ring(ctrl, buf, table, top, alive),
            Range => self.store_range(ctrl, buf, top, alive),
            Bitmap => {
                if !alive || ctrl.data == 0 || top - self.last(ctrl, buf, table) > max {
                    *ctrl = Control { base: top, data: 1 };
                } else {
                    let shift = (top - ctrl.base).saturating_sub(max);
                    ctrl.base += shift;
                    ctrl.data = (ctrl.data >> shift) | (1u64 << (top - ctrl.base));
                }
            }
            Trailer => {
                // The newest top implies one entire interval. Only the
                // preceding min positions require individual bits.
                let extent = top.saturating_add(min);
                let mut bits = 0;
                if alive && extent > ctrl.base {
                    let step = extent - ctrl.base;
                    let width = max - min;
                    if step < 64 {
                        bits = ctrl.data << step;
                    }
                    let start = step.saturating_sub(width + 1);
                    if start < 64 {
                        bits |= ones(step) & !ones(start);
                    }
                }
                *ctrl = Control {
                    base: extent,
                    data: bits & ones(min),
                };
            }
        }
    }

    pub(crate) fn last(&self, ctrl: &Control, buf: &[u8], table: &[u64]) -> u64 {
        use Model::*;
        match self.model {
            First | Last => ctrl.base,
            Ring | SparseOptimal => self.last_ring(ctrl, buf, table),
            Range => ctrl.base + history::range_at(buf, ctrl.data as usize - 1),
            Bitmap if ctrl.data == 0 => 0,
            Bitmap => ctrl.base + u64::from(63 - ctrl.data.leading_zeros()),
            Trailer => ctrl.base.saturating_sub(u64::from(self.min)),
            Always => 0,
        }
    }

    // Castle requires the original trigger offset for leftmost starts.
    // Its compiler selects only models that retain the relevant tops.
    pub(crate) fn next_top(
        &self,
        ctrl: &Control,
        buf: &[u8],
        table: &[u64],
        lower: u64,
    ) -> Option<u64> {
        match self.model {
            Model::First | Model::Last => (ctrl.base >= lower).then_some(ctrl.base),
            Model::Ring | Model::SparseOptimal => self.find_ring(ctrl, buf, table, lower),
            Model::Bitmap => {
                let bits = ctrl.data & !ones(lower.saturating_sub(ctrl.base));
                (bits != 0).then(|| ctrl.base + u64::from(bits.trailing_zeros()))
            }
            _ => unreachable!("a Castle repeat must preserve tops"),
        }
    }

    // Find the earliest top whose interval reaches the query. Ring and
    // bitmap models skip holes using bit scans, never by walking offsets.
    pub(crate) fn next_at(
        &self,
        ctrl: &Control,
        buf: &[u8],
        table: &[u64],
        query: u64,
    ) -> Option<u64> {
        use Model::*;
        let min = u64::from(self.min);
        let lower = query.saturating_sub(u64::from(self.max));
        let top = match self.model {
            Always => return Some(query),
            First => ctrl.base,
            Range => (0..ctrl.data as usize)
                .map(|i| ctrl.base + history::range_at(buf, i))
                .find(|&top| top >= lower)?,
            Last | Ring | SparseOptimal | Bitmap => self.next_top(ctrl, buf, table, lower)?,
            Trailer => {
                if query >= ctrl.base {
                    return (query - ctrl.base <= u64::from(self.max - self.min)).then_some(query);
                }
                let bits = ctrl.data & ones(ctrl.base - query);
                return Some(if bits == 0 {
                    ctrl.base
                } else {
                    ctrl.base - u64::from(64 - bits.leading_zeros())
                });
            }
        };
        Some(query.max(top.checked_add(min)?))
    }

    pub(crate) fn check(&self, ctrl: &Control, buf: &[u8], table: &[u64], query: u64) -> Match {
        match self.next_at(ctrl, buf, table, query) {
            Some(next) if next == query => Match::Match,
            Some(_) => Match::NoMatch,
            None => Match::Stale,
        }
    }

    // Only the control word is packed: variable-sized ring/range history
    // already lives in stream state. Lags larger than the horizon are
    // indistinguishable for all future queries.
    pub(crate) fn pack(&self, ctrl: &Control, offset: u64, dst: &mut [u8]) {
        use Model::*;
        let base = if self.model == Trailer {
            ctrl.base.saturating_sub(self.min.into())
        } else {
            ctrl.base
        };
        let lag = offset.saturating_sub(base).min(self.horizon.into());
        let lag_bits = packed_bytes(u64::from(self.horizon) + 1) * 8;
        let value = match self.model {
            Ring | SparseOptimal => {
                let fields = u128::from(ctrl.first())
                    | (u128::from(ctrl.last()) << (8 * self.index_bytes()));
                u128::from(lag) | (fields << lag_bits)
            }
            Range => u128::from(lag) | (u128::from(ctrl.data) << lag_bits),
            First | Last => u128::from(lag),
            Always => 0,
            Trailer => u128::from(lag) | (u128::from(ctrl.data) << self.fields[0]),
            Bitmap => {
                let new_base = offset.saturating_sub(self.max.into());
                if new_base >= ctrl.base {
                    let shift = new_base - ctrl.base;
                    if shift < 64 {
                        u128::from(ctrl.data >> shift)
                    } else {
                        0
                    }
                } else {
                    u128::from(ctrl.data) << (ctrl.base - new_base)
                }
            }
        };
        dst.copy_from_slice(&value.to_le_bytes()[..dst.len()]);
    }

    pub(crate) fn unpack(&self, offset: u64, src: &[u8]) -> Control {
        use Model::*;
        let mut bytes = [0; 16];
        bytes[..src.len()].copy_from_slice(src);
        let value = u128::from_le_bytes(bytes);
        let lag_bits = if self.model == Trailer {
            self.fields[0]
        } else {
            packed_bytes(u64::from(self.horizon) + 1) * 8
        };
        let lag = value as u64 & ones(lag_bits.into());
        let mut ctrl = Control {
            base: offset.saturating_sub(lag),
            data: 0,
        };
        match self.model {
            First | Last | Always => {}
            Range => ctrl.data = (value >> lag_bits) as u64,
            Ring | SparseOptimal => {
                let n = self.index_bytes() * 8;
                let fields = (value >> lag_bits) as u32;
                ctrl.set_indices(fields & ((1 << n) - 1), fields >> n);
            }
            Trailer => {
                ctrl.base = ctrl.base.saturating_add(self.min.into());
                ctrl.data = (value >> lag_bits) as u64;
            }
            Bitmap => {
                ctrl.base = offset.saturating_sub(self.max.into());
                ctrl.data = value as u64;
            }
        }
        ctrl
    }
}

fn ones(n: u64) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

/// A compiled repeat and its independent scan state. The upper bound may
/// be omitted for an unbounded repeat. `period` is a guaranteed minimum
/// distance between triggers, or zero if unknown.
#[derive(Clone, Debug)]
pub struct Repeat {
    layout: Layout,
    table: Vec<u64>,
    ctrl: Control,
    history: Vec<u8>,
    alive: bool,
}

impl Repeat {
    pub fn new(min: u32, max: Option<u32>, period: u32) -> Option<Self> {
        if min >= INF || max.is_some_and(|m| m < min || m >= INF) {
            return None;
        }
        let (layout, table) = Layout::choose(min, max.unwrap_or(INF), period, false, false);
        Some(Self::with_layout(layout, table))
    }

    fn with_layout(layout: Layout, table: Vec<u64>) -> Self {
        Self {
            layout,
            table,
            ctrl: Control::default(),
            history: vec![0; layout.state_size as usize],
            alive: false,
        }
    }

    pub fn model(&self) -> Model {
        self.layout.model
    }

    pub fn reset(&mut self) {
        self.alive = false;
    }

    /// Returns false on out-of-order input or violation of a sparse period.
    pub fn store(&mut self, top: u64) -> bool {
        if let Some(old) = self.last_top() {
            if top < old {
                return false;
            }
            if top == old {
                return true;
            }
            if self.model() == Model::SparseOptimal && top - old < self.layout.period.into() {
                return false;
            }
        }
        if self.model() == Model::Trailer && top.checked_add(self.layout.min.into()).is_none() {
            return false;
        }
        self.layout.store(
            &mut self.ctrl,
            &mut self.history,
            &self.table,
            top,
            self.alive,
        );
        self.alive = true;
        true
    }

    pub fn last_top(&self) -> Option<u64> {
        self.alive
            .then(|| self.layout.last(&self.ctrl, &self.history, &self.table))
    }

    pub fn has_match(&self, offset: u64) -> Match {
        if !self.alive {
            return Match::Stale;
        }
        self.layout
            .check(&self.ctrl, &self.history, &self.table, offset)
    }

    pub fn next_match(&self, after: u64) -> Option<u64> {
        if !self.alive {
            return None;
        }
        self.layout.next_at(
            &self.ctrl,
            &self.history,
            &self.table,
            after.checked_add(1)?,
        )
    }

    pub fn stream_size(&self) -> usize {
        self.history.len() + self.layout.packed_size as usize
    }

    /// Compact live control and history at a stream boundary.
    pub fn checkpoint(&self, offset: u64) -> Option<Checkpoint> {
        if offset < self.last_top()? || self.has_match(offset) == Match::Stale {
            return None;
        }
        let mut ctrl = vec![0; self.layout.packed_size as usize];
        self.layout.pack(&self.ctrl, offset, &mut ctrl);
        Some(Checkpoint {
            ctrl,
            offset,
            template: self.layout,
            history: self.history.clone(),
        })
    }

    pub fn restore(&mut self, checkpoint: &Checkpoint) -> bool {
        let other = &checkpoint.template;
        if self.layout.model != other.model
            || self.layout.min != other.min
            || self.layout.max != other.max
            || self.layout.period != other.period
        {
            return false;
        }
        self.ctrl = self.layout.unpack(checkpoint.offset, &checkpoint.ctrl);
        self.history.copy_from_slice(&checkpoint.history);
        self.alive = true;
        true
    }
}

#[derive(Clone, Debug)]
pub struct Checkpoint {
    template: Layout,
    offset: u64,
    ctrl: Vec<u8>,
    history: Vec<u8>,
}

#[cfg(test)]
#[path = "repeat/tests.rs"]
mod tests;
