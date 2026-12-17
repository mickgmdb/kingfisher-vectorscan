//! Rust implementation of the high-level block and streaming interfaces.
//!

mod binding;
#[doc(hidden)]
pub use binding::MappingIndex;
mod castle;
mod checkpoint;
mod compiled;
pub mod containers;
pub use compiled::{CompiledDatabase, Ext, Scanner};
mod database;
#[cfg(feature = "internal-tests")]
pub use database::checksum::{crc32c_update, target_to_platform};
pub use database::native::NativeDatabaseInfo;
pub mod graph;
mod groups;
mod hwlm;
pub mod info;
#[cfg(feature = "internal-tests")]
pub use hwlm::table;
pub use hwlm::{literal::Literal, noodle::Noodle};
mod limex;
pub use limex::queue as limex_queue;
#[cfg(feature = "internal-tests")]
pub use limex::{find_matches, sheng};
mod logical;
mod mpv;
pub mod multibit;
mod parser;
#[cfg(feature = "chimera")]
pub(crate) use parser::case_equivalents;
mod prefilter;
mod prefilter_regions;
pub mod repeat;
mod report;
#[path = "rose/role_aliasing.rs"]
pub mod role_aliasing;
mod rose;
mod short_literal;
pub mod shufti;
mod simple;

use crate::{Error, Flag, Pattern, Scan, ScanMode};
use std::{
    collections::HashMap,
    mem::{size_of, size_of_val},
    sync::Arc,
};

/// Version of the upstream source targeted by this implementation.
pub const VECTORSCAN_VERSION: &str = "5.4.13";

/// Engine identity, also suitable for distinguishing cache entries.
pub fn version() -> String {
    concat!("vectorscan-rust ", env!("CARGO_PKG_VERSION")).into()
}

#[derive(Clone, Debug)]
enum Engine {
    Rose(rose::Rose),
    Noodle(short_literal::ShortLiteral),
    // Imported single-queue DFAs. The boolean requests exhaustion
    // after the first callback for the single-ID case.
    Outfix(Box<database::Outfix>, bool),
    Limex(Box<limex::Limex>),
}

// Count each Arc's strong and weak reference counts once per allocation.
const ARC_HEADER: usize = 2 * size_of::<usize>();

// A start-anchored block expression can require two exact bytes near
// offset zero. A miss lets the next block reuse the untouched worker.
// The full machine still checks every possible hit, including assertions.
#[derive(Debug, Default)]
struct AnchoredKey {
    bytes: [u8; 2],
    first: u8,
    // Exclusive upper byte bound. Zero disables the check.
    end: u8,
}

impl AnchoredKey {
    fn compile(hir: &regex_syntax::hir::Hir) -> Option<Self> {
        use regex_syntax::hir::{HirKind, Look};
        if !hir.properties().look_set_prefix().contains(Look::Start) {
            return None;
        }
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let (mut first, mut last) = (0, 0);
        for part in parts {
            if let HirKind::Literal(lit) = part.kind() {
                if let Some(pair) = lit.0.get(..2) {
                    return Some(Self {
                        bytes: pair.try_into().ok()?,
                        first: first as u8,
                        end: last as u8 + 2,
                    });
                }
            }
            last = part.properties().maximum_len()?.checked_add(last)?;
            // Keep the check to the first cache line and a short search.
            if last > 62 {
                return None;
            }
            first += part.properties().minimum_len()?;
            if last - first > 14 {
                return None;
            }
        }
        None
    }

    #[inline]
    fn rejects(&self, data: &[u8]) -> bool {
        if self.end == 0 {
            return false;
        }
        if self.end == 2 {
            return data.get(..2) != Some(&self.bytes);
        }
        let end = data.len().min(self.end as usize);
        let Some(range) = data.get(self.first as usize..end) else {
            return true;
        };
        // Compare overlapping pairs eight at a time. The subtraction
        // may set spurious lanes when a nearby lane matches, which only
        // falls through to the full matcher.
        let [a, b] = self.bytes;
        let mut rest = range;
        while rest.len() >= 9 {
            let lo = u64::from_ne_bytes(rest[..8].try_into().unwrap()) ^ u64::from_ne_bytes([a; 8]);
            let hi =
                u64::from_ne_bytes(rest[1..9].try_into().unwrap()) ^ u64::from_ne_bytes([b; 8]);
            let mismatches = lo | hi;
            if mismatches.wrapping_sub(0x0101_0101_0101_0101) & !mismatches & 0x8080_8080_8080_8080
                != 0
            {
                return false;
            }
            rest = &rest[8..];
        }
        !rest.windows(2).any(|pair| pair == self.bytes)
    }
}

#[derive(Debug)]
struct Program {
    shared: Option<Box<report::Shared>>,
    checksum: std::sync::OnceLock<[u8; 4]>,
    binding: Option<binding::Token>,
    engine: Engine,
    mode: ScanMode,
    ext: Vec<Ext>,
    literal: bool,
    horizon: u64,
    floating: Option<Box<rose::floating::Floating>>,
    groups: Option<Box<groups::Groups>>,
    minimum_width: usize,
    block_limit: u32,
    anchored: AnchoredKey,
    patterns: Vec<Pattern>,
    // Map engine report indices to original expressions, including gaps
    // where logical combinations were removed. External IDs need not be unique.
    indices: Vec<report::Index>,
    slots: Vec<usize>,
    reports: report::Plan,
    single_eligible: [u64; 2],

    logic: logical::Logic,
}

impl Program {
    // A missing external ID is exactly ID zero, including when checking
    // for aliases with an explicitly numbered expression.
    fn ordered_ids(patterns: &[Pattern]) -> bool {
        patterns
            .windows(2)
            .all(|pair| pair[0].id.unwrap_or_default() < pair[1].id.unwrap_or_default())
    }

    fn compile(patterns: Vec<Pattern>, streaming: bool) -> Result<Arc<Self>, Error> {
        Self::build(
            patterns,
            if streaming {
                ScanMode::STREAM
            } else {
                ScanMode::BLOCK
            },
            Vec::new(),
            false,
        )
    }
    fn build(
        mut patterns: Vec<Pattern>,
        mode: ScanMode,
        mut ext: Vec<Ext>,
        literal: bool,
    ) -> Result<Arc<Self>, Error> {
        if ext.iter().all(|e| e == &Ext::default()) {
            ext = Vec::new();
        }
        if patterns.is_empty() {
            return Err(Error::HyperscanCompile(
                "No expressions provided.".into(),
                -1,
            ));
        }
        if patterns.len() > database::MAX_PATTERNS {
            return Err(Error::HyperscanCompile("Too many expressions.".into(), -1));
        }
        // These vectors are immutable for the lifetime of the database.
        // Release any spare capacity inherited from the caller's builder.
        patterns.shrink_to_fit();
        ext.shrink_to_fit();
        let ordered = Self::ordered_ids(&patterns);
        // The simple block plan already groups literal reports and
        // preserves their order within a shared literal.
        if mode == ScanMode::BLOCK && ordered && ext.is_empty() {
            if let Some(plan) = simple::Plan::compile(&patterns, literal) {
                return Ok(Arc::new(plan.finish(patterns, literal)));
            }
        }
        if ext.is_empty() {
            if let Some(shared) = report::Shared::plan(&patterns, ordered) {
                let reduced = shared.representatives(patterns);
                let mut db = Self::build_general(reduced, mode, ext, literal, true)
                    .map_err(|err| shared.original_error(err))?;
                let program = Arc::get_mut(&mut db).expect("new program");
                if let Engine::Limex(nfa) = &mut program.engine {
                    nfa.plan_class_queues(&program.patterns, shared.sources());
                }
                program.shared = Some(shared);
                return Ok(db);
            }
        }
        Self::build_general(patterns, mode, ext, literal, ordered)
    }

    fn build_general(
        patterns: Vec<Pattern>,
        mode: ScanMode,
        mut ext: Vec<Ext>,
        literal: bool,
        ordered: bool,
    ) -> Result<Arc<Self>, Error> {
        let streaming = !mode.contains(ScanMode::BLOCK);
        let require_horizon = mode == ScanMode::STREAM;
        let horizon = if mode.contains(ScanMode::SOM_SMALL) {
            1 << 16
        } else if mode.contains(ScanMode::SOM_MEDIUM) {
            1 << 32
        } else {
            u64::MAX
        };
        use regex_syntax::hir::Hir;
        // Most callers assign increasing IDs. Only unordered IDs require a
        // lookup to find shared report slots and enforce SINGLEMATCH.
        struct Binding {
            slots: [Option<usize>; 2],
            single: bool,
            som: Option<usize>,
        }
        let mut ids = (!ordered).then(HashMap::new);
        let mut unique = true;
        let mut singlematch = false;
        let mut ordered_candidates = false;
        let mut slots = Vec::with_capacity(patterns.len());
        let mut som_aliases = false;
        let mut small_write_som_poisoned = false;
        let mut alternatives = std::collections::BTreeMap::new();
        let mut hirs = Vec::with_capacity(patterns.len());
        let mut indices = Vec::with_capacity(patterns.len());

        for (index, p) in patterns.iter().enumerate() {
            let error = |message: &str| Error::HyperscanCompile(message.into(), index as i32);
            if p.expression.len() > database::MAX_LENGTH {
                return Err(error("Pattern length exceeds limit."));
            }
            if !literal && p.expression.contains(&0) {
                std::ffi::CString::new(p.expression.clone())?;
            }
            info::validate_flags(p.flags, mode, literal, p.expression.is_empty()).map_err(error)?;
            let id = p.id.unwrap_or_default();
            let single = p.flags.contains(Flag::SINGLEMATCH);
            let som = p.flags.contains(Flag::SOM_LEFTMOST);
            singlematch |= single;
            let mut slot = index;
            let mut merge = None;
            if let Some(ids) = &mut ids {
                let binding = ids.entry(id).or_insert(Binding {
                    slots: [None; 2],
                    single,
                    som: None,
                });
                if single != binding.single {
                    return Err(error(
                        "Expressions with the same ID must use consistent SINGLEMATCH flags.",
                    ));
                }
                slot = *binding.slots[som as usize].get_or_insert(index);
                unique &= slot == index;
                som_aliases |= som && slot != index && !ext.is_empty();
                if som && ext.is_empty() {
                    merge = binding.som;
                    binding.som.get_or_insert(indices.len());
                }
            }
            slots.push(slot);
            if p.flags.contains(Flag::COMBINATION) {
                if let Some(e) = ext.get_mut(index) {
                    if p.flags.contains(Flag::QUIET) {
                        *e = Ext::default();
                    } else {
                        e.validate().map_err(error)?;
                        if e.min_length != 0 || e.edit_distance != 0 || e.hamming_distance != 0 {
                            return Err(error("only HS_EXT_FLAG_MIN_OFFSET and HS_EXT_FLAG_MAX_OFFSET extra flags are supported in combination with HS_FLAG_COMBINATION."));
                        }
                    }
                }
                continue;
            }
            let hir = if literal {
                compiled::literal_hir(p)
            } else {
                match prefilter::parse(p, require_horizon) {
                    Ok(hir) => hir,
                    Err(msg) => {
                        if matches!(
                            msg.as_str(),
                            "Pattern can never match."
                                | "Pattern matches empty buffer; use HS_FLAG_ALLOWEMPTY to enable support."
                                | "Start of match is not currently supported for patterns which match an empty buffer."
                                | "Embedded start anchors not supported."
                                | "Embedded end anchors not supported."
                                | "Embedded anchors not supported."
                                | "Zero-width assertions are not supported."
                                | "Atomic groups are unsupported."
                                | "Back-references are unsupported."
                                | "Conditional references are not supported."
                                | "Possessive quantifiers are not supported."
                        ) || msg.contains(" unsupported in UCP mode at index ")
                            || msg.starts_with(r"\X unsupported at index ")
                        {
                            if let Some(e) = ext.get(index) {
                                e.validate().map_err(error)?;
                            }
                        }
                        return Err(error(&msg));
                    }
                }
            };
            if let Some(e) = ext.get_mut(index) {
                info::validate_hir(&hir, &p.expression, p.flags, *e).map_err(|msg| error(&msg))?;
                if p.flags.contains(Flag::PREFILTER) {
                    e.min_length = 0;
                }
            }
            let hir = if p.flags.contains(Flag::PREFILTER) {
                prefilter_regions::reduce(hir)
            } else {
                hir
            };
            ordered_candidates |= single && !hir.properties().look_set().is_empty();
            small_write_som_poisoned |= som && (!ext.is_empty() || !report::pure_literal_som(&hir));
            // The leftmost start is a minimum over every SOM expression with
            // this ID at this end offset. Let the position graph merge them.
            if let Some(entry) = merge {
                alternatives
                    .entry(entry)
                    .or_insert_with(|| vec![std::mem::replace(&mut hirs[entry], Hir::empty())])
                    .push(hir);
                continue;
            }
            indices.push(index);
            hirs.push(hir);
        }
        drop(ids);
        for (entry, branches) in alternatives {
            hirs[entry] = Hir::alternation(branches);
        }
        let mut mapping = if !unique {
            report::quiet_aliases(&patterns, &slots, &mut indices, &mut hirs)
        } else {
            None
        };
        // Same block-only minimum-width check as hs_scan in runtime.c.
        // A stream can still match a purely negative combination at close.
        let fuzzy = ext
            .iter()
            .any(|e| e.edit_distance != 0 || e.hamming_distance != 0);
        let has_quiet_aliases = mapping.is_some();
        let ordered = ordered_candidates
            && !fuzzy
            && report::ordered_aliases(
                &patterns,
                &slots,
                &mut indices,
                &mut hirs,
                !streaming,
                !small_write_som_poisoned,
                &mut mapping,
            );
        let minimum_width = if streaming || fuzzy {
            0
        } else {
            hirs.iter()
                .filter_map(|h| h.properties().minimum_len())
                .min()
                .unwrap_or(0)
        };
        let anchored = match &hirs[..] {
            [h] if !streaming && !fuzzy && patterns.len() == 1 => {
                AnchoredKey::compile(h).unwrap_or_default()
            }
            _ => AnchoredKey::default(),
        };
        let mut logic = logical::Logic::compile(&patterns)?;
        // Every consuming role in a fully anchored logical bank can
        // expire before EOD. Keep the real length for negative reports.
        let block_limit =
            if !streaming && !fuzzy && patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION))
            {
                hirs.iter()
                    .try_fold(0usize, |end, h| {
                        let props = h.properties();
                        if !props
                            .look_set_prefix()
                            .contains(regex_syntax::hir::Look::Start)
                            || !props
                                .look_set()
                                .iter()
                                .all(|l| l == regex_syntax::hir::Look::Start)
                        {
                            return None;
                        }
                        Some(end.max(props.maximum_len()?))
                    })
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0)
            } else {
                0
            };
        if streaming && !fuzzy {
            logic.configure_stream(&patterns, &indices, &hirs, &ext);
        }
        if !fuzzy && hirs.len() >= 128 {
            for (hir, &index) in hirs.iter_mut().zip(&indices) {
                if !patterns[index].flags.contains(Flag::SOM_LEFTMOST)
                    && !ext.get(index).is_some_and(|e| e.min_length > 0)
                {
                    groups::reduce_start(hir);
                }
            }
        }
        let mut expressions: Vec<_> = hirs
            .iter()
            .zip(&indices)
            .map(|(hir, &index)| {
                (
                    hir,
                    patterns[index].flags.contains(Flag::SOM_LEFTMOST)
                        || ext.get(index).is_some_and(|e| e.min_length > 0),
                )
            })
            .collect();
        let floating = if fuzzy || mapping.is_some() {
            None
        } else {
            rose::floating::Floating::split(&mut expressions, &mut indices, streaming).map(Box::new)
        };
        // Zero-width UTF-8 matches can occur only at codepoint boundaries.
        // Preserve each expression's encoding when mixing byte and UTF-8 rules.
        let utf8_empty: Vec<_> = expressions
            .iter()
            .zip(&indices)
            .enumerate()
            .filter_map(|(report, ((hir, _), &index))| {
                let p = &patterns[index];
                (hir.properties().minimum_len() == Some(0)
                    && parser::control_verbs(&p.expression, p.flags)
                        .1
                        .contains(Flag::UTF8))
                .then_some(report)
            })
            .collect();
        let noodle = if !fuzzy && patterns.len() == 1 && expressions.len() == 1 {
            short_literal::ShortLiteral::compile(expressions[0].0)
        } else {
            None
        };
        let rose = if noodle.is_some()
            || streaming
            || fuzzy
            || has_quiet_aliases
            || floating.is_some()
            || !utf8_empty.is_empty()
        {
            None
        } else {
            let exhaustible = unique
                && singlematch
                && ext.is_empty()
                && indices
                    .iter()
                    .all(|&i| patterns[i].flags.contains(Flag::SINGLEMATCH));
            if exhaustible {
                rose::Rose::exhaustible(&expressions).or_else(|| rose::Rose::compile(&expressions))
            } else if unique
                && !singlematch
                && mapping.is_none()
                && ext.is_empty()
                && expressions.len() == patterns.len()
                && patterns.iter().all(|p| p.flags.is_empty())
            {
                rose::Rose::queued(&expressions).or_else(|| rose::Rose::compile(&expressions))
            } else {
                rose::Rose::compile(&expressions)
            }
        };
        let mut engine = match (rose, noodle) {
            (Some(program), _) => Engine::Rose(program),
            (_, Some(program)) => Engine::Noodle(program),
            _ => {
                let nfa = if fuzzy {
                    let distances: Vec<_> = indices
                        .iter()
                        .map(|&i| (ext[i].edit_distance, ext[i].hamming_distance))
                        .collect();
                    limex::Limex::compile_ext(&expressions, &distances)
                } else if streaming {
                    limex::Limex::compile_stream(&expressions)
                } else {
                    limex::Limex::compile(&expressions)
                };
                let mut nfa = nfa.map_err(|(i, message)| {
                    Error::HyperscanCompile(
                        message.into(),
                        indices.get(i).map_or(-1, |&index| index as i32),
                    )
                })?;
                if patterns.len() == 2
                    && unique
                    && ext.is_empty()
                    && (patterns[0].flags - Flag::CASELESS).is_empty()
                    && patterns[1].flags.is_empty()
                {
                    nfa.order_mask_literals(&expressions, streaming);
                }
                nfa.guard_utf8_empty(&utf8_empty);
                if streaming && fuzzy {
                    nfa.enable_fuzzy_replay(&expressions, &indices, &ext, &patterns);
                }
                if streaming {
                    let mut shared = Vec::new();
                    if !unique {
                        shared.resize(patterns.len(), false);
                        for (i, &slot) in slots.iter().enumerate() {
                            shared[slot] |= slot != i;
                        }
                    }
                    let allowed = |i: usize| {
                        let flags = patterns[slots[indices[i]]].flags;
                        !flags.contains(Flag::SINGLEMATCH)
                            && (!flags.contains(Flag::QUIET)
                                || mapping.as_ref().is_some_and(|q| q[i].adjusted()))
                            && !(fuzzy
                                && expressions[i]
                                    .0
                                    .properties()
                                    .look_set()
                                    .contains(regex_syntax::hir::Look::EndLF))
                    };
                    nfa.enable_boundary_replay_with(
                        allowed,
                        |i| {
                            let slot = slots[indices[i]];
                            (!shared.is_empty() && shared[slot]).then_some(slot)
                        },
                        None,
                    );
                }
                if !fuzzy {
                    nfa.enable_prefixes(streaming);
                }
                Engine::Limex(Box::new(nfa))
            }
        };
        let groups = match &mut engine {
            Engine::Limex(nfa) if !fuzzy && floating.is_none() && nfa.can_select() => {
                groups::Groups::triggered(&expressions, nfa, streaming).or_else(|| {
                    if streaming {
                        None
                    } else {
                        groups::Groups::build(&expressions)
                    }
                })
            }
            _ => None,
        };
        if let Engine::Limex(nfa) = &mut engine {
            if streaming
                && groups.is_none()
                && unique
                && floating.is_none()
                && ext.is_empty()
                && (32..128).contains(&expressions.len())
                && expressions.len() == patterns.len()
            {
                groups::Groups::plan_direct_ties(&expressions, nfa);
            }
            nfa.configure_final_lf(&patterns, &slots);
            nfa.compact_single_report();
            if patterns.len() == 1
                && (patterns[0].flags - (Flag::CASELESS | Flag::SINGLEMATCH)).is_empty()
                && ext.is_empty()
                && mapping.is_none()
                && floating.is_none()
                && groups.is_none()
            {
                nfa.accelerate_fixed_chain();
                if let [(hir, _)] = expressions.as_slice() {
                    nfa.accelerate_final_repeat(hir);
                }
            }
        }
        // A block Rose program merges alternatives before delivery. With
        // independent report keys there is no second deduplication step.
        let direct_rose = matches!(engine, Engine::Rose(_))
            && unique
            && horizon == u64::MAX
            && ext.is_empty()
            && patterns.iter().all(|p| {
                !p.flags
                    .intersects(Flag::SINGLEMATCH | Flag::COMBINATION | Flag::QUIET)
            });
        // The deterministic table already merges accepting paths and
        // visits each end just once, including word-boundary transitions.
        let direct_table = matches!(&engine, Engine::Limex(nfa) if nfa.static_table()
            || (nfa.direct_byte_table() && ext.is_empty() && floating.is_none() && groups.is_none()))
            && unique
            && !singlematch
            && !patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION));
        // A nonempty literal can report its sole ID only once per
        // end offset, with no boundary assertion to replay.
        let direct_literal =
            matches!(engine, Engine::Noodle(_)) && !patterns[0].flags.contains(Flag::SINGLEMATCH);
        let plain = mapping.is_none();
        let adjusted = mapping
            .as_ref()
            .is_some_and(|entries| entries.iter().any(|e| e.adjusted()));
        let mut indices =
            mapping.unwrap_or_else(|| indices.into_iter().map(report::Index::new).collect());
        let classes = mode == ScanMode::BLOCK
            && plain
            && unique
            && !literal
            && ext.is_empty()
            && floating.is_none()
            && match &mut engine {
                Engine::Limex(nfa) => nfa.order_classes(
                    &patterns,
                    &slots,
                    &mut indices,
                    groups.as_ref().and_then(|g| g.roots.as_deref()),
                ),
                _ => false,
            };
        let mut program = Self {
            reports: if classes {
                report::Plan::Classes
            } else if patterns.len() == 1
                && expressions.len() == 1
                && (patterns[0].flags - (Flag::CASELESS | Flag::SINGLEMATCH)).is_empty()
                && ext.is_empty()
                && floating.is_none()
                && plain
                && matches!(engine, Engine::Rose(_) | Engine::Limex(_))
                && report::final_pair(expressions[0].0)
            {
                report::Plan::FinalPair
            } else if direct_rose || direct_literal || direct_table {
                report::Plan::Direct
            } else if ordered
                || (!fuzzy
                    && adjusted
                    && !patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION)))
            {
                report::Plan::OrderedAliases
            } else if som_aliases {
                report::Plan::SomAliases
            } else {
                report::Plan::new(
                    mode,
                    unique,
                    patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION)),
                    singlematch,
                )
            },
            single_eligible: [0; 2],
            shared: None,
            checksum: Default::default(),
            binding: None,
            engine,
            mode,
            ext,
            literal,
            horizon,
            floating,
            groups: groups.map(Box::new),
            minimum_width,
            block_limit,
            anchored,
            patterns,
            indices,
            slots,

            logic,
        };
        program.single_eligible = program.compute_single_eligible();
        Ok(Arc::new(program))
    }

    fn compute_single_eligible(&self) -> [u64; 2] {
        if !matches!(
            self.reports,
            report::Plan::Offsets | report::Plan::Exhaustion
        ) || self
            .patterns
            .iter()
            .any(|p| p.flags.contains(Flag::COMBINATION))
        {
            return [0; 2];
        }
        let mut mask = [0u64; 2];
        for (inner, &source) in self.indices.iter().enumerate().take(128) {
            if source.adjusted() {
                continue;
            }
            let idx = source.source();
            if self.ext.get(idx).is_some() {
                continue;
            }
            let key = self.slots[idx];
            let p = &self.patterns[key];
            let p_src = &self.patterns[idx];
            if p.flags.contains(Flag::SINGLEMATCH)
                && !p.flags.contains(Flag::QUIET)
                && !p_src.flags.contains(Flag::QUIET)
                && !p.flags.contains(Flag::SOM_LEFTMOST)
                && !p_src.flags.contains(Flag::SOM_LEFTMOST)
            {
                mask[inner >> 6] |= 1u64 << (inner & 63);
            }
        }
        mask
    }

    fn size(&self) -> usize {
        ARC_HEADER
            + size_of::<Self>()
            + self.shared.as_ref().map_or(0, |plan| plan.size())
            + self.patterns.capacity() * size_of::<Pattern>()
            + self.ext.capacity() * size_of::<Ext>()
            + self
                .patterns
                .iter()
                .map(|p| p.expression.capacity())
                .sum::<usize>()
            + self.indices.capacity() * size_of::<report::Index>()
            + self.slots.capacity() * size_of::<usize>()
            + self.logic.heap_bytes()
            + self
                .floating
                .as_ref()
                .map_or(0, |f| size_of_val(&**f) + f.heap_bytes())
            + self
                .groups
                .as_deref()
                .map_or(0, |g| size_of_val(g) + g.heap_bytes())
            + match &self.engine {
                Engine::Rose(rose) => rose.heap_bytes(),
                Engine::Noodle(_) => 0,
                Engine::Outfix(dfa, _) => dfa.bytes(),
                Engine::Limex(nfa) => size_of_val(&**nfa) + nfa.heap_bytes(),
            }
    }

    // The direct floating matcher needs only its literal history.
    // Streaming checkpoints still carry the full NFA state.
    #[inline]
    fn direct_floating(&self) -> Option<&rose::floating::Floating> {
        match (&self.floating, self.reports) {
            (Some(bank), report::Plan::Direct) if bank.residual == 0 && self.ext.is_empty() => {
                Some(bank)
            }
            _ => None,
        }
    }

    fn run(
        &self,
        scratch: &mut Scratch,
        data: &[u8],
        eod: bool,
        mut on_match: impl FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Scan {
        if let (report::Plan::Classes, Engine::Limex(nfa)) = (self.reports, &self.engine) {
            // finish() reuses the previous status, including a user stop.
            // Only a fresh, nonempty block can start a new class scan.
            if !data.is_empty() && !scratch.terminated && scratch.offset == 0 {
                if let Some(result) = nfa.class_block(self, scratch, data, &mut on_match) {
                    scratch.offset = data.len() as u64;
                    scratch.terminated = matches!(result, Scan::Terminate);
                    return result;
                }
            }
        }
        if let Some(shared) = &self.shared {
            self.execute(scratch, data, eod, &mut |group, from, to, flags| {
                shared.deliver(group, |id| on_match(id, from, to, flags))
            })
        } else {
            self.execute(scratch, data, eod, &mut on_match)
        }
    }

    // Keep one compiled copy of the automata across all callback types.
    // The indirect call is made only when delivering a user-visible match.
    #[inline(never)]
    fn execute(
        &self,
        scratch: &mut Scratch,
        data: &[u8],
        eod: bool,
        on_match: &mut dyn FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Scan {
        if scratch.terminated {
            return Scan::Terminate;
        }
        if data.len() < self.minimum_width {
            return Scan::Continue;
        }
        // A resumed stream may already be at the end of the offset
        // space. Never let a wrapped offset reset the automaton.
        let Some(offset) = scratch.offset.checked_add(data.len() as u64) else {
            scratch.terminated = true;
            return Scan::Terminate;
        };
        scratch.offset = offset;
        if let Engine::Outfix(dfa, once) = &self.engine {
            let base = scratch.offset - data.len() as u64;
            if base == 0 {
                scratch.prefix = dfa.start();
            }
            if scratch.prefix != dfa.exhausted() {
                let mut terminated = false;
                let stopped = dfa.run(&mut scratch.prefix, data, base, eod, |id, to| {
                    // A single-report machine embeds its external ID. Lists
                    // use dense indices so exhaustion survives stream writes.
                    let external = if self.patterns.is_empty() {
                        id
                    } else {
                        let p = &self.patterns[id as usize];
                        if !scratch.last.claim(id as usize, to, p.flags) {
                            return false;
                        }
                        p.id.unwrap()
                    };
                    terminated = matches!(on_match(external, 0, to, 0), Scan::Terminate);
                    terminated || *once
                });
                if stopped && *once {
                    scratch.prefix = dfa.exhausted();
                }
                scratch.terminated = terminated;
            }
            return if scratch.terminated {
                Scan::Terminate
            } else {
                Scan::Continue
            };
        }
        if let (Engine::Rose(rose), report::Plan::Direct) = (&self.engine, self.reports) {
            scratch.terminated = rose.scan(data, |i, from, to| {
                let p = &self.patterns[i];
                let start = if p.flags.contains(Flag::SOM_LEFTMOST) {
                    from
                } else {
                    0
                };
                matches!(
                    on_match(p.id.unwrap_or_default(), start, to, 0),
                    Scan::Terminate
                )
            });
            return if scratch.terminated {
                Scan::Terminate
            } else {
                Scan::Continue
            };
        }
        // Pure repeats and fixed class chains have at most one report
        // at each end. Only the former may need a leftmost origin.
        if let (Engine::Limex(nfa), [p]) = (&self.engine, self.patterns.as_slice()) {
            // A final repeat cannot report before the stream closes.
            // Keep ordinary writes out of the report and logic queues.
            if !eod
                && matches!(self.reports, report::Plan::FinalPair)
                && nfa.feed_final_repeat(scratch.state.as_mut().unwrap(), data)
            {
                return Scan::Continue;
            }
            if self.ext.is_empty()
                && self.floating.is_none()
                && self.indices.len() == 1
                && !self.indices[0].adjusted()
                && !p
                    .flags
                    .intersects(Flag::SINGLEMATCH | Flag::COMBINATION | Flag::QUIET)
            {
                let som = p.flags.contains(Flag::SOM_LEFTMOST);
                let id = p.id.unwrap_or_default();
                if let Some(stopped) =
                    nfa.scan_repeat(scratch.state.as_mut().unwrap(), data, |from, to| {
                        let from = if !som {
                            0
                        } else if to - from >= self.horizon {
                            u64::MAX
                        } else {
                            from
                        };
                        matches!(on_match(id, from, to, 0), Scan::Terminate)
                    })
                {
                    scratch.terminated = stopped;
                    return if stopped {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    };
                }
            }
        }
        // A deterministic row already merges all paths to each accepting
        // report. Independent IDs need no second per-offset check.
        if let (Engine::Limex(nfa), report::Plan::Direct) = (&self.engine, self.reports) {
            if self.ext.is_empty() && self.floating.is_none() && self.groups.is_none() {
                if let Some(stopped) =
                    nfa.scan_table(scratch.state.as_mut().unwrap(), data, eod, |i, _, to| {
                        let p = &self.patterns[self.indices[i].source()];
                        !p.flags.contains(Flag::QUIET)
                            && matches!(
                                on_match(p.id.unwrap_or_default(), 0, to, 0),
                                Scan::Terminate
                            )
                    })
                {
                    scratch.terminated = stopped;
                    return if stopped {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    };
                }
            }
        }
        // A pure floating bank with independent report keys has no
        // boundary assertions, logical programs or exhaustion to replay.
        if let Some(bank) = self.direct_floating() {
            scratch.terminated = bank.literals(
                &mut scratch.floating,
                data,
                scratch.offset - data.len() as u64,
                &mut |inner, from, to| {
                    let p = &self.patterns[self.indices[inner].source()];
                    let start = if !p.flags.contains(Flag::SOM_LEFTMOST) {
                        0
                    } else if to - from >= self.horizon {
                        u64::MAX
                    } else {
                        from
                    };
                    !p.flags.contains(Flag::QUIET)
                        && matches!(
                            on_match(p.id.unwrap_or_default(), start, to, 0),
                            Scan::Terminate
                        )
                },
            );
            return if scratch.terminated {
                Scan::Terminate
            } else {
                Scan::Continue
            };
        }
        // A single literal has no aliases or logical reports, and its
        // width is always smaller than the shortest SOM horizon.
        if let Engine::Noodle(noodle) = &self.engine {
            let p = &self.patterns[0];
            if self.ext.is_empty() && !p.flags.intersects(Flag::SINGLEMATCH | Flag::QUIET) {
                let som = p.flags.contains(Flag::SOM_LEFTMOST);
                let id = p.id.unwrap_or_default();
                scratch.terminated = noodle.scan(
                    &mut scratch.prefix[0],
                    data,
                    scratch.offset - data.len() as u64,
                    |_, from, to| {
                        matches!(
                            on_match(id, if som { from } else { 0 }, to, 0),
                            Scan::Terminate
                        )
                    },
                );
                return if scratch.terminated {
                    Scan::Terminate
                } else {
                    Scan::Continue
                };
            }
        }
        let data = if self.block_limit != 0 && data.len() > self.block_limit as usize {
            &data[..self.block_limit as usize]
        } else {
            data
        };
        let Scratch {
            last, logic, state, ..
        } = scratch;
        if !data.is_empty() || eod {
            if let (Engine::Limex(nfa), Some(state)) = (&self.engine, state.as_mut()) {
                let groups = nfa.begin_write(state);
                if last.has_offsets() {
                    for group in groups {
                        group.visit(|inner| last.forget(self.slots[self.indices[inner].source()]));
                    }
                }
            }
        }
        if eod && data.is_empty() {
            if let (Engine::Limex(nfa), Some(state)) = (&self.engine, state.as_mut()) {
                for inner in nfa.begin_fuzzy_close(state) {
                    last.forget(self.slots[self.indices[inner].source()]);
                }
                let groups = nfa.begin_close(state);
                if last.has_offsets() {
                    for group in groups {
                        group.visit(|inner| {
                            last.replay(self.slots[self.indices[inner].source()], scratch.offset)
                        });
                    }
                }
            }
        }
        let mut send = |last: &mut report::State, index: usize, from: u64, to: u64, flip: bool| {
            // A shared ID has one exhaustion and deduplication key.
            let key = self.slots[index];
            let p = &self.patterns[key];
            if self.ext.get(index).is_some_and(|e| !e.accepts(from, to)) {
                return false;
            }
            // The class scheduler may already have confirmed this
            // unconditional position at both this end and the next.
            if matches!(self.reports, report::Plan::Classes)
                && self.indices[index].project(true)
                && last.later_than(key, to)
            {
                return false;
            }
            if !last.claim(key, to, p.flags) {
                return false;
            }
            let from = if p.flags.contains(Flag::SOM_LEFTMOST) {
                if to.saturating_sub(from) >= self.horizon {
                    u64::MAX
                } else {
                    from
                }
            } else {
                0
            };
            (p.flags.contains(Flag::QUIET) == flip)
                && matches!(
                    on_match(p.id.unwrap_or_default(), from, to, 0),
                    Scan::Terminate
                )
        };
        let mut aliases = report::Pending::default();
        let mut exhausted = false;
        let combined = !logic.is_empty();
        let mut final_pair = 0u8;
        let mut deferred = report::Deferred::default();
        let mut report = |inner: usize, from: u64, to: u64| {
            if matches!(self.reports, report::Plan::FinalPair) {
                debug_assert!(eod && inner == 0 && matches!(offset.checked_sub(to), Some(0 | 1)));
                final_pair |= if to == offset { 1 } else { 2 };
                return false;
            }
            let source = self.indices[inner];
            // A suppressed SINGLEMATCH guard cannot advance a competing
            // ordinary class across other reports on its transition.
            if matches!(self.reports, report::Plan::Classes)
                && source.guarded_class()
                && self.patterns[inner].flags.contains(Flag::SINGLEMATCH)
                && last.claimed(inner)
            {
                return false;
            }
            let mut deliver = |index, from, to, flip| send(last, index, from, to, flip);
            if matches!(self.reports, report::Plan::Classes) {
                let Engine::Limex(nfa) = &self.engine else {
                    unreachable!()
                };
                return deferred.push(source, to, data, nfa, &self.indices, &mut deliver);
            }
            let index = source.source();
            let id = self.patterns[index].id.unwrap_or_default();
            if self.ext.get(index).is_some_and(|e| !e.accepts(from, to)) {
                return false;
            }
            let flip = source.adjusted() && to < scratch.offset;
            if matches!(
                self.reports,
                report::Plan::SomAliases | report::Plan::OrderedAliases
            ) {
                // For a shared QUIET key, let a regular report claim
                // this same end before an adjusted lookahead report.
                // SOM and SINGLEMATCH can also revisit the prior end.
                if aliases.flush_before(Some(to), &mut deliver) {
                    return true;
                }
                let next_byte = self.patterns[index].flags.contains(Flag::SOM_LEFTMOST)
                    || source.ordered(self.mode.contains(ScanMode::BLOCK), data.len());
                if next_byte || (flip && !combined) {
                    let pending = if flip {
                        source
                    } else {
                        report::Index::new(index)
                    };
                    aliases.add(self.slots[index], pending, from, to, next_byte);
                    return false;
                }
            }
            if !combined {
                return deliver(index, from, to, flip);
            }
            if self
                .logic
                .hit(logic, id, to, |i, t| deliver(i, 0, t, false))
                || deliver(index, from, to, flip)
            {
                return true;
            }
            // An internally exhausted database finishes normally. A user
            // stop above, including on the last key, still terminates.
            exhausted = logic.exhausted() && self.mode.contains(ScanMode::BLOCK);
            exhausted
        };
        let stopped = match &self.engine {
            Engine::Outfix(..) => unreachable!("standalone DFA delivers reports directly"),
            Engine::Rose(rose) => rose.scan(data, &mut report),
            Engine::Noodle(noodle) => noodle.scan(
                &mut scratch.prefix[0],
                data,
                scratch.offset - data.len() as u64,
                &mut report,
            ),
            Engine::Limex(nfa) => {
                let state = state.as_mut().unwrap();
                state.single_eligible = self.single_eligible;
                if let Some(floating) = &self.floating {
                    floating.scan(
                        &mut scratch.floating,
                        (nfa, state),
                        data,
                        scratch.offset - data.len() as u64,
                        eod,
                        &mut report,
                    )
                } else if let Some(groups) = &self.groups {
                    if self.mode.contains(ScanMode::BLOCK) {
                        if groups.has_roots() {
                            let block = scratch
                                .block
                                .get_or_insert_with(|| Box::new(groups::BlockScratch::new()));
                            groups.block(nfa, state, data, &mut scratch.enabled, block, &mut report)
                        } else {
                            groups.select(data, &mut scratch.enabled) && {
                                nfa.enable_block(state, &mut scratch.enabled, data.len());
                                nfa.scan(state, data, eod, &mut report)
                            }
                        }
                    } else if data.is_empty() {
                        nfa.scan(state, data, eod, &mut report)
                    } else {
                        groups.write(
                            nfa,
                            state,
                            data,
                            &mut scratch.floating.history,
                            &mut scratch.floating.history_head,
                            &mut report,
                        )
                    }
                } else {
                    nfa.scan(state, data, eod, &mut report)
                }
            }
        };
        let mut deliver = |index, from, to, flip| send(last, index, from, to, flip);
        // Resolve exhaustion and callback stop only after the two
        // possible final reports are in the native queue order.
        scratch.terminated = stopped && !exhausted
            || deferred.flush(&mut deliver)
            || final_pair & 1 != 0 && deliver(0, 0, offset, false)
            || final_pair & 2 != 0 && deliver(0, 0, offset - 1, false)
            || aliases.flush_before(None, &mut deliver)
            || self.logic.finish(
                logic,
                scratch.offset,
                eod,
                (!self.mode.contains(ScanMode::BLOCK)).then_some(data),
                |i, t| deliver(i, 0, t, false),
            );
        if scratch.terminated {
            Scan::Terminate
        } else {
            Scan::Continue
        }
    }
}

/// Reusable per-scanner state. Each open stream has independent state.
#[derive(Clone, Debug)]
pub struct Scratch {
    state: Option<limex::State>,
    block: Option<Box<groups::BlockScratch>>,
    floating: rose::floating::State,
    logic: logical::State,
    last: report::State,
    enabled: Vec<bool>,
    offset: u64,
    terminated: bool,
    prefix: [u8; 2],
}

impl Program {
    fn prefix_bytes(&self) -> usize {
        match &self.engine {
            Engine::Outfix(dfa, _) => dfa.state_bytes(),
            _ => 1,
        }
    }
}

impl Scratch {
    #[inline]
    fn new(program: &Program) -> Self {
        Self {
            floating: Default::default(),
            state: match &program.engine {
                Engine::Rose(_) | Engine::Noodle(_) | Engine::Outfix(..) => None,
                Engine::Limex(_)
                    if program.mode == ScanMode::BLOCK && program.direct_floating().is_some() =>
                {
                    None
                }
                Engine::Limex(nfa) => {
                    let mut state = nfa.start();
                    // QUIET can preclude the class scheduler. An ungrouped
                    // block also bypasses the selector's compact-cache hint.
                    // The cache still checks the graph width at first use.
                    if matches!(program.reports, report::Plan::Classes)
                        || (program.mode == ScanMode::BLOCK
                            && program.groups.is_none()
                            && program
                                .patterns
                                .iter()
                                .any(|p| p.flags.contains(Flag::QUIET)))
                    {
                        state.prefer_compact_cache();
                    }
                    Some(state)
                }
            },
            block: (program.mode == ScanMode::BLOCK
                && program.groups.as_ref().is_some_and(|g| g.has_roots()))
            .then(|| Box::new(groups::BlockScratch::new())),
            logic: program.logic.start(),
            last: report::State::new(program),
            enabled: Vec::new(),
            offset: 0,
            terminated: false,
            prefix: [0; 2],
        }
    }

    fn reset(&mut self) {
        if let Some(nfa) = &mut self.state {
            nfa.reset();
        }
        self.floating.clear_history();
        self.last.reset();
        self.logic.reset();
        self.offset = 0;
        self.terminated = false;
        self.prefix = [0; 2];
    }

    /// Estimated bytes of scan state, excluding the shared database.
    pub fn size(&self) -> Result<usize, Error> {
        Ok(size_of::<Self>()
            + self.last.heap_bytes()
            + self.floating.heap_bytes()
            + self.enabled.capacity()
            + self.logic.heap_bytes()
            + self.state.as_ref().map_or(0, limex::State::heap_bytes)
            + self
                .block
                .as_deref()
                .map_or(0, groups::BlockScratch::heap_bytes))
    }
}

/// Immutable block program. Cloning shares the compiled tables.
#[derive(Clone, Debug)]
pub struct BlockDatabase(Arc<Program>);

impl BlockDatabase {
    pub fn new(patterns: Vec<Pattern>) -> Result<Self, Error> {
        Program::compile(patterns, false).map(Self)
    }
    #[inline]
    pub fn create_scanner(&self) -> Result<BlockScanner<'_>, Error> {
        BlockScanner::new(self)
    }
    pub fn size(&self) -> Result<usize, Error> {
        Ok(self.0.size())
    }

    /// Store a portable Rust snapshot, including scan tables when supported.
    #[inline]
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        Ok(database::encode(&self.0))
    }

    /// Restore a validated Rust snapshot. Source-only snapshots recompile.
    #[inline]
    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        let db = database::restore(bytes)?;
        if !db.mode().contains(ScanMode::BLOCK) {
            return Err(Error::from(-7));
        }
        Ok(Self(db.0))
    }
}

/// Scans independent byte slices, resetting the per-ID state between calls.
#[derive(Clone, Debug)]
pub struct BlockScanner<'db> {
    db: &'db BlockDatabase,
    scratch: Scratch,
}

impl<'db> BlockScanner<'db> {
    /// Current per-worker scan state in bytes, excluding the database.
    pub fn scratch_size(&self) -> Result<usize, Error> {
        self.scratch.size()
    }

    #[inline]
    pub fn new(db: &'db BlockDatabase) -> Result<Self, Error> {
        Ok(Self {
            db,
            scratch: Scratch::new(&db.0),
        })
    }
    #[inline]
    pub fn scan<F: FnMut(u32, u64, u64, u32) -> Scan>(
        &mut self,
        data: &[u8],
        on_match: F,
    ) -> Result<Scan, Error> {
        if self.db.0.anchored.rejects(data) {
            return Ok(Scan::Continue);
        }
        self.scan_block(data, on_match)
    }

    #[inline(never)]
    fn scan_block<F: FnMut(u32, u64, u64, u32) -> Scan>(
        &mut self,
        data: &[u8],
        on_match: F,
    ) -> Result<Scan, Error> {
        self.scratch.reset();
        Ok(self.db.0.run(&mut self.scratch, data, true, on_match))
    }
}

/// Compiled streaming program. Stream offsets count bytes from the first chunk.
#[derive(Clone, Debug)]
pub struct StreamingDatabase(Arc<Program>);

impl StreamingDatabase {
    pub fn new(patterns: Vec<Pattern>) -> Result<Self, Error> {
        Program::compile(patterns, true).map(Self)
    }

    /// Compile a streaming database with an optional start-of-match horizon.
    /// For example, pass `ScanMode::STREAM | ScanMode::SOM_LARGE` when
    /// using `Flag::SOM_LEFTMOST` to retain full start offsets.
    pub fn with_mode(patterns: Vec<Pattern>, mode: ScanMode) -> Result<Self, Error> {
        if !mode.contains(ScanMode::STREAM) {
            return Err(Error::HyperscanCompile(
                "Expected a streaming mode.".into(),
                -1,
            ));
        }
        info::validate_mode(mode).map_err(|reason| Error::HyperscanCompile(reason.into(), -1))?;
        Program::build(patterns, mode, Vec::new(), false).map(Self)
    }

    pub fn create_scanner(&self) -> Result<StreamingScanner<'_>, Error> {
        StreamingScanner::new(self)
    }
    pub fn size(&self) -> Result<usize, Error> {
        Ok(self.0.size())
    }
    /// Initial bytes for an open stream, excluding shared worker scratch.
    /// Use [StreamingScanner::streams_size] to include dynamic history.
    pub fn stream_size(&self) -> Result<usize, Error> {
        Ok(stream::initial_size(&self.0))
    }
}

mod stream;
pub use stream::{
    CompactStream, InlineStream, Stream, StreamScanner, StreamState, StreamingScanner,
};

#[cfg(test)]
mod tests;
