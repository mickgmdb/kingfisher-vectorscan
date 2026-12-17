//! Portable, checksummed snapshots. V1 contains the compiler inputs. V2
//! appends a block LimEx program and optional literal groups. V3 stores
//! rooted stream groups and precomputed McClellan transitions. V4 stores
//! a standalone DFA for imports without source patterns. Each table
//! is decoded into owned Rust values and checked before execution.
//! Integer fields are little-endian. CRC32C detects accidental corruption
//! only. Anyone who can supply an archive can define its matching rules.
use super::{
    checkpoint::Reader, groups::Groups, limex::Limex, CompiledDatabase, Engine, Ext, Program,
    ScanMode,
};
use crate::{Error, Flag, Pattern};
use std::{collections::HashMap, sync::Arc};

const MAGIC: &[u8; 4] = b"VSRD";
const SOURCE: u32 = 1;
const BLOCK: u32 = 2;
const STREAM: u32 = 3;
const OUTFIX: u32 = 4;
const PLATFORM: u64 = 0; // portable to every target
const HEADER: usize = 24;
pub(super) const MAX_PATTERNS: usize = 8_000_000;
pub(super) const MAX_LENGTH: usize = 16_000;

pub(super) mod checksum;
pub(super) mod native;
mod outfix;
pub(super) use outfix::Outfix;
use outfix::{sheng_lists, standalone_sheng};

impl<'a> Reader<'a> {
    pub(super) fn u8(&mut self) -> Option<u8> {
        Some(self.bytes::<1>()?[0])
    }
    pub(super) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes()?))
    }
    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let bytes = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(bytes)
    }
    // Check both the compiler's bound and the minimum encoded length
    // before reserving any memory based on an external count.
    pub(super) fn count(&mut self, max: usize, width: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        (n <= max && n <= self.0.len() / width).then_some(n)
    }
}

pub(super) fn crc32c(bytes: &[u8]) -> u32 {
    !checksum::crc32c_update(!0, bytes)
}

fn tables(program: &Program) -> Option<&Limex> {
    if let Engine::Limex(nfa) = &program.engine {
        // Only direct, untagged streaming plans with complete trigger
        // groups and precomputed McClellan rows use the stream format.
        let stream = program.mode.contains(ScanMode::STREAM)
            && nfa.seeded_size().is_some()
            && program.groups.as_ref().is_some_and(|g| g.has_roots())
            && matches!(program.reports, super::report::Plan::Direct)
            && program
                .patterns
                .iter()
                .all(|p| !p.flags.intersects(Flag::QUIET | Flag::SINGLEMATCH))
            && program.block_limit == 0;
        if (program.mode == ScanMode::BLOCK || stream)
            && program.shared.is_none()
            && !program.literal
            && program.ext.is_empty()
            && program.floating.is_none()
            && nfa.can_snapshot()
            && !matches!(program.reports, super::report::Plan::OrderedAliases)
            && program
                .patterns
                .iter()
                .zip(&program.slots)
                .all(|(p, &slot)| !(p.flags ^ program.patterns[slot].flags).contains(Flag::QUIET))
            && program
                .patterns
                .iter()
                .all(|p| !p.flags.intersects(Flag::COMBINATION | Flag::SOM_LEFTMOST))
        {
            return Some(nfa);
        }
    }
    None
}

#[inline]
pub(super) fn encode(program: &Program) -> Vec<u8> {
    pack(program, tables(program))
}

pub(super) fn encode_source(program: &Program) -> Vec<u8> {
    pack(program, None)
}

pub(super) fn encoded_size(program: &Program) -> usize {
    size(program, tables(program))
}

// Preserve the source format and original order when multiple
// external IDs share an expression in the compiled graph.
fn sources(program: &Program) -> impl ExactSizeIterator<Item = (u32, &Pattern)> {
    let shared = program.shared.as_ref().map(|s| s.sources());
    let count = shared.map_or(program.patterns.len(), |s| s.len());
    (0..count).map(move |i| match shared {
        Some(rows) => {
            let (group, id) = rows[i];
            (id, &program.patterns[group as usize])
        }
        None => {
            let p = &program.patterns[i];
            (p.id.unwrap_or_default(), p)
        }
    })
}

#[inline]
fn size(program: &Program, nfa: Option<&Limex>) -> usize {
    if let Engine::Outfix(dfa, _) = &program.engine {
        return HEADER + dfa.serialized_size(&program.patterns) + 4;
    }
    // Header, literal/extension flags, pattern count and trailing CRC.
    let source = HEADER
        + 10
        + 32 * program.ext.len()
        + if program.shared.is_some() {
            sources(program)
                .map(|(_, p)| 12 + p.expression.len())
                .sum::<usize>()
        } else {
            program
                .patterns
                .iter()
                .map(|p| 12 + p.expression.len())
                .sum::<usize>()
        };
    // The compiled section starts with the minimum width. A presence
    // byte after the transition tables introduces the optional groups.
    source
        + nfa.map_or(0, |engine| {
            5 + engine.snapshot_size()
                + program.groups.as_deref().map_or(0, Groups::snapshot_size)
                + engine.seeded_size().unwrap_or(0)
        })
}

fn pack(program: &Program, nfa: Option<&Limex>) -> Vec<u8> {
    let version = match nfa {
        None if matches!(program.engine, Engine::Outfix(..)) => OUTFIX,
        None => SOURCE,
        Some(_) if program.mode.contains(ScanMode::STREAM) => STREAM,
        Some(_) => BLOCK,
    };
    let length = size(program, nfa);
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&((length - HEADER - 4) as u32).to_le_bytes());
    out.extend_from_slice(&PLATFORM.to_le_bytes());
    out.extend_from_slice(&program.mode.bits().to_le_bytes());
    if let Engine::Outfix(dfa, once) = &program.engine {
        dfa.write(&mut out, *once, &program.patterns);
        let sum = crc32c(&out).to_le_bytes();
        let _ = program.checksum.set(sum);
        out.extend_from_slice(&sum);
        debug_assert_eq!(length, out.len());
        return out;
    }
    out.push(program.literal as u8);
    out.push(!program.ext.is_empty() as u8);
    let entries = sources(program);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (i, (id, p)) in entries.enumerate() {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&p.flags.bits().to_le_bytes());
        out.extend_from_slice(&(p.expression.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.expression);
        if let Some(e) = program.ext.get(i) {
            for v in [e.min_offset, e.max_offset.unwrap_or(u64::MAX), e.min_length] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&e.edit_distance.to_le_bytes());
            out.extend_from_slice(&e.hamming_distance.to_le_bytes());
        }
    }
    if let Some(nfa) = nfa {
        out.extend_from_slice(&(program.minimum_width as u32).to_le_bytes());
        nfa.write_snapshot(&mut out);
        out.push(program.groups.as_deref().map_or(0, Groups::snapshot_tag));
        if let Some(groups) = &program.groups {
            groups.write_snapshot(&mut out);
        }
        if version == STREAM {
            nfa.write_seeded(&mut out);
        }
    }
    let sum = crc32c(&out).to_le_bytes();
    // Only stream checkpointing needs a cached database identity.
    // Stream checkpoints remain keyed to the source CRC across archive
    // versions, independent of precomputed tables.
    if version == SOURCE && program.mode.contains(ScanMode::STREAM) {
        let _ = program.checksum.set(sum);
    }
    out.extend_from_slice(&sum);
    debug_assert_eq!(length, out.len());
    out
}

pub(super) fn validate(bytes: &[u8]) -> Result<ScanMode, Error> {
    if bytes.len() < HEADER + 4 || !bytes.starts_with(MAGIC) {
        return Err(Error::from(-1));
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if !matches!(version, SOURCE | BLOCK | STREAM | OUTFIX) {
        return Err(Error::from(-5));
    }
    if bytes[12..20] != PLATFORM.to_le_bytes() {
        return Err(Error::from(-6));
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let (body, sum) = bytes.split_at(bytes.len() - 4);
    if body.len() - HEADER != len || crc32c(body).to_le_bytes() != sum {
        return Err(Error::from(-1));
    }
    let mode = ScanMode::from_bits_retain(u32::from_le_bytes(bytes[20..24].try_into().unwrap()));
    super::info::validate_mode(mode).map_err(|_| Error::from(-1))?;
    if (version == BLOCK && mode != ScanMode::BLOCK)
        || (version == STREAM && !mode.contains(ScanMode::STREAM))
    {
        return Err(Error::from(-1));
    }
    Ok(mode)
}

pub(super) fn restore(bytes: &[u8]) -> Result<CompiledDatabase, Error> {
    let mode = validate(bytes)?;
    let compiled = bytes[4..8] != SOURCE.to_le_bytes();
    let mut r = Reader(&bytes[HEADER..bytes.len() - 4]);
    if bytes[4..8] == OUTFIX.to_le_bytes() {
        return outfix::read(&mut r, mode).ok_or_else(|| Error::from(-1));
    }
    let mut decode = || {
        let literal = r.boolean()?;
        let constraints = r.boolean()?;
        let n = r.count(MAX_PATTERNS, if constraints { 44 } else { 12 })?;
        if n == 0 || (compiled && (literal || constraints || n < 2)) {
            return None;
        }
        let mut patterns = Vec::with_capacity(n);
        let mut ext = Vec::new();
        for _ in 0..n {
            let id = r.u32()?;
            let flags = Flag::from_bits(r.u32()?)?;
            let len = r.u32()? as usize;
            if len > MAX_LENGTH {
                return None;
            }
            patterns.push(Pattern::new(r.take(len)?.to_vec(), flags, Some(id)));
            if constraints {
                let min_offset = r.u64()?;
                let max_offset = r.u64()?;
                ext.push(Ext {
                    min_offset,
                    max_offset: (max_offset != u64::MAX).then_some(max_offset),
                    min_length: r.u64()?,
                    edit_distance: r.u32()?,
                    hamming_distance: r.u32()?,
                });
            }
        }
        (compiled || r.0.is_empty()).then_some((patterns, ext, literal))
    };
    let (patterns, ext, literal) = decode().ok_or(Error::from(-1))?;
    if compiled {
        return restore_tables(r, patterns, mode).ok_or(Error::from(-1));
    }
    // Mode and extension count have already been checked above.
    Program::build(patterns, mode, ext, literal).map(CompiledDatabase)
}

#[inline(never)]
fn restore_tables(
    mut r: Reader<'_>,
    patterns: Vec<Pattern>,
    mode: ScanMode,
) -> Option<CompiledDatabase> {
    let stream = mode.contains(ScanMode::STREAM);
    let n = patterns.len();
    let mut ids = (!Program::ordered_ids(&patterns)).then(HashMap::new);
    let mut slots = Vec::with_capacity(n);
    for (index, p) in patterns.iter().enumerate() {
        if p.flags.intersects(Flag::COMBINATION | Flag::SOM_LEFTMOST) || p.expression.contains(&0) {
            return None;
        }
        super::info::validate_flags(p.flags, mode, false, p.expression.is_empty()).ok()?;
        let slot = match &mut ids {
            None => index,
            Some(ids) => *ids.entry(p.id?).or_insert(index),
        };
        if (patterns[slot].flags ^ p.flags).intersects(Flag::SINGLEMATCH | Flag::QUIET) {
            return None;
        }
        if stream && (slot != index || p.flags.intersects(Flag::SINGLEMATCH | Flag::QUIET)) {
            return None;
        }
        slots.push(slot);
    }
    let minimum_width = r.u32()? as usize;
    let mut engine = Limex::read_snapshot(&mut r, n)?;
    if minimum_width > engine.positions() {
        return None;
    }
    let groups = match r.u8()? {
        0 if !stream => None,
        tag @ (1 | 2) if engine.can_select() && (!stream || tag == 2) => Some(
            Groups::read_snapshot(&mut r, n, &mut engine, tag == 2, stream)?,
        ),
        _ => return None,
    };
    if stream {
        engine.read_seeded(&mut r, groups.as_ref()?.always_on())?;
    } else {
        engine.configure_final_lf(&patterns, &slots);
    }
    if !r.0.is_empty() {
        return None;
    }
    let direct = stream
        || engine.static_table()
            && slots.iter().enumerate().all(|(i, &s)| i == s)
            && patterns
                .iter()
                .all(|p| !p.flags.contains(Flag::SINGLEMATCH));
    let mut indices: Vec<_> = (0..n).map(super::report::Index::new).collect();
    let classes = !stream
        && engine.order_classes(
            &patterns,
            &slots,
            &mut indices,
            groups.as_ref().and_then(|g| g.roots.as_deref()),
        );
    let mut program = Program {
        single_eligible: [0; 2],
        shared: None,
        checksum: Default::default(),
        binding: None,
        engine: Engine::Limex(Box::new(engine)),
        mode,
        ext: Vec::new(),
        literal: false,
        horizon: if mode.contains(ScanMode::SOM_SMALL) {
            1 << 16
        } else if mode.contains(ScanMode::SOM_MEDIUM) {
            1 << 32
        } else {
            u64::MAX
        },
        floating: None,
        groups: groups.map(Box::new),
        minimum_width,
        block_limit: 0,
        anchored: Default::default(),
        patterns,
        indices,
        slots,
        reports: if classes {
            super::report::Plan::Classes
        } else if direct {
            super::report::Plan::Direct
        } else {
            super::report::Plan::Offsets
        },
        logic: Default::default(),
    };
    program.single_eligible = program.compute_single_eligible();
    Some(CompiledDatabase(Arc::new(program)))
}

#[cfg(test)]
mod tests;
