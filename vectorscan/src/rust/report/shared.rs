//! Identical expressions with independent report IDs can share one machine.
//! Keep the declaration order for source archives and compilation errors,
//! and a contiguous ID list for the hot path.

use crate::{Error, Flag, Pattern, Scan};
use std::collections::{HashMap, HashSet};
use std::mem::size_of_val;

#[derive(Debug)]
pub(in crate::rust) struct Shared {
    // (internal report index, caller's ID) in original declaration order.
    sources: Box<[(u32, u32)]>,
    // ID lists are concatenated in internal report order.
    ids: Box<[u32]>,
    ends: Box<[u32]>,
}

impl Shared {
    pub(in crate::rust) fn plan(patterns: &[Pattern], ordered: bool) -> Option<Box<Self>> {
        // A logical combination can refer to an individual external ID.
        // An aliased external ID has its own dedupe and exhaustion policy.
        if patterns.len() < 16 || patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION)) {
            return None;
        }
        let mut map = HashMap::new();
        let mut sources = Vec::with_capacity(patterns.len());
        let mut ends = Vec::new();
        for p in patterns {
            let key = (p.expression.as_slice(), p.flags.bits());
            let group = *map.entry(key).or_insert_with(|| {
                let group = ends.len();
                ends.push(0u32);
                group
            });
            ends[group] += 1;
            sources.push((group as u32, p.id.unwrap_or_default()));
        }
        // Skip the indirection when most of the programs are distinct.
        if patterns.len() - ends.len() < patterns.len() / 8 {
            return None;
        }
        if !ordered {
            let mut seen = HashSet::with_capacity(sources.len());
            if sources.iter().any(|&(_, id)| !seen.insert(id)) {
                return None;
            }
        }
        let mut total = 0;
        for count in &mut ends {
            total += std::mem::replace(count, total);
        }
        let mut ids = vec![0; sources.len()];
        for &(group, id) in &sources {
            let end = &mut ends[group as usize];
            ids[*end as usize] = id;
            *end += 1;
        }
        Some(Box::new(Self {
            sources: sources.into_boxed_slice(),
            ids: ids.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        }))
    }

    pub(in crate::rust) fn representatives(&self, patterns: Vec<Pattern>) -> Vec<Pattern> {
        let mut unique = Vec::with_capacity(self.ends.len());
        for (mut pattern, &(group, _)) in patterns.into_iter().zip(self.sources.iter()) {
            if group as usize == unique.len() {
                pattern.id = Some(group);
                unique.push(pattern);
            }
        }
        unique
    }

    pub(in crate::rust) fn original_error(&self, err: Error) -> Error {
        match err {
            Error::HyperscanCompile(message, id) if id >= 0 => {
                let index = self
                    .sources
                    .iter()
                    .position(|&(group, _)| group == id as u32);
                Error::HyperscanCompile(message, index.map_or(id, |i| i as i32))
            }
            other => other,
        }
    }

    pub(in crate::rust) fn sources(&self) -> &[(u32, u32)] {
        &self.sources
    }

    #[inline]
    pub(in crate::rust) fn deliver(&self, group: u32, mut report: impl FnMut(u32) -> Scan) -> Scan {
        let i = group as usize;
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        for &id in &self.ids[start as usize..self.ends[i] as usize] {
            if matches!(report(id), Scan::Terminate) {
                return Scan::Terminate;
            }
        }
        Scan::Continue
    }

    pub(in crate::rust) fn size(&self) -> usize {
        size_of_val(self)
            + size_of_val(&*self.sources)
            + size_of_val(&*self.ids)
            + size_of_val(&*self.ends)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CompiledDatabase, ScanMode};

    fn bank() -> Vec<Pattern> {
        (0..48)
            .map(|i| {
                Pattern::new(
                    format!("key{}=[a-z]{{2,8}}!", i % 3).into_bytes(),
                    Flag::SINGLEMATCH,
                    Some(50 - i),
                )
            })
            .collect()
    }

    #[test]
    fn independent_ids_preserve_order_stops_and_errors() {
        let mut patterns = bank();
        let db =
            CompiledDatabase::compile(patterns.clone(), vec![], ScanMode::BLOCK, false).unwrap();
        assert_eq!(db.0.patterns.len(), 3);
        let bytes = db.serialize();
        assert_eq!(db.serialized_size(), bytes.len());
        let restored = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(bytes, restored.serialize_source());
        let mut scanner = restored.scanner();
        let expected: Vec<_> = (0..48).step_by(3).map(|i| 50 - i).collect();
        for stop in 1..=expected.len() + 1 {
            let mut hits = Vec::new();
            let status = scanner.scan(b"key0=ab! key0=ab!", |id, _, _, _| {
                hits.push(id);
                if hits.len() == stop {
                    Scan::Terminate
                } else {
                    Scan::Continue
                }
            });
            assert_eq!(hits, &expected[..stop.min(expected.len())]);
            assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
        }
        patterns[36].expression = b"(".to_vec();
        assert!(matches!(
            CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false),
            Err(Error::HyperscanCompile(_, 36))
        ));
    }

    #[test]
    fn stream_expansion_preserves_independent_exhaustion() {
        let db = CompiledDatabase::compile(bank(), vec![], ScanMode::STREAM, false).unwrap();
        let mut scanner = db.scanner();
        let mut hits = vec![];
        let mut emit = |id, _, to, _| {
            hits.push((id, to));
            Scan::Continue
        };
        scanner.scan(b"key0=aa!key", &mut emit);
        let copy = CompiledDatabase::deserialize(&db.serialize_source()).unwrap();
        let mut resumed = copy.expand(&scanner.compress().unwrap()).unwrap();
        resumed.scan(b"1=bc!key0=aa!", &mut emit);
        resumed.finish(&mut emit);
        let expected: Vec<_> = [(0, 8), (1, 16)]
            .into_iter()
            .flat_map(|(n, end)| (n..48).step_by(3).map(move |i| (50 - i, end)))
            .collect();
        assert_eq!(hits, expected);
    }

    #[test]
    fn aliases_are_not_independent() {
        let mut patterns = bank();
        patterns[2].id = patterns[0].id;
        assert!(Shared::plan(&patterns, false).is_none());
    }
}
