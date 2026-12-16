//! Portable streaming subsets. Store no pointers, offsets into sparse
//! lists or hash-table layout. Rebuild each from checked lengths.
use super::*;
use crate::rust::checkpoint::Reader;
use std::sync::Arc;

impl Limex {
    pub(in crate::rust) fn seeded_size(&self) -> Option<usize> {
        let e = self.alphabet.as_ref()?.eager.as_ref()?;
        Some(
            10 + 256
                + 4 * e.spills.len()
                + 3 * e.subsets.len()
                + 4 * e.sparse.len()
                + 2 * e.dense.len(),
        )
    }

    pub(in crate::rust) fn write_seeded(&self, out: &mut Vec<u8>) {
        let alphabet = self.alphabet.as_ref().unwrap();
        let e = alphabet.eager.as_ref().unwrap();
        out.extend_from_slice(&(e.width as u16).to_le_bytes());
        out.extend_from_slice(&(e.subsets.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.spills.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.sparse.len() as u32).to_le_bytes());
        // Express the compact partition in input bytes. The unfiltered
        // alphabet can have different column numbers after restoration.
        out.extend_from_slice(&e.remap);
        for spill in &e.spills {
            out.extend_from_slice(&spill.row.to_le_bytes());
            out.extend_from_slice(&spill.len.to_le_bytes());
        }
        for sub in &e.subsets {
            out.push(sub.context);
            out.extend_from_slice(&sub.len.to_le_bytes());
        }
        let start = out.len();
        out.resize(start + 4 * e.sparse.len(), 0);
        for (chunk, word) in out[start..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&e.sparse)
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let start = out.len();
        out.resize(start + 2 * e.dense.len(), 0);
        for (chunk, word) in out[start..].as_chunks_mut::<2>().0.iter_mut().zip(&e.dense) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }

    pub(in crate::rust) fn read_seeded(
        &mut self,
        r: &mut Reader<'_>,
        always: &[bool],
    ) -> Option<()> {
        // Finish the position table before allocating DFA rows so the
        // flat and packed exceptions never coexist with dense storage.
        self.compress_exceptions();
        let alphabet = self.alphabet.as_ref()?;
        let width = usize::from(r.u16()?);
        let rows = usize::from(r.u16()?);
        let extra = usize::from(r.u16()?);
        let words = r.count(SPARSE_WORD_LIMIT, 4)?;
        if !(1..=alphabet.width).contains(&width)
            || !(EMPTY_ROWS..=row_limit(width)).contains(&rows)
            || rows + extra > ROW_LIMIT
            || 256 + 4 * extra + 3 * rows + 4 * words + 2 * rows * width != r.0.len()
        {
            return None;
        }
        let mut remap = [0; 256];
        let mut seen = [false; 256];
        let mut contexts = [0; 256];
        let mut count = 0;
        for (b, &full) in alphabet.remap.iter().enumerate() {
            let small = r.u8()?;
            let i = usize::from(small);
            let full = usize::from(full);
            if i > count || i >= width || (seen[full] && remap[full] != small) {
                return None;
            }
            if i == count {
                contexts[i] = context(b as u8);
                count += 1;
            }
            if contexts[i] != context(b as u8) {
                return None;
            }
            remap[full] = small;
            seen[full] = true;
        }
        if count != width {
            return None;
        }
        let mut spills = Vec::with_capacity(extra);
        let mut subsets = Vec::with_capacity(rows);
        let mut offset = 0u32;
        for _ in 0..extra {
            let row = r.u16()?;
            let len = r.u16()?;
            if row as usize >= rows {
                return None;
            }
            spills.push(Spill { row, len, offset });
            offset += u32::from(len);
        }
        for i in 0..rows {
            let context = r.u8()?;
            let len = r.u16()?;
            if context as usize >= EMPTY_ROWS
                || (i < EMPTY_ROWS && (i != context as usize || len != 0))
                || (i >= EMPTY_ROWS && len == 0)
            {
                return None;
            }
            subsets.push(Subset {
                core: UNKNOWN,
                context,
                len,
                offset,
                live: 0,
                accepts: Some(false),
            });
            offset += u32::from(len);
        }
        if offset as usize != words {
            return None;
        }
        let sparse: Vec<u32> = r
            .take(words * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect();
        // A sparse list may activate only always-on roles, and each word
        // may occur at most once in a given subset or split successor.
        let mut allowed = self.position_mask(always);
        let mut stamps = vec![0; allowed.len()];
        for (id, spill) in spills.iter().enumerate() {
            let start = spill.offset as usize;
            check_words(
                &sparse[start..start + spill.len as usize],
                &allowed,
                &mut stamps,
                id + 1,
                0,
            )?;
        }
        // Precomputed transitions never issue reports. Exclude every
        // position with any accepting edge from the dense cores.
        for (i, mask) in allowed.iter_mut().enumerate() {
            let mut bits = self.words[i].exception & *mask;
            while bits != 0 {
                let bit = bits.trailing_zeros();
                if self
                    .outgoing(i * 64 + bit as usize)
                    .iter()
                    .any(|e| e.dest & ACCEPT != 0)
                {
                    *mask &= !(1 << bit);
                }
                bits &= bits - 1;
            }
        }
        let mut index = KeyMap::with_capacity_and_hasher(rows, Default::default());
        for (id, sub) in subsets.iter_mut().enumerate().skip(EMPTY_ROWS) {
            let (live, key) = check_words(
                sub.data(&sparse),
                &allowed,
                &mut stamps,
                extra + id + 1,
                sub.context,
            )?;
            sub.live = live;
            index.insert(key, id as u16);
        }
        drop(stamps);
        drop(allowed);
        let mut targets = vec![[u8::MAX; 2]; rows.max(extra)];
        for (pair, sub) in targets.iter_mut().zip(&subsets) {
            pair[0] = sub.context;
        }
        for (pair, spill) in targets.iter_mut().zip(&spills) {
            pair[1] = subsets[spill.row as usize].context;
        }
        // An absent subset or spill has the invalid context u8::MAX.
        // All real contexts come from context(byte).
        let dense: Vec<_> = r
            .take(width * rows * 2)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        for row in dense.chunks_exact(width) {
            for (&dest, &expected) in row.iter().zip(&contexts) {
                let pair = targets.get((dest & !SPLIT) as usize)?;
                if pair[usize::from(dest >= SPLIT)] != expected {
                    return None;
                }
            }
        }
        self.alphabet.as_mut()?.eager = Some(Arc::new(Eager::new(
            spills,
            dense,
            width,
            std::array::from_fn(|b| remap[usize::from(alphabet.remap[b])]),
            subsets,
            sparse,
            index,
        )));
        Some(())
    }
}

// A zero low mask introduces a full 64-bit word. A nonzero mask
// stores up to 13 bits shifted by an explicit six-bit position.
fn check_words(
    words: &[u32],
    allowed: &[u64],
    stamps: &mut [usize],
    id: usize,
    context: u8,
) -> Option<(u16, u64)> {
    let mut words = words.iter();
    let mut live = 0;
    let mut key = u64::from(context);
    while let Some(&header) = words.next() {
        let w = (header >> 19) as usize;
        let mask = u64::from(header & 0x1fff);
        let shift = (header >> 13) & 63;
        let bits = if mask == 0 {
            if shift != 0 {
                return None;
            }
            let bits = u64::from(*words.next()?) | (u64::from(*words.next()?) << 32);
            if bits == 0 || bits >> bits.trailing_zeros() < 1 << 13 {
                return None;
            }
            bits
        } else {
            if mask & 1 == 0 || (mask << shift) >> shift != mask {
                return None;
            }
            mask << shift
        };
        if bits & !*allowed.get(w)? != 0 || stamps[w] == id {
            return None;
        }
        stamps[w] = id;
        live += 1;
        key = fingerprint(key, w, bits);
    }
    Some((live, key))
}
