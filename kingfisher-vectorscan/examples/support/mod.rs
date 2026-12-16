//! Deterministic local inputs shared by the block and stream benchmarks.
use std::{fs, path::Path};

pub fn read(path: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(path).expect("read corpus");
    let mut remaining = bytes.as_slice();
    let mut entries = Vec::new();
    while !remaining.is_empty() {
        let n = u32::from_le_bytes(remaining[..4].try_into().unwrap()) as usize;
        entries.push(remaining[4..4 + n].to_vec());
        remaining = &remaining[4 + n..];
    }
    entries
}

// Retain common packet headers and trailers across successive inputs.
// This exercises workers which would otherwise accumulate transitions
// for packets that have similar framing but different contents.
pub fn changes(data: &[u8], mut visit: impl FnMut(&[u8], usize)) {
    for width in [64, 512, 4096] {
        let mut input = data.to_vec();
        for value in 0..64 {
            for fragment in input.chunks_mut(width) {
                if fragment.len() > 16 {
                    fragment[9] = value;
                }
            }
            visit(&input, width);
        }
    }
}
