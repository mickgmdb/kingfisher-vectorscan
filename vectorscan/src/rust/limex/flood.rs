//! Flood acceleration for a repeating byte or a silent DFA cycle. Like the
//! Vectorscan flood paths, this optimization only consumes a complete,
//! verified run. The scanner still processes the end boundary normally.

use super::Active;

// Compare large spans using the platform's optimized byte comparison. Only
// complete copies of the motif can be skipped, even in the final short span.
pub(super) fn span(data: &[u8], motif: [u8; 8]) -> usize {
    let mut repeated = [0; 256];
    for dest in repeated.as_chunks_mut::<8>().0 {
        dest.copy_from_slice(&motif);
    }
    let mut offset = 0;
    while data.len() - offset >= repeated.len() && data[offset..offset + 256] == repeated {
        offset += 256;
    }
    while data.len() - offset >= 8 && data[offset..offset + 8] == motif {
        offset += 8;
    }
    offset
}

impl Active {
    // With an unchanged active set, a fresh unanchored start cannot replace
    // a leftmost origin preserved by a cycle. Compare live origins only,
    // since inactive slots intentionally retain their previous contents.
    pub(super) fn fixed(&self, before: &Self) -> bool {
        if self.live.len() != before.live.len() {
            return false;
        }
        for &w in &self.live {
            let mut bits = self.bits[w];
            if bits != before.bits[w] {
                return false;
            }
            if self.origins.tracked() {
                while bits != 0 {
                    let pos = w * 64 + bits.trailing_zeros() as usize;
                    if self.origins.get(pos) != before.origins.get(pos) {
                        return false;
                    }
                    bits &= bits - 1;
                }
            }
        }
        true
    }
}
