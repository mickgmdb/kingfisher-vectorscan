// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! McClellan16 wide states, as emitted by mcclellancompile.cpp. A
//! native stream remembers a chain head and an offset. Expand that pair
//! into one ordinary DFA state, so scans and checkpoints do not need
//! another state representation.

use super::{u32_at, word};

struct Chain<'a> {
    symbols: &'a [u8],
    transitions: &'a [u8],
}

pub(super) struct Wide<'a> {
    chains: Vec<Chain<'a>>,
    // Only full rows, Sherman rows and chain heads can be destinations.
    // The unaddressable internal states follow the heads in native IDs.
    mapping: Vec<u16>,
}

impl<'a> Wide<'a> {
    pub(super) fn parse(
        data: &'a [u8],
        count: usize,
        regular: usize,
        full: usize,
        stride: usize,
        remap: &[u8; 256],
    ) -> Option<Self> {
        let n = word(data, 2)?;
        let extra = count.checked_sub(regular)?;
        // A long run is cheap to encode. Limit its dense expansion to
        // 2 MiB even when the alphabet uses the maximum stride.
        if data.first()? != &2 || n == 0 || n > extra / 8 || extra * stride > 1 << 20 {
            return None;
        }
        let alpha = 1 + usize::from(*remap.iter().max()?);
        let mut columns = [false; 256];
        for &col in remap {
            columns[col as usize] = true;
        }
        if alpha > stride || columns[..alpha].contains(&false) {
            return None;
        }
        let mut chains = Vec::with_capacity(n);
        let mut mapping: Vec<_> = (0..regular)
            .map(|q| {
                if q < full {
                    q as u16
                } else {
                    (q + extra) as u16
                }
            })
            .collect();
        let mut row = full;
        let mut cursor = 4 + 4 * n;
        for j in 0..n {
            // The index is in native head order, and entries are packed
            // with only the symbol list rounded up to an even length.
            if u32_at(data, 4 + 4 * j)? as usize != cursor {
                return None;
            }
            let width = word(data, cursor)?;
            if width < 8 || row + width > full + extra {
                return None;
            }
            cursor += 2;
            let symbols = data.get(cursor..cursor + width)?;
            if symbols.iter().any(|&b| b as usize >= alpha) {
                return None;
            }
            cursor += width.next_multiple_of(2);
            let end = cursor + 2 * (1 + alpha);
            let transitions = data.get(cursor..end)?;
            mapping.push(row as u16);
            chains.push(Chain {
                symbols,
                transitions,
            });
            row += width;
            cursor = end;
        }
        if row != full + extra || cursor.next_multiple_of(16) != data.len() {
            return None;
        }
        Some(Self { chains, mapping })
    }

    pub(super) fn map(&self, state: usize) -> Option<u16> {
        self.mapping.get(state).copied()
    }

    pub(super) fn append(
        &self,
        rows: &mut Vec<u16>,
        stride: usize,
        edge: impl Fn(u16) -> Option<u16>,
    ) -> Option<()> {
        // doWide16 consumes a mismatching byte and selects trans[1+col]
        // regardless of position. Only completing the chain uses trans[0].
        let mut fallback = vec![0; stride];
        for chain in &self.chains {
            let success = edge(word(chain.transitions, 0)? as u16)?;
            for (to, bytes) in fallback
                .iter_mut()
                .zip(chain.transitions.get(2..)?.as_chunks::<2>().0)
            {
                *to = edge(u16::from_le_bytes(*bytes))?;
            }
            for (i, &symbol) in chain.symbols.iter().enumerate() {
                let base = rows.len();
                rows.extend_from_slice(&fallback);
                rows[base + usize::from(symbol)] = if i + 1 == chain.symbols.len() {
                    success
                } else {
                    u16::try_from(base / stride + 1).ok()?
                };
            }
        }
        Some(())
    }
}
