// Copyright (c) 2015-2017 Intel Corporation
// Copyright (c) 2020-2023 VectorCamp PC
// Copyright (c) 2021, 2023 Arm Limited
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Variable-width byte searches from nfa/shufti_sve.hpp and nfa/vermicelli_sve.h. Use the current
//! thread's vector length, including non-power-of-two lengths. Predicate
//! registers exclude lanes outside the input for both loads and comparisons.
use super::Shufti;

// The kernel leaves one byte per candidate in z3. Compare it to zero
// and extract the first or last matching lane. Use assembler conditionals to
// specialize each direction and predicate outside the search loop.
macro_rules! scan {
    ($data:ident, $len:expr, $reverse:literal, $zero:literal,
     [$($init:expr),+], [$($body:expr),+], [$($groups:expr),*], $($reg:ident = $input:expr),+) => {{
        let len = $len;
        let result: usize;
        // SAFETY: Both callers require SVE. p0 limits active candidates to
        // [at, min(at + VL, end)). The reverse loop shrinks the prefix and
        // saturates at zero. Forward groups only use ptrue after proving
        // that four complete vectors fit the candidate bound. z0..z6
        // and z16..z23 alias the corresponding v registers. No FFR,
        // memory or stack updates are made.
        unsafe {
            std::arch::asm!(
                $($init,)+
                "mov {end}, {len}",
                "mov {at}, xzr",
                concat!(".if ", $reverse),
                "cntb {width}",
                "index z5.b, #0, #1",
                ".endif",
                "2:",
                concat!(".if ", $reverse),
                "subs {at}, {end}, {width}",
                "csel {at}, {at}, xzr, hs",
                ".endif",
                "whilelo p0.b, {at}, {end}",
                $($body,)+
                concat!(".if ", $zero),
                "cmpeq p1.b, p0/z, z3.b, #0",
                ".else",
                "cmpne p1.b, p0/z, z3.b, #0",
                ".endif",
                "b.any 3f",
                concat!(".if ", $reverse),
                "mov {end}, {at}",
                "cbnz {end}, 2b",
                ".else",
                "incb {at}",
                $($groups,)*
                "cmp {at}, {end}",
                "b.lo 2b",
                ".endif",
                "mov {result}, {len}",
                "b 4f",
                "3:",
                concat!(".if ", $reverse),
                // SVE has at most 256 byte lanes, so each index fits in u8.
                "lastb {result:w}, p1, z5.b",
                ".else",
                "brkb p2.b, p0/z, p1.b",
                "cntp {result}, p0, p2.b",
                ".endif",
                "add {result}, {at}, {result}",
                "4:",
                $($reg = in(reg) $input,)+
                base = in(reg) $data.as_ptr(), len = in(reg) len,
                at = out(reg) _, end = out(reg) _, width = out(reg) _,
                result = out(reg) result,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("p0") _, out("p1") _, out("p2") _, out("p3") _,
                options(nostack, readonly)
            );
        }
        (result < len).then_some(result)
    }};
}

#[target_feature(enable = "sve")]
pub(super) unsafe fn search<const VERIFY: bool, const REVERSE: bool>(
    class: &Shufti,
    data: &[u8],
) -> Option<usize> {
    // VL16 limits both table loads to the two 16-byte arrays.
    macro_rules! run {
        ($reverse:literal, $verify:literal, $truffle:literal) => {
            scan!(
                data,
                data.len(),
                $reverse,
                $verify,
                [
                    "ptrue p3.b, vl16",
                    "ld1b {{z0.b}}, p3/z, [{lo}]",
                    "ld1b {{z1.b}}, p3/z, [{hi}]"
                ],
                [
                    "ld1b {{z2.b}}, p0/z, [{base}, {at}]",
                    "mov z3.d, z2.d",
                    "and z3.b, z3.b, #0xf",
                    concat!(".if ", $truffle),
                    // Bit seven selects the table. Bits four through six
                    // select the required bit of the retrieved byte.
                    "cmplt p2.b, p0/z, z2.b, #0",
                    "tbl z4.b, {{z1.b}}, z3.b",
                    "tbl z3.b, {{z0.b}}, z3.b",
                    "sel z3.b, p2, z4.b, z3.b",
                    "lsr z2.b, z2.b, #4",
                    "and z2.b, z2.b, #7",
                    "mov z4.b, #1",
                    "lsl z4.b, p0/m, z4.b, z2.b",
                    ".else",
                    // Shufti intersects the low and high nibble buckets.
                    "lsr z2.b, z2.b, #4",
                    "tbl z3.b, {{z0.b}}, z3.b",
                    "tbl z4.b, {{z1.b}}, z2.b",
                    ".endif",
                    "and z3.d, z3.d, z4.d"
                ],
                [],
                lo = class.lo.as_ptr(),
                hi = class.hi.as_ptr()
            )
        };
    }
    match (REVERSE, VERIFY, class.truffle) {
        (false, false, false) => run!(0, 0, 0),
        (false, false, true) => run!(0, 0, 1),
        (false, true, false) => run!(0, 1, 0),
        (false, true, true) => run!(0, 1, 1),
        (true, false, false) => run!(1, 0, 0),
        (true, false, true) => run!(1, 0, 1),
        (true, true, false) => run!(1, 1, 0),
        (true, true, true) => run!(1, 1, 1),
    }
}

#[target_feature(enable = "sve")]
pub(super) unsafe fn literal<const REVERSE: bool>(
    data: &[u8],
    value: [u8; 2],
    mask: [u8; 2],
    pair: bool,
    negate: bool,
) -> Option<usize> {
    // The second load is offset by one byte. Exclude the partial pair
    // at the end even for reverse scans and for the last predicated load.
    let count = data.len().checked_sub(usize::from(pair))?;
    macro_rules! run {
        ($reverse:literal, $zero:literal, $pair:literal) => {
            scan!(
                data,
                count,
                $reverse,
                $zero,
                [
                    "dup z0.b, {a:w}",
                    "dup z1.b, {ma:w}",
                    concat!(".if ", $pair),
                    "dup z4.b, {b:w}",
                    "dup z6.b, {mb:w}",
                    ".endif"
                ],
                [
                    "ld1b {{z2.b}}, p0/z, [{base}, {at}]",
                    "and z2.d, z2.d, z1.d",
                    "eor z3.d, z2.d, z0.d",
                    concat!(".if ", $pair),
                    "ld1b {{z2.b}}, p0/z, [{next}, {at}]",
                    "and z2.d, z2.d, z6.d",
                    "eor z2.d, z2.d, z4.d",
                    "orr z3.d, z3.d, z2.d",
                    ".endif"
                ],
                [
                    // Resolve nearby hits directly, including the initial
                    // group for Noodle's dense-key handoff.
                    "cmp {at}, #64",
                    "b.lo 6f",
                    "cntb {width}, all, mul #4",
                    "add {result}, {at}, {width}",
                    "cmp {result}, {end}",
                    "b.hi 6f",
                    // In pair mode the limit excludes the incomplete final
                    // candidate. Use the address of the last full group
                    // as the upper bound for the four unpredicated loads.
                    "sub {width}, {end}, {width}",
                    "add {width}, {base}, {width}",
                    "add {end}, {base}, {at}",
                    "add {result}, {next}, {at}",
                    "ptrue p0.b",
                    "5:",
                    "ld1b {{z16.b}}, p0/z, [{end}, #0, mul vl]",
                    "ld1b {{z17.b}}, p0/z, [{end}, #1, mul vl]",
                    "ld1b {{z18.b}}, p0/z, [{end}, #2, mul vl]",
                    "ld1b {{z19.b}}, p0/z, [{end}, #3, mul vl]",
                    "and z16.d, z16.d, z1.d",
                    "and z17.d, z17.d, z1.d",
                    "and z18.d, z18.d, z1.d",
                    "and z19.d, z19.d, z1.d",
                    "eor z16.d, z16.d, z0.d",
                    "eor z17.d, z17.d, z0.d",
                    "eor z18.d, z18.d, z0.d",
                    "eor z19.d, z19.d, z0.d",
                    concat!(".if ", $pair),
                    "ld1b {{z20.b}}, p0/z, [{result}, #0, mul vl]",
                    "ld1b {{z21.b}}, p0/z, [{result}, #1, mul vl]",
                    "ld1b {{z22.b}}, p0/z, [{result}, #2, mul vl]",
                    "ld1b {{z23.b}}, p0/z, [{result}, #3, mul vl]",
                    "and z20.d, z20.d, z6.d",
                    "and z21.d, z21.d, z6.d",
                    "and z22.d, z22.d, z6.d",
                    "and z23.d, z23.d, z6.d",
                    "eor z20.d, z20.d, z4.d",
                    "eor z21.d, z21.d, z4.d",
                    "eor z22.d, z22.d, z4.d",
                    "eor z23.d, z23.d, z4.d",
                    "orr z16.d, z16.d, z20.d",
                    "orr z17.d, z17.d, z21.d",
                    "orr z18.d, z18.d, z22.d",
                    "orr z19.d, z19.d, z23.d",
                    ".endif",
                    concat!(".if ", $zero),
                    // The lane minimum is zero iff some input matched.
                    // For a negated byte, OR detects any nonzero mismatch.
                    "umin z16.b, p0/m, z16.b, z17.b",
                    "umin z18.b, p0/m, z18.b, z19.b",
                    "umin z16.b, p0/m, z16.b, z18.b",
                    "cmpeq p1.b, p0/z, z16.b, #0",
                    ".else",
                    "orr z16.d, z16.d, z17.d",
                    "orr z18.d, z18.d, z19.d",
                    "orr z16.d, z16.d, z18.d",
                    "cmpne p1.b, p0/z, z16.b, #0",
                    ".endif",
                    "b.any 7f",
                    "addvl {end}, {end}, #4",
                    "addvl {result}, {result}, #4",
                    "cmp {end}, {width}",
                    "b.ls 5b",
                    "7:",
                    // Let the ordinary ordered loop locate the exact
                    // candidate or check the remaining partial group.
                    "sub {at}, {end}, {base}",
                    "mov {end}, {len}",
                    "6:"
                ],
                next = data.as_ptr().wrapping_add(1),
                a = u32::from(value[0]),
                ma = u32::from(mask[0]),
                b = u32::from(value[1]),
                mb = u32::from(mask[1])
            )
        };
    }
    match (REVERSE, pair, negate) {
        (false, true, _) => run!(0, 1, 1),
        (false, false, true) => run!(0, 0, 0),
        (false, false, false) => run!(0, 1, 0),
        (true, true, _) => run!(1, 1, 1),
        (true, false, true) => run!(1, 0, 0),
        (true, false, false) => run!(1, 1, 0),
    }
}
