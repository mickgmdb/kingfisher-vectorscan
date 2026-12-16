//! Adapter between the inline helper signatures and packed Rust vectors.
//! All memory pointers from the C++ fixture denote at least N bytes except
//! for partial loads and stores, where the last argument gives their size,
//! and 128-bit broadcasts, which take one 16-byte input block.
use super::shufti::ByteVector;
use std::slice::from_raw_parts;

#[repr(u8)]
enum Op {
    Load,
    Store,
    Fill,
    And,
    Or,
    Xor,
    Not,
    AndNot,
    Diff,
    Diff32,
    Diff64,
    Test,
    Set,
    Clear,
    ShiftBytes,
    Shift32,
    Shift64,
    Max,
    Min,
    AddSat,
    Sub,
    Mask,
    Equal,
    Shuffle,
    Align,
    Nonzero,
    Low64,
    Fill32,
    Shift128,
    Fill128,
}

#[no_mangle]
unsafe extern "C" fn rust_vector(
    n: usize,
    op: Op,
    a: *const u8,
    b: *const u8,
    out: *mut u8,
    arg: i32,
) -> u64 {
    match n {
        16 => apply::<16>(op, a, b, out, arg),
        32 => apply::<32>(op, a, b, out, arg),
        48 => apply::<48>(op, a, b, out, arg),
        64 => apply::<64>(op, a, b, out, arg),
        _ => panic!("unknown vector width"),
    }
}

unsafe fn apply<const N: usize>(op: Op, a: *const u8, b: *const u8, out: *mut u8, arg: i32) -> u64 {
    // Copy inputs first. For set/clear the caller supplies the same address
    // for input and output. Unaligned inputs and outputs are permitted.
    let read = |p: *const u8| {
        if p.is_null() {
            ByteVector::<N>::splat(0)
        } else {
            ByteVector::load(from_raw_parts(p, N))
        }
    };
    let mut x = match op {
        Op::Load => ByteVector::<N>::load(from_raw_parts(a, arg as usize)),
        Op::Fill128 => ByteVector::<N>::broadcast_128(a.cast::<[u8; 16]>().read_unaligned()),
        _ => read(a),
    };
    let y = read(b);
    let result = match op {
        Op::Load | Op::Fill128 => x,
        Op::Store => {
            x.0.as_ptr()
                .copy_to_nonoverlapping(out, (arg as usize).min(N));
            return 0;
        }
        Op::Fill => ByteVector::splat(arg as u8),
        Op::Fill32 => ByteVector(std::array::from_fn(|i| arg.to_ne_bytes()[i % 4])),
        Op::And => x & y,
        Op::Or => x | y,
        Op::Xor => x ^ y,
        Op::Not => !x,
        Op::AndNot => !x & y,
        Op::Diff => return (x != y) as u64,
        Op::Nonzero => return (x != ByteVector::splat(0)) as u64,
        Op::Diff32 => return x.differences32(y),
        Op::Diff64 => return x.differences64(y),
        Op::Test => return x.test(arg as usize) as u64,
        Op::Set | Op::Clear => {
            x.set(arg as usize, matches!(op, Op::Set));
            x
        }
        Op::ShiftBytes => x.shift_bytes(arg),
        Op::Shift32 => x.shift32(arg),
        Op::Shift64 => x.shift64(arg),
        Op::Shift128 => x.shift128(arg),
        Op::Max => x.zip(y, u8::max),
        Op::Min => x.zip(y, u8::min),
        Op::AddSat => x.zip(y, u8::saturating_add),
        Op::Sub => x.zip(y, u8::wrapping_sub),
        Op::Mask => return x.movemask(),
        Op::Equal => x.equal(y),
        Op::Shuffle => x.shuffle(y),
        Op::Align => x.align(y, arg as usize),
        Op::Low64 => return u64::from_le_bytes(x.0[..8].try_into().unwrap()),
    };
    result.0.as_ptr().copy_to_nonoverlapping(out, N);
    0
}

#[no_mangle]
extern "C" fn validateMask(data: u64, valid: u64, mask: u64, cmp: u64, neg: u64) -> i32 {
    let bytes = |x: u64| ByteVector(x.to_le_bytes());
    bytes(data).validate(
        bytes(valid).movemask(),
        bytes(mask),
        bytes(cmp),
        bytes(neg).movemask(),
    ) as i32
}

#[no_mangle]
extern "C" fn rust_validate32(
    data: &[u8; 32],
    valid: u32,
    mask: &[u8; 32],
    cmp: &[u8; 32],
    neg: u32,
) -> i32 {
    ByteVector(*data).validate(
        valid as u64,
        ByteVector(*mask),
        ByteVector(*cmp),
        neg as u64,
    ) as i32
}

macro_rules! loadval {
    ($normal:ident,$checked:ident,$ty:ty) => {
        #[no_mangle]
        unsafe extern "C" fn $normal(p: *const u8, _lo: *const u8, _hi: *const u8) -> $ty {
            p.cast::<$ty>().read_unaligned()
        }
        #[no_mangle]
        unsafe extern "C" fn $checked(p: *const u8, lo: *const u8, hi: *const u8) -> $ty {
            let start = (lo as usize).saturating_sub(p as usize);
            let end = (hi as usize)
                .saturating_sub(p as usize)
                .min(std::mem::size_of::<$ty>());
            if start >= end {
                return 0;
            }
            let data = from_raw_parts(p.wrapping_add(start), end - start);
            <$ty>::from_le_bytes(ByteVector::load_window(data, start).0)
        }
    };
}
loadval!(lv_u16, lv_u16_ce, u16);
loadval!(lv_u64a, lv_u64a_ce, u64);
