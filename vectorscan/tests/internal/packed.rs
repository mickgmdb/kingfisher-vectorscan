//! Test-only wrappers around Rust's packed masks and scalar bit intrinsics.
use super::shufti::{bits, ByteVector};
use std::slice::{from_raw_parts, from_raw_parts_mut};

#[no_mangle]
extern "C" fn pext32(x: u32, m: u32) -> u32 {
    bits::extract(x as u64, m as u64) as u32
}
#[no_mangle]
extern "C" fn pext64(x: u64, m: u64) -> u64 {
    bits::extract(x, m)
}
#[no_mangle]
extern "C" fn pdep32(x: u32, m: u32) -> u32 {
    bits::deposit(x as u64, m as u64) as u32
}
#[no_mangle]
extern "C" fn pdep64(x: u64, m: u64) -> u64 {
    bits::deposit(x, m)
}
#[no_mangle]
extern "C" fn bf64_set(field: &mut u64, i: u32) -> u8 {
    let old = *field;
    *field |= 1 << i;
    (old == *field) as u8
}
#[no_mangle]
extern "C" fn bf64_unset(field: &mut u64, i: u32) {
    *field &= !(1 << i);
}
#[no_mangle]
extern "C" fn bf64_iterate(bits: u64, begin: u32) -> u32 {
    let word = bits
        & u64::MAX
            .checked_shl(begin.wrapping_add(1))
            .unwrap_or_default();
    if word == 0 {
        u32::MAX
    } else {
        word.trailing_zeros()
    }
}

#[no_mangle]
unsafe extern "C" fn packed_extract(n: usize, x: *const u8, p: *const u8, c: *const u8) -> u32 {
    unsafe fn apply<const N: usize>(x: *const u8, p: *const u8, c: *const u8) -> u32 {
        let v = |ptr| ByteVector::<N>::load(from_raw_parts(ptr, N));
        v(x).packed_extract(v(p), v(c)) as u32
    }
    match n {
        16 => apply::<16>(x, p, c),
        32 => apply::<32>(x, p, c),
        64 => apply::<64>(x, p, c),
        _ => unreachable!(),
    }
}

#[no_mangle]
unsafe extern "C" fn mask128(x: &[u64; 2], m: &[u64; 2], out: *mut [u64; 2], expand: bool) {
    let op = if expand { bits::deposit } else { bits::extract };
    out.write(std::array::from_fn(|i| op(x[i], m[i])));
}

fn byte_count(widths: &[u32]) -> usize {
    widths
        .iter()
        .map(|&b| b as usize)
        .sum::<usize>()
        .div_ceil(8)
}

macro_rules! scalar {
    ($ty:ty,$pop:ident,$clz:ident,$ctz:ident,$rank:ident,$lsb:ident,$msb:ident,$pack:ident,$unpack:ident,
        $partial_load:ident,$partial_store:ident,$test:ident,$clear:ident) => {
        #[no_mangle]
        extern "C" fn $pop(x: $ty) -> u32 {
            x.count_ones()
        }
        #[no_mangle]
        extern "C" fn $clz(x: $ty) -> u32 {
            x.leading_zeros()
        }
        #[no_mangle]
        extern "C" fn $ctz(x: $ty) -> u32 {
            x.trailing_zeros()
        }
        #[no_mangle]
        extern "C" fn $rank(mask: $ty, bit: u32) -> u32 {
            (mask & ((1 << bit) - 1)).count_ones()
        }
        #[no_mangle]
        extern "C" fn $lsb(x: &mut $ty) -> u32 {
            let i = x.trailing_zeros();
            *x &= *x - 1;
            i
        }
        #[no_mangle]
        extern "C" fn $msb(x: &mut $ty) -> u32 {
            let i = <$ty>::BITS - 1 - x.leading_zeros();
            *x &= !(1 << i);
            i
        }
        #[no_mangle]
        extern "C" fn $test(x: $ty, i: u32) -> u8 {
            ((x >> i) & 1) as u8
        }
        #[no_mangle]
        extern "C" fn $clear(x: &mut $ty, i: u32) {
            *x &= !(1 << i);
        }
        #[no_mangle]
        unsafe extern "C" fn $partial_load(input: *const u8, len: u32) -> $ty {
            <$ty>::from_le_bytes(ByteVector::load(from_raw_parts(input, len as usize)).0)
        }
        #[no_mangle]
        unsafe extern "C" fn $partial_store(out: *mut u8, x: $ty, len: u32) {
            let data = x.to_le_bytes();
            data.as_ptr().copy_to_nonoverlapping(out, len as usize);
        }
        #[no_mangle]
        unsafe extern "C" fn $pack(out: *mut u8, x: *const $ty, widths: *const u32, n: u32) {
            let widths = from_raw_parts(widths, n as usize);
            let len = byte_count(widths);
            if len != 0 {
                out.write_bytes(0, len);
                bits::pack(
                    from_raw_parts(x, n as usize),
                    widths,
                    from_raw_parts_mut(out, len),
                )
                .unwrap();
            }
        }
        #[no_mangle]
        unsafe extern "C" fn $unpack(out: *mut $ty, input: *const u8, widths: *const u32, n: u32) {
            let widths = from_raw_parts(widths, n as usize);
            let len = byte_count(widths);
            let data = if len == 0 {
                &[][..]
            } else {
                from_raw_parts(input, len)
            };
            out.write_bytes(0, n as usize);
            bits::unpack(data, widths, from_raw_parts_mut(out, n as usize)).unwrap();
        }
    };
}
scalar!(
    u32,
    popcount32,
    clz32,
    ctz32,
    rank_in_mask32,
    findAndClearLSB_32,
    findAndClearMSB_32,
    pack_bits_32,
    unpack_bits_32,
    partial_load_u32,
    partial_store_u32,
    testbit_u32,
    clearbit_u32
);
scalar!(
    u64,
    popcount64,
    clz64,
    ctz64,
    rank_in_mask64,
    findAndClearLSB_64,
    findAndClearMSB_64,
    pack_bits_64,
    unpack_bits_64,
    partial_load_u64a,
    partial_store_u64a,
    testbit_u64a,
    clearbit_u64a
);

#[no_mangle]
unsafe extern "C" fn state_bits(
    n: usize,
    out: *mut u8,
    x: *const u8,
    mask: *const u8,
    bytes: u32,
    expand: bool,
) {
    let mask = from_raw_parts(mask, n);
    let len = if bytes != 0 {
        bytes as usize
    } else {
        mask.iter()
            .map(|b| b.count_ones() as usize)
            .sum::<usize>()
            .div_ceil(8)
    };
    if expand {
        out.write_bytes(0, n);
        bits::expand(from_raw_parts(x, len), mask, from_raw_parts_mut(out, n)).unwrap();
    } else {
        out.write_bytes(0, len);
        let dest = from_raw_parts_mut(out, len);
        bits::compress(from_raw_parts(x, n), mask, dest).unwrap();
    }
}
