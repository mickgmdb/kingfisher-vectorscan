//! Test-only C ABI for the existing Vectorscan internal GoogleTest objects.
//! The release crate has no C++ dependency or exported symbols for these calls.
#![allow(dead_code)]
mod database;
#[cfg(debug_fixtures)]
mod fdr;
#[cfg(debug_fixtures)]
mod limex_nfa;
mod literal;
mod nfagraph;
mod noodle;
mod repeat;
mod sheng;
#[cfg_attr(not(wide_fixtures), allow(unused_imports))]
#[path = "../../src/rust/shufti.rs"]
mod shufti;
#[cfg(wide_fixtures)]
mod wide;
use shufti::{DoubleShufti, Shufti, Vermicelli};

type Table = [u8; 16];

#[no_mangle]
unsafe extern "C" fn rust_build(
    chars: &[u8; 256],
    truffle: bool,
    lo: *mut Table,
    hi: *mut Table,
) -> i32 {
    let accept = chars.map(|c| c != 0);
    let class = if truffle {
        Shufti::truffle(&accept)
    } else {
        Shufti::new(&accept)
    };
    if class.truffle && !truffle {
        return -1;
    }
    lo.write(class.lo);
    hi.write(class.hi);
    class.hi.iter().fold(0, |a, b| a | b).count_ones() as i32
}

#[no_mangle]
extern "C" fn rust_decode(lo: &Table, hi: &Table, chars: &mut [u8; 256]) {
    let class = Shufti {
        lo: *lo,
        hi: *hi,
        truffle: true,
    };
    *chars = std::array::from_fn(|i| u8::from(class.contains(i as u8)));
}

#[no_mangle]
unsafe extern "C" fn rust_double_build(
    chars: &[u8; 256],
    pairs: *const [u8; 2],
    count: usize,
    lo1: *mut Table,
    hi1: *mut Table,
    lo2: *mut Table,
    hi2: *mut Table,
) -> bool {
    let singles: Vec<_> = (0..=255u8).filter(|&c| chars[c as usize] != 0).collect();
    // The shim passes a packed vector containing exactly count pairs.
    let pairs = if count == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(pairs, count)
    };
    let Some(mask) = DoubleShufti::new(&singles, pairs) else {
        return false;
    };
    for (output, value) in [lo1, hi1, lo2, hi2].into_iter().zip(mask.tables) {
        output.write(value);
    }
    true
}

// Internal scan calls pass [buf, end) within the same allocation. Reverse
// functions return the sentinel buf-1 on a miss, which is never dereferenced.
unsafe fn input<'a>(buf: *const u8, end: *const u8) -> &'a [u8] {
    std::slice::from_raw_parts(buf, end.offset_from(buf) as usize)
}

#[no_mangle]
unsafe extern "C" fn rust_double_find(
    lo1: &Table,
    hi1: &Table,
    lo2: &Table,
    hi2: &Table,
    buf: *const u8,
    end: *const u8,
) -> *const u8 {
    let mask = DoubleShufti {
        tables: [*lo1, *hi1, *lo2, *hi2],
    };
    mask.find(input(buf, end)).map_or(end, |i| buf.add(i))
}

#[no_mangle]
unsafe extern "C" fn rust_find(
    lo: &Table,
    hi: &Table,
    buf: *const u8,
    end: *const u8,
    truffle: bool,
    reverse: bool,
) -> *const u8 {
    let class = Shufti {
        lo: *lo,
        hi: *hi,
        truffle,
    };
    let data = input(buf, end);
    if reverse {
        class
            .rfind(data)
            .map_or(buf.wrapping_sub(1), |i| buf.add(i))
    } else {
        class.find(data).map_or(end, |i| buf.add(i))
    }
}

macro_rules! byte {
    ($name:ident,$reverse:expr,$negate:expr) => {
        #[no_mangle]
        unsafe extern "C" fn $name(
            byte: u8,
            nocase: u8,
            buf: *const u8,
            end: *const u8,
        ) -> *const u8 {
            let mask = Vermicelli::byte(byte, nocase != 0, $negate);
            let data = input(buf, end);
            if $reverse {
                mask.rfind(data).map_or(buf.wrapping_sub(1), |i| buf.add(i))
            } else {
                mask.find(data).map_or(end, |i| buf.add(i))
            }
        }
    };
}
byte!(vermicelliExec, false, false);
byte!(nvermicelliExec, false, true);
byte!(rvermicelliExec, true, false);
byte!(rnvermicelliExec, true, true);

#[no_mangle]
unsafe extern "C" fn vermicelliDoubleExec(
    a: u8,
    b: u8,
    nocase: u8,
    buf: *const u8,
    end: *const u8,
) -> *const u8 {
    Vermicelli::pair([a, b], nocase != 0)
        .find(input(buf, end))
        .map_or(end, |i| buf.add(i))
}

#[no_mangle]
unsafe extern "C" fn rvermicelliDoubleExec(
    a: u8,
    b: u8,
    nocase: u8,
    buf: *const u8,
    end: *const u8,
) -> *const u8 {
    Vermicelli::pair([a, b], nocase != 0)
        .rfind(input(buf, end))
        .map_or(buf.wrapping_sub(1), |i| buf.add(i))
}

#[no_mangle]
unsafe extern "C" fn vermicelliDoubleMaskedExec(
    a: u8,
    b: u8,
    ma: u8,
    mb: u8,
    buf: *const u8,
    end: *const u8,
) -> *const u8 {
    Vermicelli::masked([a, b], [ma, mb])
        .find(input(buf, end))
        .map_or(end, |i| buf.add(i))
}

// The Rust parser and compiler use the standard ASCII methods on u8.
#[no_mangle]
extern "C" fn myislower(c: u8) -> u8 {
    c.is_ascii_lowercase() as u8
}
#[no_mangle]
extern "C" fn myisupper(c: u8) -> u8 {
    c.is_ascii_uppercase() as u8
}
#[no_mangle]
extern "C" fn ourisalpha(c: u8) -> u8 {
    c.is_ascii_alphabetic() as u8
}
#[no_mangle]
extern "C" fn ourisprint(c: u8) -> u8 {
    (c.is_ascii_graphic() || c == b' ') as u8
}
#[no_mangle]
extern "C" fn mytolower(c: u8) -> u8 {
    c.to_ascii_lowercase()
}
#[no_mangle]
extern "C" fn mytoupper(c: u8) -> u8 {
    c.to_ascii_uppercase()
}
#[no_mangle]
extern "C" fn theirtoupper32(x: u32) -> u32 {
    shufti::uppercase32(x)
}
#[no_mangle]
extern "C" fn theirtoupper64(x: u64) -> u64 {
    shufti::uppercase64(x)
}

macro_rules! unaligned {
    ($load:ident,$store:ident,$ty:ty) => {
        #[no_mangle]
        unsafe extern "C" fn $load(p: *const $ty) -> $ty {
            p.read_unaligned()
        }
        #[no_mangle]
        unsafe extern "C" fn $store(p: *mut $ty, value: $ty) {
            p.write_unaligned(value);
        }
    };
}
unaligned!(unaligned_load_u16, unaligned_store_u16, u16);
unaligned!(unaligned_load_u32, unaligned_store_u32, u32);
unaligned!(unaligned_load_u64a, unaligned_store_u64a, u64);

mod fields;
mod packed;
mod vectors;
unaligned!(unaligned_load_u8, unaligned_store_u8, u8);
