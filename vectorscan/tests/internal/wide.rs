//! Replay the conditional Truffle and Vermicelli matching tests on a host
//! without SVE, retaining the same mask layouts and sentinel conventions.
use super::{
    input,
    shufti::{DoubleVermicelli16, Vermicelli16, WideTruffle},
};

#[no_mangle]
unsafe extern "C" fn rust_wide_build(bytes: &[u8; 256], out: *mut u8, wide: bool) -> bool {
    let accept = bytes.map(|b| b != 0);
    if wide {
        out.cast::<[u8; 32]>().write(WideTruffle::new(&accept).0);
    } else if let Some(m) = Vermicelli16::new(&accept) {
        out.cast::<[u8; 16]>().write(m.0);
    } else {
        return false;
    }
    true
}

#[no_mangle]
extern "C" fn rust_wide_decode(mask: &[u8; 32], out: &mut [u8; 256]) {
    let wide = WideTruffle(*mask);
    *out = std::array::from_fn(|i| wide.contains(i as u8) as u8);
}

#[no_mangle]
unsafe extern "C" fn rust_wide_pairs(
    pairs: *const [u8; 2],
    count: usize,
    out: *mut [[u8; 2]; 8],
    firsts: *mut [u8; 8],
) -> bool {
    if count == 0 {
        return false;
    }
    let Some(m) = DoubleVermicelli16::new(std::slice::from_raw_parts(pairs, count)) else {
        return false;
    };
    out.write(m.0);
    firsts.write(m.firsts());
    true
}

#[no_mangle]
unsafe extern "C" fn rust_wide_mask(a: u8, b: u8, x: u8, y: u8, out: *mut [[u8; 2]; 8]) -> bool {
    let Some(m) = DoubleVermicelli16::masked([a, b], [x, y]) else {
        return false;
    };
    out.write(m.0);
    true
}

#[no_mangle]
unsafe extern "C" fn rust_wide_scan(
    table: *const u8,
    buf: *const u8,
    end: *const u8,
    wide: bool,
    reverse: bool,
    negate: bool,
) -> *const u8 {
    let matcher = if wide {
        WideTruffle(table.cast::<[u8; 32]>().read()).matcher()
    } else {
        Vermicelli16(table.cast::<[u8; 16]>().read()).matcher(negate)
    };
    let bytes = input(buf, end);
    if reverse {
        matcher
            .rfind(bytes)
            .map_or(buf.wrapping_sub(1), |i| buf.add(i))
    } else {
        matcher.find(bytes).map_or(end, |i| buf.add(i))
    }
}

#[no_mangle]
unsafe extern "C" fn rust_wide_double(
    table: &[[u8; 2]; 8],
    firsts: *const [u8; 8],
    a: u8,
    x: u8,
    buf: *const u8,
    end: *const u8,
) -> *const u8 {
    let bytes = input(buf, end);
    let matcher = DoubleVermicelli16(*table).matcher();
    if let Some(i) = matcher.find(bytes) {
        if i + 1 < bytes.len() {
            return buf.add(i);
        }
    }
    if bytes.last().is_some_and(|&b| {
        if firsts.is_null() {
            b & x == a & x
        } else {
            (*firsts).contains(&b)
        }
    }) {
        end.sub(1)
    } else {
        end
    }
}
