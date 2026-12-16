//! Test-only C ABI for the original NGHolder width, repeat and match cases.
use std::ffi::{c_char, c_void, CStr};
use vectorscan::{find_matches, info::expression_info, repeat::Lbr, Ext, Flag, Pattern};

#[no_mangle]
unsafe extern "C" fn rust_graph_width(
    source: *const c_char,
    flags: u32,
    min: &mut u32,
    max: &mut u32,
) -> bool {
    let bytes = CStr::from_ptr(source).to_bytes();
    let Ok(info) = expression_info(bytes, Flag::from_bits_retain(flags), Ext::default()) else {
        return false;
    };
    *min = info.min_width;
    *max = info.max_width;
    true
}

#[no_mangle]
unsafe extern "C" fn rust_graph_repeat(
    source: *const c_char,
    flags: u32,
    min: &mut u32,
    max: &mut u32,
) -> bool {
    let Ok(text) = CStr::from_ptr(source).to_str() else {
        return false;
    };
    let flags = Flag::from_bits_retain(flags);
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .unicode(flags.contains(Flag::UTF8))
        .utf8(false)
        .case_insensitive(flags.contains(Flag::CASELESS))
        .multi_line(flags.contains(Flag::MULTILINE))
        .dot_matches_new_line(flags.contains(Flag::DOTALL))
        .build()
        .parse(text)
    else {
        return false;
    };
    let Some(repeat) = Lbr::from_hir(&hir, 1) else {
        return false;
    };
    let (lo, hi) = repeat.bounds();
    *min = lo;
    *max = hi.unwrap_or(u32::MAX);
    true
}

#[no_mangle]
unsafe extern "C" fn rust_graph_matches(
    source: *const c_char,
    flags: u32,
    input: *const u8,
    length: usize,
    edit: u32,
    hamming: u32,
    not_eod: bool,
    context: *mut c_void,
    emit: extern "C" fn(*mut c_void, usize, usize),
) -> bool {
    let pattern = Pattern::new(
        CStr::from_ptr(source).to_bytes().to_vec(),
        Flag::from_bits_retain(flags),
        None,
    );
    let data = std::slice::from_raw_parts(input, length);
    let Some(matches) = find_matches(&pattern, data, edit, hamming, not_eod) else {
        return false;
    };
    for (from, to) in matches {
        emit(context, from as usize, to as usize);
    }
    true
}
