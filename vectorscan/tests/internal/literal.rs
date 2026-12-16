//! Opaque ownership for the original string and case-iterator tests.
use super::shufti::bits::BitField;
use vectorscan::Literal;

#[no_mangle]
unsafe extern "C" fn lit_new(data: *const u8, n: usize, nocase: bool) -> *mut Literal {
    let bytes = if n == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, n)
    };
    Box::into_raw(Box::new(Literal::new(bytes, nocase)))
}
#[no_mangle]
extern "C" fn lit_copy(lit: &Literal) -> *mut Literal {
    Box::into_raw(Box::new(lit.clone()))
}
#[no_mangle]
unsafe extern "C" fn lit_drop(lit: *mut Literal) {
    drop(Box::from_raw(lit));
}
#[no_mangle]
extern "C" fn lit_append(lit: &mut Literal, other: &Literal) {
    lit.append(other);
}
#[no_mangle]
extern "C" fn lit_push(lit: &mut Literal, b: u8, nocase: bool) {
    lit.push(b, nocase);
}
#[no_mangle]
extern "C" fn lit_reverse(lit: &mut Literal) {
    lit.reverse();
}
#[no_mangle]
extern "C" fn lit_erase(lit: &mut Literal, start: usize, count: usize) {
    lit.erase(start, count);
}
#[no_mangle]
extern "C" fn lit_length(lit: &Literal) -> usize {
    lit.as_bytes().len()
}
#[no_mangle]
extern "C" fn lit_equal(lit: &Literal, other: &Literal) -> bool {
    lit == other
}
#[no_mangle]
extern "C" fn lit_overlap(lit: &Literal) -> usize {
    lit.self_overlap()
}
#[no_mangle]
extern "C" fn lit_contains(lit: &Literal, chars: &BitField) -> bool {
    lit.contains(|b| chars.contains(b as usize))
}

struct Cases(Box<dyn Iterator<Item = Vec<u8>>>);
#[no_mangle]
extern "C" fn lit_cases(lit: &Literal) -> *mut Cases {
    Box::into_raw(Box::new(Cases(Box::new(lit.cases()))))
}
#[no_mangle]
unsafe extern "C" fn lit_cases_drop(cases: *mut Cases) {
    drop(Box::from_raw(cases));
}
#[no_mangle]
unsafe extern "C" fn lit_cases_next(cases: &mut Cases, out: *mut u8) -> bool {
    if let Some(value) = cases.0.next() {
        value.as_ptr().copy_to_nonoverlapping(out, value.len());
        true
    } else {
        false
    }
}
