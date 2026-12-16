//! Opaque owned bitfields for the C++ bitfield and CharReach fixtures.
use super::shufti::bits::BitField;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[no_mangle]
extern "C" fn field_new(n: usize) -> *mut BitField {
    Box::into_raw(Box::new(BitField::new(n)))
}
#[no_mangle]
extern "C" fn field_copy(src: &BitField) -> *mut BitField {
    Box::into_raw(Box::new(src.clone()))
}
#[no_mangle]
unsafe extern "C" fn field_drop(p: *mut BitField) {
    drop(Box::from_raw(p));
}
#[no_mangle]
extern "C" fn field_set(field: &mut BitField, i: usize, value: bool) {
    field.set(i, value);
}
#[no_mangle]
extern "C" fn field_range(field: &mut BitField, i: usize, j: usize) {
    field.set_range(i, j);
}
#[no_mangle]
extern "C" fn field_flip(field: &mut BitField) {
    field.invert();
}
#[no_mangle]
extern "C" fn field_clear(field: &mut BitField) {
    field.clear();
}
#[no_mangle]
extern "C" fn field_count(field: &BitField) -> usize {
    field.count()
}
#[no_mangle]
extern "C" fn field_test(field: &BitField, i: usize) -> bool {
    field.contains(i)
}
#[no_mangle]
extern "C" fn field_next(field: &BitField, start: usize) -> usize {
    field.next_from(start).unwrap_or(field.capacity())
}
#[no_mangle]
extern "C" fn field_last(field: &BitField) -> usize {
    field.last().unwrap_or(field.capacity())
}
#[no_mangle]
extern "C" fn field_nth(field: &BitField, i: usize) -> usize {
    field.nth(i).unwrap_or(field.capacity())
}
#[no_mangle]
extern "C" fn field_hash(field: &BitField) -> usize {
    let mut h = DefaultHasher::new();
    field.hash(&mut h);
    h.finish() as usize
}
#[no_mangle]
extern "C" fn field_compare(a: &BitField, b: &BitField) -> i32 {
    a.cmp(b) as i32
}
#[no_mangle]
extern "C" fn field_op(a: &mut BitField, b: &BitField, op: u8) {
    match op {
        b'&' => *a &= b,
        b'|' => *a |= b,
        b'^' => *a ^= b,
        _ => unreachable!(),
    }
}
#[no_mangle]
extern "C" fn field_alpha(a: &BitField) -> bool {
    a.is_alpha()
}
#[no_mangle]
extern "C" fn field_pair(a: &BitField) -> bool {
    a.is_caseless_char()
}
#[no_mangle]
extern "C" fn field_bit5(a: &BitField) -> bool {
    a.is_bit5_insensitive()
}
#[no_mangle]
unsafe extern "C" fn field_string(a: &BitField, out: *mut u8) {
    for (i, b) in a.iter().enumerate() {
        *out.add(i) = b as u8;
    }
}
