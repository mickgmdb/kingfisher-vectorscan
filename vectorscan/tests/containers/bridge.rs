//! C++ template adapter for unchanged Vectorscan container tests.
//! Opaque objects keep the fixture's constructors and destructors (including
//! move-only strings). All collection storage, indices, ordering and mutations
//! live in the Rust implementation.
#![allow(dead_code)]
#[path = "../../src/rust/containers.rs"]
mod containers;
use containers::{pqueue, FlatMap, FlatSet, InsertionOrderedMap, InsertionOrderedSet};
use std::alloc::{alloc, dealloc, Layout};
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::ffi::c_void;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::slice;

#[no_mangle]
unsafe extern "C" fn pq_insert(items: *mut u32, count: u32, value: u32) {
    // Only the prefix is initialized on entry.
    items.add(count as usize).write(value);
    pqueue::insert(slice::from_raw_parts_mut(items, count as usize + 1));
}

#[no_mangle]
unsafe extern "C" fn pq_pop(items: *mut u32, count: u32) {
    pqueue::pop(slice::from_raw_parts_mut(items, count as usize));
}

#[no_mangle]
extern "C" fn pq_top(items: *mut u32) -> *mut u32 {
    items
}

#[repr(C)]
struct Object {
    data: *mut c_void,
    compare: unsafe extern "C" fn(*const c_void, *const c_void) -> i32,
    hash: unsafe extern "C" fn(*const c_void) -> usize,
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
}

impl Drop for Object {
    fn drop(&mut self) {
        // Map keys are non-owning views into the corresponding pair.
        if let Some(drop) = self.destroy {
            unsafe { drop(self.data) }
        }
    }
}
impl Ord for Object {
    fn cmp(&self, rhs: &Self) -> Ordering {
        unsafe { (self.compare)(self.data, rhs.data).cmp(&0) }
    }
}
impl PartialOrd for Object {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}
impl PartialEq for Object {
    fn eq(&self, rhs: &Self) -> bool {
        self.cmp(rhs).is_eq()
    }
}
impl Eq for Object {}
impl Hash for Object {
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        unsafe { (self.hash)(self.data) }.hash(hasher);
    }
}

enum Store {
    Set(FlatSet<Object>),
    Map(FlatMap<Object, Object>),
    OrderedSet(InsertionOrderedSet<Rc<Object>>),
    OrderedMap(InsertionOrderedMap<Rc<Object>, Object>),
}
use Store::*;

#[no_mangle]
extern "C" fn vs_collection_new(ordered: bool, map: bool) -> *mut Store {
    Box::into_raw(Box::new(match (ordered, map) {
        (false, false) => Set(Default::default()),
        (false, true) => Map(Default::default()),
        (true, false) => OrderedSet(Default::default()),
        (true, true) => OrderedMap(Default::default()),
    }))
}

#[no_mangle]
unsafe extern "C" fn vs_collection_free(store: *mut Store) {
    drop(Box::from_raw(store));
}

#[no_mangle]
extern "C" fn vs_collection_len(store: &Store) -> usize {
    match store {
        Set(s) => s.len(),
        Map(s) => s.len(),
        OrderedSet(s) => s.len(),
        OrderedMap(s) => s.len(),
    }
}

#[no_mangle]
extern "C" fn vs_collection_clear(store: &mut Store) {
    match store {
        Set(s) => s.clear(),
        Map(s) => s.clear(),
        OrderedSet(s) => s.clear(),
        OrderedMap(s) => s.clear(),
    }
}

#[no_mangle]
extern "C" fn vs_collection_row(store: &Store, index: usize) -> *mut c_void {
    match store {
        Set(s) => s.as_slice()[index].0.data,
        Map(s) => s.as_slice()[index].1.data,
        OrderedSet(s) => s.as_slice()[index].0.data,
        OrderedMap(s) => s.as_slice()[index].1.data,
    }
}

#[no_mangle]
extern "C" fn vs_collection_insert(
    store: &mut Store,
    key: Object,
    row: Object,
    inserted: &mut bool,
) -> usize {
    let (index, fresh) = match store {
        Set(s) => s.insert_key(row),
        Map(s) => s.insert(key, row),
        OrderedSet(s) => s.insert_key(Rc::new(row)),
        OrderedMap(s) => s.insert(Rc::new(key), row),
    };
    *inserted = fresh;
    index
}

#[no_mangle]
extern "C" fn vs_collection_find(store: &Store, key: Object) -> usize {
    match store {
        Set(s) => s.find(&key),
        Map(s) => s.find(&key),
        OrderedSet(s) => s.find(&Rc::new(key)),
        OrderedMap(s) => s.find(&Rc::new(key)),
    }
    .unwrap_or_else(|| vs_collection_len(store))
}

#[no_mangle]
extern "C" fn vs_collection_erase(store: &mut Store, start: usize, end: usize) {
    match store {
        Set(s) => s.erase(start..end),
        Map(s) => s.erase(start..end),
        _ => unreachable!("Only flat containers support erasure"),
    }
}

#[no_mangle]
extern "C" fn vs_collection_compare(lhs: &Store, rhs: &Store) -> i32 {
    match (lhs, rhs) {
        (Set(a), Set(b)) => a.cmp(b) as i32,
        (Map(a), Map(b)) => a.cmp(b) as i32,
        (OrderedSet(a), OrderedSet(b)) => a.as_slice().cmp(b.as_slice()) as i32,
        (OrderedMap(a), OrderedMap(b)) => a.as_slice().cmp(b.as_slice()) as i32,
        _ => unreachable!("Objects have a common C++ template type"),
    }
}

#[no_mangle]
extern "C" fn vs_collection_hash(store: &Store) -> u64 {
    let mut h = DefaultHasher::new();
    match store {
        Set(s) => s.hash(&mut h),
        Map(s) => s.hash(&mut h),
        OrderedSet(s) => s.as_slice().hash(&mut h),
        OrderedMap(s) => s.as_slice().hash(&mut h),
    }
    h.finish()
}

// get_allocator() in the original test requests uninitialized storage.
#[no_mangle]
unsafe extern "C" fn vs_allocate(size: usize, align: usize) -> *mut u8 {
    alloc(Layout::from_size_align(size, align).unwrap())
}

#[no_mangle]
unsafe extern "C" fn vs_deallocate(ptr: *mut u8, size: usize, align: usize) {
    dealloc(ptr, Layout::from_size_align(size, align).unwrap());
}
