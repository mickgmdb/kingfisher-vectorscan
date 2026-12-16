//! Public buffer ownership follows hs_common.h. The default allocator must
//! interoperate with the caller's free(), including for database info.
use super::*;
use std::sync::RwLock;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Database,
    Misc,
    Scratch,
    Stream,
}

#[derive(Clone, Copy)]
struct Allocator(hs_alloc_t, hs_free_t);
static ALLOCATORS: RwLock<[Allocator; 4]> = RwLock::new([Allocator(None, None); 4]);

impl Kind {
    pub(crate) fn custom(self) -> bool {
        let Allocator(alloc, free) = ALLOCATORS.read().unwrap()[self as usize];
        alloc.is_some() || free.is_some()
    }

    pub(crate) unsafe fn allocate(self, n: usize) -> Result<*mut c_void, i32> {
        // Release the lock before calling into foreign code.
        let Allocator(alloc, free) = ALLOCATORS.read().unwrap()[self as usize];
        let p = alloc.unwrap_or(libc::malloc)(n);
        if p.is_null() {
            // scratch.c releases the failed allocation through its hook.
            if matches!(self, Self::Scratch) {
                if let Some(free) = free {
                    free(p);
                }
            }
            return Err(HS_NOMEM);
        }
        // Database and scratch consumers require eight bytes even on
        // i686, where the ABI may align a u64 to four bytes.
        let alignment = match self {
            Kind::Database | Kind::Scratch => 8,
            Kind::Misc | Kind::Stream => std::mem::align_of::<u64>(),
        };
        if !(p as usize).is_multiple_of(alignment) {
            free.unwrap_or(libc::free)(p);
            return Err(HS_BAD_ALLOC);
        }
        Ok(p)
    }
    pub(crate) unsafe fn free(self, p: *mut c_void) {
        let free = ALLOCATORS.read().unwrap()[self as usize].1;
        if !p.is_null() {
            free.unwrap_or(libc::free)(p);
        }
    }
}

pub(crate) unsafe fn misc_alloc(n: usize) -> Result<*mut c_void, i32> {
    Kind::Misc.allocate(n)
}
pub(crate) unsafe fn misc_free(p: *mut c_void) {
    Kind::Misc.free(p)
}

#[no_mangle]
pub unsafe extern "C" fn hs_set_allocator(alloc: hs_alloc_t, free: hs_free_t) -> i32 {
    *ALLOCATORS.write().unwrap() = [Allocator(alloc, free); 4];
    HS_SUCCESS
}
macro_rules! setter {
    ($name:ident, $kind:ident) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(alloc: hs_alloc_t, free: hs_free_t) -> i32 {
            ALLOCATORS.write().unwrap()[Kind::$kind as usize] = Allocator(alloc, free);
            HS_SUCCESS
        }
    };
}
setter!(hs_set_database_allocator, Database);
setter!(hs_set_misc_allocator, Misc);
setter!(hs_set_scratch_allocator, Scratch);
setter!(hs_set_stream_allocator, Stream);

// These two internal functions are exercised directly from aligned_alloc.cpp.
// Match each platform’s C++ name for size_t. Store the layout just
// before the aligned result so deallocation always uses the original layout.
#[cfg(feature = "internal-tests")]
mod aligned {
    use std::{
        alloc::{alloc, dealloc, Layout},
        ffi::c_void,
        mem::size_of,
        ptr,
    };

    #[cfg_attr(
        all(not(windows), target_pointer_width = "64"),
        export_name = "_ZN3ue223aligned_malloc_internalEmm"
    )]
    #[cfg_attr(
        all(target_env = "msvc", target_pointer_width = "64"),
        export_name = "?aligned_malloc_internal@ue2@@YAPEAX_K0@Z"
    )]
    #[cfg_attr(
        all(windows, not(target_env = "msvc"), target_pointer_width = "64"),
        export_name = "_ZN3ue223aligned_malloc_internalEyy"
    )]
    #[cfg_attr(
        all(target_pointer_width = "32", not(target_env = "msvc")),
        export_name = "_ZN3ue223aligned_malloc_internalEjj"
    )]
    #[cfg_attr(
        all(target_pointer_width = "32", target_env = "msvc"),
        export_name = "vs_test_aligned_malloc"
    )]
    unsafe extern "C" fn aligned_malloc_internal(size: usize, alignment: usize) -> *mut c_void {
        if !alignment.is_power_of_two() {
            return ptr::null_mut();
        }
        let offset = alignment.max(size_of::<Layout>()).next_power_of_two();
        let Some(total) = offset.checked_add(size) else {
            return ptr::null_mut();
        };
        let Ok(layout) = Layout::from_size_align(total, offset) else {
            return ptr::null_mut();
        };
        let p = alloc(layout);
        if p.is_null() {
            return ptr::null_mut();
        }
        let out = p.add(offset);
        out.cast::<Layout>().sub(1).write(layout);
        out.cast()
    }
    #[cfg_attr(not(windows), export_name = "_ZN3ue221aligned_free_internalEPv")]
    #[cfg_attr(
        all(target_env = "msvc", target_pointer_width = "32"),
        export_name = "vs_test_aligned_free"
    )]
    #[cfg_attr(
        all(target_env = "msvc", target_pointer_width = "64"),
        export_name = "?aligned_free_internal@ue2@@YAXPEAX@Z"
    )]
    #[cfg_attr(
        all(windows, not(target_env = "msvc")),
        export_name = "_ZN3ue221aligned_free_internalEPv"
    )]
    unsafe extern "C" fn aligned_free_internal(p: *mut c_void) {
        if !p.is_null() {
            let layout = p.cast::<Layout>().sub(1).read();
            dealloc(p.cast::<u8>().sub(layout.align()), layout);
        }
    }
}
