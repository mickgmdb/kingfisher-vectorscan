//! Compare retained storage for C handles, Rust allocations, and caller
//! mappings. Use a fresh process with either the native or rust feature.
//! An optional directory argument adds the local Kingfisher corpus.
//! See vectorscan/PERFORMANCE.md for the measurement boundaries.
use kingfisher_vectorscan_sys::*;
use std::{
    ffi::{c_void, CString},
    path::Path,
    ptr::{null, null_mut},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
mod mem {
    //! Isolated benchmark binaries only. Counts requested bytes before
    //! allocator rounding, excluding native allocations outside Rust.
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
    };

    struct Tracker;
    pub(super) static LIVE: AtomicUsize = AtomicUsize::new(0);

    // SAFETY: All requests are forwarded to System unchanged. Only atomics
    // are used for accounting, so the allocator cannot re-enter itself here.
    unsafe impl GlobalAlloc for Tracker {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: The caller supplies a valid nonempty allocation request.
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                LIVE.fetch_add(layout.size(), Relaxed);
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            LIVE.fetch_sub(layout.size(), Relaxed);
            // SAFETY: The same allocator produced ptr with this layout.
            unsafe { System.dealloc(ptr, layout) }
        }
    }
    #[global_allocator]
    static ALLOCATOR: Tracker = Tracker;
}
mod inputs {
    //! Deterministic local inputs shared by the block and stream benchmarks.
    use std::{fs, path::Path};

    pub fn read(path: &Path) -> Vec<Vec<u8>> {
        let bytes = fs::read(path).expect("read corpus");
        let mut remaining = bytes.as_slice();
        let mut entries = Vec::new();
        while !remaining.is_empty() {
            let n = u32::from_le_bytes(remaining[..4].try_into().unwrap()) as usize;
            entries.push(remaining[4..4 + n].to_vec());
            remaining = &remaining[4 + n..];
        }
        entries
    }
}
// Use libc directly so handle bytes and the private accounting header
// are never charged to the Rust allocator as well.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
unsafe extern "C" fn alloc(n: usize) -> *mut c_void {
    let Some(size) = n.checked_add(16) else {
        return null_mut();
    };
    let p = libc::malloc(size).cast::<u8>();
    if p.is_null() {
        return null_mut();
    }
    p.cast::<usize>().write(n);
    ACTIVE.fetch_add(n, Relaxed);
    p.add(16).cast()
}
unsafe extern "C" fn dealloc(p: *mut c_void) {
    if !p.is_null() {
        let p = p.cast::<u8>().sub(16);
        ACTIVE.fetch_sub(p.cast::<usize>().read(), Relaxed);
        libc::free(p.cast())
    }
}
fn c() -> usize {
    ACTIVE.load(Relaxed)
}
fn live() -> usize {
    c() + mem::LIVE.load(Relaxed)
}
unsafe extern "C" fn event(id: u32, f: u64, e: u64, flags: u32, ctx: *mut c_void) -> i32 {
    let (count, sum) = &mut *ctx.cast::<(u64, u64)>();
    *count += 1;
    // An order-independent smoke check. The differential tests compare
    // complete event tuples, including report multiplicity.
    let key = (id as u64) << 32 | u64::from(flags);
    *sum = sum.wrapping_add(key.wrapping_mul(0x9e3779b97f4a7c15) ^ e.rotate_left(19) ^ f);
    0
}
struct Sample {
    scratch: usize,
    initial: usize,
    used: usize,
    stream: usize,
    active: usize,
    extra: usize,
    events: (u64, u64),
}

unsafe fn scan(
    db: *mut hs_database_t,
    block: bool,
    inputs: &[Vec<u8>],
    second_worker: bool,
) -> Sample {
    let base = live();
    let cb = c();
    let mut scratch = null_mut();
    let mut ss = 0;
    assert_eq!(hs_alloc_scratch(db, &mut scratch), 0);
    assert_eq!(hs_scratch_size(scratch, &mut ss), 0);
    assert_eq!(ss, c() - cb);
    let initial = live() - base;
    let mut stream = null_mut();
    let mut st = 0;
    if !block {
        let c1 = c();
        assert_eq!(hs_stream_size(db, &mut st), 0);
        assert_eq!(hs_open_stream(db, 0, &mut stream), 0);
        assert_eq!(st, c() - c1);
    }
    let mut h = (0u64, 0u64);
    let ctx = (&mut h as *mut (u64, u64)).cast();
    for d in inputs {
        let p = d.as_ptr().cast();
        let len = u32::try_from(d.len()).unwrap();
        let code = if block {
            hs_scan(db, p, len, 0, scratch, Some(event), ctx)
        } else {
            hs_scan_stream(stream, p, len, 0, scratch, Some(event), ctx)
        };
        assert_eq!(code, 0);
    }
    let active = live() - base;
    // Leave the first scratch and stream live throughout a second scan.
    // This charges shared decoded tables once, and measures additional
    // worker storage after processing the same input in each scanner.
    let second = second_worker.then(|| scan(db, block, inputs, false));
    if !block {
        assert_eq!(hs_close_stream(stream, scratch, Some(event), ctx), 0)
    }
    let used = live() - base;
    assert_eq!(hs_free_scratch(scratch), 0);
    assert_eq!(live(), base);
    let extra = second.map_or(0, |worker| {
        assert_eq!(worker.events, h);
        worker.active
    });
    Sample {
        scratch: ss,
        initial,
        used,
        stream: st,
        active,
        extra,
        events: h,
    }
}
unsafe fn measure(name: &str, exprs: &[Vec<u8>], input: &[Vec<u8>], flag: u32) {
    let exprs: Vec<_> = exprs
        .iter()
        .map(|s| CString::new(&s[..]).unwrap())
        .collect();
    let ids: Vec<_> = (0..exprs.len() as u32).collect();
    let ptrs: Vec<_> = exprs.iter().map(|s| s.as_ptr()).collect();
    let flags = vec![flag; ids.len()];
    for mode in [HS_MODE_BLOCK, HS_MODE_STREAM | HS_MODE_SOM_HORIZON_LARGE] {
        let block = mode == HS_MODE_BLOCK;
        let b = if block { "b" } else { "s" };
        let mut db = null_mut();
        let mut err = null_mut();
        let base = live();
        assert_eq!(
            hs_compile_multi(
                ptrs.as_ptr(),
                flags.as_ptr(),
                ids.as_ptr(),
                ids.len() as u32,
                mode,
                null(),
                &mut db,
                &mut err
            ),
            0
        );
        let resident = live() - base;
        let callback = c();
        let mut ds = 0;
        assert_eq!(hs_database_size(db, &mut ds), 0);
        let Sample {
            scratch,
            initial,
            used,
            stream,
            active,
            extra,
            events,
        } = scan(db, block, input, true);
        let mut bytes = null_mut();
        let mut n = 0;
        assert_eq!(hs_serialize_database(db, &mut bytes, &mut n), 0);
        assert_eq!(hs_free_database(db), 0);
        assert_eq!(live(), base + n);
        let mut need = 0;
        assert_eq!(hs_serialized_database_size(bytes, n, &mut need), 0);
        assert_eq!(ds, callback);
        assert_eq!(hs_deserialize_database(bytes, n, &mut db), 0);
        let restored = live() - base - n;
        let mut restored_ds = 0;
        assert_eq!(hs_database_size(db, &mut restored_ds), 0);
        assert_eq!(ds, restored_ds);
        assert_eq!(hs_free_database(db), 0);
        let m = libc::malloc(need).cast::<hs_database_t>();
        assert!(!m.is_null());
        assert_eq!(hs_deserialize_database_at(bytes, n, m), 0);
        dealloc(bytes.cast());
        assert_eq!(live(), base);
        // A mapping can initialize a shared index on first bind. Report
        // process-wide growth separately. A subsequent full scan must
        // release every private allocation before returning.
        let mut warm = null_mut();
        assert_eq!(hs_alloc_scratch(m, &mut warm), 0);
        assert_eq!(hs_free_scratch(warm), 0);
        assert_eq!(c(), 0);
        let process = live() - base;
        let mapped = scan(m, block, input, true);
        assert_eq!(events, mapped.events);
        libc::free(m.cast());
        assert_eq!(live(), base + process);
        println!(
            "{name} {b} {} {ds} {resident} {n} {restored} {scratch} {initial} {used} {stream} {active} {need} {} {process} {extra} {} {} {}",
            ids.len(), mapped.active, mapped.extra, events.0,events.1
        );
    }
}
fn main() {
    unsafe {
        assert_eq!(hs_set_allocator(Some(alloc), Some(dealloc)), 0);
        println!("case mode n handle resident serial restored scratch initial used stream active mapping mapped_active process extra mapped_extra events sum");
        let samples = vec![
            b" test117ok! ababcbbba112c_ababbacaa__bababbabc TOKEN003=abc123 zztoken004 0000000000000005\n".repeat(12),
            b"token003=abcdef123456! abcd123token003123! Aababa001 ".repeat(8),
            vec![b'a';4096],
            vec![b'0';4096],
        ];
        for (name, pats, som) in [
            ("tiny", vec!["test"], 0),
            (
                "tagged",
                vec!["(?:ab|ba)+c", "[ab]+[0-9]*c", "(?:a|ba)+b"],
                HS_FLAG_SOM_LEFTMOST,
            ),
        ] {
            let p: Vec<_> = pats.iter().map(|s| s.as_bytes().to_vec()).collect();
            measure(name, &p, &samples, som);
        }
        for label in [
            "numeric", "grouped", "alias", "prefix", "suffix", "dense", "multi",
        ] {
            for n in [48, 64, 128, 192, 512] {
                let p: Vec<_> = (0..n)
                    .map(|i| {
                        match label {
                            "numeric" => format!("{i:016}"),
                            "grouped" => format!(r"token{i:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?"),
                            "alias" => format!(r"token{:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?", i % 4),
                            "prefix" => {
                                format!(r"(?:token{i:03}|name{i:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?")
                            }
                            "suffix" => format!(r"[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})"),
                            "dense" => format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b"),
                            "multi" => format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}"),
                            _ => unreachable!(),
                        }
                        .into_bytes()
                    })
                    .collect();
                measure(label, &p, &samples, 0);
            }
        }
        if let Some(dir) = std::env::args_os().nth(1) {
            let p = inputs::read(&Path::new(&dir).join("patterns"));
            let sample = inputs::read(&Path::new(&dir).join("examples"));
            measure("corpus", &p, &sample, 0);
        }
        assert_eq!(hs_set_allocator(None, None), 0);
    }
}
