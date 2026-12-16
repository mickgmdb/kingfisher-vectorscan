//! Exercise the same C ABI with block, vectored and stream databases.
//! Run with `cargo run --release -p kingfisher-vectorscan-sys --example modes -- 250 512`.
//! Arguments select milliseconds per sample and maximum fragment length.
//! The optional bank is literal (hello), shared (64 suffixes after
//! apikey=), or leftfix (foo.*bar, as in unit/hyperscan/som.cpp).
//! The `native` feature selects Vectorscan. Use a zero duration to check
//! several fragmentations and print the sorted events for an exact diff.
//! Reported sizes use the C query functions and exclude other allocations.
use kingfisher_vectorscan_sys::*;
use std::{
    ffi::{c_char, c_void, CStr, CString},
    fmt::Write,
    hint::black_box,
    ptr,
    time::{Duration, Instant},
};

const COUNT: u32 = 128;
type Event = (u32, u64, u64, u32);

#[derive(Clone, Copy, PartialEq)]
enum Bank {
    Mixed,
    Literal,
    Shared,
    Leftfix,
}

// Keep this data deterministic and equivalent to examples/mixed.rs in the
// high-level wrapper. This package also builds with the wrapper absent.
fn rules(som: bool, bank: Bank) -> (Vec<CString>, Vec<u32>) {
    let som = if som { HS_FLAG_SOM_LEFTMOST } else { 0 };
    match bank {
        Bank::Literal => return (vec![CString::new("hello").unwrap()], vec![som]),
        Bank::Leftfix => return (vec![CString::new("foo.*bar").unwrap()], vec![som]),
        Bank::Shared => {
            return (0..64)
                .map(|i| {
                    let expr = format!(r"apikey=[a-z0-9]{{6}}[\x{:02x}\x{:02x}]", i + 48, i + 112);
                    (CString::new(expr).unwrap(), som)
                })
                .unzip();
        }
        Bank::Mixed => {}
    }
    (0..COUNT)
        .map(|i| {
            let (expr, flags) = match i % 4 {
                0 => (format!(r"\bservice-{i:03}:[a-z]{{2,6}}/[0-9]{{4,9}}\b"), 0),
                1 => (
                    format!(r"^component-{i:03}\s+(?:GET|POST)\s+/[a-z]+$"),
                    HS_FLAG_MULTILINE,
                ),
                2 => (
                    format!(r"task{i:03}-(?:ok|retry):[a-f0-9]{{5,13}}"),
                    HS_FLAG_CASELESS,
                ),
                _ => (format!(r"\[node{i:03}\]\s+id=[a-z]+:[0-9]{{1,6}}"), 0),
            };
            (CString::new(expr).unwrap(), flags | som)
        })
        .unzip()
}

fn inputs(bank: Bank) -> Vec<(&'static str, Vec<u8>)> {
    if matches!(bank, Bank::Shared | Bank::Leftfix) {
        let build = |stride: usize| {
            let mut bytes = Vec::new();
            for i in 0..1024 {
                let hit = stride != 0 && i % stride == 0;
                if bank == Bank::Shared {
                    bytes.extend_from_slice(b"INFO token apikey=abc123");
                    bytes.push(if hit { 48 + (i % 64) as u8 } else { b'!' });
                    bytes.extend_from_slice(b" status=OK\n");
                } else {
                    bytes.extend_from_slice(if hit {
                        b"foo___bar_____foo_foo_____bar foo_xxx\nbar\n"
                    } else {
                        b"foo___baz_____foo_foo_____baz foo_xxx\nbar\n"
                    });
                }
            }
            bytes
        };
        return vec![
            ("miss", build(0)),
            ("sparse", build(31)),
            ("dense", build(1)),
        ];
    }
    if bank == Bank::Literal {
        // Equal byte counts and a controlled density of callbacks. A
        // near miss exercises the initial key where the last byte differs.
        let miss = b"hellx".repeat(8192);
        let mut sparse = miss.clone();
        for chunk in sparse.chunks_mut(128 * 5) {
            chunk[4] = b'o';
        }
        return vec![
            ("miss", miss),
            ("sparse", sparse),
            ("dense", b"hello".repeat(8192)),
        ];
    }
    let mut dense = String::new();
    let mut misses = String::new();
    let mut sparse = String::new();
    let mut x = 31u64;
    for line in 0..2048 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let id = (x >> 32) as u32 % COUNT;
        let before = dense.len();
        match id % 4 {
            0 => writeln!(dense, " INFO service-{id:03}:abc/{x:06}", x = x % 1000000),
            1 => writeln!(
                dense,
                "component-{id:03} {} /page",
                if x & 1 == 0 { "GET" } else { "POST" }
            ),
            2 => writeln!(dense, "{line} Task{id:03}-retry:{:08x}", x as u32),
            _ => writeln!(dense, "[node{id:03}] id=index:{}", x % 100000),
        }
        .unwrap();
        writeln!(
            misses,
            "{line} service-{id:03}:0a/123 xcomponent-{id:03} GET / page"
        )
        .unwrap();
        if line % 73 == 0 {
            sparse.push_str(&dense[before..]);
        } else {
            writeln!(sparse, "INFO {line} /reports/{:08x}.html 200", x as u32).unwrap();
        }
    }
    vec![
        ("miss", misses.into_bytes()),
        ("sparse", sparse.into_bytes()),
        ("dense", dense.into_bytes()),
    ]
}

// Include empty fragments and reproducibly vary all other boundaries.
// Gaps ensure a scanner cannot treat adjacent buffers as contiguous.
struct Input<'a> {
    data: &'a [u8],
    _storage: Vec<u8>,
    parts: Vec<*const c_char>,
    lengths: Vec<u32>,
}

impl<'a> Input<'a> {
    fn new(data: &'a [u8], max: u32) -> Self {
        let mut storage = Vec::new();
        let mut offsets = Vec::new();
        let mut lengths = Vec::new();
        let mut x = 17u64;
        let mut tail = data;
        while !tail.is_empty() {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            storage.push(0xff);
            if x & 15 == 0 {
                offsets.push(storage.len());
                lengths.push(0);
            }
            let n = tail.len().min(1 + ((x >> 32) as u32 % max) as usize);
            offsets.push(storage.len());
            lengths.push(n as u32);
            storage.extend_from_slice(&tail[..n]);
            tail = &tail[n..];
        }
        let parts = offsets
            .into_iter()
            .map(|i| storage[i..].as_ptr().cast())
            .collect();
        Self {
            data,
            _storage: storage,
            parts,
            lengths,
        }
    }
}

unsafe extern "C" fn record(id: u32, from: u64, to: u64, flags: u32, ctx: *mut c_void) -> i32 {
    // SAFETY: paired with the event vector in Database::events.
    unsafe {
        (*ctx.cast::<Vec<Event>>()).push((id, from, to, flags));
    }
    0
}

unsafe extern "C" fn count(_: u32, _: u64, _: u64, _: u32, ctx: *mut c_void) -> i32 {
    // SAFETY: paired with the counter in Database::measure.
    unsafe {
        *ctx.cast::<u64>() += 1;
    }
    0
}

struct Database {
    db: *mut hs_database_t,
    scratch: *mut hs_scratch_t,
    mode: u32,
}

impl Drop for Database {
    fn drop(&mut self) {
        // SAFETY: this owns both allocations and all streams have closed.
        unsafe {
            hs_free_scratch(self.scratch);
            hs_free_database(self.db);
        }
    }
}

impl Database {
    fn compile(mode: u32, som: bool, bank: Bank) -> Self {
        let (patterns, flags) = rules(som, bank);
        let count = patterns.len() as u32;
        let expressions: Vec<_> = patterns.iter().map(|s| s.as_ptr()).collect();
        let ids: Vec<_> = (0..count).collect();
        let horizon = if mode == HS_MODE_STREAM && som {
            HS_MODE_SOM_HORIZON_LARGE
        } else {
            0
        };
        let mut db = ptr::null_mut();
        let mut error = ptr::null_mut();
        // SAFETY: all arrays contain count elements and the strings remain
        // alive until compilation completes. Initialize scratch once per DB.
        unsafe {
            let code = hs_compile_multi(
                expressions.as_ptr(),
                flags.as_ptr(),
                ids.as_ptr(),
                count,
                mode | horizon,
                ptr::null(),
                &mut db,
                &mut error,
            );
            if !error.is_null() {
                let msg = CStr::from_ptr((*error).message)
                    .to_string_lossy()
                    .into_owned();
                hs_free_compile_error(error);
                panic!("compile mode {mode} som={som} failed with {msg}");
            }
            assert_eq!(code, 0);
            let mut result = Self {
                db,
                scratch: ptr::null_mut(),
                mode,
            };
            assert_eq!(hs_alloc_scratch(db, &mut result.scratch), 0);
            result
        }
    }

    fn sizes(&self) -> (usize, usize, usize) {
        let (mut db, mut scratch, mut stream) = (0, 0, 0);
        // SAFETY: query the same live handles as the timed scans.
        unsafe {
            assert_eq!(hs_database_size(self.db, &mut db), 0);
            assert_eq!(hs_scratch_size(self.scratch, &mut scratch), 0);
            if self.mode == HS_MODE_STREAM {
                assert_eq!(hs_stream_size(self.db, &mut stream), 0);
            }
        }
        (db, scratch, stream)
    }

    // SAFETY: the callback must accept the supplied context for all calls.
    unsafe fn scan(&mut self, input: &Input<'_>, cb: match_event_handler, ctx: *mut c_void) {
        // The borrowed slices outlive the entire call and the scratch is
        // exclusive. Each stream is opened and closed once per measurement.
        unsafe {
            let code = match self.mode {
                HS_MODE_BLOCK => hs_scan(
                    self.db,
                    input.data.as_ptr().cast(),
                    input.data.len() as u32,
                    0,
                    self.scratch,
                    cb,
                    ctx,
                ),
                HS_MODE_VECTORED => hs_scan_vector(
                    self.db,
                    input.parts.as_ptr(),
                    input.lengths.as_ptr(),
                    input.lengths.len() as u32,
                    0,
                    self.scratch,
                    cb,
                    ctx,
                ),
                HS_MODE_STREAM => {
                    let mut stream = ptr::null_mut();
                    assert_eq!(hs_open_stream(self.db, 0, &mut stream), 0);
                    let mut status = 0;
                    for (&part, &len) in input.parts.iter().zip(&input.lengths) {
                        status = hs_scan_stream(stream, part, len, 0, self.scratch, cb, ctx);
                        if status != 0 {
                            break;
                        }
                    }
                    let close = hs_close_stream(stream, self.scratch, cb, ctx);
                    assert_eq!(status, 0);
                    close
                }
                _ => unreachable!(),
            };
            assert_eq!(code, 0);
        }
    }

    fn events(&mut self, input: &Input<'_>) -> Vec<Event> {
        let mut events = Vec::new();
        // SAFETY: record writes only to this vector during scan.
        unsafe {
            self.scan(input, Some(record), ptr::addr_of_mut!(events).cast());
        }
        events.sort_unstable();
        events
    }

    fn measure(&mut self, input: &Input<'_>, duration: Duration) -> (f64, f64, u64) {
        let mut total = 0u64;
        let mut run = |counter: &mut u64| {
            // SAFETY: count writes only to this counter during scan.
            unsafe {
                self.scan(black_box(input), Some(count), (counter as *mut u64).cast());
            }
        };
        let first = Instant::now();
        run(&mut total);
        let cold = first.elapsed().as_secs_f64();
        let expected = total;
        let start = Instant::now();
        let mut scans = 0u64;
        loop {
            run(&mut total);
            scans += 1;
            if start.elapsed() >= duration {
                break;
            }
        }
        let elapsed = start.elapsed().as_secs_f64();
        assert_eq!(black_box(total), expected * (scans + 1));
        let mib = input.data.len() as f64 / (1024.0 * 1024.0);
        (mib / cold, mib * scans as f64 / elapsed, expected)
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let duration = Duration::from_millis(args.next().map_or(250, |s| s.parse().unwrap()));
    let max = args.next().map_or(512, |s| s.parse::<u32>().unwrap());
    let bank = match args.next().as_deref() {
        None => Bank::Mixed,
        Some("literal") => Bank::Literal,
        Some("shared") => Bank::Shared,
        Some("leftfix") => Bank::Leftfix,
        _ => panic!("expected optional bank literal, shared or leftfix"),
    };
    assert!(max > 0);
    let dump = duration.is_zero();
    if !dump {
        // SAFETY: the API returns a static NUL-terminated string.
        let version = unsafe { CStr::from_ptr(hs_version()) };
        println!(
            "{} patterns={} max_fragment={max}",
            version.to_string_lossy(),
            match bank {
                Bank::Mixed => COUNT,
                Bank::Shared => 64,
                Bank::Literal | Bank::Leftfix => 1,
            }
        );
    }
    let inputs = inputs(bank);
    for som in [false, true] {
        let mut expected = Vec::new();
        for (name, mode) in [
            ("block", HS_MODE_BLOCK),
            ("vector", HS_MODE_VECTORED),
            ("stream", HS_MODE_STREAM),
        ] {
            let start = Instant::now();
            let mut db = Database::compile(mode, som, bank);
            if !dump {
                let ms = start.elapsed().as_secs_f64() * 1e3;
                let (db, scratch, stream) = db.sizes();
                println!("{name} som={som} compile_ms={ms:.2} database_bytes={db} scratch_bytes={scratch} stream_bytes={stream}");
            }
            for (i, (case, data)) in inputs.iter().enumerate() {
                let input = Input::new(data, max);
                let timing = (!dump).then(|| db.measure(&input, duration));
                let events = db.events(&input);
                if mode == HS_MODE_BLOCK {
                    if dump {
                        println!("som={som} case={case} events={}", events.len());
                        for &(id, from, to, flags) in &events {
                            println!("{id} {from} {to} {flags}");
                        }
                    }
                    expected.push(events);
                } else {
                    assert_eq!(events, expected[i], "{name} {case} som={som}");
                    if dump {
                        for width in [1, 7, 64, 257, 1024, data.len() as u32] {
                            assert_eq!(
                                db.events(&Input::new(data, width)),
                                expected[i],
                                "{name} {case} som={som} max={width}"
                            );
                        }
                    }
                }
                if let Some((first, warm, n)) = timing {
                    assert_eq!(n, expected[i].len() as u64);
                    println!(
                        "{name} {case} events={n} first_MiB_s={first:.2} warm_MiB_s={warm:.2}"
                    );
                }
            }
        }
    }
}
