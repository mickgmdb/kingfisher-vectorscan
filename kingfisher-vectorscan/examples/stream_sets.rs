//! Interleaved stream storage, throughput and callback parity for larger banks.
//! Run with a duration in ms or "compare", then an optional corpus directory.
//! "varied" takes a corpus directory and times fresh workers over all examples.
//! "dense" exercises 512 related expressions on synthetic streams. Pass
//! "dense" alone in place of "once target/corpus" in the commands below.
//! "passes" compares five successive scans and steady throughput on fresh
//! workers. Replace "once" below with "passes" to run it on both backends.
//! Use scripts/kingfisher-corpus.rb for local examples. Never log input bytes.
//!
//! "fixed" followed by an optional duration in ms exercises two exact
//! repeats, including overlap, escape, sparse and empty-report workloads.
//! "once" measures the first stream in a new process. Run each backend with
//! the same corpus and an existing native installation for the comparison.
//! ```sh
//! for backend in rust native; do
//!   HYPERSCAN_ROOT="$PWD/target/oracle" cargo run --offline --release \
//!     -p kingfisher-vectorscan --no-default-features --features "$backend" \
//!     --example stream_sets -- once target/corpus
//! done
//! ```
use kingfisher_vectorscan::{Flag, Pattern, Scan, StreamingDatabase, StreamingScanner};
use std::{
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};

mod support;
use support::{changes, read};

const OPEN: usize = 64;

fn logs(n: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for i in 0.. {
        bytes.extend_from_slice(
            format!(
                "INFO service_{i} GET /reports/{}/summary.html HTTP/1.1 200\n",
                i * 2345
            )
            .as_bytes(),
        );
        if bytes.len() >= n {
            bytes.truncate(n);
            return bytes;
        }
    }
    unreachable!()
}

fn printable(n: usize) -> Vec<u8> {
    let mut seed = 77u64;
    (0..n)
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            32 + (seed >> 48) as u8 % 95
        })
        .collect()
}

struct Bank {
    patterns: Vec<Vec<u8>>,
    inputs: Vec<(&'static str, Vec<u8>)>,
    examples: Vec<Vec<u8>>,
}

impl Bank {
    fn literals(n: usize, shared: bool) -> Self {
        let patterns: Vec<_> = (0..n as u64)
            .map(|i| {
                let tag = i.wrapping_mul(0x9e3779b97f4a7c15);
                if shared {
                    format!("key{tag:016x}").into_bytes()
                } else {
                    format!("{tag:016x}{:03x}", i & 0xfff).into_bytes()
                }
            })
            .collect();
        let miss = logs(65536);
        let mut inputs = vec![("miss", miss.clone())];
        for (name, stride) in [("sparse", 509), ("dense", 23)] {
            let mut data = miss.clone();
            for (i, chunk) in data.chunks_exact_mut(stride).enumerate() {
                let word = &patterns[(i * 307) % n];
                chunk[..word.len()].copy_from_slice(word);
            }
            inputs.push((name, data));
        }
        Self {
            patterns,
            inputs,
            examples: Vec::new(),
        }
    }

    // Include long words with no reset characters, invalid literal
    // suffixes and overlapping triggers alongside ordinary text.
    fn dense() -> Self {
        let patterns = (0..512)
            .map(|i| format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b").into_bytes())
            .collect();
        let mut state = 123u32;
        let mut sample = |alphabet: &[u8]| -> Vec<u8> {
            (0..4096)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    alphabet[(state >> 16) as usize % alphabet.len()]
                })
                .collect()
        };
        let inputs = vec![
            ("logs", logs(4096)),
            ("printable", printable(4096)),
            ("lower", sample(b"abcdefghijklmnopqrstuvwxyz")),
            ("tokenless", sample(b"abcdefghijklmnopqrsuvwxyz0123456789")),
            ("digits", sample(b"0123456789")),
            ("alnum", sample(b"abcdefghijklmnopqrstuvwxyz0123456789")),
            ("upper", sample(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")),
            (
                "base64",
                sample(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="),
            ),
            (
                "candidates",
                b"abcde token770 abcd token999! txt tokentokenx? ".repeat(87),
            ),
            (
                "tokens",
                b"abcdtoken99912 abcdtoken98712 abcdtoken58956 . ".repeat(87),
            ),
            (
                "positive",
                b"abcdtoken00712 abcdtoken50108 abcdtoken24631 . ".repeat(87),
            ),
            ("flood", vec![b'a'; 4096]),
        ];
        Self {
            patterns,
            inputs,
            examples: vec![],
        }
    }

    fn fixed(width: usize) -> Self {
        let pattern = if width == 256 {
            b"[a-z]{2}[^a]{256}".as_slice()
        } else {
            b"[a-z]{2}[^a]{2048}[a-z]"
        };
        const LEN: usize = 64 * 1024;
        let mut sparse = vec![b'0'; LEN];
        for part in sparse.chunks_mut(4096) {
            part[..2].copy_from_slice(b"zz");
            part[width + 2] = b'z';
        }
        let mut seed = 13u64;
        let mixed = (0..LEN)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                match seed >> 54 {
                    0 => b'a',
                    1..=590 => b'z',
                    591..=830 => b'0',
                    _ => 255,
                }
            })
            .collect();
        Self {
            patterns: vec![pattern.to_vec()],
            inputs: vec![
                ("none", vec![b'0'; LEN]),
                ("sparse", sparse),
                ("mixed", mixed),
                ("dense", vec![b'z'; LEN]),
            ],
            examples: vec![],
        }
    }

    fn corpus(path: &Path) -> Self {
        let patterns = read(&path.join("patterns"));
        let examples = read(&path.join("examples"));
        let mut mix = examples.join(&b'\n');
        mix.truncate(4096);
        assert!(!patterns.is_empty() && mix.len() >= 128);
        Self {
            patterns,
            inputs: vec![
                ("logs", logs(4096)),
                ("printable", printable(4096)),
                ("examples", mix),
            ],
            examples,
        }
    }

    fn rules(&self) -> Vec<Pattern> {
        self.patterns
            .iter()
            .enumerate()
            .map(|(id, bytes)| Pattern::new(bytes.clone(), Flag::empty(), Some(id as u32)))
            .collect()
    }
}

fn storage(db: &StreamingDatabase, scanner: &StreamingScanner, data: &[u8]) {
    let mut streams: Vec<_> = (0..OPEN).map(|_| scanner.open_stream().unwrap()).collect();
    let mut events = 0;
    let mut count = |_, _, _, _| {
        events += 1;
        Scan::Continue
    };
    for part in data[..128].as_chunks::<64>().0 {
        for stream in &mut streams {
            stream.scan(part, &mut count).unwrap();
        }
    }
    // The native API allocates one fixed-size state per open stream.
    // Include the safe handle stored in the caller's array on both sides.
    #[cfg(feature = "native")]
    let retained = OPEN * db.stream_size().unwrap() + std::mem::size_of_val(streams.as_slice());
    #[cfg(not(feature = "native"))]
    let retained = scanner.streams_size();
    println!(
        "stream_bytes={} open={OPEN} retained_bytes={retained} worker_bytes={}",
        db.stream_size().unwrap(),
        scanner.scratch_size().unwrap()
    );
    for stream in streams {
        stream.close(&mut count).unwrap();
    }
    let mut expected = 0;
    let mut stream = scanner.open_stream().unwrap();
    let mut check = |_, _, _, _| {
        expected += 1;
        Scan::Continue
    };
    for part in data[..128].as_chunks::<64>().0 {
        stream.scan(part, &mut check).unwrap();
    }
    stream.close(check).unwrap();
    assert_eq!(events, OPEN * expected);
}

fn scan(scanner: &StreamingScanner, data: &[u8], width: usize) -> u64 {
    let mut stream = scanner.open_stream().unwrap();
    let mut count = 0u64;
    let mut callback = |_, _, _, _| {
        count += 1;
        Scan::Continue
    };
    for bytes in black_box(data).chunks(width) {
        stream.scan(bytes, &mut callback).unwrap();
    }
    stream.close(callback).unwrap();
    count
}

// Include stream open, one write of up to 4 KiB and close. Measure from
// the same start for the first callback and the entire scan. Compilation
// and creation of the shared worker precede both timers.
fn once(scanner: &StreamingScanner, data: &[u8]) {
    let mut events = 0u64;
    let mut first = None;
    let start = Instant::now();
    let mut stream = scanner.open_stream().unwrap();
    let mut callback = |_, _, _, _| {
        if events == 0 {
            first = Some(start.elapsed());
        }
        events += 1;
        Scan::Continue
    };
    stream.scan(black_box(data), &mut callback).unwrap();
    stream.close(callback).unwrap();
    let elapsed = start.elapsed();
    let rate = data.len() as f64 / 1048576.0 / elapsed.as_secs_f64();
    let latency = first.map_or_else(|| "none".to_string(), |d| d.as_nanos().to_string());
    println!(
        "examples bytes={} events={events} first_event_ns={latency} first_MiB_s={rate:.3} worker_bytes={}",
        data.len(),
        scanner.scratch_size().unwrap()
    );
}

fn measure(db: &StreamingDatabase, name: &str, data: &[u8], width: usize, limit: Duration) {
    let scanner = db.create_scanner().unwrap();
    let first = Instant::now();
    let events = scan(&scanner, data, width);
    let cold = data.len() as f64 / 1048576.0 / first.elapsed().as_secs_f64();
    let mut runs = 0;
    let start = Instant::now();
    loop {
        assert_eq!(black_box(scan(&scanner, data, width)), events);
        runs += 1;
        if start.elapsed() >= limit {
            break;
        }
    }
    let rate = data.len() as f64 * runs as f64 / 1048576.0 / start.elapsed().as_secs_f64();
    println!("{name} chunk={width} events={events} runs={runs} first_MiB_s={cold:.3} warm_MiB_s={rate:.3} worker_bytes={}", scanner.scratch_size().unwrap());
}

// Reuse a scanner across independent streams, then start the next trial
// with a fresh scanner. Include stream open, writes and close in each time.
// The last sample averages another twelve passes on the same worker.
fn passes(db: &StreamingDatabase, name: &str, data: &[u8], width: usize) {
    const TRIALS: usize = 21;
    let mut elapsed = [[Duration::ZERO; TRIALS]; 6];
    let mut sizes = [0; 6];
    let mut expected = None;
    for trial in 0..TRIALS {
        let scanner = db.create_scanner().unwrap();
        for (pass, times) in elapsed.iter_mut().enumerate() {
            let runs = if pass == 5 { 12 } else { 1 };
            let start = Instant::now();
            for _ in 0..runs {
                let events = black_box(scan(&scanner, data, width));
                assert_eq!(events, *expected.get_or_insert(events));
            }
            times[trial] = start.elapsed() / runs;
            sizes[pass] = sizes[pass].max(scanner.scratch_size().unwrap());
        }
    }
    let [one, two, three, four, five, steady] = elapsed.map(|mut times| {
        times.sort_unstable();
        data.len() as f64 / 1048576.0 / times[TRIALS / 2].as_secs_f64()
    });
    println!(
        "{name} chunk={width} events={} pass1_MiB_s={one:.3} pass2_MiB_s={two:.3} pass3_MiB_s={three:.3} pass4_MiB_s={four:.3} pass5_MiB_s={five:.3} steady_MiB_s={steady:.3} worker_first={} worker_second={} worker_steady={}",
        expected.unwrap(),sizes[0],sizes[1],sizes[5]
    );
}

// Keep each stream independent and never reuse input. This bounds the
// test cost while exercising cache misses on unfamiliar byte sequences.
fn fresh(db: &StreamingDatabase) {
    let data = printable(32 * 4096);
    let scanner = db.create_scanner().unwrap();
    let start = Instant::now();
    let events: u64 = data
        .as_chunks::<4096>()
        .0
        .iter()
        .map(|part| scan(&scanner, part, 512))
        .sum();
    let rate = data.len() as f64 / 1048576.0 / start.elapsed().as_secs_f64();
    println!(
        "fresh chunk=512 events={events} streams=32 MiB_s={rate:.3} worker_bytes={}",
        scanner.scratch_size().unwrap()
    );
}

// A separate worker per trial prevents transitions learned during an earlier
// scan from helping with repeated input. Time only stream open, writes and
// close. The two layouts also exercise matches spanning a 4 KiB boundary.
const WRITES: [usize; 4] = [64, 512, 4096, 16384];

fn varied(db: &StreamingDatabase, examples: &[Vec<u8>]) {
    let data = examples.join(&b'\n');
    for block in [4096, data.len()] {
        let mut reference = None;
        for width in WRITES {
            let mut trials = [Duration::ZERO; 31];
            let mut worker = 0;
            for trial in &mut trials {
                let scanner = db.create_scanner().unwrap();
                let start = Instant::now();
                let events: u64 = data
                    .chunks(block)
                    .map(|part| scan(&scanner, part, width))
                    .sum();
                *trial = start.elapsed();
                assert_eq!(events, *reference.get_or_insert(events));
                worker = worker.max(scanner.scratch_size().unwrap());
            }
            trials.sort_unstable();
            let rate = data.len() as f64 / 1048576.0 / trials[trials.len() / 2].as_secs_f64();
            println!(
                "varied block={block} chunk={width} bytes={} events={} MiB_s={rate:.3} worker_bytes={worker}",
                data.len(), reference.unwrap()
            );
        }
    }
    let scanner = db.create_scanner().unwrap();
    let mut events = 0;
    let mut size = 0;
    let mut bytes = 0;
    let mut elapsed = Duration::ZERO;
    changes(&data, |input, width| {
        let now = Instant::now();
        events += scan(&scanner, input, width);
        elapsed += now.elapsed();
        bytes += input.len();
        size = size.max(scanner.scratch_size().unwrap());
    });
    let rate = bytes as f64 / 1048576.0 / elapsed.as_secs_f64();
    println!(
        "changes streams=192 bytes={bytes} events={events} MiB_s={rate:.3} worker_bytes={size}"
    );
}

#[cfg(feature = "native")]
fn compare(bank: &Bank, native: &StreamingScanner) {
    let db = vectorscan::StreamingDatabase::new(bank.rules())
        .unwrap_or_else(|_| panic!("Rust compile failed"));
    let rust = db.create_scanner().unwrap();
    let mut scans = 0;
    let mut events = 0;
    let mut check = |data: &[u8], width: usize| {
        let mut reference = native.open_stream().unwrap();
        let mut candidate = rust.open_stream().unwrap();
        let (mut expected, mut actual) = (vec![], vec![]);
        let mut record = |id, from, to, flags| {
            expected.push((id, from, to, flags));
            Scan::Continue
        };
        let mut callback = |id, from, to, flags| {
            actual.push((id, from, to, flags));
            Scan::Continue
        };
        for bytes in data.chunks(width) {
            reference.scan(bytes, &mut record).unwrap();
            candidate.scan(bytes, &mut callback).unwrap();
        }
        reference.close(record).unwrap();
        candidate.close(callback).unwrap();
        expected.sort_unstable();
        actual.sort_unstable();
        assert!(
            expected == actual,
            "callback mismatch at scan {scans}, chunk={width}"
        );
        scans += 1;
        events += expected.len();
    };
    for (_, data) in &bank.inputs {
        for width in [7, 64, 512, 4096] {
            check(data, width);
        }
    }
    for data in &bank.examples {
        check(data, 29);
    }
    if !bank.examples.is_empty() {
        let data = bank.examples.join(&b'\n');
        for width in WRITES {
            check(&data, width);
            for part in data.chunks(4096) {
                check(part, width);
            }
        }
        changes(&data, &mut check);
    }
    println!(
        "matched scans={scans} events={events} individual_examples={}",
        bank.examples.len()
    );
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "150".into());
    let corpus = args.next();
    let run = |name: &str, bank: Bank| {
        println!(
            "{name} patterns={} examples={}",
            bank.patterns.len(),
            bank.examples.len()
        );
        let rules = bank.rules();
        let start = Instant::now();
        let db = StreamingDatabase::new(rules).unwrap_or_else(|_| panic!("stream compile failed"));
        println!(
            "compile_ms={:.2} database_bytes={}",
            start.elapsed().as_secs_f64() * 1e3,
            db.size().unwrap()
        );
        if matches!(mode.as_str(), "passes" | "dense") {
            for (label, data) in &bank.inputs {
                for width in [64, 512, 4096] {
                    passes(&db, label, data, width);
                }
            }
            return;
        }
        if mode == "varied" {
            varied(&db, &bank.examples);
            return;
        }
        let scanner = db.create_scanner().unwrap();
        if mode == "fixed" {
            let ms = corpus
                .as_deref()
                .unwrap_or("150")
                .parse()
                .expect("duration in ms");
            #[cfg(feature = "native")]
            compare(&bank, &scanner);
            storage(&db, &scanner, &bank.inputs.last().unwrap().1);
            for (label, data) in &bank.inputs {
                for width in [64, 512, 4096, 16384] {
                    measure(&db, label, data, width, Duration::from_millis(ms));
                }
            }
        } else if mode == "once" {
            let (_, input) = bank
                .inputs
                .iter()
                .find(|(label, _)| *label == "examples")
                .unwrap();
            once(&scanner, input);
        } else if mode == "compare" {
            #[cfg(feature = "native")]
            compare(&bank, &scanner);
            #[cfg(not(feature = "native"))]
            panic!("compare requires --features native");
        } else {
            let limit = Duration::from_millis(mode.parse().expect("duration in ms"));
            storage(&db, &scanner, &bank.inputs.last().unwrap().1);
            for (label, data) in &bank.inputs {
                for width in [64, 512, 4096] {
                    measure(&db, label, data, width, limit);
                }
            }
            if !bank.examples.is_empty() {
                fresh(&db);
            }
        }
    };
    println!("{}", kingfisher_vectorscan::version());
    if mode == "fixed" {
        run("fixed256", Bank::fixed(256));
        run("fixed2048", Bank::fixed(2048));
        return;
    }
    if mode == "dense" {
        run("dense", Bank::dense());
        return;
    }
    if matches!(mode.as_str(), "varied" | "once" | "passes")
        || args.next().as_deref() == Some("corpus")
    {
        assert!(corpus.is_some(), "missing corpus directory");
    } else {
        for size in [128, 1024, 4096] {
            run("literals", Bank::literals(size, true));
        }
        run("diverse", Bank::literals(4096, false));
    }
    if let Some(path) = corpus.as_deref() {
        run("corpus", Bank::corpus(Path::new(path)));
    }
}
