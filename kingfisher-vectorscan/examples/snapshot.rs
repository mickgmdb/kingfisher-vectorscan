//! Benchmark the block database snapshot API across fresh processes.
//!
//! Run `cargo run --release -p kingfisher-vectorscan --features native,rust
//! --example snapshot -- target/corpus 7` after scripts/kingfisher-corpus.rb.
//! Omit the directory to run the synthetic cases only. The two processes
//! exchange the snapshot through a pipe. Process startup, I/O and destruction
//! of the returned object are outside each timer. The warm columns average
//! repeated calls on the same input in that process. Each load builds a new DB.

use kingfisher_vectorscan::{Flag, Pattern, Scan};
use std::{
    env, fs,
    hint::black_box,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn read(path: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(path).unwrap();
    let mut rest = bytes.as_slice();
    let mut rows = Vec::new();
    while !rest.is_empty() {
        let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        rows.push(rest[4..4 + n].to_vec());
        rest = &rest[4 + n..];
    }
    rows
}

fn patterns(name: &str, dir: &Path) -> Vec<Pattern> {
    let sources = match name {
        "literal" => vec![b"key=".to_vec()],
        "regex" => vec![br"key=[A-Za-z0-9]{24}".to_vec()],
        "literals256" => (0..256)
            .map(|i| format!("token{i:03}").into_bytes())
            .collect(),
        "mixed64" => (0..64)
            .map(|i| format!("token{i:03}=[A-Za-z0-9]{{12,24}}").into_bytes())
            .collect(),
        "grouped48" => (0..48)
            .map(|i| format!("token{i:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?").into_bytes())
            .collect(),
        "grouped512" => (0..512)
            .map(|i| format!("token{i:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?").into_bytes())
            .collect(),
        "prefix512" => (0..512)
            .map(|i| {
                format!("(?:token{i:03}|name{i:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?").into_bytes()
            })
            .collect(),
        "corpus" => read(&dir.join("patterns")),
        _ => unreachable!(),
    };
    sources
        .into_iter()
        .enumerate()
        .map(|(i, p)| Pattern::new(p, Flag::empty(), Some(i as u32)))
        .collect()
}

fn timed<T>(f: impl FnOnce() -> T) -> (u64, T) {
    let start = Instant::now();
    let output = black_box(f());
    (start.elapsed().as_nanos() as u64, output)
}

fn warm<T>(mut f: impl FnMut() -> T) -> u64 {
    let start = Instant::now();
    let mut ns = 0;
    let mut count = 0;
    while count < 3 || start.elapsed() < Duration::from_millis(10) {
        ns += timed(&mut f).0;
        count += 1;
    }
    ns / count
}

fn send(values: &[u64], data: &[u8]) {
    let mut out = io::stdout().lock();
    for value in values {
        out.write_all(&value.to_le_bytes()).unwrap();
    }
    out.write_all(data).unwrap();
}

// Keep the two high-level API paths identical, including allocation of the
// owned serialized Vec. A load worker never calls the public compiler.
fn worker(action: &str, engine: &str, name: &str, dir: &Path) {
    macro_rules! run {
        ($db:ty) => {{
            if action == "--save" {
                let input = patterns(name, dir);
                let (compile, db) = timed(|| <$db>::new(input).unwrap());
                let (save, bytes) = timed(|| db.serialize().unwrap());
                let repeated = warm(|| db.serialize().unwrap());
                send(
                    &[compile, save, repeated, db.size().unwrap() as u64],
                    &bytes,
                );
            } else {
                let mut bytes = Vec::new();
                io::stdin().read_to_end(&mut bytes).unwrap();
                let (load, db) = timed(|| <$db>::deserialize(&bytes).unwrap());
                let (scratch, mut scanner) = timed(|| db.create_scanner().unwrap());
                let scratch_bytes = scanner.scratch_size().unwrap() as u64;
                let examples = if name == "corpus" {
                    read(&dir.join("examples"))
                } else {
                    vec![b"key=abcde12345abcde12345abcd token001=abcdefghijklmnop token007=abcdefghq; name478=abcdefgh345!# token493=qrstuvwx!;".to_vec()]
                };
                let mut events = Vec::new();
                for (i, input) in examples.iter().enumerate() {
                    scanner
                        .scan(input, |id, from, to, flags| {
                            events.push((i as u64, id as u64, from, to, flags as u64));
                            Scan::Continue
                        })
                        .unwrap();
                }
                events.sort_unstable();
                let repeated = warm(|| <$db>::deserialize(&bytes).unwrap());
                let mut result = vec![load, repeated, scratch, db.size().unwrap() as u64, scratch_bytes, scanner.scratch_size().unwrap() as u64];
                for (i, id, from, to, flags) in events {
                    result.extend([i, id, from, to, flags]);
                }
                send(&result, &[]);
            }
        }};
    }
    match engine {
        "rust" => run!(vectorscan::BlockDatabase),
        #[cfg(feature = "native")]
        "native" => run!(kingfisher_vectorscan::BlockDatabase),
        _ => unreachable!(),
    }
}

fn child(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut proc = Command::new(env::current_exe().unwrap())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    proc.stdin.take().unwrap().write_all(input).unwrap();
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "worker failed {args:?}");
    out.stdout
}

fn number(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[8 * i..][..8].try_into().unwrap())
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--load" | "--save")) {
        return worker(&args[1], &args[2], &args[3], Path::new(&args[4]));
    }
    let dir = args.get(1).map_or("", String::as_str);
    let trials = args.get(2).map_or(7, |s| s.parse::<usize>().unwrap());
    assert!(trials > 0);
    let engines = [
        "rust",
        #[cfg(feature = "native")]
        "native",
    ];
    let mut cases = vec![
        "literal",
        "regex",
        "literals256",
        "mixed64",
        "grouped48",
        "grouped512",
        "prefix512",
    ];
    if !dir.is_empty() {
        cases.push("corpus");
    }
    println!("case backend rules events db_B archive_B compile_ns save_ns save_warm_ns load_ns load_warm_ns scratch_ns loaded_B scratch_B scratch_after_B");
    for name in cases {
        let n = patterns(name, Path::new(dir)).len();
        let mut events = None;
        let mut samples = vec![Vec::new(); engines.len()];
        for trial in 0..trials {
            for j in 0..engines.len() {
                let i = (trial + j) % engines.len();
                let saved = child(&["--save", engines[i], name, dir], &[]);
                let bytes = &saved[32..];
                let loaded = child(&["--load", engines[i], name, dir], bytes);
                let matches = &loaded[48..];
                assert!(!matches.is_empty(), "no matches for {name}");
                let expected = events.get_or_insert_with(|| matches.to_vec());
                assert_eq!(expected, matches, "different callbacks for {name}");
                samples[i].push([
                    number(&saved, 3),
                    bytes.len() as u64,
                    number(&saved, 0),
                    number(&saved, 1),
                    number(&saved, 2),
                    number(&loaded, 0),
                    number(&loaded, 1),
                    number(&loaded, 2),
                    number(&loaded, 3),
                    number(&loaded, 4),
                    number(&loaded, 5),
                ]);
            }
        }
        for (engine, mut rows) in engines.iter().zip(samples) {
            print!(
                "{name} {engine} {n} {}",
                events.as_ref().unwrap().len() / 40
            );
            for i in 0..rows[0].len() {
                rows.sort_unstable_by_key(|r| r[i]);
                print!(" {}", rows[trials / 2][i]);
            }
            println!();
        }
    }
}
