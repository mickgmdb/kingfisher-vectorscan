//! Offline rule corpus benchmark. Generate input with scripts/kingfisher-corpus.rb.
//! With --features native, pass 'compare' as the second argument to compare all
//! callbacks without printing rules or examples. Pass 'varied' to time match-heavy inputs.
//! A duration in milliseconds (default 300) times the three miss workloads.
use kingfisher_vectorscan::{BlockDatabase, Flag, Pattern, Scan};
use std::{
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};

mod support;
use support::{changes, read};

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    let logs = (1..1200)
        .map(|i| {
            format!(
                "INFO service_{i} GET /reports/{}/summary.html HTTP/1.1 200 {}ms\n",
                i * 2345,
                (i * 6921) % 1000
            )
        })
        .collect::<String>();
    let mut x = 77u64;
    let random = (0..100_000)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            32 + (x >> 48) as u8 % 95
        })
        .collect();
    let source = [
        include_bytes!("../src/lib.rs").as_slice(),
        include_bytes!("../src/native.rs"),
        include_bytes!("../src/wrapper.rs"),
        include_bytes!("../tests/differential.rs"),
    ]
    .concat()
    .repeat(3);
    vec![
        ("logs", logs.into_bytes()),
        ("printable", random),
        ("source", source),
    ]
}

fn varied(db: &BlockDatabase, examples: &[Vec<u8>]) {
    let all = examples.join(&b'\n');
    let first = &all[..all.len().min(4096)];
    let individual = examples.iter().map(Vec::as_slice).collect::<Vec<_>>();
    for (name, blocks) in [
        ("individual", individual),
        ("first4k", vec![first]),
        ("split", all.chunks(4096).collect()),
        ("joined", vec![all.as_slice()]),
    ] {
        let bytes = blocks.iter().map(|b| b.len()).sum::<usize>();
        let mut scanner = db.create_scanner().unwrap();
        let mut events = None;
        let mut trials = [Duration::ZERO; 31];
        for elapsed in &mut trials {
            let mut count = 0;
            let start = Instant::now();
            for &block in &blocks {
                scanner
                    .scan(black_box(block), |_, _, _, _| {
                        count += 1;
                        Scan::Continue
                    })
                    .unwrap();
            }
            *elapsed = start.elapsed();
            assert_eq!(*events.get_or_insert(count), count);
        }
        let first = trials[0];
        let warm = &mut trials[1..];
        warm.sort_unstable();
        let rate = |d: Duration| bytes as f64 / 1048576.0 / d.as_secs_f64();
        println!("{name} blocks={} bytes={bytes} events={} first_MiB_s={:.2} warm_MiB_s={:.2} scratch_bytes={}",
             blocks.len(),events.unwrap(),rate(first),rate((warm[14]+warm[15])/2),scanner.scratch_size().unwrap());
    }
    let mut scanner = db.create_scanner().unwrap();
    let (mut bytes, mut elapsed, mut events, mut scratch) = (0, Duration::ZERO, 0, 0);
    changes(&all, |data, _| {
        let start = Instant::now();
        scanner
            .scan(black_box(data), |_, _, _, _| {
                events += 1;
                Scan::Continue
            })
            .unwrap();
        elapsed += start.elapsed();
        bytes += data.len();
        scratch = scratch.max(scanner.scratch_size().unwrap());
    });
    println!(
        "changes blocks=192 bytes={bytes} events={events} MiB_s={:.2} scratch_bytes={scratch}",
        bytes as f64 / 1048576.0 / elapsed.as_secs_f64()
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let path = Path::new(args.get(1).expect("corpus directory"));
    let patterns: Vec<_> = read(&path.join("patterns"))
        .into_iter()
        .enumerate()
        .map(|(id, bytes)| Pattern::new(bytes, Flag::empty(), Some(id as u32)))
        .collect();
    assert!(!patterns.is_empty());
    let start = Instant::now();
    let db = BlockDatabase::new(patterns.clone())?;
    println!(
        "{} patterns={} compile_ms={:.3} database_bytes={}",
        kingfisher_vectorscan::version(),
        patterns.len(),
        start.elapsed().as_secs_f64() * 1e3,
        db.size()?
    );
    if args.get(2).map(String::as_str) == Some("varied") {
        varied(&db, &read(&path.join("examples")));
        return Ok(());
    }
    let mut scanner = db.create_scanner()?;
    if args.get(2).map(String::as_str) == Some("compare") {
        #[cfg(feature = "native")]
        {
            let rust = vectorscan::BlockDatabase::new(patterns)?;
            let mut port = rust.create_scanner()?;
            let loaded = vectorscan::BlockDatabase::deserialize(&rust.serialize()?)?;
            let mut restored = loaded.create_scanner()?;
            let examples = read(&path.join("examples"));
            let joined = examples.join(&b'\n');
            let (mut scans, mut events, mut reordered) = (0, 0, 0);
            let mut check = |data: &[u8]| {
                let mut actual = Vec::new();
                let mut expected = Vec::new();
                let mut roundtrip = Vec::new();
                scanner
                    .scan(data, |id, from, to, flags| {
                        expected.push((id, from, to, flags));
                        Scan::Continue
                    })
                    .unwrap();
                port.scan(data, |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    Scan::Continue
                })
                .unwrap();
                restored
                    .scan(data, |id, from, to, flags| {
                        roundtrip.push((id, from, to, flags));
                        Scan::Continue
                    })
                    .unwrap();
                assert_eq!(actual, roundtrip, "round trip at block {scans}");
                if actual != expected {
                    reordered += 1;
                }
                events += expected.len();
                actual.sort_unstable();
                expected.sort_unstable();
                assert_eq!(actual, expected, "block {scans}");
                scans += 1;
            };
            for data in &examples {
                check(data);
            }
            for width in [64, 512, 4096, 16384, joined.len().max(1)] {
                for data in joined.chunks(width) {
                    check(data);
                }
            }
            changes(&joined, |data, _| check(data));
            for (_, input) in inputs() {
                check(&input);
            }
            println!(
                "examples={} scans={scans} events={events} reordered={reordered}",
                examples.len()
            );
            return Ok(());
        }
        #[cfg(not(feature = "native"))]
        return Err("comparison requires --features native".into());
    }
    let duration = Duration::from_millis(args.get(2).map_or(Ok(300u64), |s| s.parse())?);
    for (name, data) in inputs() {
        let mut hits = 0;
        let mut run = || {
            scanner
                .scan(black_box(&data), |_, _, _, _| {
                    hits += 1;
                    Scan::Continue
                })
                .unwrap();
        };
        let start = Instant::now();
        run();
        let first = start.elapsed();
        let start = Instant::now();
        let mut count = 0;
        while start.elapsed() < duration || count == 0 {
            run();
            count += 1;
        }
        let elapsed = start.elapsed();
        let size = data.len() as f64 / (1024.0 * 1024.0);
        println!(
            "{name} first_MiB_s={:.2} warm_MiB_s={:.2} scratch_bytes={} hits={}",
            size / first.as_secs_f64(),
            size * count as f64 / elapsed.as_secs_f64(),
            scanner.scratch_size()?,
            black_box(hits)
        );
    }
    Ok(())
}
