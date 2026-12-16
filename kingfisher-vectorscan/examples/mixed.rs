//! Repeatable block and stream benchmark for variable-length rule sets.
//! Run with a duration per input in milliseconds (default 250). With
//! --features native, use "compare" to verify the entire callback multiset.
use kingfisher_vectorscan::{BlockDatabase, Flag, Pattern, Scan, StreamingDatabase};
use std::{
    fmt::Write,
    hint::black_box,
    time::{Duration, Instant},
};

const COUNT: u32 = 128;
const CHUNK: usize = 257;
type Event = (u32, u64, u64, u32);

fn rules(som: bool) -> Vec<Pattern> {
    (0..COUNT)
        .map(|i| {
            let (expr, mut flags) = match i % 4 {
                0 => (
                    format!(r"\bservice-{i:03}:[a-z]{{2,6}}/[0-9]{{4,9}}\b"),
                    Flag::empty(),
                ),
                1 => (
                    format!(r"^component-{i:03}\s+(?:GET|POST)\s+/[a-z]+$"),
                    Flag::MULTILINE,
                ),
                2 => (
                    format!(r"task{i:03}-(?:ok|retry):[a-f0-9]{{5,13}}"),
                    Flag::CASELESS,
                ),
                _ => (
                    format!(r"\[node{i:03}\]\s+id=[a-z]+:[0-9]{{1,6}}"),
                    Flag::empty(),
                ),
            };
            if som {
                flags |= Flag::SOM_LEFTMOST;
            }
            Pattern::new(expr.into_bytes(), flags, Some(i))
        })
        .collect()
}

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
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

fn measure(name: &str, data: &[u8], ms: u64, mut scan: impl FnMut(&[u8], &mut dyn FnMut(Event))) {
    let mut count = 0usize;
    let start = Instant::now();
    scan(data, &mut |_| count += 1);
    let elapsed = start.elapsed();
    let start = Instant::now();
    let mut runs = 0;
    let mut events = 0;
    loop {
        scan(black_box(data), &mut |_| events += 1);
        runs += 1;
        if start.elapsed() >= Duration::from_millis(ms) {
            break;
        }
    }
    assert_eq!(black_box(events), count * runs);
    let mib = data.len() as f64 / (1024.0 * 1024.0);
    println!(
        "{name:16} events={count:5} first_MiB_s={:.2} warm_MiB_s={:.2}",
        mib / elapsed.as_secs_f64(),
        mib * runs as f64 / start.elapsed().as_secs_f64()
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arg = std::env::args().nth(1);
    let compare = arg.as_deref() == Some("compare");
    if compare && !cfg!(feature = "native") {
        return Err("comparison requires --features native".into());
    }
    let ms = if compare {
        0
    } else {
        arg.map_or(Ok(250), |s| s.parse())?
    };
    let inputs = inputs();
    println!("{} patterns={COUNT}", kingfisher_vectorscan::version());
    for som in [false, true] {
        let start = Instant::now();
        let db = BlockDatabase::new(rules(som))?;
        let mut scanner = db.create_scanner()?;
        println!(
            "som={som} compile_ms={:.2} database_bytes={}",
            start.elapsed().as_secs_f64() * 1e3,
            db.size()?
        );
        for (name, data) in &inputs {
            let mut scan = |input: &[u8], emit: &mut dyn FnMut(Event)| {
                scanner
                    .scan(input, |id, from, to, flags| {
                        emit((id, from, to, flags));
                        Scan::Continue
                    })
                    .unwrap();
            };
            #[cfg(feature = "native")]
            if compare {
                let rust = vectorscan::BlockDatabase::new(rules(som))?;
                let mut port = rust.create_scanner()?;
                let (mut expected, mut actual) = (vec![], vec![]);
                scan(data, &mut |e| expected.push(e));
                port.scan(data, |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    Scan::Continue
                })?;
                expected.sort_unstable();
                actual.sort_unstable();
                assert_eq!(actual, expected, "block {name} som={som}");
                println!("matched block {name} som={som} events={}", expected.len());
                continue;
            }
            measure(
                &format!("{} {name}", if som { "som" } else { "block" }),
                data,
                ms,
                &mut scan,
            );
        }
        println!("scratch_bytes={}", scanner.scratch_size()?);
    }
    let db = StreamingDatabase::new(rules(false))?;
    let scanner = db.create_scanner()?;
    println!("stream chunk={CHUNK} stream_bytes={}", db.stream_size()?);
    for (name, data) in &inputs {
        let mut scan = |input: &[u8], emit: &mut dyn FnMut(Event)| {
            let mut stream = scanner.open_stream().unwrap();
            let mut on_hit = |id, from, to, flags| {
                emit((id, from, to, flags));
                Scan::Continue
            };
            for piece in input.chunks(CHUNK) {
                stream.scan(piece, &mut on_hit).unwrap();
            }
            stream.close(on_hit).unwrap();
        };
        #[cfg(feature = "native")]
        if compare {
            let rust = vectorscan::StreamingDatabase::new(rules(false))?;
            let port = rust.create_scanner()?;
            for width in [1, 7, CHUNK, 1024, data.len()] {
                let mut stream = port.open_stream()?;
                let mut native = scanner.open_stream()?;
                let (mut expected, mut actual) = (vec![], vec![]);
                let mut record = |id, from, to, flags| {
                    expected.push((id, from, to, flags));
                    Scan::Continue
                };
                let mut callback = |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    Scan::Continue
                };
                for chunk in data.chunks(width) {
                    native.scan(chunk, &mut record)?;
                    stream.scan(chunk, &mut callback)?;
                }
                native.close(record)?;
                stream.close(callback)?;
                actual.sort_unstable();
                expected.sort_unstable();
                assert_eq!(actual, expected, "stream {name} write size {width}");
                println!(
                    "matched stream {name} chunk={width} events={}",
                    expected.len()
                );
            }
            continue;
        }
        measure(&format!("stream {name}"), data, ms, &mut scan);
    }
    Ok(())
}
