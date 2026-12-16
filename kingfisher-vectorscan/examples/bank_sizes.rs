//! Compare retained database and scratch allocations before and after
//! a sequence of scans. Run with --features native to include the native
//! reference. See vectorscan/PERFORMANCE.md for column definitions.

#[path = "support/alloc.rs"]
mod alloc;
mod support;

use alloc::{LIVE, PEAK};
use kingfisher_vectorscan::{rust::CompiledDatabase, Flag, Pattern, Scan, ScanMode};
use std::{mem::size_of_val, path::Path, sync::atomic::Ordering::Relaxed};

fn live() -> usize {
    LIVE.load(Relaxed)
}

#[cfg(feature = "native")]
fn reference(patterns: &[Pattern], block: bool) -> (usize, usize) {
    use kingfisher_vectorscan::{BlockDatabase, StreamingDatabase};
    if block {
        let db = BlockDatabase::new(patterns.to_vec()).unwrap();
        (
            db.size().unwrap(),
            db.create_scanner().unwrap().scratch_size().unwrap(),
        )
    } else {
        let db =
            StreamingDatabase::with_mode(patterns.to_vec(), ScanMode::STREAM | ScanMode::SOM_LARGE)
                .unwrap();
        (
            db.size().unwrap(),
            db.create_scanner().unwrap().scratch_size().unwrap(),
        )
    }
}

#[cfg(not(feature = "native"))]
fn reference(_: &[Pattern], _: bool) -> (usize, usize) {
    (0, 0)
}

fn worker(db: &CompiledDatabase, inputs: &[Vec<u8>]) -> (usize, usize, usize) {
    let baseline = live();
    let mut scanner = db.scanner();
    let initial = live() - baseline + size_of_val(&scanner);
    assert_eq!(initial, scanner.size(), "initial worker");
    let mut hits = 0usize;
    let mut hit = |_, _, _, _| {
        hits += 1;
        Scan::Continue
    };
    for data in inputs {
        scanner.scan(data, &mut hit);
    }
    if db.mode() != ScanMode::BLOCK {
        scanner.finish(hit);
    }
    let retained = live() - baseline + size_of_val(&scanner);
    assert_eq!(retained, scanner.size(), "retained worker");
    (initial, retained, hits)
}

fn measure(name: &str, patterns: &[Pattern], inputs: &[Vec<u8>]) {
    for mode in [ScanMode::BLOCK, ScanMode::STREAM | ScanMode::SOM_LARGE] {
        let block = mode == ScanMode::BLOCK;
        let tag = if block { "block" } else { "stream" };
        let (native_db, native_worker) = reference(patterns, block);
        // Warm process-wide tables outside the interval. Borrowed source
        // patterns and the input buffers are also outside the measurement.
        drop(CompiledDatabase::compile(patterns.to_vec(), vec![], mode, false).unwrap());
        let baseline = live();
        PEAK.store(baseline, Relaxed);
        let mut rules = patterns.to_vec();
        if name == "spare" {
            rules.reserve_exact(33);
        }
        let db = CompiledDatabase::compile(rules, vec![], mode, false).unwrap();
        let peak = PEAK.load(Relaxed) - baseline;
        let owned = live() - baseline;
        assert_eq!(owned, db.size(), "{name} {tag} database");
        let (initial, retained, hits) = worker(&db, inputs);
        let bytes = db.serialize();
        let archive = bytes.len();
        let before = live();
        let copy = CompiledDatabase::deserialize(&bytes).unwrap();
        let loaded = live() - before;
        assert_eq!(loaded, copy.size(), "{name} {tag} reload");
        let (_, used, again) = worker(&copy, inputs);
        assert_eq!(hits, again, "{name} {tag} callbacks");
        drop((db, copy, bytes));
        assert_eq!(baseline, live(), "{name} {tag} released");
        println!("{name} {tag} {} {native_db} {owned} {peak} {archive} {loaded} {native_worker} {initial} {retained} {used} {hits}", patterns.len());
    }
}

fn patterns(exprs: &[&str], flag: Flag) -> Vec<Pattern> {
    exprs
        .iter()
        .enumerate()
        .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), flag, Some(i as u32)))
        .collect()
}

fn main() {
    println!("case mode count native_db database compile_peak archive loaded native_scratch initial retained reloaded_retained hits");
    let inputs = vec![
        b"ping pong abcabc1234567890 line:abcd\nAbc#1234\n".repeat(6),
        b"token003=abcdef123456! aaaaabBBBB1token005=abcdef123456! 0aQaabacdc ".repeat(12),
        b"abc123token006=abcdefghijklmnopqrstuvwxy! ABC! 123456789".repeat(10),
        vec![b'a'; 8192],
        vec![b'0'; 8192],
        b"key=0123456789abcdefghijklmn abcd12345678ddddddeyyyy foob status=ABC;\n".repeat(2),
        b"abcde12token003123! Qabacdc003 7abcdefcdc003 Aababa001 token002x4abc ".repeat(8),
        b"token002=abcdefgh! token001=abcdefghqqq# name002=abcdefgh! ".repeat(6),
        b"abcd 123abc".to_vec(),
    ];
    let zero = Flag::empty();

    for (name, xs, f) in [
        ("literal", vec!["key="], zero),
        ("spare", vec!["key="], zero),
        ("longlit", vec!["abcd12345678ddddddeyyyy"], zero),
        ("short", vec![r"foo[a-z]"], zero),
        ("abc", vec!["abc", "def", "c[ab]"], zero),
        ("re", vec![r"key=[A-Za-z0-9]{24}"], zero),
        (
            "som",
            vec![r"(?:foo|key)[0-9]{3,8}", r"\w+[ab]*[0-9]+\b"],
            Flag::SOM_LEFTMOST,
        ),
        ("repeat", vec![r"a{8,2000}", r"[a-z]{4,900}"], zero),
        (
            "stream",
            vec![r"(?:abcd|abc|xyz)\s+\d+abc$", r"^\btoken\d+=[0-9a-z]+!"],
            zero,
        ),
        ("mpv", vec![r".{10,200}", r"[^\n]{8,90}"], zero),
        (
            "tagged",
            vec![r"(?:ab|ba)+c", r"[ab]+[0-9]*c", r"(?:a|ba)+b"],
            Flag::SOM_LEFTMOST,
        ),
        (
            "castle",
            vec![
                r"abcd[a-z0-9]{3,64}!",
                r"xyz[a-z0-9]{2,7}$",
                r"status=[A-F]{1,12}[; ]",
            ],
            zero,
        ),
    ] {
        measure(name, &patterns(&xs, f), &inputs);
    }
    for name in [
        "literals", "numeric", "mixed", "grouped", "alias", "prefix", "suffix", "masked", "dense",
        "multi", "quiet",
    ] {
        for n in [4, 8, 16, 48, 64, 128, 192, 512] {
            let xs = (0..n)
                .map(|i| {
                    let x = match name {
                        "literals" => format!("token{i:03}"),
                        "numeric" => format!("{i:016}"),
                        "mixed" => format!(r"token{i:03}=[A-Za-z0-9]{{12,24}}"),
                        "grouped" => format!(r"token{i:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?"),
                        "alias" => format!(r"token{:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?", i % 4),
                        "prefix" => {
                            format!(r"(?:token{i:03}|name{i:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?")
                        }
                        "suffix" => format!(r"[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})"),
                        "masked" => format!(r"token{i:03}[a-z][0-9]abc"),
                        "dense" => format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b"),
                        "multi" => format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}"),
                        "quiet" => format!(r"^token{i:03}=[a-z0-9]{{8,24}}!?$"),
                        _ => unreachable!(),
                    };
                    Pattern::new(
                        x.into_bytes(),
                        if name == "quiet" && i % 3 == 0 {
                            Flag::QUIET
                        } else {
                            zero
                        },
                        Some(i),
                    )
                })
                .collect::<Vec<_>>();
            if name == "quiet" {
                // The first chunk is a complete anchored block. The second
                // extends that same match when the input is a stream.
                measure(name, &xs, &[b"token001=abcdefgh".to_vec(), b"!".to_vec()]);
            } else {
                measure(name, &xs, &inputs);
            }
        }
    }

    if let Some(path) = std::env::args_os().nth(1) {
        let path = Path::new(&path);
        let rules: Vec<_> = support::read(&path.join("patterns"))
            .into_iter()
            .enumerate()
            .map(|(i, expr)| Pattern::new(expr, zero, Some(i as u32)))
            .collect();
        let examples = support::read(&path.join("examples"));
        measure("corpus", &rules, &examples);
        let mut varied = Vec::new();
        support::changes(&examples.concat(), |input, _| varied.push(input.to_vec()));
        measure("changed", &rules, &varied);
    }
}
