// Offline catalog comparison used by scripts/kingfisher.py. Only numeric
// metadata crosses the process boundary. No rule bodies or captures are logged.
use std::sync::Arc;
use std::{collections::BTreeMap, path::PathBuf};
use std::{hint::black_box, time::Instant};

use anyhow::{Result, ensure};
use kingfisher_rules::{RuleCacheConfig, RuleCacheStatus, RulesDatabase, get_builtin_rules};
use kingfisher_scanner::{Scanner, ScannerConfig};
use kingfisher_vectorscan::{BlockScanner, Scan};

type Event = (u32, u64, u64, u32);

fn first_callback(db: &mut BlockScanner<'_>, data: &[u8]) -> Result<Option<Event>> {
    let mut first = None;
    let mut calls = 0usize;
    let result = db.scan(data, |id, start, end, flags| {
        calls += 1;
        first = Some((id, start, end, flags));
        Scan::Terminate
    })?;
    ensure!(
        matches!((calls, result), (0, Scan::Continue) | (1, Scan::Terminate)),
        "first-match scan did not stop at the requested callback"
    );
    Ok(first)
}

fn main() -> Result<()> {
    let rules = get_builtin_rules(None)?;
    let count = rules.num_rules();
    let sources = rules
        .iter_rules()
        .filter(|r| !r.examples.is_empty() || !r.negative_examples.is_empty())
        .count();
    let examples: Vec<_> = rules
        .iter_rules()
        .flat_map(|r| r.examples.iter().chain(&r.negative_examples))
        .collect();
    ensure!(
        (count, sources, examples.len()) == (606, 83, 621),
        "unexpected Kingfisher catalog"
    );

    let timing = std::env::args_os().nth(1);
    let dir = PathBuf::from(
        timing
            .clone()
            .or_else(|| std::env::var_os("KF_RULE_CACHE_DIR"))
            .expect("missing local cache path"),
    );
    let cache = RuleCacheConfig::new(dir);
    let start = Instant::now();
    let fresh = Arc::new(RulesDatabase::from_rule_collection_with_cache(
        rules.clone(),
        &cache,
    )?);
    ensure!(
        fresh.cache_status() == RuleCacheStatus::Stored,
        "cache write failed"
    );
    let compile_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let loaded = Arc::new(RulesDatabase::from_rule_collection_with_cache(
        rules.clone(),
        &cache,
    )?);
    ensure!(
        loaded.cache_status() == RuleCacheStatus::Loaded,
        "cache reload failed"
    );
    let load_ns = start.elapsed().as_nanos();
    ensure!(loaded.num_rules() == count && fresh.num_rules() == count);
    // Default rules should all compile as exact expressions. A PREFILTER
    // fallback would change the contract of the raw callback comparison.
    ensure!((0..count).all(|id| !loaded.uses_vectorscan_prefilter(id)
        && !fresh.uses_vectorscan_prefilter(id)), "unexpected prefilter fallback");
    let scanner = |db| {
        Scanner::with_config(
            Arc::clone(db),
            ScannerConfig {
                redact_secrets: true,
                ..Default::default()
            },
        )
    };
    let restored_scanner = scanner(&loaded);
    if timing.is_some() {
        println!("initial {compile_ns} {load_ns}");
        let inputs: Vec<&[u8]> = examples.iter().map(|e| e.as_bytes()).collect();
        timed_scans(&restored_scanner, &inputs, "examples")?;
        let text = b"Operational report generated. No outstanding changes.\n".repeat(2048);
        timed_scans(&restored_scanner, &[&text], "plain")?;
        return Ok(());
    }
    let mut original = BlockScanner::new(fresh.vectorscan_db())?;
    let mut restored = BlockScanner::new(loaded.vectorscan_db())?;
    let original_scanner = scanner(&fresh);
    let indices: BTreeMap<_, _> = rules
        .rules
        .keys()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect();

    for (i, example) in examples.into_iter().enumerate() {
        let data = example.as_bytes();
        let candidates = |db: &mut BlockScanner<'_>| {
            let mut events = Vec::new();
            db.scan(data, |id, start, end, flags| {
                events.push((id, start, end, flags));
                Scan::Continue
            })?;
            Ok::<_, kingfisher_vectorscan::Error>(events)
        };
        let events = candidates(&mut original)?;
        ensure!(
            first_callback(&mut original, data)? == events.first().copied()
                && first_callback(&mut restored, data)? == events.first().copied(),
            "first callback changed for input {i}"
        );
        // A block scanner must be reusable immediately after termination.
        ensure!(
            events == candidates(&mut restored)?,
            "cache changed callbacks for input {i}"
        );
        let findings = |scanner: &Scanner| -> Result<Vec<_>> {
            Ok(scanner
                .scan_bytes(data)?
                .into_iter()
                .map(|finding| {
                    let loc = finding.location;
                    (indices[&finding.rule_id], loc.start_offset, loc.end_offset)
                })
                .collect())
        };
        let hits = findings(&restored_scanner)?;
        ensure!(
            hits == findings(&original_scanner)?,
            "cache changed finding metadata for input {i}"
        );
        println!("input {i}");
        for (id, start, end, flags) in events {
            println!("callback {id} {start} {end} {flags}");
        }
        for (id, start, end) in hits {
            println!("finding {id} {start} {end}");
        }
    }
    Ok(())
}

// Measure the detection API on the bundled examples. No network operations,
// input strings, rule text or captures leave the program.
fn timed_scans(scanner: &Scanner, examples: &[&[u8]], key: &str) -> Result<()> {
    let bytes: usize = examples.iter().map(|e| e.len()).sum();
    let scan = || -> Result<usize> {
        let mut count = 0;
        for data in examples {
            count += black_box(scanner.scan_bytes(black_box(data))?).len();
        }
        Ok(count)
    };
    let begin = Instant::now();
    let expected = scan()?;
    let first = begin.elapsed().as_nanos();
    let begin = Instant::now();
    let mut runs = 0;
    loop {
        ensure!(scan()? == expected, "finding count changed between scans");
        runs += 1;
        if begin.elapsed().as_millis() >= 500 {
            break;
        }
    }
    let elapsed = begin.elapsed().as_nanos();
    println!(
        "timing {key} {} {bytes} {expected} {first} {runs} {elapsed}",
        examples.len()
    );
    Ok(())
}
