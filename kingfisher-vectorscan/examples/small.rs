//! Compare the high-level native and Rust block engines on small regexes.
//! See vectorscan/SMALL_PATTERNS.md. Expressions and inputs adapted from
//! Vectorscan's unit/hyperscan/{single,behaviour,multi,som}.cpp.
//! Copyright (c) 2015-2020, Intel Corporation. See LICENSE-VECTORSCAN (BSD-3-Clause).

use kingfisher_vectorscan::{rust, BlockDatabase, Flag, Pattern, Scan};
use std::{
    hint::black_box,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

#[path = "support/alloc.rs"]
mod alloc;
#[path = "support/queued.rs"]
mod queued;
use alloc::{LIVE, PEAK};

// Measure the database independently of both the native reference and
// the caller's input. Include pattern ownership in the live byte count.
fn compile_port(patterns: &[Pattern]) -> (rust::BlockDatabase, usize) {
    let baseline = LIVE.load(Relaxed);
    PEAK.store(baseline, Relaxed);
    let port = rust::BlockDatabase::new(patterns.to_vec()).unwrap();
    let peak = PEAK.load(Relaxed) - baseline;
    let retained = LIVE.load(Relaxed) - baseline;
    assert_eq!(retained, port.size().unwrap(), "retained database bytes");
    (port, peak)
}

// Three alternating trials per engine, then the median seconds per call.
fn time_pair(limit: Duration, batch: u64, mut run: impl FnMut(bool)) -> [f64; 2] {
    let mut times = [[0.0; 3]; 2];
    for trial in [0, 1, 2] {
        for j in 0..2 {
            let backend = (j + trial) % 2;
            let start = Instant::now();
            let mut calls = 0u64;
            loop {
                for _ in 0..batch {
                    run(backend == 0);
                }
                calls += batch;
                let elapsed = start.elapsed();
                if calls >= 3 && elapsed >= limit {
                    times[backend][trial] = elapsed.as_secs_f64() / calls as f64;
                    break;
                }
            }
        }
    }
    times.map(|mut times| {
        times.sort_by(f64::total_cmp);
        times[1]
    })
}

fn main() {
    let mut args = std::env::args().skip(1);
    let limit = Duration::from_millis(
        args.next()
            .map_or(30, |s| s.parse().expect("milliseconds per trial")),
    );
    let mut args = args.peekable();
    let queues = args.next_if(|s| s == "--queued").is_some();
    let tagged = !queues && args.next_if(|s| s == "--gough").is_some();
    let selected: Vec<usize> = args.map(|s| s.parse().expect("case index")).collect();
    if queues {
        return queued::run(limit, &selected);
    }
    let plain = Flag::empty();
    let som = Flag::SOM_LEFTMOST;
    let cases: &[(&[&str], Flag, &str)] = &[
        (&["foobar"], plain, "foobarfoobarfoobar"),
        (&["abc[123]def"], plain, "abc1def abc2def abc3def "),
        (&["[pqr]"], plain, " pqr p q r "),
        (&["."], plain, "zzzzzzzzzzzzaaaaaaaaaaaaa"),
        (&[r"\s"], plain, " aaa\t aaa\r\n aaa "),
        (&["abc{1,3}"], plain, "abccc abcc abc abccc"),
        (&["^.{1,10}flibble"], plain, " someflibble!!"),
        (
            &["^.*test[a-f]{3}pattern.*$"],
            plain,
            " abc testabcpatternA",
        ),
        (
            &["fooa?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?"],
            plain,
            "fooaaaaaaaaaaaaa",
        ),
        (&["[a-z]{3,7}"], plain, "zzzzzzzzzzzzaaaaaaaaaaaaa"),
        (&["abc.*def"], plain, "abc   abc   abc   def def"),
        (
            &["(01234|abcde).*(foo|bar)"],
            plain,
            "abcde  xxxx   bar foo abcde foo",
        ),
        (
            &["[0-9a-f]{4,10}.*(foobar|bazbaz)"],
            plain,
            "0123456789abcdef  bazbaz foobar",
        ),
        (
            &["^foobar[^z]{20,}"],
            plain,
            "foobarxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ),
        (
            &["hatstand|teakettle|badgerbrush|mnemosyne"],
            plain,
            "hatstand teakettle badgerbrush mnemosyne",
        ),
        (&["a|b|c|d"], plain, "a b c d a b c d a b c d"),
        (
            &["bat|cat|mat|rat|fat|sat|pat|hat|vat"],
            Flag::CASELESS,
            "VAt hat pat sat fat rat mat caT BAT",
        ),
        (&["foo.*bar"], som, "foo xxx bar foo xxxxx bar foo bar"),
        (&["foo.*bar$"], plain, "foo xx bar foo xx bar"),
        (&["foo|foo.*bar$"], plain, "foo xx bar foo xx bar"),
        (&[r"foo.*(bar|baz\z)"], plain, "foo xxx bar foo xx baz"),
        (&["^foo.*bar"], Flag::DOTALL, "foo xx bar foo xx bar"),
        (&[r"foo.*bar.*\b"], plain, "foo xx bar foo xx bar"),
        (&["aoo[A-K]", "bar[L-Z]"], plain, "aooAaooAbarZ"),
        (
            &[r"aoo[A-K][^\n]{16}", r"bar[L-Z][^\n]{16}"],
            plain,
            "aooAaooAbarZ                      ",
        ),
        (&["foo.*bar$"], Flag::MULTILINE, "foo xx bar foo yyy bar\n"),
        (&["foo.*bar$"], som, "foo xx bar foo xy bar"),
        (
            &["foo.*bar$"],
            som | Flag::MULTILINE,
            "foo xx bar foo xy bar\n",
        ),
        (&[r"\btest\b"], plain, "tokentest test tester test"),
        (&["^.{1,10}flibble"], som, " someflibble!!"),
        (&["abc[123]def"], som, "abc1def abc2def abc3def "),
        (
            &["foo.*bar", "bar.*foo", "baz.*bar"],
            plain,
            "foo___bar____foo baz bar",
        ),
        (
            &["foo.*bar", "bar.*foo", "baz.*bar"],
            som,
            "foo___bar____foo baz bar",
        ),
        (&["(foo|bar).*baz"], plain, "foo___bar___baz___foo___baz"),
        (
            &["a{100}.*[0-9]{3}"],
            plain,
            concat!(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 12345 "
            ),
        ),
    ];
    // Stress variable SOM register lifetimes. Include two leftfix
    // controls to catch regressions in engine selection.
    let tagged_cases: &[(&[&str], Flag, &str)] = &[
        (&["a.*b.*c"], som, "aaaaa a...ba..b.c\n"),
        (&["(?:ab|ba)+c"], som, "abcbabcababbac"),
        (&["[a-c]{1,8}z"], som, "abccabcbz "),
        (&["a+b+"], som, "aaaaabbbb "),
        (&["(?:a|aa)b"], som, "aaaab "),
        (&["(foo|bar).*baz"], som, "barfoo__baz___foobaz\n"),
        (&["a.*b", "b.*a"], som, "abcabaaaaabbbba b\n"),
        (
            &["foo[0-9]+bar", "foo[0-9]+baz"],
            som,
            "foo101bar foo123baz ",
        ),
        (&["[a-f]+[0-9]+Z"], som, "aabc01234567Z__bcd99Z"),
        (&["[a-f]+[0-9]*[g-z]+Z"], som, "abc012gtzZ bcrrZ"),
        (&["(?:ab|b)+[0-9]*x"], som, "ababb123x__abbx"),
        (&["[a-f].*x.*Z", "[g-x].*z.*Z"], som, "abcxyzZ x__zZ\n"),
    ];
    let cases = if tagged { tagged_cases } else { cases };
    let text =
        b"ordinary synthetic application configuration; no matching token here\n".repeat(1024);
    println!("id\tnative_db\trust_db\tnative_scratch\trust_scratch\tnative_us\trust_us\trust_peak_B\ttext_native_MiBs\ttext_rust_MiBs\tcase_native_MiBs\tcase_rust_MiBs\ttext_hits\tcase_hits\tflags\tpatterns");
    for (i, &(exprs, flags, payload)) in cases.iter().enumerate() {
        if !selected.is_empty() && !selected.contains(&i) {
            continue;
        }
        let patterns: Vec<_> = exprs
            .iter()
            .enumerate()
            .map(|(id, s)| Pattern::new(s.as_bytes().to_vec(), flags, Some(id as u32)))
            .collect();
        let [native_us, rust_us] = time_pair(limit.min(Duration::from_millis(10)), 1, |native| {
            if native {
                black_box(BlockDatabase::new(patterns.clone()).unwrap());
            } else {
                black_box(rust::BlockDatabase::new(patterns.clone()).unwrap());
            }
        })
        .map(|s| s * 1e6);
        let native = BlockDatabase::new(patterns.clone()).unwrap();
        let (port, peak) = compile_port(&patterns);
        let mut original = native.create_scanner().unwrap();
        let mut rust = port.create_scanner().unwrap();
        let case = payload.as_bytes().repeat(65536 / payload.len());
        let [(a, b, text_hits), (c, d, case_hits)] = [&text, &case].map(|data| {
            let mut expected = vec![];
            let mut actual = vec![];
            original
                .scan(data, |id, from, to, f| {
                    expected.push((id, from, to, f));
                    Scan::Continue
                })
                .unwrap();
            rust.scan(data, |id, from, to, f| {
                actual.push((id, from, to, f));
                Scan::Continue
            })
            .unwrap();
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(actual, expected, "case {i}");
            // A short anchored scan can take only a few nanoseconds.
            // Amortize clock reads over the same batch for both engines.
            let [a, b] = time_pair(limit, 32, |native| {
                let cb = |id, from, to, f| {
                    black_box((id, from, to, f));
                    Scan::Continue
                };
                if native {
                    original.scan(black_box(data), cb).unwrap();
                } else {
                    rust.scan(black_box(data), cb).unwrap();
                }
            })
            .map(|s| data.len() as f64 / 1048576.0 / s);
            (a, b, actual.len())
        });
        println!("{i}\t{}\t{}\t{}\t{}\t{native_us:.1}\t{rust_us:.1}\t{peak}\t{a:.0}\t{b:.0}\t{c:.0}\t{d:.0}\t{text_hits}\t{case_hits}\t{flags:?}\t{}",
            native.size().unwrap(),port.size().unwrap(),original.scratch_size().unwrap(),rust.scratch_size().unwrap(),exprs.join(" / "));
    }
}
