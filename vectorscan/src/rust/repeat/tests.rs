use super::*;
use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};

#[test]
fn histories_match_explicit_intervals() {
    use Model::*;
    for (model, lo, hi, period) in [
        (First, 711, INF, 1),
        (Last, 0, 319, 1),
        (Bitmap, 32, 63, 1),
        (Trailer, 1, 200, 1),
        (Trailer, 64, 64, 1),
        (Range, 315, 400, 1),
        (Range, 350, 401, 3),
        (Ring, 56, 63, 1),
        (Ring, 249, 255, 1),
        (Ring, 249, 256, 1),
        (Ring, 4100, 4100, 1),
        (SparseOptimal, 60, 100, 7),
        (SparseOptimal, 400, 420, 2),
        (SparseOptimal, 10000, 16000, 15),
        (SparseOptimal, 51, 60, 61),
    ] {
        let (layout, table) = Layout::build(model, lo, hi, period);
        let mut r = Repeat::with_layout(layout, table);
        let mut tops = Vec::new();
        let mut now = 1 << 48;
        let mut seed = 7u64;
        let mut random = || {
            seed = seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
            seed >> 16
        };
        for step in 0..3000 {
            if step % 601 == 0 {
                r.reset();
                tops.clear();
            }
            let gap = if step % 173 == 0 {
                random() % u64::from(hi * 3)
            } else {
                random() % 19
            };
            now += u64::from(period) + gap;
            assert!(r.store(now));
            assert!(r.store(now));
            tops.push(now);
            if model != First {
                assert_eq!(r.last_top(), Some(now));
            }
            let oracle = |at: u64| {
                let first = tops.partition_point(|&t| hi != INF && t + u64::from(hi) < at);
                tops.get(first).map(|&t| at.max(t + u64::from(lo)))
            };
            for delay in [0, 1, u64::from(hi), random() % (u64::from(hi) + 5)] {
                let at = now + delay;
                let expected = match oracle(at) {
                    None => Match::Stale,
                    Some(n) if n == at => Match::Match,
                    _ => Match::NoMatch,
                };
                assert_eq!(r.has_match(at), expected, "{model:?} {step} {at}");
                assert_eq!(r.next_match(at), oracle(at + 1), "{model:?} {step} {at}");
                if step % 31 == 0 {
                    if let Some(saved) = r.checkpoint(at) {
                        let mut other = r.clone();
                        other.reset();
                        assert!(other.restore(&saved));
                        assert_eq!(other.has_match(at), expected);
                        assert_eq!(other.next_match(at), oracle(at + 1));
                    } else {
                        assert_eq!(expected, Match::Stale);
                    }
                }
            }
            if step % 13 == 0 {
                assert!(r.restore(&r.checkpoint(now).unwrap()));
            }
        }
    }
}

#[test]
fn pause_retrigger_and_escape() {
    let mut lbr = Lbr::new(&std::array::from_fn(|i| i != 0), 3, Some(5), 1).unwrap();
    assert!(lbr.trigger());
    assert!(!lbr.scan(b"aa", |_| panic!()));
    assert!(lbr.trigger());
    assert!(lbr.scan(b"bb", |_| true));
    assert_eq!(lbr.offset(), 3);
    assert!(lbr.accepts());
    let mut events = Vec::new();
    lbr.scan(b"bcccde\0zz", |at| {
        events.push(at);
        false
    });
    assert_eq!(events, [4, 5, 6, 7]);
    assert!(!lbr.accepts());
    assert!(lbr.trigger());
    lbr.scan(b"z\0aaaa", |_| panic!());
    assert!(!lbr.accepts());
}

fn stream(expr: &str) -> CompiledDatabase {
    CompiledDatabase::compile(
        vec![Pattern::new(
            expr.as_bytes().to_vec(),
            Flag::SOM_LEFTMOST,
            Some(5),
        )],
        vec![],
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        false,
    )
    .unwrap()
}

#[test]
fn single_class_stream_checkpoints_and_leftmost_starts() {
    let input = b"ababaab#ba#abbba";
    for anchored in [false, true] {
        let db = stream(if anchored {
            "^[ab][ab]?[ab]{1,3}"
        } else {
            "[ab][ab]?[ab]{1,3}"
        });
        assert_eq!(db.positions(), 0);
        for width in 1..=input.len() {
            let mut scanner = db.scanner();
            let mut events = vec![];
            for chunk in input.chunks(width) {
                scanner.scan(chunk, |id, from, to, _| {
                    events.push((id, from, to));
                    Scan::Continue
                });
                scanner = db.expand(&scanner.compress().unwrap()).unwrap();
            }
            scanner.finish(|_, _, _, _| panic!());
            let ends: &[u64] = if anchored {
                &[2, 3, 4, 5]
            } else {
                &[2, 3, 4, 5, 6, 7, 10, 13, 14, 15, 16]
            };
            let expected: Vec<_> = ends
                .iter()
                .map(|&to| {
                    let start = match to {
                        2..=7 => to.saturating_sub(5),
                        10 => 8,
                        _ => 11,
                    };
                    (5, start, to)
                })
                .collect();
            assert_eq!(events, expected, "width={width}");
        }
    }
    assert!(stream("(?:aa){3,4}").positions() > 0);
    assert!(stream("a{2}b{3}").positions() > 0);
}

#[test]
fn long_class_repeat_uses_constant_storage() {
    let db = stream("^[ab]{25000,30000}");
    assert_eq!(db.positions(), 0);
    let mut scanner = db.scanner();
    let start = scanner.compress().unwrap();
    scanner.scan(&vec![b'a'; 24999], |_, _, _, _| panic!());
    let checkpoint = scanner.compress().unwrap();
    assert_eq!(start.len(), checkpoint.len());
    scanner = db.expand(&checkpoint).unwrap();
    scanner.scan(b"b#bbb", |id, from, to, _| {
        assert_eq!((id, from, to), (5, 0, 25000));
        Scan::Terminate
    });
    assert!(scanner.terminated());
}
