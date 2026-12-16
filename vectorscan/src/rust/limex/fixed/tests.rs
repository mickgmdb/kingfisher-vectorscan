use super::*;
use crate::rust::checkpoint::Reader;

fn graph(expr: &str) -> Limex {
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(expr)
        .unwrap();
    let mut nfa = Limex::position_graph(&[(&hir, false)], &[]).unwrap();
    nfa.compact_single_report();
    nfa
}

fn check(expr: &str, data: &[u8], widths: &[usize]) {
    let plain = graph(expr);
    let mut fast = plain.clone();
    fast.accelerate_fixed_chain();
    assert!(matches!(fast.run_class.as_deref(), Some(Run::Chain(_))));
    assert!(fast.heap_bytes() < plain.heap_bytes());
    for &width in widths {
        let mut old = plain.start();
        let mut new = fast.start();
        for part in data.chunks(width).chain([&[][..]]) {
            let scan = |nfa: &Limex, state: &mut State| {
                let mut hits = Vec::new();
                assert!(!nfa.scan(state, part, part.is_empty(), |id, from, to| {
                    hits.push((id, from, to));
                    false
                }));
                hits
            };
            assert_eq!(
                scan(&plain, &mut old),
                scan(&fast, &mut new),
                "{expr} {width} {}",
                new.offset
            );
            let mut expected = Vec::new();
            let mut got = Vec::new();
            old.pack(&mut expected);
            new.pack(&mut got);
            assert_eq!(got, expected, "{expr} {width} {}", new.offset);
            if width >= 63 && !part.is_empty() {
                let mut reader = Reader(&expected);
                new = fast.start();
                fast.unpack(&mut new, &mut reader, old.offset, false)
                    .unwrap();
                assert!(reader.0.is_empty());
                let mut saved = Vec::new();
                new.save_stream(&mut saved);
                let mut bytes = &saved[..];
                old.reset();
                plain.load_stream(&mut old, &mut bytes, new.offset);
                assert!(bytes.is_empty());
            }
        }
    }
}

#[test]
fn overlaps_preserve_position_checkpoints_at_word_boundaries() {
    for count in [64, 65, 124, 125, 126, 127, 128, 129, 256, 2048, 4096] {
        let expr = format!("[a-z][b-z][^a]{{{count}}}[x-z]");
        let mut data = vec![b'z'; count + 80];
        data.extend_from_slice(b"aaaaa0az");
        data.extend(std::iter::repeat_n(b'0', count));
        data.extend_from_slice(b"zaz");
        data.extend(std::iter::repeat_n(b'z', count + 17));
        let widths = [
            1,
            2,
            13,
            63,
            64,
            65,
            count,
            count + 1,
            count + 2,
            count + 3,
            data.len(),
        ];
        check(
            &expr,
            &data,
            if count > 256 { &widths[3..] } else { &widths },
        );
    }
}

#[test]
fn escaping_bytes_can_be_either_prefix_byte_or_the_tail() {
    let expr = r"[\x00-\x07\xff][Z\x80][^\x01\x80]{87}[\x01\x02]";
    let mut data = Vec::new();
    for n in [86, 87, 88, 173, 175] {
        for trigger in [b"\x01Z", b"\xff\x80", b"\0Z"] {
            data.extend_from_slice(trigger);
            data.extend(std::iter::repeat_n(b'\0', n));
            data.extend_from_slice(b"\x01\x02");
        }
    }
    check(expr, &data, &[1, 31, 64, 89, 90, 91, 300, data.len()]);
}

#[test]
fn branch_guard_loop_or_mixed_middle_keeps_the_graph() {
    for expr in [
        "^[a-z]{2}[^a]{80}[z]",
        "[a-z]{2}[^a]{80}[z]$",
        "[a-z]{2}[^a]{80}(?:az|by)",
        "[a-z]{2}[^a]{80,81}[z]",
        "[a-z]+[^a]{80}[z]",
        "[a-z]{2}[^a]{80}[^b]{80}[z]",
        "[a-z]{2}[^a]{63}[z]",
        "[a-z]{2}[^a]{4097}[z]",
    ] {
        let mut nfa = graph(expr);
        nfa.accelerate_fixed_chain();
        assert!(nfa.run_class.is_none(), "{expr}");
    }
}

#[test]
fn changing_write_sizes_keep_worker_state_and_reset_cleanly() {
    let plain = graph("[a-z]{2}[^a]{2048}[a-z]");
    let mut fast = plain.clone();
    fast.accelerate_fixed_chain();
    let mut old = plain.start();
    let mut new = fast.start();
    let mut data = vec![b'z'; 5000];
    data[2601] = b'a';
    data[3499] = 0xff;
    for sizes in [[7, 512, 16, 17, 63, 1], [1, 16, 3, 16, 7, 9]] {
        old.reset();
        new.reset();
        let mut start = 0;
        for width in sizes.into_iter().cycle() {
            let end = (start + width).min(data.len());
            let part = &data[start..end];
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            plain.scan(&mut old, part, false, |_, _, to| {
                expected.push(to);
                false
            });
            fast.scan(&mut new, part, false, |_, _, to| {
                actual.push(to);
                false
            });
            assert_eq!(actual, expected);
            let mut bytes = Vec::new();
            let mut reference = Vec::new();
            new.save_stream(&mut bytes);
            old.save_stream(&mut reference);
            assert_eq!(bytes, reference);
            if end == data.len() {
                break;
            }
            start = end;
        }
    }
    assert!(matches!(new.run, RunState::Rotated(_)));
    new.reset();
    assert!(new.next.bits.iter().all(|&word| word == 0));
    assert!(!fast.scan(&mut new, b"z", true, |_, _, _| panic!("stale position")));
}

#[test]
fn dense_chain_bounds_each_live_index_by_the_word_count() {
    let mut fast = graph("[a-z]{2}[^a]{4096}[a-z]");
    fast.accelerate_fixed_chain();
    let mut state = fast.start();
    for width in [7, 8192, 8192] {
        fast.scan(&mut state, &vec![b'z'; width], false, |_, _, _| false);
    }
    for active in [&state.current, &state.next] {
        assert_eq!(active.live.len(), 65);
        assert_eq!(active.live.capacity(), active.bits.len());
    }
}

fn final_graph(source: &str) -> (Limex, Limex) {
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(&format!("{source}(?P<__kfv_eod>\\z)"))
        .unwrap();
    let mut plain = Limex::position_graph(&[(&hir, false)], &[]).unwrap();
    plain.compact_single_report();
    let mut fast = plain.clone();
    fast.accelerate_final_repeat(&hir);
    (plain, fast)
}

#[test]
fn terminal_repeat_queue_preserves_position_and_delayed_lf_masks() {
    for (p, r) in [(1, 65), (28, 97), (48, 254), (58, 4096)] {
        let expr = format!("{}[^a]{{{r}}}[^a][^a]", "[a-z]".repeat(p));
        let (plain, fast) = final_graph(&expr);
        assert!(
            matches!(fast.run_class.as_deref(), Some(Run::Ending(_))),
            "{p} {r}"
        );
        let width = p + r + 2;
        let mut data = vec![b'z'; width + 65];
        data.extend_from_slice(b"\n\na!\0\xff");
        data.extend(std::iter::repeat_n(b'a', p));
        data.extend(std::iter::repeat_n(0xff, r + 2));
        data.push(b'\n');
        for chunk in [1, 7, 63, 64, width - 1, width, width + 1, data.len()] {
            if r > 256 && chunk < 63 {
                continue;
            }
            let mut old = plain.start();
            let mut new = fast.start();
            for (j, part) in data.chunks(chunk).enumerate() {
                assert!(!plain.scan(&mut old, part, false, |_, _, _| panic!(
                    "early graph report"
                )));
                assert!(!fast.scan(&mut new, part, false, |_, _, _| panic!(
                    "early repeat report"
                )));
                let mut want = Vec::new();
                old.pack(&mut want);
                let mut got = Vec::new();
                new.pack(&mut got);
                assert_eq!(got, want, "{p} {r} {chunk} {j}");
                if j % 5 == 2 {
                    let mut bytes = Vec::new();
                    new.save_stream(&mut bytes);
                    let mut stream = &bytes[..];
                    old.reset();
                    plain.load_stream(&mut old, &mut stream, new.offset);
                    assert!(stream.is_empty());
                    let mut reader = Reader(&want);
                    new = fast.start();
                    fast.unpack(&mut new, &mut reader, old.offset, false)
                        .unwrap();
                    assert!(reader.0.is_empty());
                }
            }
            let mut hits = vec![];
            fast.scan(&mut new, &[], true, |_, _, to| {
                hits.push(to);
                false
            });
            assert_eq!(hits, [(data.len() - 1) as u64]);
            new.reset();
            let mut dense = vec![b'z'; width];
            dense.push(b'\n');
            hits.clear();
            fast.scan(&mut new, &dense, true, |_, _, to| {
                hits.push(to);
                false
            });
            assert_eq!(hits, [(width + 1) as u64, width as u64]);
            new.reset();
            fast.scan(&mut new, b"z\n", true, |_, _, _| panic!("stale top"));
            assert_eq!(new.cache.heap_bytes(), 0);
        }
    }
}

#[test]
fn terminal_repeat_ignores_heterogeneous_or_anchored_prefixes_and_narrow_bodies() {
    for source in [
        "^[a-z]+[^a]{65}[^a][^a]",
        "[a-z][b-y][^a]{65}[^a][^a]",
        r"[a-z][z\n]{65}[z\n][z\n]",
        "[a-z][^a]{65}[^b][^a]",
    ] {
        assert!(final_graph(source).1.run_class.is_none(), "{source}");
    }
}

#[test]
fn terminal_repeat_claims_survive_flush_and_restore() {
    let (plain, fast) = final_graph("[a-z][a-z][^a]{65}[^a][^a]");
    let mut reference = Vec::new();
    for engine in [&plain, &fast] {
        let mut state = engine.start();
        let mut dense = vec![b'z'; 78];
        dense.push(b'\n');
        assert!(!engine.scan(&mut state, &dense, false, |_, _, _| panic!("early")));
        let mut ends = Vec::new();
        assert!(!engine.scan(&mut state, &[], true, |_, _, end| {
            ends.push(end);
            false
        }));
        ends.sort_unstable();
        assert_eq!(ends, [78, 79]);
        let mut bytes = Vec::new();
        state.pack(&mut bytes);
        if reference.is_empty() {
            reference = bytes.clone();
        } else {
            assert_eq!(reference, bytes);
        }
        for restored in [false, true] {
            let mut state = if restored {
                let mut state = engine.start();
                engine
                    .unpack(&mut state, &mut Reader(&bytes), 79, false)
                    .unwrap();
                state
            } else {
                state.clone()
            };
            assert!(!engine.scan(&mut state, &[], true, |_, _, _| panic!("duplicate")));
            assert!(!engine.scan(&mut state, b"aaa!\n", false, |_, _, _| panic!("early")));
            assert!(!engine.scan(&mut state, &[], true, |_, _, _| panic!("stale LF")));
        }
    }
}
