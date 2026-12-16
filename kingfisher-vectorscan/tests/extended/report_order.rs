//! A single expression can have several internal reports claiming the
//! same exhaustion key, including both sides of a final line feed.
use super::{compare, Ext, Flag, ScanMode};

const MODES: [ScanMode; 3] = [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM];

#[test]
fn final_line_feed_after_a_shared_trigger() {
    let expressions = [
        r"[^#\s]*k00(?:\r?\n|$)",
        r"\b(?:k06|ak06|bk06)+(?:\r?\n|$)",
        r"(?i:[a-z])(?i:k13)(?:[^\w]|$)",
    ];
    let mut inputs = Vec::new();
    for text in ["ax/b/k00", "a-a-k06", ":fooK13"] {
        for suffix in ["\n", "\r\n", "", "\nnext", "!"] {
            inputs.push(format!("{text}{suffix}").into_bytes());
            inputs.push(format!("{}{text}{suffix}", " ".repeat(100)).into_bytes());
        }
    }
    // Compare standalone expressions as well as a bank large enough
    // to compile independent literal triggers and residual NFAs.
    let other: Vec<_> = (0..128).map(|i| format!(r"\bKEY{i:03}=[0-9]+")).collect();
    for flags in [Flag::SINGLEMATCH, Flag::SINGLEMATCH | Flag::MULTILINE] {
        let mut bank: Vec<_> = expressions
            .iter()
            .map(|&s| (s, flags, Ext::default()))
            .collect();
        bank.extend(
            other
                .iter()
                .map(|s| (s.as_str(), Flag::empty(), Ext::default())),
        );
        for mode in MODES {
            compare(&bank, &inputs, mode).unwrap();
            for &expr in &expressions {
                compare(&[(expr, flags, Ext::default())], &inputs, mode).unwrap();
            }
        }
    }
}

#[test]
fn terminal_lookahead_with_length_bounds() {
    for (expr, text) in [
        (r"a(?:b|\B)", "ab"),
        (r"a(?:\b|[!x])", "a!"),
        (r"a(?:\s|$)", "a\n"),
    ] {
        let inputs = [
            text.as_bytes().to_vec(),
            format!("{}{text}", " ".repeat(90)).into_bytes(),
        ];
        for ext in [
            Ext::default(),
            Ext {
                max_offset: Some(2),
                ..Ext::default()
            },
            Ext {
                min_offset: 2,
                ..Ext::default()
            },
        ] {
            for mode in MODES {
                compare(&[(expr, Flag::SINGLEMATCH, ext)], &inputs, mode)
                    .unwrap_or_else(|e| panic!("{mode:?} {expr} {ext:?} {e}"));
            }
        }
    }
}

#[test]
fn case_folding_preserves_original_branch_order() {
    let inputs = [b"ab".to_vec(), format!("{}ab", " ".repeat(90)).into_bytes()];
    for expr in [r"a(?:b|\B)", r"ab|a\B", r"a\B|ab"] {
        let flags = Flag::SINGLEMATCH | Flag::CASELESS;
        for mode in MODES {
            compare(&[(expr, flags, Ext::default())], &inputs, mode).unwrap();
        }
    }
}

#[test]
fn consuming_reports_precede_end_assertions_when_stopping_early() {
    use super::{CompiledDatabase, Pattern, Scan};
    use kingfisher_vectorscan::BlockDatabase;

    // Exercise both a shared position graph and separately triggered roots.
    // Reverse the expressions without renumbering their public IDs.
    for size in [2, 48, 128] {
        for tail in [r"\z", r"\Z", r"\b", r"(?:\b|\z)"] {
            for reverse in [false, true] {
                let mut rules = vec![
                    Pattern::new(
                        format!(r"key=[a-z0-9]{{2,40}}{tail}").into_bytes(),
                        Flag::empty(),
                        Some(1),
                    ),
                    Pattern::new(br"key=[a-z0-9]{2,40}".to_vec(), Flag::empty(), Some(99)),
                ];
                if reverse {
                    rules.reverse();
                }
                rules.extend((2..size).map(|i| {
                    Pattern::new(
                        format!(r"test{i:03}=[a-z]{{3,11}}(?:!|q+)[;#]?").into_bytes(),
                        Flag::empty(),
                        Some(100 + i),
                    )
                }));
                let native = BlockDatabase::new(rules.clone()).unwrap();
                let db = CompiledDatabase::compile(rules, vec![], ScanMode::BLOCK, false).unwrap();
                let loaded = CompiledDatabase::deserialize(&db.serialize()).unwrap();
                let mut native = native.create_scanner().unwrap();
                let mut workers = [db.scanner(), loaded.scanner()];
                for prefix in [0, 128] {
                    let data = format!("{}key=12", " ".repeat(prefix));
                    let mut expected = vec![];
                    native
                        .scan(data.as_bytes(), |id, from, to, _| {
                            expected.push((id, from, to));
                            Scan::Continue
                        })
                        .unwrap();
                    assert_eq!(expected.len(), 2);
                    for worker in &mut workers {
                        for limit in [1, 3] {
                            worker.reset();
                            let mut actual = vec![];
                            let result = worker.scan(data.as_bytes(), |id, from, to, _| {
                                actual.push((id, from, to));
                                if actual.len() == limit {
                                    Scan::Terminate
                                } else {
                                    Scan::Continue
                                }
                            });
                            assert_eq!(matches!(result, Scan::Terminate), limit == 1);
                            assert_eq!(
                                actual,
                                expected[..limit.min(2)],
                                "{tail}, size={size}, reverse={reverse}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ordinary_and_delayed_paths_share_a_report_key() {
    let rules = [
        (r"key=[a-z0-9]{2,40}(?:\z|)", Flag::empty(), Ext::default()),
        (r"key=[a-z0-9]{2,40}", Flag::empty(), Ext::default()),
    ];
    // Either path can make the first rule an ordinary match, including
    // when the end assertion also succeeds at the final offset.
    let inputs = [
        b"key=12".to_vec(),
        format!("{}key=1234", " ".repeat(128)).into_bytes(),
    ];
    compare(&rules, &inputs, ScanMode::BLOCK).unwrap();
}
