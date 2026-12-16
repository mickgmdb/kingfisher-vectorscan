use super::*;
use crate::{BlockDatabase, Scan};

fn database(n: usize, shared: bool) -> CompiledDatabase {
    let patterns = (0..n)
        .map(|i| {
            let expr = if i == 0 {
                r"^[a-z]{10,22}token00[!#]$".to_owned()
            } else {
                let key = if shared { i % 4 } else { i };
                format!(r"token{key:02}[0-9]{{8,13}}(?:[!?]|q+)[;#]?")
            };
            let flags = match i {
                1 | 2 => Flag::SINGLEMATCH,
                3 => Flag::QUIET,
                4 => Flag::CASELESS,
                _ => Flag::empty(),
            };
            Pattern::new(
                expr.into_bytes(),
                flags,
                Some(if i == 2 { 1 } else { i as u32 }),
            )
        })
        .collect();
    CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap()
}

fn scan(db: &CompiledDatabase) -> Vec<(usize, u32, u64, u64, u32)> {
    let mut scanner = db.scanner();
    let mut hits = Vec::new();
    for (i, data) in [
        &b"abcdefghijtoken00!"[..],
        b"token0112345678! token021234567890q; token0112345678!",
        b"TOKEN0412345678q; token07123456789?# token4512345678!",
        b"token03123456789? token01123",
        b"no hits",
    ]
    .into_iter()
    .enumerate()
    {
        scanner.scan(data, |id, from, to, flags| {
            hits.push((i, id, from, to, flags));
            Scan::Continue
        });
    }
    hits
}

#[test]
fn block_programs_and_legacy_sources_roundtrip() {
    for (n, shared) in [(7, false), (48, false), (48, true)] {
        let db = database(n, shared);
        assert_eq!(db.0.groups.is_some(), n >= 32);
        let expected = scan(&db);
        assert!(!expected.is_empty());
        let source = db.serialize_source();
        let tables = db.serialize();
        assert_eq!(db.serialized_size(), tables.len());
        assert_eq!(tables.capacity(), tables.len());
        assert_eq!(source.capacity(), source.len());
        assert_eq!(source[4..8], SOURCE.to_le_bytes());
        assert_eq!(tables[4..8], BLOCK.to_le_bytes());
        for bytes in [&source, &tables] {
            let reopened = CompiledDatabase::deserialize(bytes).unwrap();
            assert_eq!(reopened.positions(), db.positions());
            assert_eq!(scan(&reopened), expected);
            assert_eq!(reopened.serialize(), tables);
            assert_eq!(reopened.serialize_source(), source);
            assert!(BlockDatabase::deserialize(bytes).is_ok());
        }
    }
}

#[test]
fn block_snapshot_preserves_shared_unicode_class_positions() {
    let patterns = [r"\w+", r"\P{Xan}+", r"[[:word:]]{2,5}", r"\p{Greek}+"]
        .iter()
        .enumerate()
        .map(|(i, s)| {
            Pattern::new(
                s.as_bytes().to_vec(),
                Flag::UTF8 | Flag::UCP,
                Some(i as u32),
            )
        })
        .collect();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let tables = db.serialize();
    assert_eq!(tables[4..8], BLOCK.to_le_bytes());
    let copy = CompiledDatabase::deserialize(&tables).unwrap();
    assert_eq!(copy.serialize(), tables);
    let run = |db: &CompiledDatabase| {
        let mut hits = Vec::new();
        db.scanner()
            .scan("aβ漢!🦀7α".as_bytes(), |id, from, to, flags| {
                hits.push((id, from, to, flags));
                Scan::Continue
            });
        hits
    };
    let expected = run(&db);
    assert!(!expected.is_empty());
    assert_eq!(run(&copy), expected);
}

#[test]
fn missing_ids_alias_zero_and_som_aliases_keep_the_earliest_start() {
    let make = |s: &str, id, flags| Pattern::new(s.as_bytes().to_vec(), flags, id);
    let som = Flag::SOM_LEFTMOST;
    let db = CompiledDatabase::compile(
        vec![
            make("c", None, som),
            make("b", Some(9), Flag::SINGLEMATCH),
            make("abc", Some(0), som),
            make("bc", None, som),
            make("c", Some(0), Flag::empty()),
        ],
        vec![],
        ScanMode::BLOCK,
        false,
    )
    .unwrap();
    let archive = db.serialize();
    assert_eq!(archive.len(), db.serialized_size());
    assert_eq!(archive.len(), archive.capacity());
    for db in [db, CompiledDatabase::deserialize(&archive).unwrap()] {
        let mut hits = vec![];
        db.scanner().scan(b"_abcabc", |id, from, to, _| {
            hits.push((id, from, to));
            Scan::Continue
        });
        hits.sort_unstable();
        assert_eq!(
            hits,
            [(0, 0, 4), (0, 0, 7), (0, 1, 4), (0, 4, 7), (9, 0, 3)]
        );
    }
    let conflict = vec![
        make("a", None, Flag::SINGLEMATCH),
        make("b", Some(0), Flag::empty()),
    ];
    assert!(CompiledDatabase::compile(conflict, vec![], ScanMode::BLOCK, false).is_err());
}

// Deliberately repair the frame so invalid fields reach the table decoder.
fn reseal(bytes: &mut [u8]) {
    let (body, crc) = bytes.split_at_mut(bytes.len() - 4);
    let len = (body.len() - HEADER) as u32;
    body[8..12].copy_from_slice(&len.to_le_bytes());
    crc.copy_from_slice(&crc32c(body).to_le_bytes());
    assert!(CompiledDatabase::valid_archive(bytes));
}

fn reject<const N: usize>(bytes: &[u8], at: usize, value: [u8; N]) {
    let mut bad = bytes.to_vec();
    bad[at..at + N].copy_from_slice(&value);
    reseal(&mut bad);
    assert!(
        CompiledDatabase::deserialize(&bad).is_err(),
        "accepted field at {at}"
    );
}

fn field(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn checksummed_invalid_masks_edges_reports_and_groups_are_rejected() {
    let n = 48;
    let db = database(n, false);
    let bytes = db.serialize();
    let table = db.serialize_source().len() - 4;
    let word0 = table + 8 + 4 * n;
    reject(&bytes, HEADER, [1]); // literal API
    reject(&bytes, HEADER + 1, [1]); // extended constraints
    reject(&bytes, HEADER + 2, u32::MAX.to_le_bytes());
    reject(&bytes, HEADER + 10, Flag::SOM_LEFTMOST.bits().to_le_bytes());
    reject(&bytes, table, u32::MAX.to_le_bytes()); // minimum width
    reject(&bytes, table + 4, u32::MAX.to_le_bytes()); // unsupported guards
    reject(&bytes, table + 8, u32::MAX.to_le_bytes()); // position limit
    reject(&bytes, table + 12, 0u32.to_le_bytes()); // unordered ends
    reject(&bytes, word0, u64::MAX.to_le_bytes()); // shifts across reports
    reject(&bytes, word0 + 32, 0u16.to_le_bytes());
    reject(&bytes, word0 + 34, [255]); // invalid reach code
    let mut offset = word0;
    let mut exceptions = 0;
    for _ in 0..db.positions().div_ceil(64) {
        let count = u16::from_le_bytes(bytes[offset + 32..offset + 34].try_into().unwrap());
        exceptions += u64::from_le_bytes(bytes[offset + 16..offset + 24].try_into().unwrap())
            .count_ones() as usize;
        offset += 34 + 256 + count as usize * 8;
    }
    for _ in 0..2 {
        let count = field(&bytes, offset);
        assert!(count > 0);
        reject(&bytes, offset, u32::MAX.to_le_bytes());
        reject(&bytes, offset + 4, (1u32 << 30).to_le_bytes()); // unsupported SOM edge
        reject(&bytes, offset + 4, (1u32 << 31 | n as u32).to_le_bytes()); // invalid report
        reject(&bytes, offset + 4, (db.positions() as u32).to_le_bytes()); // invalid destination
        reject(&bytes, offset + 8, u32::MAX.to_le_bytes()); // guard
        offset += 4 + count * 8;
    }
    let count = field(&bytes, offset);
    reject(&bytes, offset, 1u32.to_le_bytes());
    reject(&bytes, offset + 4, 1u32.to_le_bytes()); // nonempty set zero
    reject(&bytes, offset + 4 * count, u32::MAX.to_le_bytes());
    offset += 4 + 4 * count;
    assert!(exceptions > 0);
    reject(&bytes, offset, 0u32.to_le_bytes());
    reject(&bytes, offset, (count as u32 - 1).to_le_bytes());
    offset += 4 * exceptions;
    assert_eq!(bytes[offset], 1);
    reject(&bytes, offset, [2]);
    offset += 1;
    reject(&bytes, offset, [0x55]); // invalid run requirement
    reject(&bytes, offset + 8, 1u16.to_le_bytes()); // invalid run length
    for _ in 0..n {
        offset += 10;
        if bytes[offset - 2..offset] != [0, 0] {
            offset += 34;
        }
    }
    let anchors = field(&bytes, offset);
    assert!(anchors > 0);
    reject(&bytes, offset + 4, (n as u32).to_le_bytes());
    offset += 4 + 36 * anchors;
    let classes = field(&bytes, offset);
    reject(&bytes, offset, u32::MAX.to_le_bytes());
    offset += 4 + 32 * classes;
    reject(&bytes, offset, 0u32.to_le_bytes()); // no triggers
    offset += 4;
    reject(&bytes, offset, [0]); // empty literal
    offset += 1 + bytes[offset] as usize;
    reject(&bytes, offset, 0u32.to_le_bytes()); // no subscribers
    offset += 4;
    reject(&bytes, offset, (n as u32).to_le_bytes());
    reject(&bytes, offset + 4, [255]); // too many lookaround checks
    assert!(bytes[offset + 4] + bytes[offset + 5] > 0);
    reject(&bytes, offset + 6, (classes as u16).to_le_bytes());
    reject(&bytes, offset + 8, [2, 1]); // impossible range
    reject(&bytes, bytes.len() - 8, u32::MAX.to_le_bytes()); // FDR bucket partition
    let mut appended = bytes.clone();
    appended.push(0);
    reseal(&mut appended);
    assert!(CompiledDatabase::deserialize(&appended).is_err());
}

#[test]
fn repaired_truncations_and_mutated_table_bytes_do_not_panic() {
    let db = database(2, false);
    let mut bytes = db.serialize();
    assert_eq!(bytes[4..8], BLOCK.to_le_bytes());
    let base = db.serialize_source().len() - 4;
    for size in HEADER + 4..bytes.len() {
        let mut truncated = bytes[..size].to_vec();
        reseal(&mut truncated);
        assert!(CompiledDatabase::deserialize(&truncated).is_err());
    }
    // A changed reach mask can describe another valid program. Every
    // accepted variant must be safe to run and serialize again.
    for at in base..bytes.len() - 4 {
        bytes[at] ^= 0x80;
        reseal(&mut bytes);
        if let Ok(db) = CompiledDatabase::deserialize(&bytes) {
            scan(&db);
            assert!(CompiledDatabase::deserialize(&db.serialize()).is_ok());
        }
        bytes[at] ^= 0x80;
    }
}

#[test]
fn source_restores_quiet_policy_for_adjusted_aliases() {
    let db = CompiledDatabase::compile(
        vec![
            Pattern::new(b"ab".to_vec(), Flag::QUIET, Some(47)),
            Pattern::new(br"ab|a\b".to_vec(), Flag::empty(), Some(47)),
        ],
        vec![],
        ScanMode::BLOCK,
        false,
    )
    .unwrap();
    let archive = db.serialize();
    assert_eq!(archive[4..8], SOURCE.to_le_bytes());
    for db in [db, CompiledDatabase::deserialize(&archive).unwrap()] {
        let mut hits = vec![];
        db.scanner().scan(b"a!aba a", |id, from, to, _| {
            hits.push((id, from, to));
            Scan::Continue
        });
        assert_eq!(hits, [(47, 0, 1), (47, 0, 5)]);
    }
}

#[test]
fn source_restores_priority_for_competing_singlematch_aliases() {
    let db = CompiledDatabase::compile(
        vec![
            Pattern::new(br"a\B".to_vec(), Flag::SINGLEMATCH, Some(53)),
            Pattern::new(b"ab".to_vec(), Flag::SINGLEMATCH, Some(53)),
        ],
        vec![],
        ScanMode::BLOCK,
        false,
    )
    .unwrap();
    let archive = db.serialize();
    assert_eq!(archive[4..8], SOURCE.to_le_bytes());
    for db in [db, CompiledDatabase::deserialize(&archive).unwrap()] {
        let mut scanner = db.scanner();
        let mut input = b"ab".to_vec();
        input.resize(70, b'%');
        for (len, expected) in [(69, 2), (70, 1), (2, 2)] {
            let mut hits = vec![];
            scanner.reset();
            let result = scanner.scan(&input[..len], |id, from, to, _| {
                hits.push((id, from, to));
                Scan::Terminate
            });
            assert!(matches!(result, Scan::Terminate));
            assert_eq!(hits, [(53, 0, expected)]);
        }
    }
}

#[test]
fn rooted_groups_replay_and_reject_inconsistent_activation_records() {
    // Mix fixed entries, a class-delimited unbounded prefix, a guarded
    // start and an expression that cannot use a literal trigger.
    let n = 192;
    let patterns = (0..n)
        .map(|i| {
            let expr = match i {
                0 => r"\btoken00[0-9]{8,13}[!?]".to_string(),
                1 => r"[A-Z][a-z]+token01[0-9]{8,13}[!?]".to_string(),
                2 => r"[a-z]{10,14}".to_string(),
                _ => format!(r"token{i:02}[0-9]{{8,93}}(?:[!?]|q+)[;#]?"),
            };
            Pattern::new(expr.into_bytes(), Flag::empty(), Some(i as u32))
        })
        .collect();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let bytes = db.serialize();
    let groups = db.0.groups.as_ref().unwrap();
    let tag = bytes.len() - 4 - groups.snapshot_size() - 1;
    assert_eq!(bytes[tag], 2);
    assert_eq!(bytes.len(), db.serialized_size());
    let reopened = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(reopened.serialize(), bytes);
    let run = |db: &CompiledDatabase| {
        let mut hits = vec![];
        db.scanner().scan(
            b"token0012345678! Abcdefghijkltoken0112345678? token4512345678q#",
            |id, _, end, _| {
                hits.push((id, end));
                Scan::Continue
            },
        );
        hits
    };
    let expected = run(&db);
    for id in [0, 1, 2, 45] {
        assert!(expected.iter().any(|&(i, _)| id == i));
    }
    assert_eq!(run(&reopened), expected);

    // Locate the serialized trigger table, including variable-sized gates.
    let half = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let mut p = tag + 1;
    for _ in 0..n {
        p += 10 + 34 * usize::from(half(p + 8) != 0);
    }
    p += 4 + 36 * field(&bytes, p);
    let classes = field(&bytes, p);
    p += 4 + 32 * classes;
    let triggers = field(&bytes, p);
    p += 4;
    let mut dynamic = None;
    let mut fixed = None;
    for _ in 0..triggers {
        let width = bytes[p] as usize;
        p += 1 + width;
        let count = field(&bytes, p);
        p += 4;
        for _ in 0..count {
            let checks = (bytes[p + 4] + bytes[p + 5]) as usize;
            p += 6;
            let depth = half(p);
            p += 2;
            if depth == 0 {
                dynamic = Some(p);
                p += 2;
            } else if depth & 0x8000 != 0 {
                let lanes = (half(p + 4) & 0x7fff) as usize;
                if lanes > 0 {
                    fixed = Some(p);
                }
                p += 38 + 10 * lanes;
            }
            p += 4 * checks;
        }
    }
    p += 1 + 4 * bytes[p] as usize; // FDR partition
    let class = dynamic.unwrap();
    let entry = fixed.unwrap();
    reject(&bytes, tag, [1]);
    reject(&bytes, tag, [3]);
    reject(&bytes, class, (classes as u16).to_le_bytes());
    reject(&bytes, entry - 2, u16::MAX.to_le_bytes()); // rewind bound
    reject(&bytes, entry - 2, 0x8001u16.to_le_bytes()); // prefix length
    reject(&bytes, entry, u16::MAX.to_le_bytes()); // case mask
    reject(&bytes, entry + 4, u16::MAX.to_le_bytes()); // lane count
    reject(&bytes, entry + 38, u16::MAX.to_le_bytes()); // word
    reject(&bytes, entry + 40, 0u64.to_le_bytes()); // empty lane
    reject(&bytes, entry + 40, u64::MAX.to_le_bytes()); // another role's lane
    assert!(field(&bytes, p) > 0);
    reject(&bytes, p, 0u32.to_le_bytes()); // missing roots
    reject(&bytes, p, u32::MAX.to_le_bytes());
    reject(&bytes, p + 4, (db.positions() as u32 - 1).to_le_bytes()); // foreign root
    reject(&bytes, p + 8, u32::MAX.to_le_bytes()); // unknown assertions
                                                   // Large position graphs share their byte maps. Each word stores a
                                                   // map index, reach masks and optional per-column exception masks.
    let ends = db.serialize_source().len() - 4 + 8;
    assert_ne!(field(&bytes, ends) & (1 << 31), 0);
    let maps = ends + 4 * n;
    let cells = field(&bytes, maps + 4) as u32;
    let word0 = maps + 8 + 256 * field(&bytes, maps);
    reject(&bytes, maps, u32::MAX.to_le_bytes());
    reject(&bytes, maps + 4, (cells - 1).to_le_bytes());
    reject(&bytes, maps + 4, (cells + 1).to_le_bytes());
    reject(&bytes, maps + 8, [255]); // reach code outside first row
    reject(&bytes, word0 + 24, 1u64.to_le_bytes()); // duplicate ordinary start
    reject(&bytes, word0 + 32, 0x8101u16.to_le_bytes()); // 257 columns
    reject(&bytes, word0 + 34, 1u16.to_le_bytes()); // skipped map
    reject(&bytes, word0 + 34, u16::MAX.to_le_bytes());
    let words = db.positions().div_ceil(64);
    let mut q = word0 + 36 * words;
    let mut checked = false;
    for i in 0..words {
        let w = word0 + i * 36;
        let exceptions = u64::from_le_bytes(bytes[w + 16..w + 24].try_into().unwrap());
        let code = half(w + 32);
        let count = usize::from(code & 0x7fff);
        q += 8 * count;
        if code & 0x8000 != 0 {
            if !checked && exceptions != u64::MAX {
                // Filter bits may only enable positions whose edge sets
                // are represented later in the archive.
                reject(&bytes, q, (!exceptions).to_le_bytes());
                checked = true;
            }
            q += 8 * count;
        }
    }
    assert!(checked);
    // Skip guarded starts, edges and edge sets. Reject invalid short IDs.
    for width in [8, 8, 4] {
        q += 4 + width * field(&bytes, q);
    }
    reject(&bytes, q, 0u16.to_le_bytes());
    reject(&bytes, q, u16::MAX.to_le_bytes());
}

#[test]
fn class_alternatives_can_share_a_literal_before_an_optional_delimiter() {
    for (count, suffix) in [(48, ""), (160, "x?:")] {
        let patterns = (0..count)
            .map(|i| {
                let expr = if i == 0 {
                    r"[A-F]{3}:[0-9]{4}".to_owned()
                } else {
                    format!(r"\x{i:02x}(?:([0-7])|([a-h])|([j-q])|([A-H])){suffix}")
                };
                Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
            })
            .collect();
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
        assert_eq!(db.0.groups.as_ref().unwrap().has_roots(), count >= 128);
        let bytes = db.serialize();
        assert_eq!(bytes[4..8], BLOCK.to_le_bytes());
        let restored = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(restored.serialize(), bytes);
        for mut scanner in [db.scanner(), restored.scanner()] {
            for i in 1..count {
                for tail in ["", ":", "x:"] {
                    let mut data = vec![i as u8, b'b'];
                    data.extend_from_slice(tail.as_bytes());
                    let mut hits = vec![];
                    scanner.scan(&data, |id, _, end, _| {
                        hits.push((id, end));
                        Scan::Continue
                    });
                    let expected = match (suffix, tail) {
                        ("", _) => vec![(i, 2)],
                        (_, "") => vec![],
                        _ => vec![(i, data.len() as u64)],
                    };
                    assert_eq!(hits, expected, "{data:?}");
                }
            }
        }
    }
}

#[test]
fn grouped_short_class_expansions_can_outnumber_positions() {
    for n in [32, 192] {
        let patterns = (0..n)
            .map(|i| {
                let first = (b'a' + (i % 24) as u8) as char;
                let expr = match i {
                    0 => r"\btoken00[0-9]{2,3}[!?]".to_string(),
                    1 => r"\btoken01[a-z]{1,2}".to_string(),
                    _ => format!(r"{first}[0-7]"),
                };
                Pattern::new(expr.into_bytes(), Flag::empty(), Some(i as u32))
            })
            .collect::<Vec<_>>();
        let shared =
            CompiledDatabase::compile(patterns.clone(), vec![], ScanMode::BLOCK, false).unwrap();
        let saved = shared.serialize();
        assert!(shared.0.shared.is_some());
        assert_eq!(
            CompiledDatabase::deserialize(&saved).unwrap().serialize(),
            saved
        );
        // Run the original group decoder regression on the unshared
        // graph too. Otherwise merging duplicate rules would remove
        // the eight-way subscribers this test must exercise.
        let db = CompiledDatabase(
            Program::build_general(patterns, ScanMode::BLOCK, vec![], false, true).unwrap(),
        );
        assert_eq!(db.serialize_source(), saved);
        let bytes = db.serialize();
        assert!(db.0.groups.is_some());
        assert_eq!(bytes[4..8], BLOCK.to_le_bytes());
        let reopened = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(reopened.serialize(), bytes);
    }
}

#[test]
fn block_rows_preserve_aliases_and_validate_sparse_successors() {
    for (shared, guarded) in [(true, true), (true, false), (false, true)] {
        let n = 64;
        let patterns = (0..n)
            .map(|i| {
                let flags = if shared && (i == 2 || i == 3) {
                    Flag::SINGLEMATCH
                } else if i == 4 {
                    Flag::QUIET
                } else {
                    Flag::empty()
                };
                let id = if shared && i == 3 { 2 } else { i };
                let expr = if guarded {
                    format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b")
                } else {
                    format!(r"[a-z]+token{i:03}[0-9]{{3}}")
                };
                Pattern::new(expr.into_bytes(), flags, Some(id as u32))
            })
            .collect();
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
        let source = db.serialize_source();
        let bytes = db.serialize();
        // A shared SINGLEMATCH with word-boundary disambiguation uses
        // the ordinary compiler-input archive to retain callback priority.
        let version = if shared && guarded { SOURCE } else { BLOCK };
        assert_eq!(bytes[4..8], version.to_le_bytes());
        assert_eq!(bytes.len(), db.serialized_size());
        assert_eq!(bytes.len(), bytes.capacity());
        let run = |db: &CompiledDatabase| {
            let mut hits = Vec::new();
            db.scanner().scan(
                b"abcdtoken002234! ninetoken003456! abctoken00412 xxxtoken06312345678",
                |id, _, to, _| {
                    hits.push((id, to));
                    Scan::Continue
                },
            );
            hits
        };
        let expected = run(&db);
        assert_eq!(expected.len(), if shared { 2 } else { 3 });
        for data in [&bytes, &source] {
            let loaded = CompiledDatabase::deserialize(data).unwrap();
            assert_eq!(loaded.serialize(), bytes);
            assert_eq!(loaded.serialize_source(), source);
            assert_eq!(loaded.positions(), db.positions());
            assert_eq!(run(&loaded), expected);
        }
        if shared {
            continue;
        }

        // Source footer replaced by minimum width, then the marked
        // assertion field and the position ends of individual reports.
        let header = source.len() + 4 + 4 * n;
        let short = |i| u16::from_le_bytes([bytes[i], bytes[i + 1]]) as usize;
        let width = short(header);
        let states = short(header + 2);
        let full = short(header + 4);
        assert!(states > full && (6..=32).contains(&width));
        let remap = header + 8;
        let ids = remap + 256;
        let rows = ids + 2 * states;
        let sparse = rows + 2 * width * full;
        let literal = sparse + 8 * (states - full);
        assert_eq!(bytes[header + 7], 1);
        reject(&bytes, source.len(), u32::MAX.to_le_bytes());
        reject(&bytes, source.len() + 4, 0u32.to_le_bytes());
        reject(&bytes, header, 0u16.to_le_bytes());
        reject(&bytes, header + 2, u16::MAX.to_le_bytes());
        reject(&bytes, header + 4, 1u16.to_le_bytes());
        reject(&bytes, header + 6, [2]);
        reject(&bytes, header + 7, [5]);
        reject(&bytes, remap, [1]);
        reject(&bytes, ids, 0u16.to_le_bytes());
        reject(&bytes, ids + 2, (n as u16).to_le_bytes());
        reject(&bytes, rows, (states as u16).to_le_bytes());
        reject(&bytes, rows, 0x8000u16.to_le_bytes());
        reject(&bytes, sparse, (full as u16).to_le_bytes());
        reject(&bytes, sparse + 2, (states as u16).to_le_bytes());
        reject(&bytes, sparse + 4, u32::MAX.to_le_bytes());
        reject(&bytes, literal, [9]);
        reject(&bytes, literal + 1, *b"k"); // no longer a required literal
        reject(&bytes, bytes.len() - 5, [1]); // groups unavailable to this table
    }
}

#[test]
fn restored_prefix_banks_preserve_guards_and_suffixes() {
    let patterns = (0..48)
        .map(|i| {
            let head = match i % 3 {
                0 => "token",
                1 => r"\b(?i:token)",
                _ => "(?i:To)ken",
            };
            let expr = format!(r"{head}{i:03}=[a-z]{{8,13}}(?:[!?]|q+)[;#]?");
            Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
        })
        .collect();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let bytes = db.serialize();
    assert_eq!(field(&bytes, 4), BLOCK as usize);
    assert_eq!(bytes.len(), db.serialized_size());
    let table = db.serialize_source().len() - 4;
    assert_ne!(field(&bytes, table + 4) & (1 << 29), 0);
    let loaded = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(loaded.serialize(), bytes);
    let input = b"token000=abcdefgh! TOKEN001=abcdabcd? xTOKEN001=abcdefgh! TOken047=abcdefghqq#";
    let run = |db: &CompiledDatabase| {
        let mut hits = vec![];
        db.scanner().scan(input, |id, from, to, flags| {
            hits.push((id, from, to, flags));
            Scan::Continue
        });
        hits
    };
    let hits = run(&db);
    assert_eq!(
        hits.iter().map(|h| h.0).collect::<Vec<_>>(),
        [0, 1, 47, 47, 47]
    );
    assert_eq!(run(&loaded), hits);

    let mut roots = table + 8 + 4 * 48;
    for _ in 0..db.positions().div_ceil(64) {
        let count = u16::from_le_bytes(bytes[roots + 32..roots + 34].try_into().unwrap());
        roots += 34 + 256 + count as usize * 8;
    }
    assert_eq!(field(&bytes, roots), 48);
    // Recompute the outer checksum so these exercise the table reader.
    reject(&bytes, roots, 4097u32.to_le_bytes());
    reject(&bytes, roots + 4, 9u32.to_le_bytes()); // class instead of literal
    reject(&bytes, roots + 4, (1u32 << 31).to_le_bytes()); // accepting start
    reject(&bytes, bytes.len() - 5, [2]); // incompatible group tag
}

fn stream_bank() -> CompiledDatabase {
    let patterns = (0..160)
        .map(|i| {
            let expression = match i {
                0 => r"[0-9]{5,9}\b".to_owned(),
                1 => r"(?m)^[a-z]{4,7}$".to_owned(),
                2 => r"test002[a-z]{4,8}$".to_owned(),
                _ => format!(r"test{i:03}[a-z]{{1,5}}(?:[!?]|q+)[;#]?"),
            };
            Pattern::new(expression.into_bytes(), Flag::empty(), Some(i))
        })
        .collect();
    CompiledDatabase::compile(
        patterns,
        vec![],
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        false,
    )
    .unwrap()
}

#[test]
fn stream_tables_restore_boundaries_termination_and_checkpoints() {
    let original = stream_bank();
    let wire = original.serialize();
    assert_eq!(&wire[4..8], &STREAM.to_le_bytes());
    assert_eq!(wire.len(), original.serialized_size());
    let restored = CompiledDatabase::deserialize(&wire).unwrap();
    assert_eq!(wire, restored.serialize());
    let source = original.serialize_source();
    assert_eq!(source, restored.serialize_source());
    let legacy = CompiledDatabase::deserialize(&source).unwrap();
    let input = b"test011ok!; 1234567.\nabcdef\n0123456789 test157abc?# test002endx\n";
    let mut expected = Vec::new();
    for db in [&original, &restored, &legacy] {
        for step in [1, 2, 7, 13, 64] {
            let mut live = db.scanner();
            let mut hits = Vec::new();
            for chunk in input.chunks(step) {
                assert!(matches!(
                    live.scan(chunk, |id, _, end, _| {
                        hits.push((id, end));
                        Scan::Continue
                    }),
                    Scan::Continue
                ));
                // Exchange checkpoints across V1 and V3 on a partial trigger.
                let checkpoint = live.compress().unwrap();
                live = if step % 2 == 0 {
                    restored.expand(&checkpoint)
                } else {
                    legacy.expand(&checkpoint)
                }
                .unwrap();
            }
            live.finish(|id, _, end, _| {
                hits.push((id, end));
                Scan::Continue
            });
            hits.sort_unstable();
            if expected.is_empty() {
                expected = hits.clone();
            }
            assert_eq!(hits, expected);
        }
        let mut scanner = db.scanner();
        assert!(matches!(
            scanner.scan(input, |_, _, _, _| Scan::Terminate),
            Scan::Terminate
        ));
        assert!(scanner.terminated());
    }
    for id in [0, 1, 2, 11, 157] {
        assert!(expected.iter().any(|&(one, _)| one == id));
    }
}

#[test]
fn checksummed_invalid_stream_tables_are_rejected() {
    let db = stream_bank();
    let wire = db.serialize();
    let Engine::Limex(engine) = &db.0.engine else {
        unreachable!()
    };
    let start = wire.len() - 4 - engine.seeded_size().unwrap();
    let read16 = |at| usize::from(u16::from_le_bytes(wire[at..at + 2].try_into().unwrap()));
    let rows = read16(start + 2);
    let spill_count = read16(start + 4);
    let words = field(&wire, start + 6);
    let spill = start + 10 + 256;
    let subset = spill + spill_count * 4;
    let sparse = subset + rows * 3;
    let table = sparse + words * 4;
    assert!(spill_count > 0 && words > 0);
    reject(&wire, start, 0u16.to_le_bytes());
    reject(&wire, start, 257u16.to_le_bytes());
    reject(&wire, start + 2, 6u16.to_le_bytes());
    reject(&wire, start + 4, u16::MAX.to_le_bytes());
    reject(&wire, start + 6, u32::MAX.to_le_bytes());
    reject(&wire, start + 10, [255]);
    reject(&wire, spill, u16::MAX.to_le_bytes());
    reject(&wire, spill + 2, u16::MAX.to_le_bytes());
    reject(&wire, subset, [1]);
    reject(&wire, subset + 1, 1u16.to_le_bytes());
    reject(&wire, sparse, u32::MAX.to_le_bytes());
    // Both halves of the destination index must reject the first absent
    // entry, even when the other half holds a valid context at that slot.
    reject(&wire, table, (rows as u16).to_le_bytes());
    reject(&wire, table, (0x8000 | spill_count as u16).to_le_bytes());
    reject(&wire, table, u16::MAX.to_le_bytes());
    reject(&wire, table, 0u16.to_le_bytes());
    for cut in [start, spill, subset, sparse, table, wire.len() - 5] {
        let mut truncated = wire[..cut].to_vec();
        reseal(&mut truncated);
        assert!(CompiledDatabase::deserialize(&truncated).is_err());
    }
}

#[test]
fn many_simultaneous_mappings_keep_their_own_generation() {
    static INDEX: crate::MappingIndex = crate::MappingIndex::new();
    let wire = CompiledDatabase::compile(
        vec![Pattern::new(b"block".to_vec(), Flag::empty(), Some(1))],
        vec![],
        ScanMode::BLOCK,
        false,
    )
    .unwrap()
    .serialize_source();
    let mut active: Vec<_> = (0..80)
        .map(|_| {
            let id = INDEX.generation();
            let db = INDEX.bind(&wire, &wire, id).unwrap();
            (id, Some(db))
        })
        .collect();
    for (id, db) in active.iter_mut().step_by(2) {
        drop(db.take());
        assert!(INDEX.reopen(&wire, *id).is_none());
    }
    for (id, db) in active {
        let next = INDEX.bind(&wire, &wire, id).unwrap();
        if let Some(db) = db {
            assert!(db.same_program(&next));
        }
        drop(next);
        assert!(INDEX.reopen(&wire, id).is_none());
    }
}

#[test]
fn small_source_mappings_share_programs_only_while_bound() {
    static INDEX: crate::MappingIndex = crate::MappingIndex::new();
    let patterns = (0..48)
        .map(|i| {
            Pattern::new(
                format!(r"tag{i:02}[0-9]{{8,12}}").into_bytes(),
                Flag::empty(),
                Some(i),
            )
        })
        .collect();
    let wire = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false)
        .unwrap()
        .serialize_source();
    assert!(wire.len() < 8192);
    let generation = INDEX.generation();
    for n in 0..4 {
        assert!(INDEX.reopen(&wire[..n], generation).is_none());
        assert!(INDEX.bind(&wire[..n], &wire[..n], generation).is_err());
    }
    let first = INDEX.bind(&wire, &wire, generation).unwrap().scanner();
    let second = INDEX.bind(&wire, &wire, generation).unwrap().scanner();
    assert!(first.database().same_program(second.database()));
    drop(first);
    assert!(second
        .database()
        .same_program(&INDEX.reopen(&wire, generation).unwrap()));
    let mut invalid = wire.clone();
    invalid[32] ^= 1;
    assert!(INDEX.bind(&wire, &invalid, generation).is_err());
    drop(second);
    assert!(INDEX.reopen(&wire, generation).is_none());
}

#[test]
fn mapping_bindings_share_live_programs_and_revalidate_reuse() {
    let wire = stream_bank().serialize();
    static INDEX: crate::MappingIndex = crate::MappingIndex::new();
    static OTHER: crate::MappingIndex = crate::MappingIndex::new();
    let id = INDEX.generation();
    let next = INDEX.generation();
    assert_ne!(id, next);
    assert!(INDEX.reopen(&wire, id).is_none());
    let first = INDEX.bind(&wire, &wire, id).unwrap();
    let held = Arc::downgrade(&first.0);
    assert!(INDEX.reopen(&wire, id).unwrap().same_program(&first));
    assert!(INDEX.reopen(&wire.clone(), id).is_none());
    assert!(INDEX.reopen(&wire, next).is_none());
    assert!(OTHER.reopen(&wire, id).is_none());
    let scanner = first.scanner();
    drop(first);
    let same = INDEX.bind(&wire, &wire, id).unwrap();
    assert!(same.same_program(scanner.database()));
    let fresh = INDEX.bind(&wire, &wire, next).unwrap();
    assert!(!same.same_program(&fresh));
    let mut corrupt = wire.clone();
    corrupt[88] ^= 1;
    assert!(INDEX.bind(&wire, &corrupt, id).is_err());
    drop(scanner);
    drop(same);
    assert!(held.upgrade().is_none());
    assert!(INDEX.reopen(&wire, id).is_none());
    let reloaded = INDEX.bind(&wire, &wire, id).unwrap();
    assert!(!held.ptr_eq(&Arc::downgrade(&reloaded.0)));
}

#[test]
fn parallel_mapping_binds_do_not_publish_partial_programs() {
    static INDEX: crate::MappingIndex = crate::MappingIndex::new();
    let wire = stream_bank().serialize();
    let barrier = std::sync::Barrier::new(4);
    let copies = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    INDEX.bind(&wire, &wire, 42).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(copies.iter().all(|db| copies[0].same_program(db)));
}

#[test]
fn short_block_triggers_preserve_all_prefix_classes_on_reload() {
    let patterns = (0..160)
        .map(|i| {
            let expr = match i {
                0 => r"[A-F]{13}:[0-9]{4}".to_string(),
                1 => r"[a-z]{8}:[0-9]{3}".to_string(),
                2 => r"[0-9]{5}![a-f]{7}".to_string(),
                _ => format!(r"test{i:03}[0-9]{{8,93}}(?:[!?]|q+)[;#]?"),
            };
            Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
        })
        .collect();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    assert!(db.0.groups.as_ref().unwrap().has_roots());
    let bytes = db.serialize();
    assert_eq!(bytes[4..8], BLOCK.to_le_bytes());
    let loaded = CompiledDatabase::deserialize(&bytes).unwrap();
    for db in [db, loaded] {
        let mut scanner = db.scanner();
        for pad in 0..16 {
            for (input, expected) in [
                ("ABCDEFABCDEF A:0123", None),
                ("ABCDEFABCDEFA:0123", Some(0)),
                ("abcdeabc:012", Some(1)),
                ("12345!abcdefa", Some(2)),
                ("12345!abcdeff", Some(2)),
                ("1234!abcdefa", None),
            ] {
                let input = format!("{}{input}", "-".repeat(pad));
                let mut hits = vec![];
                scanner.scan(input.as_bytes(), |id, _, end, _| {
                    hits.push((id, end));
                    Scan::Continue
                });
                let want: Vec<_> = expected
                    .map(|id| (id, input.len() as u64))
                    .into_iter()
                    .collect();
                assert_eq!(hits, want, "{input:?}");
            }
        }
    }
}

#[test]
fn optional_byte_before_delimiter_preserves_both_trigger_lengths() {
    for (mode, version) in [(ScanMode::BLOCK, BLOCK), (ScanMode::STREAM, STREAM)] {
        let patterns = (0..160)
            .map(|i| {
                let expr = match i {
                    0 => r"\bprotoS?://[0-9]{3}".to_string(),
                    1 => r"proto[sS]?:#[0-9]{2}".to_string(),
                    2 => r"proto[ab]?:![0-9]{2}".to_string(),
                    3 => r"sampleX?@?[0-9]{2}".to_string(),
                    4 => r"[A-F]{13}:[0-9]{4}".to_string(),
                    _ => format!(r"proto{i:03}x?:[0-9]{{3,93}}(?:[!?]|q+)"),
                };
                Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
            })
            .collect();
        let db = CompiledDatabase::compile(patterns, vec![], mode, false).unwrap();
        assert!(db.0.groups.as_ref().unwrap().has_roots());
        let bytes = db.serialize();
        assert_eq!(bytes[4..8], version.to_le_bytes());
        let loaded = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(loaded.serialize(), bytes);
        for db in [db, loaded] {
            let mut scanner = db.scanner();
            for pad in 0..16 {
                for (input, expected) in [
                    ("proto://123", Some(0)),
                    ("protoS://123", Some(0)),
                    ("protos://123", None),
                    ("aproto://123", None),
                    ("proto://12", None),
                    ("protos:#99", Some(1)),
                    ("protoS:#99", Some(1)),
                    ("proto:#99", Some(1)),
                    ("protoa:!11", Some(2)),
                    ("protob:!11", Some(2)),
                    ("proto:!11", Some(2)),
                    ("sampleX@11", Some(3)),
                    ("sample11", Some(3)),
                    ("proto099x:123?", Some(99)),
                    ("proto099:123!", Some(99)),
                    ("proto099xx:123!", None),
                ] {
                    let input = " ".repeat(pad) + input;
                    let mut hits = vec![];
                    let mut emit = |id, _, end, _| {
                        hits.push((id, end));
                        Scan::Continue
                    };
                    if mode == ScanMode::STREAM {
                        scanner.reset();
                        for chunk in input.as_bytes().chunks(1 + pad % 8) {
                            scanner.scan(chunk, &mut emit);
                        }
                        scanner.finish(emit);
                    } else {
                        scanner.scan(input.as_bytes(), emit);
                    }
                    let want: Vec<_> = expected
                        .map(|id| (id, input.len() as u64))
                        .into_iter()
                        .collect();
                    assert_eq!(hits, want, "{mode:?} {input:?}");
                }
            }
        }
    }
}

#[test]
fn portable_sheng_checks_state_ids_accept_flags_and_row_lengths() {
    for (width, count) in [(16u8, 16u8), (32, 25), (64, 64)] {
        // A transition on 'x' from every state to the last (accepting) state.
        let mut rows = vec![0; 256 * usize::from(count)];
        for row in rows.as_chunks_mut::<256>().0 {
            row[b'x' as usize] = count - 1;
        }
        let a = 1u64 << (count - 1);
        let db = standalone_sheng(ScanMode::BLOCK, [width, count, 0], false, 91, a, &rows).unwrap();
        let bytes = db.serialize();
        let copy = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(copy.serialize(), bytes);
        let mut out = Vec::new();
        copy.scanner().scan(b"xxabcdefghi__x", |id, _, to, _| {
            out.push((id, to));
            Scan::Continue
        });
        assert_eq!(out, [(91, 1), (91, 2), (91, 14)]);
        reject(&bytes, HEADER, [9]);
        reject(&bytes, HEADER + 1, [0]);
        reject(&bytes, HEADER + 1, [65]);
        reject(&bytes, HEADER + 2, [count]);
        reject(&bytes, HEADER + 3, [2]);
        reject(&bytes, HEADER + 8, [0; 8]);
        reject(&bytes, HEADER + 8, 1u64.to_le_bytes());
        reject(&bytes, HEADER + 16, [count]);
        for n in [0, 1, 8, 15, 16, rows.len() + 15] {
            let mut short = bytes[..HEADER + n + 4].to_vec();
            reseal(&mut short);
            assert!(CompiledDatabase::deserialize(&short).is_err());
        }
    }
}

#[test]
fn portable_sheng_rejects_invalid_report_lists() {
    let ids = vec![(98, true), (2, false)];
    let lists: Vec<Box<[u32]>> = vec![Box::new([]), Box::new([1, 0])];
    let db = sheng_lists(ScanMode::STREAM, 16, 0, ids, lists, &[1; 512]).unwrap();
    let bytes = db.serialize();
    assert_eq!(bytes.len(), db.serialized_size());
    assert_eq!(
        CompiledDatabase::deserialize(&bytes).unwrap().serialize(),
        bytes
    );
    let first_list = HEADER + 8 + 2 * 5;
    reject(&bytes, HEADER + 3, [3]);
    reject(&bytes, HEADER + 4, u32::MAX.to_le_bytes());
    reject(&bytes, HEADER + 8, 2u32.to_le_bytes());
    reject(&bytes, HEADER + 12, [2]);
    reject(&bytes, HEADER + 2, [1]);
    reject(&bytes, first_list + 4, 3u32.to_le_bytes());
    reject(&bytes, first_list + 8, 0u32.to_le_bytes());
    reject(&bytes, first_list + 12, 2u32.to_le_bytes());
    for count in [4, 8, 15, 21, 24, 32, 33, 34, 545] {
        let mut short = bytes[..HEADER + count + 4].to_vec();
        reseal(&mut short);
        assert!(CompiledDatabase::deserialize(&short).is_err());
    }
}

#[test]
fn portable_mcclellan8_checks_class_and_state_indices() {
    use crate::rust::limex::McClellan8;
    let remap = std::array::from_fn(|c| u8::from(c == 67));
    let m = McClellan8::standalone(&remap, 1, &[0, 0, 1, 2, 1, 2], 1, 2, false).unwrap();
    let db = outfix::standalone_mc(ScanMode::BLOCK, m, 56, false, Vec::new()).unwrap();
    let bytes = db.serialize();
    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(bytes, copy.serialize());
    let mut hits = Vec::new();
    copy.scanner().scan(b"CCbCCd", |id, _, end, _| {
        hits.push((id, end));
        Scan::Continue
    });
    assert_eq!(hits, [(56, 1), (56, 2), (56, 4), (56, 5)]);
    reject(&bytes, HEADER + 1, [4]);
    reject(&bytes, HEADER + 2, [0]);
    reject(&bytes, HEADER + 266, [1]);
    reject(&bytes, HEADER + 2, [2]);
    reject(&bytes, HEADER + 3, [2]);
    reject(&bytes, HEADER + 8, [255]);
    reject(&bytes, HEADER + 9, [3]);
    reject(&bytes, HEADER + 10, [2]);
    reject(&bytes, HEADER + 10 + 256, [3]);
    for n in [4, 7, 9, 10, 265, 266, 271] {
        let mut short = bytes[..HEADER + n + 4].to_vec();
        reseal(&mut short);
        assert!(CompiledDatabase::deserialize(&short).is_err());
    }
}

#[test]
fn standalone_word_dfa_keeps_sparse_rows_and_two_byte_stream_ids() {
    use super::outfix::word::{Sherman, WordTable, ACCEPT};
    use crate::rust::StreamingDatabase;
    // At 256 use a single exception for 'b'. On other bytes use row 1.
    let mut remap = [0; 256];
    remap[b'b' as usize] = 1;
    let mut rows = vec![0; 256 * 2];
    rows[2..4].copy_from_slice(&[256, 1]);
    rows[4..6].copy_from_slice(&[1, 1]);
    let mut special = Sherman {
        parent: 1,
        len: 1,
        columns: [0; 9],
        edges: [0; 9],
    };
    special.columns[0] = 1;
    special.edges[0] = ACCEPT | 2;
    let table = WordTable::new(remap, 1, 1, rows, vec![special], false).unwrap();
    let db = outfix::standalone_mc16(ScanMode::STREAM, table, 42, false, Vec::new()).unwrap();
    let bytes = db.serialize();
    assert_eq!(db.serialized_size(), bytes.len());
    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(copy.serialize(), bytes);
    let streaming = StreamingDatabase(copy.0.clone());
    let worker = streaming.create_scanner().unwrap();
    let mut a = worker.open_stream().unwrap();
    let mut b = worker.open_stream().unwrap();
    a.scan(b"a", |_, _, _, _| panic!()).unwrap();
    b.scan(b"bb", |_, _, _, _| panic!()).unwrap();
    let mut hits = Vec::new();
    a.scan(b"b", |id, _, to, _| {
        hits.push((id, to));
        Scan::Continue
    })
    .unwrap();
    b.scan(b"ab", |id, _, to, _| {
        hits.push((id, to));
        Scan::Continue
    })
    .unwrap();
    assert_eq!(hits, [(42, 2), (42, 4)]);
    let sparse = bytes.len() - 30;
    reject(&bytes, HEADER + 1, [2]);
    reject(&bytes, HEADER + 6, u16::MAX.to_le_bytes());
    reject(&bytes, HEADER + 8, 257u16.to_le_bytes());
    reject(&bytes, HEADER + 10, 258u16.to_le_bytes());
    reject(&bytes, HEADER + 12, [9]);
    reject(&bytes, HEADER + 13, [2]);
    reject(&bytes, sparse, 256u16.to_le_bytes());
    reject(&bytes, sparse + 2, [10]);
    reject(&bytes, sparse + 3, [2]);
    reject(&bytes, sparse + 12, u16::MAX.to_le_bytes());
}

#[test]
fn standalone_sherman_start_keeps_both_inherited_and_overridden_stops() {
    use super::outfix::word::{Sherman, WordTable, ACCEPT};
    let mut remap = [0; 256];
    remap[b'a' as usize] = 1;
    remap[b'b' as usize] = 2;
    let mut rows = vec![0; 256 * 4];
    rows[4..8].copy_from_slice(&[256, ACCEPT | 2, 256, 0]);
    rows[8..12].copy_from_slice(&[256, ACCEPT | 2, ACCEPT | 2, 0]);
    let mut start = Sherman {
        parent: 1,
        len: 1,
        columns: [0; 9],
        edges: [0; 9],
    };
    start.columns[0] = 2;
    start.edges[0] = ACCEPT | 2;
    let table = WordTable::new(remap, 2, 256, rows, vec![start], false).unwrap();
    let db = outfix::standalone_mc16(ScanMode::STREAM, table, 73, false, Vec::new()).unwrap();
    let bytes = db.serialize();
    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(copy.serialize(), bytes);
    let mut scanner = db.scanner();
    let mut hits = Vec::new();
    for tail in *b"ab" {
        let mut input = [b'!'; 256];
        input[211] = tail;
        scanner.scan(&input, |id, _, end, _| {
            hits.push((id, end));
            Scan::Continue
        });
        let checkpoint = scanner.compress().unwrap();
        assert_eq!(
            &checkpoint[checkpoint.len() - 6..checkpoint.len() - 4],
            &[0, 1]
        );
        scanner = copy.expand(&checkpoint).unwrap();
    }
    assert_eq!(hits, [(73, 212), (73, 468)]);
}

#[test]
fn full_byte_table_uses_the_last_state_before_exhaustion() {
    use crate::rust::limex::McClellan8;
    let mut rows = vec![0; 512];
    rows[2..4].copy_from_slice(&[1, 255]);
    rows[510..].copy_from_slice(&[1, 255]);
    let remap = std::array::from_fn(|c| u8::from(c == 67));
    for once in [false, true] {
        let m = McClellan8::standalone(&remap, 1, &rows, 1, 255, false).unwrap();
        let db = outfix::standalone_mc(ScanMode::STREAM, m, 59, once, Vec::new()).unwrap();
        let bytes = db.serialize();
        assert_eq!(&bytes[HEADER..HEADER + 3], &[8, 0, 1]);
        assert_eq!(bytes.len(), HEADER + 266 + rows.len() + 4);
        let copy = CompiledDatabase::deserialize(&bytes).unwrap();
        let mut scanner = copy.scanner();
        let mut hits = Vec::new();
        for _ in 0..3 {
            scanner.scan(b"C", |id, _, end, _| {
                hits.push((id, end));
                Scan::Continue
            });
            scanner = db.expand(&scanner.compress().unwrap()).unwrap();
        }
        assert_eq!(
            hits,
            [(59, 1), (59, 2), (59, 3)][..if once { 1 } else { 3 }]
        );
    }
}

#[test]
fn portable_sheng_end_preserves_offsets_and_rejects_invalid_masks() {
    use super::outfix::{sheng_end, EndReports};
    let mut rows = vec![0; 3 * 256];
    for row in rows.as_chunks_mut::<256>().0 {
        row[b'a' as usize] = 1;
    }
    rows[256 + usize::from(b'\n')] = 2;
    for width in [16, 32, 64] {
        let end = EndReports {
            id: 73,
            line: 0,
            current: 2,
            previous: 4,
        };
        let db = sheng_end(ScanMode::STREAM, [width, 3, 0], false, end, &rows).unwrap();
        let bytes = db.serialize();
        assert_eq!(db.serialized_size(), bytes.len());
        let copy = CompiledDatabase::deserialize(&bytes).unwrap();
        assert_eq!(copy.serialize(), bytes);
        let mut scanner = copy.scanner();
        for input in [b"aaa", b"aa\n"] {
            scanner.reset();
            scanner.scan(input, |_, _, _, _| panic!());
            let mut restored = db.expand(&scanner.compress().unwrap()).unwrap();
            let mut hits = Vec::new();
            restored.finish(|id, _, to, _| {
                hits.push((id, to));
                Scan::Continue
            });
            assert_eq!(hits, [(73, if input[2] == b'\n' { 2 } else { 3 })]);
        }
        reject(&bytes, HEADER + 8, 1u64.to_le_bytes());
        reject(&bytes, HEADER + 16, 0u64.to_le_bytes());
        reject(&bytes, HEADER + 16, 8u64.to_le_bytes());
        reject(&bytes, HEADER + 24, 2u64.to_le_bytes());
        reject(&bytes, HEADER + 32 + usize::from(b'b'), [2]);
    }
}

#[test]
fn full_byte_table_without_consuming_reports_preserves_endings() {
    use crate::rust::limex::McClellan8;
    use outfix::ending::{CURRENT, LINE, PREVIOUS};
    let mut remap = [0; 256];
    remap[b'a' as usize] = 1;
    remap[b'\n' as usize] = 2;
    let mut rows = vec![0; 256 * 4];
    for row in rows[4..].as_chunks_mut::<4>().0 {
        row.copy_from_slice(&[1, 255, 1, 0]);
    }
    rows[255 * 4 + 2] = 2;
    let mut endings = vec![0; 256];
    endings[2] = PREVIOUS;
    endings[255] = CURRENT;
    let m = McClellan8::standalone(&remap, 2, &rows, 1, 256, true).unwrap();
    let db = outfix::standalone_mc(ScanMode::STREAM, m, 57, false, endings).unwrap();
    let bytes = db.serialize();
    assert_eq!(bytes.len(), db.serialized_size());
    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
    for tail in [b"" as &[u8], b"\n"] {
        let mut scanner = db.scanner();
        scanner.scan(b"ba", |_, _, _, _| panic!("no consuming reports"));
        let mut scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
        scanner.scan(tail, |_, _, _, _| panic!("no consuming reports"));
        let mut hits = Vec::new();
        scanner.finish(|id, _, to, _| {
            hits.push((id, to));
            Scan::Continue
        });
        assert_eq!(hits, [(57, 2)]);
    }
    // Reseal each corrupt payload so the reader must validate the state
    // count, dead and start states, adjustment and transition classes.
    for (at, v) in [
        (8, 1),
        (9, 0),
        (10, CURRENT),
        (11, PREVIOUS),
        (12, LINE),
        (12, 7),
        (265, PREVIOUS),
        (268 + b'x' as usize, 2),
    ] {
        reject(&bytes, HEADER + at, [v]);
    }
}
