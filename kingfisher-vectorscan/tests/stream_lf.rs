//! Native comparison of terminal multiline assertions. The diagnostic counts
//! duplicate callbacks on the last LF separately, without dropping them from
//! the native comparison. Use VS_LF_BANKS=480 for a longer sample and
//! VS_LF_STRICT=1 to require exact callback multiplicity.
//! cargo test --release --features native --test stream_lf -- --nocapture
#![cfg(all(feature = "native", feature = "rust"))]
use kingfisher_vectorscan::{
    rust::{CompiledDatabase, Ext},
    Flag, Pattern, Scan, ScanMode,
};
#[path = "support/native.rs"]
mod native;
use native::Native;

const HEADS: &[(&str, &str)] = &[
    ("", ""),
    ("^", ""),
    (r"\b", ""),
    (r"\A", ""),
    (r"\b[a-z]{0,16}", "x"),
    (r"^\s*", " "),
    ("^[A-Z]+", "X"),
    (r"(?i:first).*", "First-"),
    (r"[!?][a-z]{0,12}", "?bc"),
    (r"[A-Z]*", "AA"),
    (r"\b[^\n]*", "ab"),
    (r"(?:\A|[!?])", "!"),
];
const ENDS: &[(&str, &str)] = &[
    ("$", ""),
    (r"\b$", ""),
    ("[a-z]*$", "a"),
    (".*$", "x"),
    (r"[0-9]{1,7}$", "01"),
    (r"[^\n]{0,9}$", "q"),
    (r"[a-z]{2,8}$", "xy"),
    (r"[?!]$", "!"),
    (r"\s*\b$", ""),
    (r".{0,24}\b$", "x"),
    (r"(?:a|bc){1,4}$", "abc"),
    (r"(?:[a-z]+|.)$", "x"),
    (r"(?:_ab)?--$", "--"),
    (r"[a-z]{0,8}$", ""),
    (r"\w+!", "Y!"),
];

#[test]
fn terminal_lf_callback_multiplicity() {
    let banks = std::env::var("VS_LF_BANKS").map_or(6, |s| s.parse().unwrap());
    assert!(banks > 0);
    let mode = ScanMode::STREAM;
    let (mut scans, mut native_events, mut extra) = (0, 0, 0);
    for bank in 0..banks {
        let mut state = 0x837498fe51c3ad7bu64 ^ bank as u64;
        let mut choose = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 32) as usize % n
        };
        let width = [2, 7, 16, 33, 73, 131][bank % 6];
        let mut rows = Vec::new();
        let mut ids = Vec::new();
        for i in 0..width {
            let (head, start) = HEADS[choose(HEADS.len())];
            let (tail, end) = ENDS[choose(ENDS.len())];
            let text = format!("k{i:03}");
            let word = match choose(4) {
                0 => format!("(?:{text}|z{i:03})"),
                1 => format!("(?i:{text})"),
                _ => text.clone(),
            };
            let mut flags = Flag::MULTILINE;
            if bank % 4 == 1 {
                flags |= Flag::UTF8;
            }
            if choose(5) == 0 {
                flags |= Flag::CASELESS;
            }
            if choose(5) == 0 {
                flags |= Flag::DOTALL;
            }
            let input = format!("{start}{text}{end}\n");
            rows.push((format!("{head}{word}{tail}"), flags, input));
            ids.push(if bank % 7 == 3 { i % 9 + 1 } else { i + 1 } as u32);
        }
        let rules: Vec<_> = rows
            .iter()
            .map(|(p, f, _)| (p.as_str(), *f, Ext::default()))
            .collect();
        let patterns = rules
            .iter()
            .zip(&ids)
            .map(|((p, f, _), &id)| Pattern::new(p.as_bytes().to_vec(), *f, Some(id)))
            .collect();
        let mut reference = if bank % 7 == 3 {
            Native::compile_ids(&rules, &ids, mode)
        } else {
            Native::compile(&rules, mode)
        }
        .unwrap();
        let db = CompiledDatabase::compile(patterns, vec![], mode, false).unwrap();
        let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        let mut scanners = [db.scanner(), restored.scanner()];
        for (i, (_, _, input)) in rows.iter().enumerate() {
            let data = input.as_bytes();
            let cut = if i % 2 == 0 {
                data.len() - 1
            } else {
                choose(data.len() + 1)
            };
            let parts = [&data[..cut], &data[cut..]];
            let expected = reference.scan(&parts, mode);
            let mut actual = [Vec::new(), Vec::new()];
            for (scan, hits) in scanners.iter_mut().zip(&mut actual) {
                scan.reset();
                let mut emit = |id, from, to, flags| {
                    hits.push((id, from, to, flags));
                    Scan::Continue
                };
                for chunk in parts {
                    scan.scan(chunk, &mut emit);
                }
                scan.finish(emit);
            }
            assert_eq!(actual[0], actual[1], "restored bank {bank} row {i}");
            scans += 1;
            native_events += expected.len();
            actual[0].sort_unstable();
            let mut pending = expected.iter().peekable();
            let mut last_extra = None;
            for hit in &actual[0] {
                if pending.next_if_eq(&hit).is_none() {
                    assert!(
                        hit.2 + 1 == data.len() as u64
                            && expected.contains(hit)
                            && last_extra != Some(hit),
                        "unexpected event {hit:?} bank {bank} row {i}"
                    );
                    last_extra = Some(hit);
                    extra += 1;
                }
            }
            assert!(
                pending.next().is_none(),
                "missing callback bank {bank} row {i}"
            );
        }
    }
    eprintln!("banks={banks} scans={scans} native_events={native_events} extra_final_lf={extra}");
    if std::env::var("VS_LF_STRICT").as_deref() == Ok("1") {
        assert_eq!(extra, 0);
    }
}
