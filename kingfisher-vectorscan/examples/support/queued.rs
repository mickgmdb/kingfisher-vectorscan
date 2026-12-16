//! Ordered Rose queue comparisons. All inputs are synthetic.
use super::*;

fn patterns(kind: &str, count: usize) -> Vec<Pattern> {
    (0..count)
        .map(|i| {
            let (gap, class) = match kind {
                "mixed" if i % 2 == 1 => (3, "A-Za-z"),
                "mixed" | "alphanumeric" => (20, "A-Za-z0-9"),
                "disjoint" => (1, "A-Z"),
                _ => (20, "A-Z"),
            };
            let delimiter = if kind == "distinct" {
                format!("\\x{:02x}", 128 + i)
            } else {
                "!".to_owned()
            };
            let expr = format!("z{i:02}.{{0,{gap}}}[{class}]{{21,59}}{delimiter}");
            Pattern::new(expr.into_bytes(), Flag::empty(), Some(i as u32))
        })
        .collect()
}

pub(super) fn run(limit: Duration, selected: &[usize]) {
    // A tie in a short block, nine overlapping activations, a negative
    // block, and two dense false-positive inputs for the masked keys.
    let inputs = [
        ("short", format!("z00z01{}!", "A".repeat(21)).into_bytes()),
        (
            "overlap",
            format!("{}z01{}!", "z00".repeat(9), "A".repeat(21))
                .repeat(128)
                .into_bytes(),
        ),
        ("spaces", vec![b' '; 16384]),
        ("column", b"z0:".repeat(5461)),
        ("row", b"z70".repeat(5461)),
    ];
    println!("bank\troles\tinput\thits\tnative_db\trust_db\tnative_scratch\trust_scratch\tnative_MiBs\trust_MiBs");
    for kind in ["upper", "mixed", "alphanumeric", "disjoint", "distinct"] {
        for count in [2, 4, 8, 16, 64] {
            if !selected.is_empty() && !selected.contains(&count) {
                continue;
            }
            let exprs = patterns(kind, count);
            let native = BlockDatabase::new(exprs.clone()).unwrap();
            let (port, _) = compile_port(&exprs);
            let mut a = native.create_scanner().unwrap();
            let mut b = port.create_scanner().unwrap();
            for (name, data) in &inputs {
                let mut expected = Vec::new();
                let mut actual = Vec::new();
                a.scan(data, |id, from, to, flags| {
                    expected.push((id, from, to, flags));
                    Scan::Continue
                })
                .unwrap();
                b.scan(data, |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    Scan::Continue
                })
                .unwrap();
                assert_eq!(actual, expected, "{kind} {count} {name}");
                let [left, right] = time_pair(limit, 16, |native| {
                    let cb = |id, from, to, flags| {
                        black_box((id, from, to, flags));
                        Scan::Continue
                    };
                    if native {
                        a.scan(black_box(data), cb).unwrap();
                    } else {
                        b.scan(black_box(data), cb).unwrap();
                    }
                })
                .map(|s| data.len() as f64 / 1048576.0 / s);
                println!(
                    "{kind}\t{count}\t{name}\t{}\t{}\t{}\t{}\t{}\t{left:.1}\t{right:.1}",
                    actual.len(),
                    native.size().unwrap(),
                    port.size().unwrap(),
                    a.scratch_size().unwrap(),
                    b.scratch_size().unwrap()
                );
            }
        }
    }
}
