//! Standalone accelerator benchmark. Compile with rustc --edition=2021 -O.
#![allow(dead_code, unused_imports)]
#[path = "../../src/rust/shufti.rs"]
mod shufti;

use shufti::{DoubleShufti, Shufti, Vermicelli};
use std::{hint::black_box, time::Instant};

fn measure<T>(name: &str, data: &[u8], mut scan: impl FnMut(&[u8]) -> T) {
    let iterations = (1 << 26) / data.len();
    let mut rates = [0.; 5];
    for rate in &mut rates {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(scan(black_box(data)));
        }
        *rate = (iterations * data.len()) as f64 / 1048576. / start.elapsed().as_secs_f64();
    }
    rates.sort_by(f64::total_cmp);
    println!("{name:18} {:>7} bytes {:>10.1} MiB/s", data.len(), rates[2]);
}

fn main() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    println!(
        "ssse3={} avx2={}",
        std::arch::is_x86_feature_detected!("ssse3"),
        std::arch::is_x86_feature_detected!("avx2")
    );
    let letters = Shufti::new(&std::array::from_fn(|i| (i as u8).is_ascii_alphanumeric()));
    let truffle = Shufti::new(&std::array::from_fn(|i| i >> 4 == (i & 15)));
    let pairs = DoubleShufti::new(&[], &[*b"AZ", *b"HR", *b"ed", *b"it", *b"op"]).unwrap();
    let literal = Vermicelli::byte(b'z', false, false);
    let pair = Vermicelli::pair(*b"XZ", true);
    for (name, accepted) in [
        (
            "compile/class",
            std::array::from_fn(|i| (i as u8).is_ascii_alphanumeric()),
        ),
        (
            "compile/truffle",
            std::array::from_fn(|i| i >> 4 == (i & 15)),
        ),
    ] {
        let mut rates = [0.; 5];
        for ns in &mut rates {
            let start = Instant::now();
            for _ in 0..100_000 {
                black_box(Shufti::new(black_box(&accepted)));
            }
            *ns = start.elapsed().as_secs_f64() * 10_000.;
        }
        rates.sort_by(f64::total_cmp);
        println!("{name:18} {:>7.1} ns/class", rates[2]);
    }
    for n in [5, 8, 15] {
        let input = &b"myToken-01value"[..n];
        let expected = input.to_ascii_uppercase();
        measure("confirm/folded", input, |s| {
            shufti::compare::matches_uppercase(s, black_box(&expected))
        });
    }
    for n in [48, 8192, 1024 * 1024] {
        let input = vec![b'x'; n + 3];
        let data = &input[3..];
        let spaces = vec![b' '; n];
        measure("class/find", &spaces, |s| letters.find(s));
        measure("class/rfind", &spaces, |s| letters.rfind(s));
        measure("class/all", data, |s| letters.all(s));
        measure("truffle/find", data, |s| truffle.find(s));
        measure("pairs/find", data, |s| pairs.find(s));
        measure("pairs/scan", data, |s| {
            pairs.scan_pairs(s, |i| {
                black_box(i);
                false
            })
        });
        measure("literal/find", data, |s| literal.find(s));
        measure("literal/pair", data, |s| pair.find(s));
    }
}
