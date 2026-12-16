# Small block databases

The [small example](../kingfisher-vectorscan/examples/small.rs) runs 35 cases
adapted from Vectorscan's `single.cpp`, `multi.cpp`, `behaviour.cpp` and
`som.cpp`. It compares sorted callback tuples including duplicate events,
then times the public block scanners on 68 KiB of repeated configuration
text and roughly 64 KiB of repeated case-specific input.

From the workspace root, set `HYPERSCAN_ROOT` to the Vectorscan installation
prefix. The first argument controls milliseconds per scan trial. Optional
arguments select case numbers.

```sh
export HYPERSCAN_ROOT=/opt/homebrew/opt/vectorscan
cargo run --release -p kingfisher-vectorscan --features native,rust --example small -- 100
cargo run --release -p kingfisher-vectorscan --features native,rust --example small -- 100 5 7 17 22 32
```

On the ARM64 host described in [PERFORMANCE.md](PERFORMANCE.md), all 70
callback comparisons passed. Rust compiled faster and reported smaller
databases and scratch in all 35 cases. Each timing is the median of three
trials with alternating backend order. Each scan trial took at least
100 ms, checking the clock every 32 scans. Construction includes cloning
the patterns, building and dropping the database, with 10 ms per trial.

| Metric across 35 cases | Native median | Rust median | Native maximum | Rust maximum |
| --- | ---: | ---: | ---: | ---: |
| Construction (µs) | 347.9 | 2.2 | 4,669.1 | 72.2 |
| Database (bytes) | 6,696 | 843 | 14,400 | 3,742 |
| Scratch (bytes) | 2,705 | 848 | 3,640 | 944 |
| Peak additional Rust heap during construction (bytes) | — | 2,699 | — | 28,598 |

Database and scratch values come from the high-level size methods. The
Rust methods estimate retained storage. The example's allocator tracks
peak live bytes requested above the baseline for a separate build. It
excludes stack, allocator overhead and native library allocations.

Rust scanned faster on both inputs for each of the 35 cases in this run.
The table shows selected case inputs in MiB/s. Anchored patterns can
skip much of a block, so these rates count supplied bytes. Host load
and code generation affect timings, especially for short scans.

| Case | Expression or workload | Hits | Native | Rust |
| ---: | --- | ---: | ---: | ---: |
| 1 | `abc[123]def` | 8,190 | 784 | 2,596 |
| 5 | `abc{1,3}` | 29,484 | 218 | 225 |
| 7 | `^.*test[a-f]{3}pattern.*$` | 1 | 194 | 17,921 |
| 14 | Four disjoint words | 6,552 | 750 | 1,383 |
| 16 | Nine caseless three-letter words | 16,848 | 347 | 1,460 |
| 17 | `foo.*bar` with leftmost starts | 5,955 | 104 | 958 |
| 22 | `foo.*bar.*\b` | 31,197 | 99 | 382 |
| 23 | Two literals followed by classes | 16,383 | 395 | 417 |
| 24 | Same pair with 16 trailing non-newline bytes | 5,781 | 479 | 830 |
| 32 | Three dot-star expressions with leftmost starts | 16,378 | 66 | 266 |
| 34 | `a{100}.*[0-9]{3}` | 1,836 | 108 | 3,312 |

## Tagged starts and overlapping matches

The optional Gough workload adds 12 `SOM_LEFTMOST` cases with competing
starts, bounded and unbounded repeats, and shared ends. A tagged DFA
tracks the earliest start for each live match. Cases 2 and 7 exercise
the leftfix path. Case 4 checks a literal suffix with Noodle. This run used the local Vectorscan 5.4.13
release build and the timing method described above.

```sh
HYPERSCAN_ROOT="$PWD/target/oracle" cargo run --release \
  -p kingfisher-vectorscan --features native,rust --example small -- 100 --gough
```

All 24 callback comparisons passed on the ARM64 host. Rust used less
database and scratch space and compiled faster in all 12 cases. Maximum
database sizes were 42,024 bytes for native and 3,472 for Rust. Maximum
scratch sizes were 3,255 and 984 bytes, respectively. Maximum construction
times were 1,328.2 µs and 31.9 µs. Peak additional Rust heap usage during
construction reached 16,058 bytes.

Rust scanned faster in all 24 comparisons. Case 4 uses a shared terminal
literal. The longer branch wins when both alternatives end at the same byte. The configuration text has no hits, so the
tagged compiler can often reject it by checking for mandatory bytes.
Rates below use the matching inputs. These warm measurements on short,
repeated buffers include cache effects.

| Case | Expressions | Hits | Native MiB/s | Rust MiB/s | Native DB bytes | Rust DB bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | `a.*b.*c` | 3,640 | 126 | 511 | 5,744 | 1,443 |
| 1 | `(?:ab\|ba)+c` | 14,043 | 225 | 258 | 1,712 | 1,295 |
| 2 | `[a-c]{1,8}z` | 6,553 | 113 | 1,121 | 42,024 | 839 |
| 3 | `a+b+` | 26,212 | 196 | 393 | 1,456 | 1,186 |
| 4 | `(?:a\|aa)b` | 10,922 | 224 | 1,380 | 4,904 | 541 |
| 5 | `(foo\|bar).*baz` | 6,240 | 78 | 250 | 10,240 | 2,112 |
| 6 | `a.*b` and `b.*a` | 50,960 | 33 | 155 | 10,352 | 1,748 |
| 7 | `foo[0-9]+bar` and `foo[0-9]+baz` | 6,552 | 188 | 432 | 5,752 | 1,030 |
| 8 | `[a-f]+[0-9]+Z` | 6,240 | 463 | 1,520 | 1,520 | 825 |
| 9 | `[a-f]+[0-9]*[g-z]+Z` | 8,192 | 374 | 604 | 1,776 | 1,271 |
| 10 | `(?:ab\|b)+[0-9]*x` | 8,738 | 379 | 607 | 1,648 | 1,284 |
| 11 | `[a-f].*x.*Z` and `[g-x].*z.*Z` | 18,724 | 72 | 246 | 13,040 | 3,472 |

## Shared literals and streaming starts

Two additional banks use the same [C API example](../kingfisher-vectorscan-sys/examples/modes.rs)
for both backends. The `shared` bank has 64 rules with the prefix
`apikey=[a-z0-9]{6}` and distinct final byte classes. The `leftfix` bank uses
`foo.*bar` from the original SOM horizon tests, including rejected matches
across newlines. Each input contains 1,024 synthetic records.

Run the build commands in [PERFORMANCE.md](PERFORMANCE.md#reproduce-the-comparisons)
first. These commands compare sorted callback tuples across block, vectored
and streaming scans with several fragment sizes, including one-byte writes.

```sh
for bank in shared leftfix; do
  for engine in native rust; do
    "target/compare/$engine" 0 512 "$bank" > "target/compare/$engine.$bank"
  done
  cmp "target/compare/native.$bank" "target/compare/rust.$bank"
  python3 scripts/benchmark-modes.py --bank "$bank" --ms 160
done
```

On ARM64 the tuples matched, and Rust was faster in all 36 combinations
of bank, input density, mode and SOM setting in this run. The table gives
median warm MiB/s from three alternating trials with a maximum fragment
size of 512 bytes. The timed callback counts hits. Streaming includes
opening and closing each input.

| Bank | Dense hits | Mode | Native | Rust | Native SOM | Rust SOM |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Shared | 1,024 | Block | 235 | 3,268 | 239 | 3,284 |
| Shared | 1,024 | Vectored | 218 | 1,623 | 221 | 1,636 |
| Shared | 1,024 | Stream | 220 | 1,390 | 225 | 1,379 |
| Leftfix | 2,048 | Block | 246 | 977 | 124 | 979 |
| Leftfix | 2,048 | Vectored | 218 | 802 | 112 | 716 |
| Leftfix | 2,048 | Stream | 218 | 731 | 114 | 658 |

The C API reported the following sizes in bytes for the streaming SOM
databases. These are the queried allocation sizes. The Rust database
also retains compiled tables on the heap. The shared stream packs up to
16 prior bytes into eight bytes using equivalent byte classes. The
leftfix retains a window of prior input and a single live start offset.

| Bank | Backend | Database | Scratch | Per stream |
| --- | --- | ---: | ---: | ---: |
| Shared | Native | 9,000 | 2,317 | 31 |
| Shared | Rust | 2,658 | 896 | 30 |
| Leftfix | Native | 10,112 | 3,229 | 52 |
| Leftfix | Rust | 118 | 896 | 46 |

## Ordered suffix queues

Run the following with the same native reference as the small-pattern tests.

```sh
cargo run --release -p kingfisher-vectorscan --features native,rust --example small -- 125 --queued
```

The last argument can be followed by one or more bank sizes, such as
`4 16 64`. The default covers 2, 4, 8, 16 and 64 roles. Five banks vary
the gap, mandatory class and delimiter. Each scan checks the exact ordered
callback tuples before timing. The short block exercises simultaneous
accepts. The overlap case posts nine starts for one role. Spaces have no
triggers, while the column and row cases exercise dense near misses in the
literal lookup table. Compare the two MiB/s columns on the same machine.
Database and scratch sizes are in bytes.

With 60 ms per sample, the first full sweep of these banks (round 66)
gave the following results. Each row compares 125 scans with the native
library on the same host. Ratios divide Rust throughput by native
throughput. The median weights each scan equally.

| Host | Rates at or above native | Median ratio | Minimum ratio |
| --- | ---: | ---: | ---: |
| Apple M4 Max, macOS | 125/125 | 1.776 | 1.100 |
| Graviton3, Linux glibc | 125/125 | 1.884 | 1.229 |
| Xeon, Linux glibc | 98/125 | 1.983 | 0.369 |

The Xeon misses were 15 column scans, nine all-space scans and three
short scans. All three hosts passed the callback checks and reported
database and scratch sizes no larger than native for all 125 scans.
The Rust benchmark now checks each size against the bytes retained by
the compiled database using the counting allocator. The check includes
owned patterns and tables. It excludes allocator rounding, stack space,
and the caller’s copy of the expressions.

### Early queue filtering on Xeon

A later change checks for a possible trigger before clearing the suffix
queues. In two comparisons on the same Intel Xeon Platinum 8375C,
snapshot 72 matched or exceeded native on 115 of 125 scans each time.
All ten slower scans used spaces. With the early check, both runs
passed 125 of 125 and the slowest Rust/native ratios were 1.308 and
1.249. The second comparison reversed the order of the two builds.
All four processes used at least 93% of a CPU. These measurements
isolate the queue change and do not cover the other suites.

## Checking a full run

The example takes the median of three alternating trials per backend.
Run the release binary linked with both implementations on one machine.
Choose a new directory for each run.

```sh
cargo build --release -p kingfisher-vectorscan --features native,rust --example small
python3 scripts/check_small.py --run target/release/examples/small --save target/small-results --enforce
```

Use `small.exe` on Windows. Each suite runs in a separate process.
The checker requires at least 93% CPU time over the process lifetime
and allows up to three attempts for contention. Invalid output and
performance regressions do not trigger another attempt. To run only
the queued banks add `--suite queued`. Omit `--save` to print just
the results. To review previously saved measurements, use

```sh
python3 scripts/check_small.py --small target/small-results/small.tsv --gough target/small-results/gough.tsv --queued target/small-results/queued.tsv --enforce
```

Each file is optional. Supply the complete run for each chosen suite.
The checker rejects missing, duplicate and malformed measurements.
It reports each slower scan, longer compilation and larger reported
database or scratch size. With `--enforce` any of those differences
makes the command fail. The rate summary counts only scan throughput.
The example has no native counterpart to its Rust allocation peak, so
use the [memory comparisons](PERFORMANCE.md) for that separate check.
