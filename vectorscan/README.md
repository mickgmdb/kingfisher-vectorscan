# vectorscan

Compile many byte patterns together and report matches in blocks, streams or
vectors of byte slices. This Rust port of Vectorscan 5.4.13 builds with
Cargo and Rust 1.89 or later. CPU feature detection happens at runtime.
The engine has no C or C++ dependencies. It runs on its own, independently
of Kingfisher.

```rust
use vectorscan::{BlockDatabase, Flag, Pattern, Scan};

let db = BlockDatabase::new(vec![
    Pattern::new(br"cat|dog".to_vec(), Flag::CASELESS | Flag::SOM_LEFTMOST, Some(7)),
])?;
let mut scanner = db.create_scanner()?;
let mut hits = Vec::new();
scanner.scan(b"Dog and cat", |id, start, end, _| {
    hits.push((id, start, end));
    Scan::Continue
})?;
assert_eq!(hits, [(7, 0, 3), (7, 8, 11)]);
# Ok::<(), vectorscan::Error>(())
```

Share a compiled database across threads and create a scanner per worker.
Offsets are in bytes and the end is exclusive. Enable `SOM_LEFTMOST` for
start offsets. To scan a stream use `StreamingDatabase`, create a scanner,
call `open_stream`, then `scan` for each chunk and `close` to flush matches
at end of data. For full start offsets in a stream, pass
`ScanMode::STREAM | ScanMode::SOM_LARGE` to `StreamingDatabase::with_mode`
and set `Flag::SOM_LEFTMOST` on the relevant patterns.
`CompiledDatabase` supports dynamically selected modes,
literal compilation, extended parameters and stream checkpoints.

## Vectored data

A single vectored scan treats all slices as one block. Patterns may start
in one slice and finish in another. The scanner flushes end assertions
after the last slice. Each subsequent call starts at offset zero.

```rust
use vectorscan::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};

let db = CompiledDatabase::compile(
    vec![Pattern::new(br"ab+c$".to_vec(), Flag::SOM_LEFTMOST, Some(9))],
    vec![],
    ScanMode::VECTORED,
    false,
)?;
let mut hits = Vec::new();
db.scanner().scan_vectored([&b"!a"[..], b"", b"bbc"], |id, start, end, _| {
    hits.push((id, start, end));
    Scan::Continue
})?;
assert_eq!(hits, [(9, 1, 5)]);
# Ok::<(), vectorscan::Error>(())
```

## Independent streams

A streaming scanner can interleave inputs on one worker. Each stream has
its own offset, pending reports and history. A worker holds the expanded
machine and temporary buffers. Use separate workers for concurrent calls.
Cloning a worker creates fresh scratch space.

Use `scratch_size()` for the shared worker and `streams_size()` for the
retained storage of handles, suspended inputs and reusable slots. The
database's `stream_size()` estimates the initial cost of one stream.
Long histories and many simultaneous active positions can increase
that cost. Short literal and small DFA handles keep a transition byte
inline. With compact fixed histories the first 255 handles on a worker
use a shared array of eight-byte records. Additional streams use the
general slot pool.

```rust
use vectorscan::{Flag, Pattern, Scan, StreamingDatabase};

let db = StreamingDatabase::new(vec![
    Pattern::new(b"key=".to_vec(), Flag::empty(), Some(7)),
])?;
let worker = db.create_scanner()?;
let mut a = worker.open_stream()?;
let mut b = worker.open_stream()?;
let mut ends = Vec::new();
let mut collect = |_, _, to, _| {
    ends.push(to);
    Scan::Continue
};
a.scan(b"id key", &mut collect)?;
b.scan(b"key=", &mut collect)?;
a.scan(b"=", &mut collect)?;
a.close(&mut collect)?;
b.close(collect)?;
assert_eq!(ends, [4, 7]);
# Ok::<(), vectorscan::Error>(())
```

Use `StreamingDatabase::stream_size` for initial per-input storage.
`StreamingScanner::streams_size` includes retained slots and history
allocations. Count `scratch_size` once per worker. Use `StreamState` with
a streaming `CompiledDatabase` to move an input between workers or fork it.
The workers must share the same compiled program. Use `Scanner::compress`
and `CompiledDatabase::expand` to checkpoint and restore a stream with
the same engine version and pattern set.

## Optional Chimera support

Enable the `chimera` Cargo feature for the hybrid matcher with captures,
backreferences and lookarounds. Verification uses the Rust `fancy-regex`
VM. PCRE syntax, error handling and work limits can differ. Test the
specific rules and limits your application relies on.

## Compatibility

The port is in progress. It includes Rust implementations of HWLM, Rose,
LimEx and other engines. The parser uses `regex-syntax` with Vectorscan
syntax handling. See the workspace progress log for the verified test
matrix, open platform and performance work, and outstanding engine paths.
Callbacks may arrive in a different order from the native implementation.
This can change which match terminates a scan early. Confirm `PREFILTER`
candidates with the original rule.

Compiler limits differ for large Unicode classes with `UTF8 | SOM_LEFTMOST`.
In our Vectorscan 5.4.13 comparison, Rust accepted `\p{Xan}+` and `\P{Xan}+`
with those flags. Adding `UCP` also covered `\w+`, `\W+`, `[^\w]+` and
`[[:word:]]+`. The same six expressions worked with `UCP | CASELESS |
MULTILINE` added. Native compilation returned `Pattern is too large.` for
these 14 combinations in block, vectored and large-horizon stream mode.
The Rust position graph shares UTF-8 prefixes and continuation states and
tracks the earliest start at each active position. This allows it to handle
these expressions within its own graph limits. The
`unicode_som_runs_with_large_property_sets` test checks the offsets in
all three modes.

Rust database snapshots store checksummed inputs. Version 2 also stores
scan tables for eligible multi-expression LimEx block programs, including
compressed 16-bit McClellan rows for shared unbounded prefixes. Version 3
stores trigger groups and precomputed transitions for eligible streaming
databases. The loader checks table bounds and rebuilds local acceleration.
Version 4 stores a standalone DFA imported from a native database.
It records validated transitions and report data without native code or
pointers. Other programs use version 1 and recompile on load.
`CompiledDatabase::serialize_source()` stores only the compiler inputs
when available. Standalone DFA imports have no source, so both
serialization methods emit version 4. All four formats remain readable.
Treat snapshots as matching rules from their producer. The checksum detects
corruption and provides no authentication. Keep caches separate from native
Vectorscan bytecode.

`NativeDatabaseInfo::parse` checks the framing and CRC of a 5.4.13
database in either byte order and returns its mode and CPU feature label.
For big-endian images, `CompiledDatabase::deserialize` supports a single
Noodle literal without a separate history table, or a standalone Sheng16
or McClellan8 DFA with a single report program and no end-of-data reports.
These paths were tested with converted fixtures. Vectorscan 5.4.13
documents little-endian PowerPC support.

For little-endian images, the loader can import unanchored literal sets
from Noodle, Teddy and FDR with supported Rose programs. Supported cases
include ASCII case folding, single match, leftmost start, shared suffixes
and multiple report IDs for one literal. It rebuilds the matcher
in Rust and emits a portable Rust archive on serialization.

The loader also supports some literal sets that share a report ID.
For example, if `suffix` and `fix` share an ID, a match on `suffix`
reports once at that end offset. With `SOM_LEFTMOST`, the start is the
beginning of `suffix`. Import requires consistent deduplication keys and
report programs. This includes a literal extended by one delayed byte,
and long literals that use a separate history table in stream or vectored
mode. The loader checks the stored prefixes against the complete words
before rebuilding the matcher.

A Noodle key can also trigger a fixed-width Rose lookaround. Multiple
FDR or Teddy confirmations can share this check when they enumerate one
byte before an identical suffix, as in `[0-9]{2}foo`. Longer keys such as
`[a-z][0-9]tokenvalue` can use several literal checks with a common
lookaround and report. The loader combines the literal masks with the
allowed bytes at each position. Examples include `\wfoo`, `[^/]tokenvalue`
and `hello.{2}world`. This covers a single report with an earliest end
offset and one byte check, mask, ordered list of character sets, or
Shufti check with eight or sixteen buckets. All active checks must
lie in the 2–128 byte window ending at the match. The recovered
pattern preserves fixed start offsets and single-match flags. Adjacent
identical byte classes use one counted repeat, including when a 32-byte
mask would exceed the 16 KiB expression limit if expanded.

A fixed-width lookaround can also have an inclusive minimum or maximum
end offset. The loader supports a single range check before the lookaround
or immediately before the report. It keeps that range separate from the
match width. For example, if `\wfoo` has a minimum end offset of 48, its
first possible match still starts at byte offset 44.

For one Noodle literal, an absolute end-offset check can be translated
to Rust minimum and maximum offsets. This includes long start-anchored
literals such as `^a{300}` when the compiler uses this layout. The loader
checks the guard jumps and the optional early-offset test before
applying the range to the recovered literal.

Some longer offset-constrained literals use two matchers. The loader
checks that the anchored McClellan recognizes one fixed prefix at every
allowed offset. It then verifies a fixed dot repeat linking that prefix
to the Noodle suffix. A one-position LimEx32 can also link the two
when only a trigger at the exact suffix start enables the report.
This check permits at most 63 prefix scan positions and 65,536 distinct
state and alphabet column pairs. A second queue can check a fixed run
of one byte immediately after the floating literal. The loader verifies
the complete lookahead mask for an LBR suffix or the sole trigger and
exhaustion program for a single-match MPV. For example, `a{300}` with
a bounded maximum end offset can use this layout in stream mode.

A standalone MPV with one untriggered byte-class repeat and one plain
or single-match report can also be imported. Examples include
`^[0-9]{64}`, `[a-z]{80,150}` and `.{100}`. The loader decodes the escape
mask, threshold and restart behavior into an equivalent byte expression.
The original upper bound can be lost when every run end after the
threshold reports a match. With `SOM_LEFTMOST`, a constant relative start
distance recovers an exact sliding window, as in `[A-Z]{32}`. An explicit
absolute start of zero is supported on a non-restarting MPV, including
`^[a-z]{100,}`. Its translated expression uses ordinary reports to
preserve that zero even beyond a stream's start-of-match horizon.

A single Sheng, McClellan or McSheng outfix can also trigger one
terminal MPV run, as in `^[a-z][0-9]{263}` or `[a-z]{2}[0-9]{263}`.
One floating Noodle or FDR/Teddy group can trigger the same kind of
run, as in `[0-9]+[a-z]{258}`. All literals must have the same length
of one to eight bytes and invoke the same trigger directly. The loader
supports up to 256 literals that cover every combination of their byte
classes. Other alternatives can occupy up to 31 bytes in total.
The loader checks both native programs and combines trigger state and
run progress into a Rust transition table. It accepts one untagged ID
with optional single-match exhaustion. Overlapping triggers require an
unbounded or single-match run with no queued trigger replacement.
The result can be larger than the native counter. Import is limited to
16,384 states and 1,048,576 transition cells. Larger products, separate
small-write programs, other MPV combinations, SOM tracking and SVE2-only
16-byte masks require recompilation.

Single-outfix LimEx32 and LimEx64 archives can recover a byte expression
for a class chain with one exact ring or sparse repeat. The loader
checks the shift edges, repeat history and triggers, one or two suffix
chains and a single untagged report. It also accepts some unrolled
floating chains in LimEx128 through LimEx512 after verifying every
transition across 64-bit lanes. Supported assertions include a final
ASCII word boundary and selected dollar assertions. For a broad
class with at least 128 byte values, one exact repeat, two more bytes
of that class and a final dollar assertion, a final newline can
complete two matches. The recovered
LimEx chain reports the current end before the preceding end. A
`SINGLEMATCH` key keeps the first of those callbacks. This uses the
existing portable source and stream formats. Earlier Rust readers can
load that source but can still report the earlier end first.

The loader also recognizes a floating two-class chain ending in a
dollar assertion when LimEx32 uses a FIRST minimum followed by an
exact ring, or LimEx128 unrolls both classes. This path requires a
nonliteral prefix of at most 58 bytes and an exact run of 65 through
4,096 bytes plus the two additional bytes of that class. Other
ambiguous final assertions, repeat combinations and unsupported
exception programs require recompilation.

Some full Rose archives implement `[a-z][z\n]{65}[z\n][z\n]$` with
a four-byte literal trigger and two LimEx prefix checks. Import requires
the complete set of 16 suffixes, two verified end programs and identical
class chains except for the trailing newline. The first class must
contain the second class's one non-newline byte and exclude LF. It can
repeat 1 through 26 times. The second class repeats at least 67 times,
with a combined width of at most 109 bytes. The preceding end reports
first, including when the ID has a single-match key.

For a single unanchored byte pattern with a fixed class chain such as
`[a-z]{2}[^a]{2048}[a-z]`, the Rust compiler can replace the position
graph with a search over the two prefix bytes, a repeated class and a
final byte. The middle run must cover 64 through 4,096 identical class
positions. Starts can overlap. Only untagged matches with optional
`CASELESS` and `SINGLEMATCH` use this path. Stream checkpoints retain
the original position numbering, including when a match spans writes.
The same checks apply to recovered LimEx expressions and new patterns.

The loader also recognizes a single Sheng DFA with one or more distinct
report IDs, including ordered lists and per-ID single-match flags.
This covers straight-line reports such as `a[0-9]+c` when the native
compiler selects that engine. For a single ID it also recognizes paired
end-of-data programs such as `a[0-9]+c$`, including multiline and
single-match variants. For `SOM_LEFTMOST` with a constant relative start
distance, the loader can recover a sequence of up to 63 byte classes,
such as `[A-Z]{8}[0-9]{4}`. It checks every reachable transition for
equivalence, including overlaps. Other end programs, start-of-match
operations and logical conditions on these DFAs require recompilation.

The loader also accepts single-report McClellan and McSheng
tables with 8- or 16-bit transitions, including sparse Sherman rows.
For these tables the same paired end-of-data programs are supported.
McClellan8 and McSheng8 with 16 shuffle lanes also support the fixed
relative start check described above for Sheng, with at most 64 states.
The loader requires identical anchored and floating starts. It verifies
every reachable transition even when several bytes share a column.
For all three engine families, single-ID programs with a trailing ASCII
word boundary (`\b` or `\B`) can use one byte of lookahead. The loader
checks the full transition class and restores any final report at close.
If the native stream or vectored program reports both when consuming
the final newline and at close, the Rust scanner also delivers both
callbacks. When a final newline can also complete a match, as it can
in `[^a]{256}$`, one state can report both the current offset and the
preceding offset at close. The loader checks the native order and all
incoming bytes. A single-match program stops after the first report.
It converts shuffle lanes to compressed rows, checks transitions against
the native report lists and discards machine-specific acceleration hints.
It derives safe skip distances from transitions in the silent start row.
A full 256-state byte table uses two stream bytes to keep state 255
distinct from exhaustion. For McClellan16 wide states the loader expands
each partial chain position to an ordinary DFA row. The extra transition
rows are limited to 2 MiB. This also applies to anchored prefix checks.
Block, stream and vectored modes support these layouts.

A single anchored McClellan8 table can also be imported when all matches
use one unconditional report ID. This includes patterns such as `^hello`,
`^[a-z]{2,5}` and `^foo|^bar` with optional single-match or caseless flags.
For `SOM_LEFTMOST` the program must explicitly report absolute start zero,
with no stored starts or separate small-write engine. This also works for
variable widths and for a match ending before a final newline.
An anchored table can also test for end of input, as in `^hello$` or
`^[a-z]{2,5}\z`. For variable widths, stream programs must reset all
end-of-data roles on each nonempty write. The loader checks every accepting
path against its end offset. A separate small-write DFA must produce the
same callbacks for every block below its cutoff. This permits shorter
tables for patterns such as `^[a-z]{1,60}`. After a consuming single-match
report, no more callbacks are possible for that ID. End-of-data accepts
still require checking each possible block length.
This path accepts at most 63 bytes including
any optional final LF. If the compiler omitted a fixed number of leading
arbitrary bytes, as in `(?s)^.{4}abCd`, the loader restores them as silent
DFA states. The small-write start offset must agree and the expanded table
must fit in 256 states. Chained tables, mixed anchored and floating matchers,
and additional report conditions require recompilation.

For a single anchored McClellan16, the loader accepts dense tables with
257 to 512 states, an unadjusted report and no omitted prefix. This includes
expressions such as `^.{1,48}secret`. The same 63-byte bound and small-write
checks apply even if the short table fits in byte states. End-of-data
guards, wide chains and Sherman rows on this anchored path still require
recompilation.

The loader also handles a single end-anchored literal in a Noodle table
for `\z`, or two FDR or Teddy entries for `$` and `\Z`. For the pair,
one entry must add a final LF, adjust the end offset by one and use the
same ID as the shorter entry. The two entries must be mutually exclusive.
The loader verifies the masks, string comparisons and end programs, up to
the default history limit of 110 bytes including any final LF. It also
checks a separate small-write DFA against every suffix transition. The
converted stream retains a single state and reports only on close.

A valid header does not guarantee support for the matcher. Keep the original patterns
for other native databases and recompile them when switching engines.
Size methods estimate Rust storage.

### Unicode classes with maximum offsets

With `max_offset = 42`, Rust compiled 21 original hscollider expressions
that Vectorscan 5.4.13 rejected in block mode. The native compiler returned
`Pattern is too large.` for each expression and flag combination below.

| Flags | Expressions |
| --- | --- |
| `UTF8` | `\p{Cn}`, `\P{Cn}`, `(*UCP)\w` |
| `UTF8 \| UCP` | `\p{C}`, `\P{C}`, `\pC`, `\PC`, `\p{Cn}`, `\P{Cn}`, `\p{Xan}`, `\P{Xan}`, `\p{Xwd}`, `\P{Xwd}` |
| `UTF8 \| UCP` | `[\w]`, `[[:alnum:]]`, `[[:word:]]`, `[[:^word:]]`, `[[:graph:]]` |
| None | `(*UTF8)(*UCP)\w`, `(*UCP)(*UTF8)\w`, `(*UTF)(*UCP)\w` |

For some floating expressions, native `ng_extparam.cpp` adds an anchored
bounded repeat to enforce offsets through 2,000. This can exceed the
graph budget. For example, native compilation of `\w` with `UTF8 | UCP`
succeeded at limits of 32 and 2,001 but failed at 42. Rust checks the
end offset directly. The `unicode_classes_with_offset_limits` test
compares the Rust events with native events filtered at the same byte
offset, including cutoffs inside multibyte characters.
