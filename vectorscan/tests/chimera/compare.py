#!/usr/bin/env python3
"""Compare the Rust Chimera C API to an installed 8-bit PCRE1 library.

Run python3 vectorscan/tests/chimera/compare.py on macOS or Linux.
Pass --hscollider from a source checkout for the full original expression corpus.
Pass --graphemes to check Unicode grapheme boundaries for every scalar.
The reference uses the interpreter and pcre_study data as in ch_runtime.c.
The production crate, including the Chimera feature, never links PCRE.
"""

import argparse
from collections import defaultdict
import ctypes as C
import ctypes.util
from pathlib import Path
import subprocess
import sys

repo = Path(__file__).resolve().parents[3]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--pcre",
    default=ctypes.util.find_library("pcre"),
    help="Path to an 8-bit PCRE1 shared library",
)
parser.add_argument("--library", type=Path, help="Use an existing Rust Chimera library")
parser.add_argument(
    "--hscollider", action="store_true", help="Compare the original hscollider corpora"
)
parser.add_argument(
    "--graphemes", action="store_true", help="Check every Unicode scalar around a grapheme break"
)
args = parser.parse_args()
if not args.pcre:
    parser.error("Install PCRE1 or pass --pcre /path/to/libpcre")
if not args.library:
    target = repo / "target/chimera-tests"
    subprocess.run(
        [
            "cargo",
            "build",
            "-p",
            "vectorscan-capi",
            "--features",
            "chimera",
            "--target-dir",
            target,
        ],
        cwd=repo,
        check=True,
    )
    args.library = (
        target
        / "debug"
        / (
            "libvectorscan_capi.dylib"
            if sys.platform == "darwin"
            else "libvectorscan_capi.so"
        )
    )
ch = C.CDLL(str(args.library.resolve()))
pcre = C.CDLL(args.pcre)

V = C.c_void_p
S = C.c_char_p
U = C.c_ulong
I = C.c_int
Word = C.c_uint
Offset = C.c_uint64
UTF8 = 32
UCP = 64
SINGLEMATCH = 8
MODE_GROUPS = 1 << 20


# PCRE 8.x pcre_extra. The two explicitly supplied limits are enabled by
# PCRE_EXTRA_MATCH_LIMIT and PCRE_EXTRA_MATCH_LIMIT_RECURSION.
class Extra(C.Structure):
    _fields_ = [
        ("flags", U),
        ("study", V),
        ("match", U),
        ("callout", V),
        ("tables", V),
        ("depth", U),
        ("mark", V),
        ("jit", V),
    ]


class Capture(C.Structure):
    _fields_ = [("flags", Word), ("start", Offset), ("end", Offset)]


class Error(C.Structure):
    _fields_ = [("text", S), ("idx", I)]


pcre.pcre_compile.restype = V
pcre.pcre_compile.argtypes = [S, I, C.POINTER(S), C.POINTER(I), V]
pcre.pcre_exec.argtypes = [V, C.POINTER(Extra), S, I, I, I, C.POINTER(I), I]
pcre.pcre_study.restype = C.POINTER(Extra)
pcre.pcre_study.argtypes = [V, I, C.POINTER(S)]
pcre.pcre_free_study.argtypes = [C.POINTER(Extra)]
pcre.pcre_free_study.restype = None
pcre_free = C.CFUNCTYPE(None, V).in_dll(pcre, "pcre_free")
Match = C.CFUNCTYPE(I, Word, Offset, Offset, Word, Word, C.POINTER(Capture), V)
Failure = C.CFUNCTYPE(I, I, Word, V, V)
ch.ch_compile_ext_multi.argtypes = [
    C.POINTER(S),
    C.POINTER(Word),
    C.POINTER(Word),
    Word,
    Word,
    U,
    U,
    V,
    C.POINTER(V),
    C.POINTER(C.POINTER(Error)),
]
ch.ch_scan.argtypes = [V, S, Word, Word, V, Match, Failure, V]
ch.ch_alloc_scratch.argtypes = [V, C.POINTER(V)]
ch.ch_free_scratch.argtypes = [V]
ch.ch_free_database.argtypes = [V]


def rust(pattern, subject, flags=0, calls=0, depth=0):
    expr = S(pattern)
    bits = Word(flags)
    db = V()
    err = C.POINTER(Error)()
    scratch = V()
    rv = ch.ch_compile_ext_multi(
        C.byref(expr),
        C.byref(bits),
        None,
        1,
        MODE_GROUPS,
        calls,
        depth,
        None,
        C.byref(db),
        C.byref(err),
    )
    if rv:
        message = err.contents.text.decode()
        ch.ch_free_compile_error(err)
        raise ValueError((pattern, message))
    events = []

    @Match
    def on_match(i, start, end, flags, count, captures, ctx):
        offsets = [(c.start, c.end) if c.flags else (-1, -1) for c in captures[:count]]
        events.append((i, start, end, flags, offsets))
        return 0

    @Failure
    def on_error(code, i, info, ctx):
        events.append(("error", i, code))
        return 0

    try:
        if ch.ch_alloc_scratch(db, C.byref(scratch)):
            raise RuntimeError("ch_alloc_scratch failed")
        result = ch.ch_scan(
            db, subject, len(subject), 0, scratch, on_match, on_error, None
        )
        return result, events
    finally:
        ch.ch_free_scratch(scratch)
        ch.ch_free_database(db)


def native(pattern, subject, flags=0, calls=0, depth=0):
    # PCRE and Chimera use different bits for DOTALL, MULTILINE, UTF8 and UCP.
    opts = (
        (flags & 1)
        | ((flags & 2) << 1)
        | ((flags & 4) >> 1)
        | (0x800 if flags & UTF8 else 0)
        | (0x20000000 if flags & UCP else 0)
    )
    message = S()
    offset = I()
    re = pcre.pcre_compile(pattern, opts, C.byref(message), C.byref(offset), None)
    if not re:
        raise ValueError((pattern, message.value, offset.value))
    study = pcre.pcre_study(re, 0, C.byref(message))
    try:
        if message.value:
            raise ValueError((pattern, message.value))
        study_data = study.contents.study if study else None
        extra = Extra(
            2 | 16 | int(bool(study_data)),
            study_data,
            calls or 10000000,
            None,
            None,
            depth or 1500,
            None,
            None,
        )
        options = 0
        if rb"\C" in pattern and (flags & UTF8 or pattern.startswith(b"(*UTF")):
            # ch_runtime.c validates UTF-8 once. A raw byte match can then
            # restart inside a scalar, which pcre_exec normally rejects.
            try:
                subject.decode("utf-8")
            except UnicodeDecodeError:
                return -32, []
            options = 0x2000  # PCRE_NO_UTF8_CHECK
        pos = 0
        events = []
        # Like ch_runtime.c, reuse the same scratch offsets across
        # successive PCRE calls on this subject.
        vector = (I * 3072)()
        while pos <= len(subject):
            rc = pcre.pcre_exec(
                re, C.byref(extra), subject, len(subject), pos, options, vector, len(vector)
            )
            if rc == -1:
                break
            if rc in (-8, -21):
                events.append(("error", 0, 1 if rc == -8 else 2))
                break
            if rc == -10:
                return -32, events
            if rc <= 0:
                raise ValueError((pattern, rc))
            captures = list(zip(vector[0 : rc * 2 : 2], vector[1 : rc * 2 : 2]))
            start, pos = captures[0]
            events.append((0, start, pos, 0, captures))
            if start == pos:
                pos += 1
                while (
                    (flags & UTF8 or pattern.startswith(b"(*UTF"))
                    and pos < len(subject)
                    and subject[pos] & 0xC0 == 128
                ):
                    pos += 1
            if flags & SINGLEMATCH:
                break
        return 0, events
    finally:
        if study:
            pcre.pcre_free_study(study)
        pcre_free(re)


def unescape(raw):
    # ColliderCorporaParser.rl permits arbitrary binary subjects.
    escapes = dict(zip(b"0abefnrtv", b"\0\a\b\x1b\f\n\r\t\v"))
    data = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        i += 1
        if c == 92 and i < len(raw):
            esc = raw[i]
            if esc == ord("x"):
                c = int(raw[i + 1 : i + 3], 16)
                i += 3
            elif esc in escapes or not bytes([esc]).isalnum():
                c = escapes.get(esc, esc)
                i += 1
        data.append(c)
    return bytes(data)


def records(path):
    for line in path.read_bytes().split(b"\n"):
        if line[:1].isdigit():
            yield line.removesuffix(b"\r")


def hscollider():
    root = repo / "kingfisher-vectorscan-sys/vectorscan/tools/hscollider/test_cases"
    # Keep only Chimera-supported expression flags. Hyperscan-only
    # extensions and reporting options have no PCRE1 equivalent.
    options = {"i": 1, "s": 2, "m": 4, "H": SINGLEMATCH, "8": UTF8, "W": UCP}
    for path in sorted((root / "pcre").iterdir()):
        samples = defaultdict(list)
        for line in records(root / "corpora" / path.name):
            head = line.split(b":", 1)[0]
            if head.isdigit():
                key, raw = line.split(b":", 1)
            else:
                key, tail = line.split(b'="', 1)
                raw = tail.rsplit(b'":', 1)[0]
            samples[key].append(unescape(raw))
        for line in records(path):
            key, rule = line.split(b":/", 1)
            pattern, flags = rule.rsplit(b"/", 1)
            bits = 0
            for ch in flags.split(b"{", 1)[0].decode():
                bits |= options.get(ch, 0)
            yield int(key), pattern, bits, samples.pop(key, [])
        if samples:
            raise ValueError(f"Unknown corpus IDs in {path.name}: {list(samples)}")


def compare_corpus():
    rules = inputs = rejected = scans = failures = 0
    for key, pattern, flags, subjects in hscollider():
        rules += 1
        inputs += len(subjects)
        # Use one empty-subject probe for files containing only expressions.
        for index, data in enumerate(subjects or [b""]):
            try:
                reference = native(pattern, data, flags)
            except ValueError as err:
                # Keep unsupported interpreter statuses distinct from
                # negative compilation tests.
                if isinstance(err.args[0][1], int):
                    raise
                reference = None
            try:
                actual = rust(pattern, data, flags)
            except ValueError:
                actual = None
            if actual != reference:
                print(
                    f"hscollider {key}/{index} {pattern!r} PCRE {reference!r}, Rust {actual!r}",
                    file=sys.stderr,
                )
                failures += 1
                break
            if reference is None:
                rejected += 1
                break
            scans += 1
    print(
        f"hscollider compared {rules} patterns and {inputs} subjects, "
        f"{rejected} shared compile errors, {scans} scans, {failures} failures."
    )
    if (rules, inputs) != (2155, 16321):
        raise ValueError("Missing or unexpected hscollider fixtures")
    return failures


def compare_graphemes():
    # One test pair per line. A scalar following A may extend its
    # cluster. A scalar before a combining mark may force a break.
    # Select the rarer outcome in each direction to limit callbacks.
    width = 16384
    failures = scalars = 0
    for base in range(0, 0x110000, width):
        chars = [
            chr(c)
            for c in range(base, base + width)
            if not 0xD800 <= c <= 0xDFFF and c not in (10, 13)
        ]
        scalars += len(chars)
        for pattern, data in [
            (rb"(?m)^\X$", "".join(f"A{c}\n" for c in chars).encode()),
            (rb"(?m)^(?!\X$)..$", "".join(f"{c}\u0301\n" for c in chars).encode()),
        ]:
            for flags in (UTF8, UTF8 | 1):
                if native(pattern, data, flags) != rust(pattern, data, flags):
                    print(
                        f"Grapheme mismatch in block U+{base:04X} with {pattern!r} flags {flags}",
                        file=sys.stderr,
                    )
                    failures += 1
    # CR and LF delimit the blocks above, so check them directly.
    for c in ("\r", "\n"):
        data = f"A{c}{c}\u0301".encode()
        for flags in (UTF8, UTF8 | 1):
            failures += int(native(rb"\X", data, flags) != rust(rb"\X", data, flags))
        scalars += 1
    print(f"Graphemes compared {scalars} scalars in both case modes, {failures} failures.")
    return failures


cases = [
    (b"(a)?(b)?", b"a"),
    (b"(a)(b)?(c)?", b"a ab ac abc"),
    (b"(?:(a)|(b))", b"ab"),
    (b"(?|(a)|(b))\\1", b"aabb"),
    (b"(?|(a)|(b))(?1)", b"aaba"),
    (b"a*", b"aba"),
    (b".*", b"abc\ndef"),
    (b"(?=.)", b"abc"),
    (b"(abc)$", b"abc\n"),
    (b"(abc)\\Z", b"abc\n"),
    (b"(?<=x)(a+)(?=y)", b"xaaay"),
    (b"(.)\\1", b"aabb\0\0\xff\xff"),
    (b"(.)\\1", b"\xc3\xa9\xc3\xa9"),
    (b"(.)\\1", b"\xc3\xa9\xc3\xa9", 32),
    (rb"[\x80-\xff]+", b"\x88\xc3\xa9a\xff\xff"),
    (rb"(\xff.)\1", b"\xff\0\xff\0abc"),
    (rb"(\x00|\xff)+", b"\xff\0\xff\0abc"),
    (rb"\w+", b"a\xe9\x80x", 64),
    (rb"\p{L}+", b"a\xe9\x80x", 64),
    (rb"\w+", b"a\xc3\xa9x", 32),
    (rb"\w+", b"a\xc3\xa9x", 96),
    (rb"(.)+", b"a\xff", 32),
    (rb"(*UTF8)(.)+", b"a\xc3\xa9"),
    (rb"(*UTF8)(*UCP)\w+", b"a\xc3\xa9"),
    (rb"\101\377", b"A\xff"),
    (rb"\o{377}", b"a\xff"),
    (rb"\xA", b"\n"),
    (rb"\Q.+[a]\E", b"X.+[a]"),
    (rb"(?<same>.)\k<same>", b"ffoo"),
    (rb"(?P<same>.)(?P=same)", b"ffoo"),
    (rb"(?P<same>.)\1", b"ffoo"),
    (rb"(a)\g{1}", b"aa"),
    (rb"(a)\g{-1}", b"aa"),
    (rb"(?<a>a)\g{a}", b"aa"),
    (rb"(a)\g1", b"aa"),
    (rb"(a)\g-1", b"aa"),
    (rb"(a)?(?(1)b|c)", b"abc"),
    (rb"a\Kb", b"ab"),
    (rb"\G[a-z]", b"abc!def"),
    (rb"(?=\w)", b"\xc3\xa9hello", 32),
    (rb"\b", b"a\xc3\xa9!", 32),
    (rb"\A(a+)+$", b"a" * 10 + b"!", 0, 30, 0),
    (rb"(a+)\1b", b"aaaab", 0, 2, 0),
    (rb"(a+)\1b", b"aaaaac", 0, 1, 0),
    (rb"(?i)(a+)\1b", b"aaaaac", 0, 1, 0),
    (rb"(\C)\1", b"aazz\x00\x00"),
    (rb"\C", b"ab\n\xff"),
    (rb"(a+)\1b", b"aaaab", 0, 0, 2),
    (rb"((a)+)", b"aaa", 0, 0, 4),
    (rb"(a+)", b"aaa", 0, 0, 1),
    (rb"(a+)", b"aaa", 0, 1, 0),
    (rb"((a)+)", b"aaa", 0, 4, 0),
    (rb"(a+)+$", b"a" * 50, 0, 1, 1),
]
cases.extend(
    [
        (rb"\((?:[^()]++|(?R))*\)", b"(a(b)c)"),
        (rb"\((?:[^()]++|(?R))*\)", b"(a(b)c)", 0, 0, 4),
        (rb"(\((?:[^()]++|(?1))*\))", b"(a(b)c)", 0, 4, 0),
        (rb"(\((?:[^()]++|(?1))*\))", b"(a(b)c)"),
        (rb"(?<par>\((?:[^()]++|(?&par))*\))", b"(a(b)c)"),
        (rb"(a)(?1)", b"aa"),
        (rb"(?P<first>a)(?P>first)", b"aa"),
        (rb"(?(DEFINE)(?<a>a))(?&a)", b"aa"),
        (rb"(?i)\xe9", b"\xc9"),
        (rb"(.)", bytes(range(256))),
        (rb"(?=(.))", bytes(range(256))),
        (rb"(\h+|\v+)", bytes(range(256))),
        (rb"(\w+|\d+|\s+)", bytes(range(256))),
        (rb"([\x80-\xff])\1", bytes(x for n in range(256) for x in [n, n])),
        (rb"a*", "éàΩa".encode(), UTF8),
        (rb"^(abc)$", b"ABC\nabc\n", 1 | 4),
        (rb"(.+?)", b"a\nb", 2 | SINGLEMATCH),
    ]
)
# Byte orientation and Unicode properties are independent options.
for mode in (0, 1, UCP, UTF8, UTF8 | UCP):
    subject = b"xyz:abcAa12\n \v" + (
        "ÉéΚ漢\u180e\u00a0".encode() if mode & UTF8 else b"\xc9\xe9\x85\xa0"
    )
    for expr in [
        rb"\w+",
        rb"\d+",
        rb"\s+",
        rb"\h+",
        rb"\v+",
        rb"\R",
        rb"([\w.]+)",
        rb"[^\W]+",
        rb"[^[:alpha:]]+",
        rb"[[:word:]]+",
        rb"[[:alpha:]]+",
        rb"\b",
        rb"\B",
        rb"\A\w*\Z",
        rb"\x{61}",
        rb"\p{L}+",
        rb"\S+",
        rb"(.)\1",
        rb"(?=.)",
        rb"(a)?(b)?",
        rb"[\s\S]+",
        rb"\p{Latin}+",
        rb"(?i)[a-z]+",
        rb"\B.+?\B",
        rb"([\w\s]+)",
        rb"\W+",
        rb"\b(\w+)\b",
        rb"\p{Lu}+",
        rb"([A-Z]+)",
        rb"\A$",
        rb"\A\Z",
        rb"\A(.*)\Z",
    ]:
        cases.append((expr, subject, mode))
# PCRE1 extended properties, POSIX classes, case folding and graphemes.
# Reuse a subject that distinguishes ASCII class membership from literal
# Unicode folding. Offsets here and in the capture lists are byte offsets.
for mode in (0, UCP, UTF8, UTF8 | 1, UTF8 | UCP, UTF8 | UCP | 1):
    subject = b"Aa$\x60@._\r\n \x00\x01" + (
        "ßÉKkſs漢！①é\u0301\u180e\u200c\u061c\u2066".encode()
        if mode & UTF8
        else b"\x85\xa0\xc9\xdfe\xe9"
    )
    for pattern in [
        rb"\p{L&}+",
        rb"\p{Xan}+",
        rb"\p{Xsp}+",
        rb"\P{Xps}+",
        rb"\p{Xuc}+",
        rb"\p{^Xwd}+",
        rb"[\p{Xwd}.]+",
        rb"[^\P{L&}]+",
        rb"([[:graph:]]+)",
        rb"[[:print:]]+",
        rb"[[:punct:]]+",
        rb"[[:lower:]]+",
        rb"(?i:[[:upper:]]+)",
        rb"(?i)[\w]+",
        rb"(?i)[^\w]+",
        rb"(?i)[[:word:]]+",
        rb"(?i)\x{e9}",
        rb"(?i)[\xe9-\xeb]",
        rb"(\X)",
        rb"\cA",
    ]:
        cases.append((pattern, subject, mode))
for subject in (b"", b"a\n", b"\n\n", b"a\nb\n\n"):
    for pattern in (rb"(?m)^", rb"(?m)^$", rb"(?m)^(.*)$", rb"(?m)(?<=\n)^"):
        cases.append((pattern, subject))
cases.extend(
    [
        (rb"(\X)", "a\u0301각🇪🇸🇮🇹🏳️‍🌈👍🏾".encode(), UTF8),
        (rb"\X\p{M}", "a\u0301".encode(), UTF8),
        (rb"(?(?=a)a|b)", b"aabcba"),
        (rb"(?(?!b)(a)|(b))", b"aabcba"),
        (rb"(?(?<=a)(b)|(a))", b"aabcba"),
    ]
)
# PCRE branch reset numbering, interior inactive slots and backtracking
# across alternatives that write to the same logical register.
for pattern, subject in [
    (rb"(?|(a)(b)|c(d))([ef])", b"abecdf"),
    (rb"(?|(a)(?|(b)|(c))|(d))(.)\3", b"acff dgg"),
    (rb"(?|a(b)|c(d))+\1", b"abcdd abcdb"),
    (rb"(?|a(b)|c(d))+(.)\1", b"abcdxd cdxdd"),
    (rb"(?|a(b)|c(d))\g{-1}", b"abb cdd"),
    (rb"(?|(a)(b)|(c)(d))\2\1", b"abba cddc"),
    (rb"(?|a(b)|c(d))(?(1)b|.)", b"abb cdb"),
    (rb"(?|a(b)|c(d))(.)(?2)", b"abzz cdxx"),
    (rb"(?|(?<x>a)|(?<x>b))(?&x)", b"aaba"),
    (rb"(?|(?<x>a)|(?<x>b))+\k<x>", b"aabbabba"),
    (rb"(?|a(b)|c())\1", b"cc"),
    (rb"(?|([a-d]+)|(.))+\1", b"abacdc abacdc"),
]:
    for mode in (0, 1):
        cases.append((pattern, subject, mode))
cases.append((rb"(?|([ka])|(b))\1", "kKKkAa".encode(), UTF8 | 1))

# Vary the line convention separately from \R and scoped DOTALL.
for convention in (b"CR", b"LF", b"CRLF", b"ANY", b"ANYCRLF"):
    for mode in (0, 1, UTF8):
        subject = b"a\r\nb\rc\n\v\f" + (
            "\u0085\u2028\u2029".encode() if mode & UTF8 else b"\x85"
        ) + b"\r\n"
        for expr in [
            rb".",
            rb"(?s:.)\N",
            rb"(?m)^(.+)$",
            rb"(?m)^",
            rb"(?m)^\n",
            rb"(?m)$",
            rb"\Z",
            rb"\r.",
            rb"(*BSR_ANYCRLF)\R",
            rb"(*BSR_UNICODE)\R",
            rb"(*BSR_ANYCRLF)\R\n",
        ]:
            cases.append((b"(*" + convention + b")" + expr, subject, mode))
# Caseless backreferences can cover different numbers of bytes, even
# when the captured and referenced text are both one character long.
for mode in (0, UCP, UTF8, UTF8 | UCP):
    subject = (
        "kKKkaAſsµΜσςéÉΣσıİßẞ漢汉".encode()
        if mode & UTF8
        else b"\xc9\xe9\xe9\xc9kKSSs"
    )
    for expr in [
        rb"(?i)(.)\1",
        rb"(.)(?i:\1)",
        rb"(?i)(?=(.))\1\1",
        rb"(?i)(?<=(.))\1",
        rb"(?i)(.)\K\1",
        rb"(?i)(.)(?(1)\1|.)",
        rb"(?i)(.)\1(?=.)",
        rb"(?i)(.)(\1++)",
        rb"(?i)([a-z])\1",
        rb"(?i)(\w)\1",
        rb"(?i)(\p{L})\1",
        rb"(?i)[a\x{e9}]",
        rb"(?i)[\wA]",
        rb"(?i)[^\wA]",
        rb"(?i)[\K\R\X]",
    ]:
        cases.append((expr, subject, mode))
for expr in [
    rb"(a)(?-1)",
    rb"(a)\g<1>",
    rb"(?<x>a)\g'x'",
    rb"(?<x>a)\k{x}",
    rb"(?|(?=(a))a|(?=(b))b)\1",
    rb"(?|(a)|(b))\1(?=aa)",
    rb"(?<=a|ba)b",
    rb"(?<=ab{2})a",
    rb"\q\O",
]:
    cases.append((expr, b"abbbaaaa AAbb abab qO", 1))
# Separate slots sharing a name. The first participating definition wins.
for expr in [
    rb"(?J)(?<n>a)|(?<n>b)",
    rb"(?J)(?<n>a)?(?<n>b)\k<n>",
    rb"(?J)(?<n>a)(?<n>b)\2",
    rb"(?J)(?:(?<n>a)|(?<n>b))\g{n}",
    rb"(?J)(?:(?<n>a)|(?<n>b))(?P=n)",
    rb"(?J)(?:(?<n>a)|(?<n>b))(?&n)",
    rb"(?J)(?<n>a)?(?<n>b)?(?(<n>)a|b)",
    rb"(?iJ)(?<n>a)(?<n>b)\k<n>",
    rb"(?X:a)(?-X:\q)",
    rb"(*NO_AUTO_POSSESS)a+",
    rb"(*NO_START_OPT)a(?C255)b",
    rb"(*MARK:name)a(*:other)b",
]:
    cases.append((expr, b"aAaAbba Bbbaa aababcdddBbbaa aqq "))
for limit in (0, 1, 2, 3, 4, 5, 8, 15):
    for key in ("MATCH", "RECURSION"):
        prefix = f"(*LIMIT_{key}={limit})".encode()
        cases.append((prefix + rb"(a)+", b"aaa"))
        cases.append((prefix + rb"(a+)\1", b"aaaaaaaa"))
        cases.append((prefix + rb"(?=(a))a", b"a"))
# Control verbs preserve capture, assertion and alternation scopes.
for verb in (b"(*FAIL)", b"(*ACCEPT)", b"(*COMMIT)", b"(*PRUNE)", b"(*SKIP)", b"(*THEN)"):
    for template in [
        b"a@b|aa",
        b"(a@b)|aa",
        b"a+@b|aa",
        b"aa@(*F)|.",
        b"(a(?:a@bb|c))*a",
        b"(?!a@b).",
        b"(?=(a@b))a",
        b"(?<=a@b)c",
        b"(?>a@b)|aa",
        b"((a)@b)",
    ]:
        cases.append((template.replace(b"@", verb), b"aa bb ab ba ba ac abc aaab"))
for verb in (b"(*SKIP:t)", b"(*SKIP:o)", b"(*PRUNE:t)", b"(*THEN:t)", b"(*SKIP:)"):
    for template in [
        b"aa@(*F)|.",
        b"aa(*:t)a(*:t)a@(*F)|.",
        b"aa(*:t)a(*:o)a@(*F)|.",
        b"(?:aa(*:t)|a)a@(*F)|.",
        b"a(*MARK:t)a@b|aa",
        b"(?!a(*:t)@b).",
        b"(?=a(*:t)b)..@(*F)|.",
        b"(?>a(*:t))a@(*F)|.",
        b"(?:(*:t)a)+@(*F)|.",
        b"a(?:(*:t))?a@(*F)|.",
    ]:
        cases.append((template.replace(b"@", verb), b"aaaabc aaac ac"))
# Extended-mode comments must not parse classes, captures, verbs or
# modifiers inside the comment. Newline options determine where it ends.
for prefix in (b"", b"(*CR)", b"(*CRLF)", b"(*ANYCRLF)", b"(*ANY)"):
    for expression in [
        rb"a(?# \p{Unknown})b",
        rb"(?x) a { 2 }",
        rb"(?x:a b)(?-x: #)",
        rb"(?x)[ #]",
        b"(?x)a # (*ACCEPT)\nb",
        b"(?x)a # \\p{Bad}\rb",
        b"(?x)a # (?-x:(\r\nb",
        b"(?x)a # (?<x>)\n(?<x>b)",
        b"(?x)a # \\x{FFFFFFFF}\x0bb",
        b"(?x)a # \xc2\x85b",
        b"(?x)a # \xe2\x80\xa8b",
    ]:
        cases.append((prefix + expression, b"ab # a{2}a b abc aaab", UTF8))
# PCRE1 subroutine calls are atomic, restore the caller's captures
# and handle cuts within the called group before resuming the caller.
for expr in [
    rb"(?<r>(a)|(b))(?&r)",
    rb"(?<r>(a)|(b))(?&r)\k<r>",
    rb"(?<r>(?<x>a)|(?<y>b))(?&r)",
    rb"(?+1)((a)|(b))",
    rb"(?<r>a(?&r)?b)(?&r)",
    rb"(?<r>a(?&r)?b)(*SKIP)(*F)|.",
    rb"(?<r>a(?&r)?b)(*ACCEPT)",
    rb"(?<r>a(?(R)b|(?&r)))",
    rb"(?<r>a\Kb)(?=(?&r))",
    rb"(?(DEFINE)(?<r>(a|b)))(?&r)",
    rb"(?(DEFINE)(?<r>a(?1)?b))(?&r)",
    rb"(?(DEFINE)(?<r>aa(*COMMIT)b|a))(?&r)|.",
    rb"(?(DEFINE)(?<r>aa(*PRUNE)b|a))(?&r)|.",
    rb"(?(DEFINE)(?<r>aa(*SKIP)b|a))(?&r)|.",
    rb"(?(DEFINE)(?<r>(a)\Kb))(?&r)+",
    rb"\G(a(?1)?b)",
]:
    for subject in (b"aaabbb bbb aaa abab", b"aba bba abb ba aab ab", b"abc abba"):
        cases.append((expr, subject))
# Calls run with the definition's flags, even when a call precedes a
# branch-reset definition or is part of a fixed-width lookbehind.
for expr in [
    rb"(?i:(?<x>abc))(?-i:(?&x))",
    rb"(?-i:(?<x>abc))(?i:(?P>x))",
    rb"(?-i:(a))(?i:(?-1))",
    rb"(?i:(a|b))(?-i:(?1))",
    rb"(?s:(.))(?-s:\g'1')",
    rb"(?-s:(.))(?s:\g<-1>)",
    rb"(?(DEFINE)(?i:(?<x>a)))(?-i:(?&x))",
    rb"(?J)(?&x)(?<x>a)(?<x>b)",
    rb"(?J)(?<x>a)(?<x>b)((?&x)(?i))",
    rb"(?|(?<x>a)|(?<x>b))(?+1)(c)(?&x)",
    rb"(?i:(?<x>a))(?-i:(?<=(?&x)))b",
    rb"(?<=(?1))(a)",
    rb"((?2))(a)(?<=(?1))b",
    rb"(?(DEFINE)(?<x>ab))(?<=(?&x)|z)c(*ACCEPT)",
    rb"(a)(?<!(?1)|ab)b",
    rb"(?<=(?=\C).)b",
]:
    for flags in (0, 1, UTF8):
        cases.append((expr, b"abcaBC AaB aab aba bcca ABCabc a\nb\n\n abc zc", flags))
# A recursion test observes the innermost call. A named condition
# can also test a capture whose actual name happens to be R or R1.
for target in (b"R", b"R0", b"R1", b"R2", b"R&x", b"R&y", b"1", b"2", b"-1"):
    for template in (
        rb"(?<x>a(?<y>b(?(#)c|d)))(?&x)",
        rb"(?<x>a(?<y>b(?(#)c|d)))(?&y)",
        rb"(?<x>a(?(#)a|b))(?<y>b(?&x))(?&y)",
    ):
        cases.append((template.replace(b"#", target), b"abdabc abdabd abdbc abdbd abbab babaa abbaabaa"))
for expr in [
    rb"(?<R1>a)?(?(R1)b|c)",
    rb"(?<R>a)?(?(R)b|c)",
    rb"(?J)(?<x>a(?(R&x)b|c))(?<x>d(?(R&x)b|c))(?2)",
    rb"(?J)(?<x>a(?(x)b|c))(?<x>d(?(x)b|c))(?2)",
    rb"(?|(?<x>a(?(R&x)b|c))|(?<x>d(?(R&x)b|c)))(?&x)",
    rb"(?(+1)a|b)(c)",
    rb"(?(?=(a))a|b)(*ACCEPT)",
    rb"(?(?=a)ax|a)(*ACCEPT)",
    rb"(?(?<=a)b|c)(*SKIP)(*F)|.",
    rb"(?<x>a(?(?=a)a|b))(?&x)",
]:
    cases.append((expr, b"acdbdb acdcdc acdbdc acdcdb acab acac aab aac abc aaab"))
# DEFINE can itself be a capture name. A real definition block allows
# alternatives inside its nested groups, including escaped separators.
for expr in [
    rb"(?<DEFINE>a)?(?(DEFINE)b|c)",
    rb"(?(DEFINE)b|c)(?<DEFINE>a)",
    rb"(?(DEFINE)(?<x>a|b|\|))(?&x)",
    rb"(?(DEFINE)(?<x>[|]))(?&x)",
    rb"(?(DEFINE)(?<x>\Q|\E))(?&x)",
    rb"(?(DEFINE)(?#|)(?<x>a))(?&x)",
    rb"(a)?(?(1)(?:b|c|d)|e)",
]:
    cases.append((expr, b"ab ac ca | ce ad"))
# Duplicate names observe the active option at their point of definition.
# An uncalled definition still reserves capture slots and participates
# in the list of groups sharing a name.
for expr in [
    rb"(?<x>a)(?J:(?<x>b))\k<x>",
    rb"(?J)(?-J:(?<x>a))(?<x>b)\k<x>",
    rb"(?:(?J)(?<x>a)|(?<x>b))(?(x)c|d)",
    rb"(?|(?<x>a)|(?<x>b))(?<y>b)",
    rb"(?(DEFINE)(?<x>a))(?<y>b)",
    rb"(?(DEFINE)(?<x>a))(b)\k<x>",
    rb"(?(DEFINE)(?<x>a))(b)(?(x)c|a)",
    rb"(?J)(?(DEFINE)(?<x>a))(?<x>b)(?(x)c|a)",
    rb"(?J)(?(DEFINE)(?<x>a))(?<x>b)\k<x>",
]:
    cases.append((expr, b"aba abb ac bc ba bb bba"))
# Backtracking can cause a negative assertion to succeed on a retry.
# Compare exact capture counts, inactive holes and later backreferences.
for expr in [
    rb"(a)?(?(?<!a)a|b)",
    rb"(a)?(?(?<!(a))a|b)",
    rb"((a)+)?(?(?<!(a))a|b)",
    rb"(z)?(a)?(?(?<!(a))a|b)",
    rb"(a)?(z)?(?(?<!(a))a|b)",
    rb"(a)?(?(?!(b))a|x)",
    rb"(a)?(?!b)(?(?<!(a))a|x)",
    rb"(a)?(?>b|)(?(?<!(a))a|b)",
    rb"(a)?(?>b?)(?(?<!(a))a|b)",
    rb"(a)?b?+(?(?<!(a))a|b)",
    rb"(?:(a)?(?(?<!(a))a|b))*",
    rb"(?:(a)|(b))?(?(?<!aa)a|b)",
    rb"(a)?(?(?<!(a))a|b)(?(1)b|a)",
    rb"(a)?(?(?<!(a))a|b)\2",
    rb"(a)?(?(?<!a)a|b)\1",
]:
    for subject in (b"a", b"aa ab aa", b"baa", b"a ab aba a", b"x aa a bx aa"):
        cases.append((expr, subject))
cases.append((rb"(\xff)?(?(?<!(\xff))\xff|b)", b"\x80\xffb \xff \xff"))
cases.append((rb"(\x{1f642})?(?(?<!(\x{1f642}))\x{1f642}|b)", "🙂b 🙂 🙂".encode(), UTF8))
for subject in (b"\xff", b"\xe9\xff", b"\xff\xff"):
    cases.append((rb"(?<x>\xff)?(?(?<!(\xff))\xff|b)\k<x>", subject))
# At the root there is no active invocation. On entry to a named
# subroutine the same guard can take a different, terminating branch.
for expr in [
    rb"(?(R)a|(?R))",
    rb"(?<x>(?(R)a|(?R)))(?&x)",
    rb"(?<x>(?(R&x)a|(?&x)))",
    rb"(?<x>(?(R1)a|(?1)))(?1)",
    rb"(?<x>(?(R1)(?&x)|a))",
    rb"(?(DEFINE)(?<x>(?&x)))a",
]:
    cases.append((expr, b"aaa ba aa"))
# PCRE1 reduces a quantified assertion to zero or one execution.
# An optional assertion can backtrack unless it is possessive.
for quantifier in (b"?", b"??", b"?+", b"*", b"*?", b"*+", b"+", b"{0}", b"{0,4}", b"{2,}", b"{65535}"):
    for template in [
        rb"(?=(a))#(?(1)b|a)",
        rb"(?<=(a))#(?(1)a|b)",
        rb"(?<!a)#.",
        rb"(?!b)#a",
        rb"(?U)(?=(a))#",
        rb"(?:(?=(a))#)+",
        rb"(?=(?<x>a))#(?&x)",
        rb"(?J)(?<x>b)?(?=(?<x>a))#(?(x)a|b)",
    ]:
        cases.append((template.replace(b"#", quantifier), b"aa ab ba b ab"))
for expr in [
    b"(?x)(?=(a)) # skip\n ? ?",
    rb"(?=(a))(?#skip)?+",
    rb"(?(?!)a|b)(?=c)(?=a)*",
    rb"(?=(a)){0}(b)",
]:
    cases.append((expr, b"aa ab ba b ab"))
# Empty conditional branches still test the predicate. Captures made
# there remain visible to subsequent conditions and references.
for expr in [
    rb"(?(?=a))",
    rb"(?(?<!a)|)",
    rb"(?(?=(a))|)",
    rb"(?(?=(a))|)(?(1)a|b)",
    rb"(?(?=(a))(?:)|(?:))",
    rb"(?(?=a)(?#pass)|)",
    rb"(?x)(?(?=a) | )",
    rb"(a)?(?(1)|)",
    rb"(?<x>a)?(?(x)|)",
    rb"(?(1)|)(a){0}",
    rb"(?(R)|)",
    rb"(?<x>a(?(R&x)|))(?&x)",
    rb"(a)?(?(?<!(a))|)\1?",
    rb"(?(DEFINE)(?<x>a(?(R)|)))(?&x)",
    rb"(?<DEFINE>a)?(?(DEFINE)|)",
]:
    for subject in (b"", b"aba c", b"aa abc a ab"):
        cases.append((expr, subject))
# Root recursion and a linked capture call can share the same body.
for expr in [rb"(?<x>a(?(R)(?R)|b))(?&x)", rb"(?<x>a(?(R)(?R)?|b))(?&x)"]:
    cases.append((expr, b"abaaa abaaaaac"))
# Check both sides of the default recursion limit and ensure a scalar
# run does not require a frame per character.
for n in (1, 375, 498, 499, 500):
    cases.append((rb"(a(?1)?b)", b"a" * n + b"b" * n))
    cases.append((rb"(a(?R)?b)", b"a" * n + b"b" * n))
    text = b"(" * n + b"z" * 4096 + b")" * n
    cases.append((rb"\((?:[^()]++|(?R))*\)", text))
    cases.append((rb"(?<r>\((?:[^()]++|(?&r))*\))", text))
# In UTF-8 mode \C consumes a single byte and may split a scalar.
# Compare every captured byte offset, including restarts inside a scalar.
for mode in (UTF8, UTF8 | 1, UTF8 | UCP, UTF8 | UCP | 1):
    for pattern in [
        rb"\C", rb"\C+", rb"\C++", rb"\C{1,3}?", rb"\C\C",
        rb".\C", rb"\C.", rb"\C\w", rb"\C\W", rb"\C\x{a9}",
        rb"\C[\x{80}-\x{bf}]", rb"\C\p{L}", rb"\C\p{S}", rb"\C\R",
        rb"\C\X", rb"(\C.)\1", rb"(\C+)\1", rb"(\C{2})\1",
        rb"(\C+?)\p{S}", rb"(*ANY)\C.", rb"(*ANY)\C$", rb"(*CRLF)\C\w",
        rb"(\C*)\w", rb"(?=\C).", rb"\C(?<=.)", rb"\C\K.",
        rb"\C\b", rb"\C\B", rb"\G\C", rb"(?<x>\C)(?&x)",
    ]:
        for data in ("éé€xx", "a汉字🙂🙂\n", "KkΣςa\u0301"):
            cases.append((pattern, data.encode(), mode))
for pattern in [
    rb"(?=(?<r>a(*ACCEPT)b))(?&r)",
    rb"(?&r)(?=(?<r>a(*ACCEPT)b))",
    rb"(?<r>(?=a(*ACCEPT)b)a)(?&r)",
    rb"(?&r)(?!(?<r>a(*ACCEPT)b))",
]:
    cases.append((pattern, b"aaaa"))
for flags in (UTF8, UTF8 | 1, UTF8 | UCP | 1):
    for text in [
        "A\u19b5B\u1885C\u0d4e\u0301",
        "a\U000e0020b\U00013430\u0301",
        "a\u0345bιc\u1abfd\u1cf2",
        "ᄀ\u1161ᆨᄀ\U00016d63\u0301",
        "\r\n\u0301🇦🇧🇨\u0301",
    ]:
        cases.append((rb"(\X)", text.encode(), flags))
# Character age and case equivalence are independent. Check the same
# pairs in literals, classes, quoted strings and captured references.
for first, second in [
    (0x390, 0x1FD3), (0x3B0, 0x1FE3), (0xFB05, 0xFB06),
    (0x19B, 0xA7DC), (0x10D0, 0x1C90), (0x13A0, 0xAB70),
    (0x1C84, 0x1C85), (0x4B, 0x212A), (0x53, 0x17F),
    (0x3A3, 0x3C2), (0xB5, 0x39C), (0xDF, 0x1E9E),
]:
    x, y = chr(first).encode(), chr(second).encode()
    escaped = ("\\x{%x}" % first).encode()
    for pattern in [
        x, escaped, b"[" + x + b"]", b"[" + escaped + b"]",
        rb"\Q" + x + rb"\E", rb"(.)\1", rb"[\x00-\x7f]+",
    ]:
        for mode in (UTF8 | 1, UTF8 | UCP | 1):
            cases.append((pattern, x + y + x, mode))
# Direct VM work counts matcher entries. Ordinary instructions, failed
# alternatives and successful subroutine returns have different costs.
for pattern, subject in [
    (rb"(a(?1)?b)", b"aaabbb"),
    (rb"(a(?R)?b)", b"aaabbb"),
    (rb"a(?R)?b", b"aaaabbbb"),
    (rb"\((?:[^()]++|(?R))*\)", b"(((xx)))"),
    (rb"(?<r>\((?:[^()]++|(?&r))*\))", b"(a(b)c)"),
    (rb"(?<x>a(?(R&x)b|c))(?1)", b"acab"),
    (rb"(?<x>a(?(?=a)a|b))(?&x)", b"aaab"),
    (rb"(?(?=(a))a|b)(*ACCEPT)", b"a"),
    (rb"(a)?(?(?<!(a))a|b)", b"ab a"),
    (rb"(a)?(?(?!(b))a|x)", b"ab a"),
    (rb"(?(?=(a))|)(?(1)a|b)", b"a"),
    (rb"(a)?(?(1)b|c)", b"ab"),
    (rb"(a)?(?(?=a)b|x)", b" x a"),
    (rb"((a)+)?(?(?<!(a))a|b)", b"aab"),
    (rb"(?:(a)?(?(?<!(a))a|b))*", b"aab"),
    (rb"(a)?(?>b?)(?(?<!(a))a|b)", b"ab a"),
    (rb"(?=(a))?(?(1)ab|b)", b"ab xx b"),
    (rb"(?=(a))??(?(1)ab|b)", b"ab xx b"),
    (rb"(?=(a))?+(?(1)ab|b)", b"ab xx b"),
    (rb"(?U)(?=abc)?+(.)", b"abcABC"),
    (rb"(?<!ab)?+(.)", b"abcABC"),
    (rb"(?(R)a|(?R))", b""),
    (rb"(?<x>(?(R&x)ab|(?&x)))", b"a"),
    (rb"(?<x>(?(R&x)a|b(?&x)))", b"b"),
    (rb"(?&x)(?<x>a){0}", b""),
    (rb"(*NO_START_OPT)(?(R)a|(?R))", b""),
    (rb"(*NO_START_OPT)abc(?R)?", b""),
    (rb"(?(R)ab|(?R)?)", b"ab"),
    (rb"a(?R)?b", b"aaa"),
    (rb"a(?R)?a", b"axx"),
    (rb"abc(*ACCEPT)b", b"xxx"),
    (rb"(?<x>a(?&x)?b)(?&x)", b"axzxa"),
    (rb"(a)?(?(1)ab|b)", b"aa"),
    (rb"(?=(a))??(b|c)", b"xyz"),
    (rb"(?=(a))?+(b|c)", b"xxb"),
    # Distinguish a root alternative from an extra enclosing group.
    (rb"a(?R)?b|x(?R)?b", b"xb"),
    (rb"(?:a(?R)?b|x(?R)?b)", b"xb"),
    (rb"(?:a(?R)?b|x(?R)?c)", b"abc"),
    # A top-level assertion branch already accounts for the call.
    (rb"(?=a|b)?", b"abx"),
    (rb"(?=(?:a|b))?", b"abx"),
    (rb"(?=(?i:a|b))?", b"ABx"),
    (rb"(?<=a|bc)?+", b"abc"),
    (rb"(?(?=a|b)ab|c)", b"abc"),
    # Bitmap acceleration leaves the final empty offset eligible.
    (rb"(?=a|b){2}", b"xxa"),
    (rb"(?=(?i:a|b)){2}", b"xAa"),
    (rb"(?=a)?a|b", b"xyz"),
    # PCRE1 wraps all but the last optional copy in noncapturing
    # brackets. A lazy repeat only enters those brackets on retry.
    (rb"(a){0,3}(?(1)a|b)", b"aab"),
    (rb"(a){0,3}?(?(1)a|b)", b"abb"),
    (rb"(a){0,2000}(?(1)a|b)", b"aaa"),
    (rb"(a(b)?){2,3}(?(1)|)", b"abbd"),
    (rb"(?:(a)|b){1,3}(?(1)a|b)", b"aba"),
    (rb"(a|b){0,2}+(?(1)a|b)", b"abb"),
    (rb"(?>(a)?)(?(1)a|b)", b"ab"),
    (rb"(a)?(?>b?)(?(1)a|b)", b"ab a"),
    (rb"(a?){0,2}+(?(1)a|b)", b"aaa"),
    (rb"(*NO_AUTO_POSSESS)(a?){0,2}+(?(1)a|b)", b"aaa"),
    # Explicit atomic groups must account for discarded paths even
    # when the rest of the expression needs no capture recovery.
    (rb"(?>a+)", b"aaa"),
    (rb"(?>a{2})", b"aaa"),
    (rb"(?>a?)(a)", b"aaa"),
    (rb"(*NO_AUTO_POSSESS)(?>a?)(a)", b"aaa"),
    (rb"(?>a|ab)c", b"abcac"),
    (rb"(?>(a)?)", b"abb"),
    (rb"(?>(a){1,2})", b"aab"),
    (rb"(?>(a|b){0,2})", b"aab"),
    (rb"a(?R)", b"aaa"),
    (rb"(a(?1))", b"aaaaa"),
    (rb"a(*ACCEPT)(?R)", b"aaaaa"),
    (rb"(?(DEFINE)(?<r>(a|b)))(?&r)", b"a"),
    (rb"(?<r>a(?&r)?b)(?&r)", b"abaabb"),
    (rb"(?<r>(a)|(b))(?&r)", b"ab"),
    (rb"(?i)(.)\1", "kKKk".encode()),
    (rb"(?i)(.+)\1", "kKKk".encode()),
    (rb"(?i)(.+?)\1", "kKKk".encode()),
    (rb"(?|([ab])|(c))\1", b"aaaacc"),
    (rb"(?|(a)|(b))\1", b"cc"),
    (rb"a(*COMMIT)b|aa", b"aaab"),
    (rb"a(*THEN)b|aa", b"aaab"),
    (rb"(?:a(*THEN)b|aa)c", b"aac"),
    (rb"a(*PRUNE)b|aa", b"aaab"),
    (rb"a+(*SKIP)(*F)|.", b"aaab"),
    (rb"aa(*:t)a(*SKIP:t)(*F)|.", b"aaaaaaa"),
    (rb"(?=(a(*ACCEPT)b))a", b"aa"),
]:
    for calls in (1, 2, 3, 4, 6, 9, 10, 11, 12, 14, 24):
        for depth in (1, 2, 3, 4, 5, 7, 10, 11, 13):
            flags = 0 if subject.isascii() else UTF8
            cases.append((pattern, subject, flags, calls, depth))
# Folding to a non-ASCII scalar must disable the ASCII-only start map.
cases.append((rb"(?i)(?=k|b){2}", "xxK".encode(), UTF8, 9, 9))
# PCRE scans for a required byte only in suffixes shorter than
# 1,000 code units. Byte mode may expand non-ASCII input internally.
for fill in (b"a", b"\xe9"):
    for n in (998, 999):
        cases.append((rb"a(?R)?b", b"a" + fill * n, 0, 1, 100))
# Competing limits can change both the error code and the number of
# captures delivered before PCRE stops. Compare full event streams.
for pattern, subject in [
    (rb"(a+)\1", b"aaaaaaaa"),
    (rb"(?:ab)+", b"abab"),
    (rb"(a+)+$", b"aaaaa!"),
    (rb"(a|aa)+", b"aaa"),
    (rb"([ab]+)\1", b"abbbabbb"),
    (rb"(.+?)\1", b"aaaaaaaa"),
    (rb"^((ab)*)+$", b"abab"),
    (rb"^((ab)+)+$", b"abab"),
]:
    for calls in (1, 2, 3, 4, 5, 7, 9, 11, 12, 13, 14, 20, 27, 43, 58, 121, 127):
        for depth in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12):
            cases.append((pattern, subject, 0, calls, depth))
# Sweep across each side of the native match and recursion thresholds.
# All patterns here require PCRE confirmation in groups mode.
for pattern, subject in [
    (rb"(a)+", b"aaa"),
    (rb"((a)+)", b"aaa"),
    (rb"(a+)\1", b"aaaaaaaa"),
    (rb"(a+)+$", b"aaaaa!"),
    (rb"\A(a+)+$", b"aaaaa!"),
    (rb"\A(a+)+$", b"aaaaa"),
    (rb"(a+)+$", b"aaaaa"),
    (rb"(.)", b"abc"),
    (rb"(?=(a))a", b"a"),
    (rb"(?:ab)+", b"abab"),
    (rb"([a-z]+)-\1", b"abc-abc"),
    (rb"(a+)(a+)", b"aaaa"),
]:
    for n in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 22, 31, 63, 127, 255]:
        cases.append((pattern, subject, 0, n, 0))
        cases.append((pattern, subject, 0, 0, n))
# PCRE's standalone directional boundaries and ungreedy mode.
for flags in (UTF8, UTF8 | UCP):
    for boundary in (b"[[:<:]]", b"[[:>:]]"):
        for repeat in (b"", b"?", b"+", b"{0}"):
            cases.append((boundary + repeat, "Éa b_".encode(), flags))
for atom in (b"a", b"[ab]", rb"\Qa\E", b"(a|ab)"):
    for quantifier in (b"+", b"+?", b"++", b"*+", b"?+", b"{1,3}+"):
        cases.append((b"(?U:" + atom + quantifier + b")a", b"aaaa baa", 0))
# Failed attempts, study exclusions, erased capture slots and retries.
for pattern, subject in [
    (rb"(a)(b|x)", b"aa"),
    (rb"(a)(ab|b)", b"aa"),
    (rb"(a|ba)+", b"bbb"),
    (rb"(a|b){1,3}(b|x)", b"aaabx"),
    (rb"([ab]b){2,4}c", b"aabbc"),
    (rb"(a){0}(b)", b"abb"),
    (rb"(a)(b|x)", b"\xffa"),
    (rb"(*NO_START_OPT)(ab)(a)", b"bc"),
]:
    for n in (1, 2, 3, 4, 5, 7, 9, 12):
        cases.append((pattern, subject, 0, n, 0))
        cases.append((pattern, subject, 0, 0, n))
# Equal runs must retain their minima and their separate captures.
for pattern in (rb"a+b*a+", rb"(a)+(b)*(a)+", rb"(a)*b?(a)+", rb"(?:a+(?:ba+)?)+"):
    for subject in (b"a", b"aa", b"ababa", b"babbba"):
        cases.append((pattern, subject, 0))
# The default recursion budget applies even to an otherwise regular
# repeated capture. Exercise both sides of the 1,500-frame boundary.
for pattern in (rb"(a)+(b)*(a)+", rb"(?:(a)+(?:b(a)+)?)+"):
    for width in (749, 750, 751):
        cases.append((pattern, b"a" * width, 0))
failures = 0
for case in cases:
    reference = native(*case)
    actual = rust(*case)
    if actual != reference:
        print(f"{case!r} PCRE {reference!r}, Rust {actual!r}", file=sys.stderr)
        failures += 1
print(f"{len(cases)-failures} of {len(cases)} native PCRE comparisons passed.")
if args.hscollider:
    failures += compare_corpus()
if args.graphemes:
    failures += compare_graphemes()
sys.exit(int(bool(failures)))
