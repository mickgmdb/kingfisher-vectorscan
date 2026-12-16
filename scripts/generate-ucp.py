#!/usr/bin/env python3
# Copyright (c) 2015, Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause. See vectorscan/LICENSE-VECTORSCAN.
"""Generate the Rust UCP tables from the pinned Vectorscan Unicode data."""

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "kingfisher-vectorscan-sys/vectorscan/src/parser"
OUTPUT = ROOT / "vectorscan/src/rust/parser"
MAX_UNICODE = 0x10FFFF


# The expression parser exposes only a subset of the scripts in the header.
# Keep its property order stable for syntax diagnostics.
def property_names():
    source = (PARSER / "Parser.rl").read_text(encoding="utf-8")
    tokens = source.split("readUCP := |*", 1)[1].split("*|;", 1)[0]
    names = re.findall(r"^\s*'([^']+)'\s*=>", tokens, re.M)
    if not names or len(set(names)) != len(names):
        raise ValueError("invalid Unicode property list in Parser.rl")
    return names


NAMES = property_names()
SYNTHETIC = ["Xgraph", "Xprint", "Xpunct"]


def arrays(header):
    tables = {}
    for name, body in re.findall(
        r"static const uni(?:char|case) ucp_(\w+)_def\[\] = \{(.*?)\n\};",
        header,
        re.S,
    ):
        values = [int(n, 16) for n in re.findall(r"0x[\da-fA-F]+", body)]
        if not values or len(values) % 2:
            raise ValueError(f"cannot parse ucp_{name}_def")
        tables[name] = list(zip(values[::2], values[1::2]))
    tables["L&"] = tables.pop("L_and")
    tables["Any"] = [(0, MAX_UNICODE)]
    return tables


def intervals(bitmap):
    return [(m.start(), m.end() - 1) for m in re.finditer(b"\x01+", bitmap)]


def synthesize(tables, source):
    """Reproduce getPredefinedCodePointSet in Utf8ComponentClass.cpp."""
    graph = bytearray(b"\x01" * (MAX_UNICODE + 1))
    for lo, hi in tables["C"] + tables["Z"]:
        graph[lo : hi + 1] = bytes(hi - lo + 1)
    for lo, hi in tables["Cf"]:
        graph[lo : hi + 1] = b"\x01" * (hi - lo + 1)
    for point in [0x061C, 0x180E, *range(0x2066, 0x206A)]:
        graph[point] = 0
    tables["Xgraph"] = intervals(graph)
    for lo, hi in tables["Zs"]:
        graph[lo : hi + 1] = b"\x01" * (hi - lo + 1)
    graph[0x180E] = 1
    tables["Xprint"] = intervals(graph)
    punct = bytearray(MAX_UNICODE + 1)
    for lo, hi in tables["P"]:
        punct[lo : hi + 1] = b"\x01" * (hi - lo + 1)
    for lo, hi in tables["S"]:
        if lo < 128:
            punct[lo : min(hi + 1, 128)] = b"\x01" * (min(hi + 1, 128) - lo)
    tables["Xpunct"] = intervals(punct)

    # PCRE's explicit space list includes U+180E. The raw Xps and Xsp
    # arrays in the header are not what the native parser actually uses.
    body = source.split("case CLASS_UCP_XSP: {", 1)[1].split("return rv;", 1)[0]
    space = bytearray(MAX_UNICODE + 1)
    for point in re.findall(r"rv\.set\((0x[0-9A-Fa-f]+)\)", body):
        space[int(point, 16)] = 1
    if not space[0x180E]:
        raise ValueError("missing PCRE space list")
    tables["Xps"] = tables["Xsp"] = intervals(space)


def varint(dest, n):
    if n < 0:
        raise ValueError("out-of-order Unicode data")
    while n >= 128:
        dest.append(128 | (n & 127))
        n >>= 7
    dest.append(n)


def pack(tables):
    data = bytearray()
    offsets = [0]
    for name in NAMES + SYNTHETIC:
        last = 0
        for lo, hi in tables[name]:
            varint(data, lo - last)
            varint(data, hi - lo)
            last = hi + 1
        offsets.append(len(data))
    last = 0
    for base, dest in tables["caseless"]:
        varint(data, base - last)
        delta = dest - base
        varint(data, 2 * abs(delta) - (delta < 0))
        last = base
    return bytes(data), offsets


def lines(items, width):
    return "".join(
        "    " + ", ".join(items[i : i + width]) + ",\n"
        for i in range(0, len(items), width)
    )


def render(notice, offsets):
    properties = lines([f'"{name}"' for name in NAMES], 6)
    positions = lines(list(map(str, offsets)), 12)
    return (
        notice
        + "\n\n// Generated from parser/ucp_table.h and Utf8ComponentClass.cpp.\n"
        + "// Regenerate with python3 scripts/generate-ucp.py.\n\n"
        + "#[rustfmt::skip]\npub(super) const PROPERTIES: &[&str] = &[\n"
        + properties
        + "];\n\n#[rustfmt::skip]\nconst OFFSETS: &[usize] = &[\n"
        + positions
        + "];\n\n"
        + DECODER
    )


DECODER = """const DATA: &[u8] = include_bytes!("ucp_table.bin");

fn number(data: &mut &[u8]) -> u32 {
    let mut value = 0;
    let mut shift = 0;
    loop {
        let b = data[0];
        *data = &data[1..];
        value |= u32::from(b & 127) << shift;
        if b < 128 {
            return value;
        }
        shift += 7;
    }
}

// Each interval records the gap since the previous interval, then its
// inclusive length minus one. Keep surrogate code points in these ranges.
pub(super) fn ranges(name: &str) -> impl Iterator<Item = (u32, u32)> {
    let id = match name {
        "Xgraph" => Some(PROPERTIES.len()),
        "Xprint" => Some(PROPERTIES.len() + 1),
        "Xpunct" => Some(PROPERTIES.len() + 2),
        _ => PROPERTIES.iter().position(|&p| p == name),
    };
    let mut data = id.map_or(&DATA[..0], |i| &DATA[OFFSETS[i]..OFFSETS[i + 1]]);
    let mut last = 0;
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        let lo = last + number(&mut data);
        let hi = lo + number(&mut data);
        last = hi + 1;
        Some((lo, hi))
    })
}

// Case pairs are sorted by source. Multiple destinations for the same
// source have a zero source delta and an independently signed distance.
pub(super) fn case_pairs() -> impl Iterator<Item = (u32, u32)> {
    let mut data = &DATA[*OFFSETS.last().unwrap()..];
    let mut base = 0;
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        base += number(&mut data);
        let value = number(&mut data);
        let delta = ((value >> 1) as i32) ^ -((value & 1) as i32);
        Some((base, (base as i32 + delta) as u32))
    })
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if output is stale")
    args = parser.parse_args()
    header = (PARSER / "ucp_table.h").read_text(encoding="utf-8")
    notice = header.partition("*/")[0] + "*/"
    tables = arrays(header)
    synthesize(tables, (PARSER / "Utf8ComponentClass.cpp").read_text(encoding="utf-8"))
    data, offsets = pack(tables)
    files = {
        "ucp_table.rs": render(notice, offsets).encode("utf-8"),
        "ucp_table.bin": data,
    }
    for name, content in files.items():
        path = OUTPUT / name
        if args.check:
            if not path.is_file() or path.read_bytes() != content:
                raise SystemExit(f"stale {path}, run python3 scripts/generate-ucp.py")
        else:
            path.write_bytes(content)
    print(
        f"{len(NAMES)} properties, {len(tables['caseless'])} case pairs, {len(data)} bytes"
    )


if __name__ == "__main__":
    main()
