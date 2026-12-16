"""Cross-check source declarations and inherited debug registrations."""

from collections import Counter, defaultdict
import os
import re
import subprocess
import xml.etree.ElementTree as ET

from harness import source


def read_xml(path):
    # Bundled GoogleTest copies e.g. MatchesTest.Check/101's partial UTF-8
    # sequence directly into value_param on Linux. Use a one-to-one mapping
    # for the original bytes so comparisons retain malformed sequences too.
    return ET.parse(path, parser=ET.XMLParser(encoding="ISO-8859-1")).getroot()


def registered(build):
    """Preserve parameter values, even when an NDEBUG guard shifts indices."""
    raw = subprocess.check_output(
        [build / "bin/unit-internal", "--gtest_list_tests"],
        cwd=build,
        env={k: v for k, v in os.environ.items() if not k.startswith("GTEST_")},
    )
    result = {}
    group = None
    for line in raw.splitlines():
        suite = re.fullmatch(rb"([\w/]+)\.(?:\s+#.*)?\s*", line)
        if suite:
            group = suite[1].decode()
            continue
        test = re.fullmatch(rb"  ([\w/]+)(?:  # GetParam\(\) = (.*))?", line)
        if not test or group is None:
            raise RuntimeError(f"Unexpected entry in GoogleTest listing: {line!r}")
        name = test[1].decode()
        key = group, name
        if key in result:
            raise RuntimeError(f"Duplicate registration {key}")
        result[key] = (group, name.partition("/")[0], test[2])
    return result


def report_names(path):
    report = read_xml(path)
    if any(int(report.get(k, 0)) for k in ("disabled", "errors", "failures")):
        raise RuntimeError(f"Incomplete report {path}")
    names = {
        (s.get("name"), c.get("name"))
        for s in report
        for c in s
        if c.get("status") == "run"
    }
    if not names or len(names) != int(report.get("tests")):
        raise RuntimeError(f"Empty, duplicate or skipped cases in {path}")
    return names


def inventory(build, debug):
    release = registered(build)
    debugging = registered(debug)
    if set(release) != report_names(build / "unit-internal.xml"):
        raise RuntimeError("The release XML does not cover every registered test")
    wide = report_names(build / "unit-internal-wide-rust.xml")
    extras = report_names(debug / "unit-internal-extra.xml")
    # A few upstream parameters are intentionally duplicated. A multiset
    # preserves them and avoids mistaking renumbered inputs for new tests.
    a = Counter(release.values())
    b = Counter(debugging.values())
    if Counter(debugging[name] for name in extras) != b - a:
        raise RuntimeError(
            "Update the extra debug filter to include every new parameter"
        )
    shared = sum((a & b).values())
    shifted = sum(
        release[key] != debugging[key] for key in release.keys() & debugging.keys()
    )
    declared = {}
    for file in sorted((source / "unit/internal").glob("*.cpp")):
        text = file.read_text()
        for group, case in re.findall(
            r"^(?:TEST(?:_[PF])?|TYPED_TEST)\(\s*(\w+)\s*,\s*(\w+)\s*\)",
            text,
            re.MULTILINE,
        ):
            if (group, case) in declared:
                raise RuntimeError(f"Review duplicate declaration {group}.{case}")
            declared[group, case] = file.name
    by_file = defaultdict(Counter)
    seen = set()
    for category, cases in [("release", release), ("debug", extras), ("replay", wide)]:
        for group, test in cases:
            case = test.partition("/")[0]
            keys = {
                (part, case) for part in group.split("/") if (part, case) in declared
            }
            if len(keys) != 1:
                raise RuntimeError(f"Cannot identify declaration for {group}.{test}")
            key = keys.pop()
            if key not in seen:
                by_file[declared[key]][category] += 1
                seen.add(key)
    if declared.keys() != seen:
        raise RuntimeError(
            f"No test run for declarations {sorted(declared.keys()-seen)}"
        )
    return {
        "declarations": len(declared),
        "by_file": by_file,
        "release": len(release),
        "debug": len(debugging),
        "debug_new": len(extras),
        "shared": shared,
        "shifted": shifted,
        "replay": len(wide),
    }
