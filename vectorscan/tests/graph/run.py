#!/usr/bin/env python3
"""Execute the original graph C++ tests against the pure Rust graph code."""

import argparse
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "internal"))
from harness import Harness, source, run

harness = Harness(argparse.ArgumentParser(description=__doc__))
build = harness.build
src = source / "unit/internal"
archive = build / "graph.a"
harness.rustlib(here / "bridge.rs", archive, crates=["vectorscan"])
# Preserve the Boost descriptors, traits, property-map definitions and
# forwarding functions, replacing the entire intrusive-list implementation.
generated = build / "graph-adapter/util"
generated.mkdir(exist_ok=True, parents=True)
original = (src / "../../src/util/ue2_graph.h").read_text()
adapter = (here / "graph-adapter.h").read_text()
header = (
    '#include "bridge.h"\n'
    + original[: original.index("    struct in_edge_tag")]
    + adapter
    + original[
        original.index("    using vertex_property_type") : original.index(
            "    class out_edge_iterator"
        )
    ]
    + original[
        original.index("    /* bundled properties functions") : original.index(
            "    ue2_graph() = default;"
        )
    ]
    + "};\n"
    + original[original.index("/** \\brief Type trait to enable") :]
)
(generated / "ue2_graph.h").write_text(header)
for name in (
    "compiler/compiler",
    "grey",
    "util/target_info",
    "parser/Component",
    "parser/Parser",
    *(
        "nfagraph/ng" + ext
        for ext in (
            "",
            "_builder",
            "_width",
            "_calc_components",
            "_equivalence",
            "_redundancy",
            "_edge_redundancy",
            "_literal_analysis",
            "_misc_opt",
            "_split",
            "_util",
        )
    ),
):
    path = generated.parent / (name + ".h")
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text('#include "nfa.h"\n')
fixtures = [
    src / (name + ".cpp")
    for name in (
        "graph",
        "graph_undirected",
        "depth",
        "nfagraph_comp",
        "nfagraph_util",
        "nfagraph_equivalence",
        "nfagraph_redundancy",
        "nfagraph_literal_analysis",
    )
]

# Files need distinct objects. Keep the graph adapter ahead of original includes.
objects = list(harness.gtest_objects)
for fixture in fixtures:
    obj = build / (fixture.stem + ".o")
    run(
        harness.compiler,
        "-I",
        generated.parent,
        "-I",
        here / "include",
        *harness.flags,
        "-c",
        fixture,
        "-o",
        obj
    )
    objects.append(obj)
harness.run("graph", [*objects, archive], xml=True)
