"""Utilities for building directed flow graphs from numeric packet-like signals."""

from __future__ import annotations

from typing import Iterable

import networkx as nx


def build_flow_graph(features: Iterable[float]) -> nx.DiGraph:
    """Build a directed flow graph from ordered numeric values.

    The first node pair is `SRC -> P0`, then alternating direction is used:
    - even index  : `SRC -> Pi`
    - odd index   : `Pi -> DST`

    Edge weight is absolute magnitude and is always non-negative.
    """
    graph = nx.DiGraph()
    graph.add_node("SRC")
    graph.add_node("DST")

    for idx, raw_value in enumerate(features):
        try:
            value = float(raw_value)
        except (TypeError, ValueError):
            value = 0.0

        packet_node = f"P{idx}"
        graph.add_node(packet_node)

        weight = abs(value)
        if idx % 2 == 0:
            graph.add_edge("SRC", packet_node, weight=weight)
        else:
            graph.add_edge(packet_node, "DST", weight=weight)

    return graph
