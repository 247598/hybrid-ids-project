"""Graph feature extraction and compact graph embedding utilities."""

from __future__ import annotations

from typing import Iterable, List

import networkx as nx
import numpy as np
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

try:
    from FINAL_GRAPH_IDS.graph_builder import build_flow_graph
except Exception:
    from graph_builder import build_flow_graph


def build_graphs_from_rows(rows: Iterable[Iterable[float]]) -> List[nx.DiGraph]:
    """Convert numeric row vectors to directed flow graphs."""
    return [build_flow_graph(row) for row in rows]


def extract_graph_features(graphs: Iterable[nx.DiGraph]) -> np.ndarray:
    """Extract deterministic structural and weighted graph descriptors."""
    features = []

    for graph in graphs:
        undirected = graph.to_undirected()
        degrees = np.asarray([d for _, d in graph.degree()], dtype=float)

        edge_weights = []
        for _, _, data in graph.edges(data=True):
            edge_weights.append(float(data.get("weight", 0.0)))
        weights = np.asarray(edge_weights, dtype=float)

        vector = [
            float(graph.number_of_nodes()),
            float(graph.number_of_edges()),
            float(nx.density(graph)) if graph.number_of_nodes() > 1 else 0.0,
            float(nx.average_clustering(undirected)) if graph.number_of_nodes() > 1 else 0.0,
            float(nx.number_connected_components(undirected)) if graph.number_of_nodes() > 0 else 0.0,
            float(np.mean(degrees)) if degrees.size else 0.0,
            float(np.max(degrees)) if degrees.size else 0.0,
            float(np.min(degrees)) if degrees.size else 0.0,
            float(np.std(degrees)) if degrees.size else 0.0,
            float(np.sum(weights)) if weights.size else 0.0,
            float(np.mean(weights)) if weights.size else 0.0,
            float(np.max(weights)) if weights.size else 0.0,
            float(np.std(weights)) if weights.size else 0.0,
        ]
        features.append(vector)

    if not features:
        return np.empty((0, 13), dtype=float)
    return np.asarray(features, dtype=float)


class Graph2VecEmbedding:
    """A lightweight, deterministic graph embedding based on PCA."""

    def __init__(self, dimensions: int = 32):
        self.dimensions = int(dimensions)
        self.scaler = StandardScaler()
        self.pca: PCA | None = None

    def fit(self, graphs: Iterable[nx.DiGraph]) -> "Graph2VecEmbedding":
        features = extract_graph_features(graphs)
        return self.fit_from_feature_matrix(features)

    def fit_from_feature_matrix(self, features: np.ndarray) -> "Graph2VecEmbedding":
        """Fit scaler and PCA directly from a precomputed graph feature matrix."""
        if features.shape[0] == 0:
            raise ValueError("Cannot fit graph embedding on an empty graph list.")

        scaled = self.scaler.fit_transform(features)
        n_components = max(1, min(self.dimensions, scaled.shape[1], scaled.shape[0]))
        self.pca = PCA(n_components=n_components, random_state=42)
        self.pca.fit(scaled)
        return self

    def transform(self, graphs: Iterable[nx.DiGraph]) -> np.ndarray:
        features = extract_graph_features(graphs)
        return self.transform_feature_matrix(features)

    def transform_feature_matrix(self, features: np.ndarray) -> np.ndarray:
        """Transform precomputed graph features into fixed-size embeddings."""
        if self.pca is None:
            raise ValueError("Graph2VecEmbedding must be fitted before transform().")

        if features.shape[0] == 0:
            return np.empty((0, self.dimensions), dtype=float)

        scaled = self.scaler.transform(features)
        embedding = self.pca.transform(scaled)

        if embedding.shape[1] < self.dimensions:
            pad = np.zeros((embedding.shape[0], self.dimensions - embedding.shape[1]), dtype=float)
            embedding = np.hstack([embedding, pad])
        elif embedding.shape[1] > self.dimensions:
            embedding = embedding[:, : self.dimensions]

        return embedding
