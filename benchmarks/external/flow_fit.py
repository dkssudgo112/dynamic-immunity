"""Fit the external tree control once; only integer thresholds and leaf scores are saved."""

from __future__ import annotations

import json
from math import floor
from pathlib import Path
import sys

from sklearn.ensemble import ExtraTreesClassifier

from flow_prepare import read, digest
from dynamic_immunity.control.flow_review import forest_score


def fit(work):
    features, labels = [], []
    sources = {}
    for i in (1, 3, 5):
        capture = json.loads(read(work / f"counts-{i}.json"))
        sources[str(i)] = digest(capture)
        for _, _, y, row in capture["rows"]:
            if y in (1, 2):
                features.append(row)
                labels.append(int(y == 1))
    model = ExtraTreesClassifier(
        n_estimators=48, max_depth=6, min_samples_leaf=3, class_weight="balanced", random_state=202612, n_jobs=1
    )
    model.fit(features, labels)
    trees = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        nodes = []
        for n in range(tree.node_count):
            if tree.children_left[n] == -1:
                nodes.append([round(float(tree.value[n, 0, 1]) * 100000)])
            else:
                nodes.append(
                    [
                        int(tree.feature[n]),
                        floor(tree.threshold[n]),
                        int(tree.children_left[n]),
                        int(tree.children_right[n]),
                    ]
                )
        trees.append(nodes)
    for x, p in zip(features, model.predict_proba(features)):
        if abs(forest_score(trees, x) / (len(trees) * 100000) - p[1]) > 0.000006:
            raise ValueError("different portable tree predictions")
    with (work / "trees.json").open("x") as f:
        json.dump({"training": sources, "trees": trees}, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")
    print(len(features), sum(labels), len(trees), digest(trees))


if __name__ == "__main__":
    fit(Path(sys.argv[1]))
