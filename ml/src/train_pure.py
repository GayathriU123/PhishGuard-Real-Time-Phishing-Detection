import csv
import json
import math
import pickle
import random
from datetime import datetime, timezone
from pathlib import Path

from ml.src.features import FEATURE_COLUMNS, extract_url_features
from ml.src.model_types import PureLogisticModel

RANDOM_SEED = 42


def _average_precision(labels: list[int], scores: list[float]) -> float:
    total_positives = sum(1 for label in labels if label == 1)
    if total_positives == 0:
        return 0.0
    ranked = sorted(zip(scores, labels), key=lambda pair: pair[0], reverse=True)
    true_positives = 0
    precision_sum = 0.0
    for rank, (_, label) in enumerate(ranked, start=1):
        if label == 1:
            true_positives += 1
            precision_sum += true_positives / rank
    return precision_sum / total_positives


def train_pure():
    phishtank_path = Path("ml/data/raw/online-valid.csv")
    tranco_path = Path("ml/data/raw/tranco.csv")

    pos_urls: list[str] = []
    with phishtank_path.open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            u = row.get("url")
            if u:
                pos_urls.append(u)

    neg_urls: list[str] = []
    with tranco_path.open("r", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) >= 2 and row[1].strip():
                neg_urls.append(f"https://{row[1].strip()}/")

    print(f"Loaded {len(pos_urls)} phishing URLs and {len(neg_urls)} Tranco domains.")

    pos_features: list[list[float]] = []
    for u in pos_urls:
        try:
            feats = extract_url_features(u)
            pos_features.append([feats[col] for col in FEATURE_COLUMNS])
        except Exception:
            continue

    neg_features: list[list[float]] = []
    for u in neg_urls:
        try:
            feats = extract_url_features(u)
            neg_features.append([feats[col] for col in FEATURE_COLUMNS])
        except Exception:
            continue

    # Stratified deterministic 70/30 split so both classes appear in train & held-out test
    rng = random.Random(RANDOM_SEED)
    pos_indices = list(range(len(pos_features)))
    neg_indices = list(range(len(neg_features)))
    rng.shuffle(pos_indices)
    rng.shuffle(neg_indices)

    pos_split = max(1, min(len(pos_indices) - 1, int(round(0.7 * len(pos_indices)))))
    neg_split = max(1, min(len(neg_indices) - 1, int(round(0.7 * len(neg_indices)))))

    train_pairs = (
        [(pos_features[i], 1) for i in pos_indices[:pos_split]]
        + [(neg_features[i], 0) for i in neg_indices[:neg_split]]
    )
    test_pairs = (
        [(pos_features[i], 1) for i in pos_indices[pos_split:]]
        + [(neg_features[i], 0) for i in neg_indices[neg_split:]]
    )
    rng.shuffle(train_pairs)
    rng.shuffle(test_pairs)

    X_train = [row for row, _ in train_pairs]
    y_train = [label for _, label in train_pairs]
    X_test = [row for row, _ in test_pairs]
    y_test = [label for _, label in test_pairs]

    # Standardize features on train split only
    num_features = len(FEATURE_COLUMNS)
    means = [sum(row[j] for row in X_train) / len(X_train) for j in range(num_features)]
    stds = [
        math.sqrt(sum((row[j] - means[j]) ** 2 for row in X_train) / len(X_train)) or 1.0
        for j in range(num_features)
    ]

    def scale_row(row: list[float]) -> list[float]:
        return [(row[j] - means[j]) / stds[j] for j in range(num_features)]

    X_train_scaled = [scale_row(row) for row in X_train]

    # Class-balanced Logistic Regression via Gradient Descent
    pos_train = sum(y_train)
    neg_train = len(y_train) - pos_train
    pos_weight = (len(y_train) / (2.0 * pos_train)) if pos_train else 1.0
    neg_weight = (len(y_train) / (2.0 * neg_train)) if neg_train else 1.0

    weights = [0.0] * num_features
    bias = 0.0
    lr = 0.08
    epochs = 500
    l2_reg = 0.001

    for _ in range(epochs):
        grad_w = [0.0] * num_features
        grad_b = 0.0
        n = len(X_train_scaled)
        for row, target in zip(X_train_scaled, y_train):
            z = bias + sum(w * x for w, x in zip(weights, row))
            pred = 1.0 / (1.0 + math.exp(-max(min(z, 20), -20)))
            sample_weight = pos_weight if target == 1 else neg_weight
            err = (pred - target) * sample_weight
            grad_b += err
            for j in range(num_features):
                grad_w[j] += err * row[j]
        bias -= lr * (grad_b / n)
        for j in range(num_features):
            weights[j] -= lr * ((grad_w[j] / n) + l2_reg * weights[j])

    # Fold scaling parameters back into unscaled weights/bias
    unscaled_weights = [weights[j] / stds[j] for j in range(num_features)]
    unscaled_bias = bias - sum((weights[j] * means[j]) / stds[j] for j in range(num_features))

    model = PureLogisticModel(unscaled_weights, unscaled_bias, list(FEATURE_COLUMNS))

    # Evaluate honestly on held-out stratified test split
    threshold = 0.50
    probs = [p[1] for p in model.predict_proba(X_test)]
    preds = [1 if score >= threshold else 0 for score in probs]

    tp = sum(1 for p, act in zip(preds, y_test) if p == 1 and act == 1)
    fp = sum(1 for p, act in zip(preds, y_test) if p == 1 and act == 0)
    tn = sum(1 for p, act in zip(preds, y_test) if p == 0 and act == 0)
    fn = sum(1 for p, act in zip(preds, y_test) if p == 0 and act == 1)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / len(y_test) if len(y_test) > 0 else 0.0
    pr_auc = _average_precision(y_test, probs)

    metrics = {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "test_size": len(y_test),
        "train_size": len(y_train),
        "test_positives": sum(y_test),
        "test_negatives": len(y_test) - sum(y_test),
    }

    artifact = {
        "estimator": model,
        "threshold": threshold,
        "version": "v1.0.0-supervised",
        "metrics": metrics,
        "features": list(FEATURE_COLUMNS),
        "algorithm": "Supervised Logistic Classifier",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "phishtank_file": "online-valid.csv",
            "tranco_file": "tranco.csv",
            "records": len(X_train) + len(X_test),
            "split_seed": RANDOM_SEED,
        },
    }

    out_model = Path("ml/models/url_model.joblib")
    out_model.parent.mkdir(parents=True, exist_ok=True)
    with out_model.open("wb") as f:
        pickle.dump(artifact, f, protocol=4)

    out_report = Path("ml/reports/model-evaluation.json")
    out_report.parent.mkdir(parents=True, exist_ok=True)
    out_report.write_text(json.dumps(artifact["metrics"], indent=2), encoding="utf-8")

    print(f"Successfully trained model and saved to {out_model}!")
    print(
        f"Test Split: {len(y_test)} samples "
        f"({metrics['test_positives']} phishing, {metrics['test_negatives']} non-phishing)"
    )
    print(
        f"Metrics: Accuracy={accuracy:.2%}, Precision={precision:.2%}, "
        f"Recall={recall:.2%}, F1={f1:.2%}, PR-AUC={pr_auc:.2%}, "
        f"Confusion={metrics['confusion_matrix']}"
    )


if __name__ == "__main__":
    train_pure()
