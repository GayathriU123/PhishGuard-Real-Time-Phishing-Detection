import csv
import json
import math
import os
import pickle
import random
from datetime import datetime, timezone
from pathlib import Path

from ml.src.features import FEATURE_COLUMNS, extract_url_features, url_hash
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


def train_pure(
    phishtank_path: Path | None = None,
    tranco_path: Path | None = None,
    model_path: Path | None = None,
    report_path: Path | None = None,
    feedback_samples: list[dict[str, object]] | None = None,
    trigger: str = "manual_training",
    prior_artifact: dict[str, object] | None = None,
) -> dict[str, object]:
    phishtank_file = phishtank_path or Path("ml/data/raw/online-valid.csv")
    tranco_file = tranco_path or Path("ml/data/raw/tranco.csv")
    out_model = model_path or Path("ml/models/url_model.joblib")
    out_report = report_path or Path("ml/reports/model-evaluation.json")

    if not phishtank_file.is_file() or not tranco_file.is_file():
        raise FileNotFoundError(
            f"Base training datasets not found: {phishtank_file} / {tranco_file}"
        )

    pos_urls: list[str] = []
    with phishtank_file.open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            u = row.get("url")
            if u:
                pos_urls.append(u)

    neg_urls: list[str] = []
    with tranco_file.open("r", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) >= 2 and row[1].strip():
                neg_urls.append(f"https://{row[1].strip()}/")

    pos_records: list[tuple[list[float], str]] = []
    for u in pos_urls:
        try:
            feats = extract_url_features(u)
            pos_records.append(([feats[col] for col in FEATURE_COLUMNS], url_hash(u)))
        except Exception:
            continue

    neg_records: list[tuple[list[float], str]] = []
    for u in neg_urls:
        try:
            feats = extract_url_features(u)
            neg_records.append(([feats[col] for col in FEATURE_COLUMNS], url_hash(u)))
        except Exception:
            continue

    # Stratified deterministic 70/30 split so held-out test stays unbiased across classes
    rng = random.Random(RANDOM_SEED)
    pos_indices = list(range(len(pos_records)))
    neg_indices = list(range(len(neg_records)))
    rng.shuffle(pos_indices)
    rng.shuffle(neg_indices)

    pos_split = max(1, min(len(pos_indices) - 1, int(round(0.7 * len(pos_indices)))))
    neg_split = max(1, min(len(neg_indices) - 1, int(round(0.7 * len(neg_indices)))))

    train_items: list[tuple[list[float], int, float, str]] = (
        [(pos_records[i][0], 1, 1.0, pos_records[i][1]) for i in pos_indices[:pos_split]]
        + [(neg_records[i][0], 0, 1.0, neg_records[i][1]) for i in neg_indices[:neg_split]]
    )
    test_items: list[tuple[list[float], int, str]] = (
        [(pos_records[i][0], 1, pos_records[i][1]) for i in pos_indices[pos_split:]]
        + [(neg_records[i][0], 0, neg_records[i][1]) for i in neg_indices[neg_split:]]
    )
    test_hashes = {item[2] for item in test_items}

    # Merge human-reviewed feedback from the Review Queue (excluding any held-out test URLs to avoid leakage)
    feedback_list = list(feedback_samples or [])
    confirmed_feedback = 0
    false_positive_feedback = 0
    seen_feedback: dict[str, tuple[list[float], int]] = {}
    for sample in feedback_list:
        feats_dict = sample.get("features")
        if not isinstance(feats_dict, dict):
            continue
        sample_hash = str(sample.get("url_hash") or "")
        if sample_hash in test_hashes:
            continue
        row_vec = [float(feats_dict.get(col, 0.0)) for col in FEATURE_COLUMNS]
        label = 1 if int(sample.get("label", 0)) == 1 else 0
        if sample_hash:
            seen_feedback[sample_hash] = (row_vec, label)
        else:
            seen_feedback[f"anon-{len(seen_feedback)}"] = (row_vec, label)

    # Override base train label if same URL was explicitly reviewed, or append with analyst feedback weight
    feedback_hashes = set(seen_feedback.keys())
    filtered_train = [item for item in train_items if item[3] not in feedback_hashes]
    for fb_hash, (row_vec, label) in seen_feedback.items():
        if label == 1:
            confirmed_feedback += 1
        else:
            false_positive_feedback += 1
        # Analyst-verified cases receive 3.0x weight so review corrections materially guide future scoring
        filtered_train.append((row_vec, label, 3.0, fb_hash))

    rng.shuffle(filtered_train)
    rng.shuffle(test_items)

    X_train = [item[0] for item in filtered_train]
    y_train = [item[1] for item in filtered_train]
    sample_multipliers = [item[2] for item in filtered_train]
    X_test = [item[0] for item in test_items]
    y_test = [item[1] for item in test_items]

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

    # Class-balanced + feedback-weighted Logistic Regression via Gradient Descent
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
        for row, target, mult in zip(X_train_scaled, y_train, sample_multipliers):
            z = bias + sum(w * x for w, x in zip(weights, row))
            pred = 1.0 / (1.0 + math.exp(-max(min(z, 20), -20)))
            class_w = pos_weight if target == 1 else neg_weight
            err = (pred - target) * class_w * mult
            grad_b += err
            for j in range(num_features):
                grad_w[j] += err * row[j]
        bias -= lr * (grad_b / n)
        for j in range(num_features):
            weights[j] -= lr * ((grad_w[j] / n) + l2_reg * weights[j])

    # Fold scaling back into unscaled weights/bias
    unscaled_weights = [weights[j] / stds[j] for j in range(num_features)]
    unscaled_bias = bias - sum((weights[j] * means[j]) / stds[j] for j in range(num_features))

    model = PureLogisticModel(unscaled_weights, unscaled_bias, list(FEATURE_COLUMNS))

    # Evaluate honestly on untouched held-out base test split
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

    feedback_count = confirmed_feedback + false_positive_feedback
    prior_round = 0
    if isinstance(prior_artifact, dict):
        prior_ds = prior_artifact.get("dataset")
        if isinstance(prior_ds, dict):
            prior_round = int(prior_ds.get("retrain_round") or 0)
    retrain_round = prior_round + 1 if feedback_count > 0 or trigger != "manual_training" else 0
    version = (
        f"v1.{retrain_round}.0-feedback"
        if feedback_count > 0
        else "v1.0.0-supervised"
    )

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
        "feedback_samples_used": feedback_count,
    }

    artifact = {
        "estimator": model,
        "threshold": threshold,
        "version": version,
        "metrics": metrics,
        "features": list(FEATURE_COLUMNS),
        "algorithm": "Supervised Logistic Classifier",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "phishtank_file": phishtank_file.name,
            "tranco_file": tranco_file.name,
            "base_records": len(pos_records) + len(neg_records),
            "records": len(X_train) + len(X_test),
            "feedback_samples_used": feedback_count,
            "confirmed_phishing_samples": confirmed_feedback,
            "false_positive_samples": false_positive_feedback,
            "retrain_round": retrain_round,
            "retrain_trigger": trigger,
            "split_seed": RANDOM_SEED,
        },
    }

    out_model.parent.mkdir(parents=True, exist_ok=True)
    tmp_model = out_model.with_suffix(out_model.suffix + ".tmp")
    with tmp_model.open("wb") as f:
        pickle.dump(artifact, f, protocol=4)
    os.replace(tmp_model, out_model)

    out_report.parent.mkdir(parents=True, exist_ok=True)
    tmp_report = out_report.with_suffix(out_report.suffix + ".tmp")
    tmp_report.write_text(json.dumps(artifact["metrics"], indent=2), encoding="utf-8")
    os.replace(tmp_report, out_report)

    return artifact


if __name__ == "__main__":
    result = train_pure()
    m = result["metrics"]
    print(f"Successfully trained {result['version']}!")
    print(
        f"Test Split: {m['test_size']} samples "
        f"({m['test_positives']} phishing, {m['test_negatives']} non-phishing)"
    )
    print(
        f"Metrics: Accuracy={m['accuracy']:.2%}, Precision={m['precision']:.2%}, "
        f"Recall={m['recall']:.2%}, F1={m['f1']:.2%}, PR-AUC={m['pr_auc']:.2%}, "
        f"Confusion={m['confusion_matrix']}"
    )
