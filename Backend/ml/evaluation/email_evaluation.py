#!/usr/bin/env python3
"""Reproducible ZeroPhish email detection evaluation.

The runner never visits URLs in message text and never writes raw message content
to result artifacts. It records dataset/model provenance and separates synthetic
and provenance-unverified cohorts.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import html
import json
import os
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import transformers
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    brier_score_loss, confusion_matrix, f1_score, precision_score,
    recall_score, roc_auc_score, roc_curve,
)
from transformers import AutoModelForSequenceClassification, AutoTokenizer


MODEL_REGISTRY = [
    {
        "key": "legacy_v2_1",
        "model_id": "cybersectony/phishing-email-detection-distilbert_v2.1",
        "revision": "e94292b10b4541660ef9b9c0be44937a2319eea0",
        "email_phishing_index": 1,
        "mapping_status": "UNRESOLVED_DOCUMENTATION_CONFLICT",
        "mapping_note": (
            "Mirrors the current class-1 code path. The model-card example maps class 1 "
            "to phishing_url and class 3 to phishing_url_alt, so this is diagnostic only."
        ),
    },
    {
        "key": "candidate_v2_4_1",
        "model_id": "cybersectony/phishing-email-detection-distilbert_v2.4.1",
        "revision": "6724dec17360ab1f6450553f1d950404f66a5dde",
        "email_phishing_index": 1,
        "mapping_status": "VERIFY_AGAINST_MEAJOR_CALIBRATION",
        "mapping_note": (
            "The v2.0 dataset card maps class 1 to phishing_email, but the model-card "
            "example contains a conflicting URL-oriented mapping. Calibration evidence is required."
        ),
    },
]

DATASET_INFO = {
    "meajor": {
        "doi": "10.5281/zenodo.18471483",
        "license": "CC-BY-4.0",
        "file": "meajor_cleaned_preprocessed.parquet.gzip",
        "md5": "78e397ad8447bcdba5a98097921ba8bd",
        "role": "Calibration corpus and TF-IDF training corpus; not the final holdout.",
    },
    "validation_v3": {
        "doi": "10.5281/zenodo.23954793",
        "license": "CC-BY-4.0",
        "file": "Phishing_validation_emails_v3.csv",
        "md5": "7047687b5a0040907f40b8728cfd3d68",
        "role": "External held-out evaluation corpus; never used for training or threshold selection.",
    },
    "validation_v3_metadata": {
        "doi": "10.5281/zenodo.23954793",
        "license": "CC-BY-4.0",
        "file": "phishing_v3_metadata.csv",
        "md5": "3b79f7817d7f9f631032689c506b3414",
        "role": "Source-category, template-group and URL-presence metadata.",
    },
}


def normalize_text(value: Any) -> str:
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def choose_column(columns: list[str], candidates: list[str], kind: str) -> str:
    normalized = {str(column).strip().lower(): str(column) for column in columns}
    for candidate in candidates:
        if candidate in normalized:
            return normalized[candidate]
    raise ValueError(f"Could not identify {kind} column. Available: {list(columns)}")


def normalize_binary_labels(series: pd.Series, name: str) -> np.ndarray:
    numeric = pd.to_numeric(series, errors="coerce")
    if numeric.notna().all() and set(numeric.astype(int).unique()).issubset({0, 1}):
        return numeric.astype(int).to_numpy()
    mapping = {
        "safe": 0, "benign": 0, "legitimate": 0, "legitimate_email": 0,
        "safe_email": 0, "ham": 0, "phishing": 1, "phishing_email": 1,
        "malicious": 1, "fraud": 1,
    }
    values = series.astype(str).str.strip().str.lower().map(mapping)
    if values.isna().any():
        unknown = sorted(series[values.isna()].astype(str).unique().tolist())[:20]
        raise ValueError(f"Unknown labels in {name}: {unknown}")
    return values.astype(int).to_numpy()


def ece_score(y: np.ndarray, probabilities: np.ndarray, bins: int = 15) -> float | None:
    if len(y) == 0:
        return None
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for index in range(bins):
        if index == bins - 1:
            mask = (probabilities >= edges[index]) & (probabilities <= edges[index + 1])
        else:
            mask = (probabilities >= edges[index]) & (probabilities < edges[index + 1])
        if np.any(mask):
            confidence = float(np.mean(probabilities[mask]))
            observed_positive_rate = float(np.mean(y[mask]))
            total += float(np.sum(mask)) / len(y) * abs(observed_positive_rate - confidence)
    return float(total)


def calculate_metrics(y: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    y = np.asarray(y, dtype=int)
    probabilities = np.clip(np.asarray(probabilities, dtype=float), 0.0, 1.0)
    predictions = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
    specificity = tn / (tn + fp) if (tn + fp) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    fnr = fn / (fn + tp) if (fn + tp) else None
    auc = roc_auc_score(y, probabilities) if len(np.unique(y)) == 2 else None
    pr_auc = average_precision_score(y, probabilities) if len(np.unique(y)) == 2 else None
    return {
        "sample_count": int(len(y)),
        "positive_count": int(np.sum(y)),
        "negative_count": int(len(y) - np.sum(y)),
        "positive_prevalence": float(np.mean(y)) if len(y) else None,
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y, predictions)),
        "precision": float(precision_score(y, predictions, zero_division=0)),
        "recall": float(recall_score(y, predictions, zero_division=0)),
        "f1": float(f1_score(y, predictions, zero_division=0)),
        "specificity": float(specificity) if specificity is not None else None,
        "false_positive_rate": float(fpr) if fpr is not None else None,
        "false_negative_rate": float(fnr) if fnr is not None else None,
        "balanced_accuracy": float(balanced_accuracy_score(y, predictions)),
        "roc_auc": float(auc) if auc is not None else None,
        "pr_auc": float(pr_auc) if pr_auc is not None else None,
        "ece": ece_score(y, probabilities),
        "brier_score": float(brier_score_loss(y, probabilities)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def bootstrap_ci(
    y: np.ndarray, probabilities: np.ndarray, threshold: float,
    groups: np.ndarray | None, replicates: int, seed: int,
) -> dict[str, Any]:
    y = np.asarray(y, dtype=int)
    probabilities = np.asarray(probabilities, dtype=float)
    rng = np.random.default_rng(seed)
    grouped = groups is not None and len(np.unique(groups)) > 1
    group_values = np.unique(groups) if grouped else None
    names = ("accuracy", "precision", "recall", "f1", "balanced_accuracy", "false_positive_rate", "false_negative_rate")
    samples: dict[str, list[float]] = {name: [] for name in names}
    for _ in range(replicates):
        if grouped:
            selected = rng.choice(group_values, size=len(group_values), replace=True)
            indices = np.concatenate([np.flatnonzero(groups == group) for group in selected])
        else:
            indices = rng.integers(0, len(y), size=len(y))
        if len(np.unique(y[indices])) < 2:
            continue
        metrics = calculate_metrics(y[indices], probabilities[indices], threshold)
        for name in names:
            value = metrics[name]
            if value is not None and np.isfinite(value):
                samples[name].append(float(value))
    return {
        "method": "cluster_bootstrap_by_template" if grouped else "row_bootstrap",
        "replicates_requested": int(replicates),
        "replicates_valid": min((len(values) for values in samples.values()), default=0),
        "confidence_level": 0.95,
        "intervals": {
            name: (
                {"low": float(np.percentile(values, 2.5)), "high": float(np.percentile(values, 97.5))}
                if values else None
            )
            for name, values in samples.items()
        },
    }


def threshold_at_max_fpr(y: np.ndarray, probabilities: np.ndarray, max_fpr: float = 0.05) -> float:
    fpr, tpr, thresholds = roc_curve(y, probabilities)
    eligible = np.flatnonzero(fpr <= max_fpr)
    if len(eligible) == 0:
        return 1.0
    best = eligible[int(np.argmax(tpr[eligible]))]
    return float(np.clip(thresholds[best], 0.0, 1.0))


def calibration_sample(frame: pd.DataFrame, per_group: int, seed: int) -> pd.DataFrame:
    parts = []
    for _, group in frame.groupby(["label", "source"], dropna=False):
        parts.append(group.sample(n=min(per_group, len(group)), random_state=seed))
    if not parts:
        raise ValueError("No MeAJOR calibration rows available.")
    sample = pd.concat(parts, ignore_index=True)
    if len(np.unique(sample["label"])) != 2:
        raise ValueError("Calibration sample must contain both labels.")
    return sample.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def predict_transformer(
    model: Any, tokenizer: Any, texts: list[str], batch_size: int, max_length: int,
) -> tuple[np.ndarray, dict[str, Any]]:
    model.eval()
    outputs: list[np.ndarray] = []
    batch_ms: list[float] = []
    wall_start = time.perf_counter()
    for start in range(0, len(texts), batch_size):
        batch = texts[start : start + batch_size]
        encoded = tokenizer(
            batch, truncation=True, max_length=max_length, padding=True, return_tensors="pt"
        )
        batch_start = time.perf_counter()
        with torch.inference_mode():
            logits = model(**encoded).logits
            probabilities = torch.softmax(logits, dim=-1).cpu().numpy()
        batch_ms.append((time.perf_counter() - batch_start) * 1000.0 / max(len(batch), 1))
        outputs.append(probabilities)
    wall_ms = (time.perf_counter() - wall_start) * 1000.0
    matrix = np.concatenate(outputs, axis=0)
    return matrix, {
        "device": "cpu",
        "batch_size": int(batch_size),
        "max_length": int(max_length),
        "wall_clock_ms": round(wall_ms, 3),
        "per_sample_batch_amortized_ms": {
            "p50": float(np.percentile(batch_ms, 50)),
            "p95": float(np.percentile(batch_ms, 95)),
            "p99": float(np.percentile(batch_ms, 99)),
            "mean": float(np.mean(batch_ms)),
        },
    }


def evaluate_cohorts(
    labels: np.ndarray, probabilities: np.ndarray, metadata: pd.DataFrame,
    threshold: float, replicates: int, seed: int,
) -> dict[str, Any]:
    categories = metadata["source_category"].astype(str).to_numpy()
    cohorts = {
        "all_external_holdout": np.ones(len(labels), dtype=bool),
        "generated_v3": categories == "generated_v3",
        "original_v1_unverified_provenance": categories == "original_v1",
    }
    result = {}
    for name, mask in cohorts.items():
        if not np.any(mask):
            continue
        groups = (
            metadata.loc[mask, "template_id"].astype(str).to_numpy()
            if name == "generated_v3" else None
        )
        result[name] = {
            "metrics": calculate_metrics(labels[mask], probabilities[mask], threshold),
            "confidence_intervals_95": bootstrap_ci(
                labels[mask], probabilities[mask], threshold, groups, replicates, seed
            ),
        }
    return result


def evaluate_transformer(
    registry: dict[str, Any], calibration: pd.DataFrame, validation: pd.DataFrame,
    labels: np.ndarray, metadata: pd.DataFrame, batch_size: int, max_length: int,
    replicates: int, seed: int,
) -> dict[str, Any]:
    model_id, revision = registry["model_id"], registry["revision"]
    tokenizer = AutoTokenizer.from_pretrained(
        model_id, revision=revision, use_fast=True, trust_remote_code=False
    )
    model = AutoModelForSequenceClassification.from_pretrained(
        model_id, revision=revision, trust_remote_code=False
    )
    if int(model.config.num_labels) != 4:
        raise ValueError(f"{model_id}@{revision} expected four classes, got {model.config.num_labels}")

    cal_probs, cal_latency = predict_transformer(
        model, tokenizer, calibration["text"].tolist(), batch_size, max_length
    )
    cal_labels = calibration["label"].to_numpy(dtype=int)
    class_auc = {
        str(index): (
            float(roc_auc_score(cal_labels, cal_probs[:, index]))
            if len(np.unique(cal_labels)) == 2 else None
        )
        for index in range(cal_probs.shape[1])
    }
    best_index = max(
        (int(index) for index, value in class_auc.items() if value is not None),
        key=lambda index: class_auc[str(index)],
    )
    email_index = int(registry["email_phishing_index"])
    mapping_confirmed = best_index == email_index
    threshold = threshold_at_max_fpr(cal_labels, cal_probs[:, email_index], max_fpr=0.05)

    test_probs, test_latency = predict_transformer(
        model, tokenizer, validation["text"].tolist(), batch_size, max_length
    )
    scores = test_probs[:, email_index]
    result = {
        "model_id": model_id,
        "revision": revision,
        "num_labels": int(model.config.num_labels),
        "config_id2label": getattr(model.config, "id2label", {}),
        "email_phishing_class_index": email_index,
        "class_auc_on_meajor_calibration": class_auc,
        "best_class_index_on_meajor_calibration": best_index,
        "mapping_confirmed_by_meajor": bool(mapping_confirmed),
        "mapping_status": (
            "CLASS_1_BEST_AUC_ON_CALIBRATION_CORPUS"
            if mapping_confirmed and registry["key"] == "candidate_v2_4_1"
            else registry["mapping_status"]
        ),
        "mapping_note": registry["mapping_note"],
        "calibration": {
            "corpus": "MeAJOR",
            "sample_count": int(len(calibration)),
            "threshold_for_fpr_at_most_5_percent": threshold,
            "metrics_at_selected_threshold": calculate_metrics(
                cal_labels, cal_probs[:, email_index], threshold
            ),
            "class_auc": class_auc,
            "latency": cal_latency,
        },
        "external_holdout": {
            "threshold_0_50": evaluate_cohorts(
                labels, scores, metadata, 0.5, replicates, seed
            ),
            "threshold_calibrated_on_meajor": evaluate_cohorts(
                labels, scores, metadata, threshold, replicates, seed + 1
            ),
            "inference_latency": test_latency,
        },
    }
    del model, tokenizer
    gc.collect()
    return result


def load_datasets(
    major_path: Path, validation_path: Path, metadata_path: Path,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    major = pd.read_parquet(major_path)
    body_col = choose_column(list(major.columns), ["body", "email_body", "text", "message", "content"], "MeAJOR body")
    label_col = choose_column(list(major.columns), ["label", "target", "class", "is_phishing"], "MeAJOR label")
    source_col = next(
        (column for column in major.columns if str(column).strip().lower() in {"source", "dataset", "origin"}),
        None,
    )
    selected = [body_col, label_col] + ([source_col] if source_col else [])
    major = major[selected].copy()
    major["text"] = major[body_col].map(normalize_text)
    major["label"] = normalize_binary_labels(major[label_col], "MeAJOR")
    major["source"] = major[source_col].fillna("unknown").astype(str) if source_col else "unknown"
    major = major[major["text"].str.len() > 0].copy()
    major["text_hash"] = major["text"].map(sha256_text)
    major_before = len(major)
    conflicting_hashes = (
        major.groupby("text_hash")["label"].nunique().loc[lambda values: values > 1].index
    )
    major = major[~major["text_hash"].isin(conflicting_hashes)].copy()
    major = major.drop_duplicates("text_hash").reset_index(drop=True)

    validation = pd.read_csv(validation_path)
    metadata = pd.read_csv(metadata_path)
    if len(validation) != len(metadata):
        raise ValueError(f"Validation rows ({len(validation)}) != metadata rows ({len(metadata)})")
    text_col = choose_column(list(validation.columns), ["email text", "email_text", "text"], "validation text")
    type_col = choose_column(list(validation.columns), ["email type", "email_type", "label"], "validation label")
    if "record_id" not in metadata.columns:
        raise ValueError("Validation metadata must contain record_id.")
    metadata = metadata.sort_values("record_id").reset_index(drop=True)
    if not np.array_equal(metadata["record_id"].to_numpy(dtype=int), np.arange(1, len(validation) + 1)):
        raise ValueError("Validation record_id must be contiguous 1..N.")
    validation = validation.reset_index(drop=True)
    validation["text"] = validation[text_col].map(normalize_text)
    label_values = validation[type_col].astype(str).str.strip().str.lower()
    validation["label"] = label_values.map({
        "phishing email": 1, "safe email": 0, "phishing": 1, "safe": 0,
    })
    if validation["label"].isna().any():
        raise ValueError("Unexpected Email Type values in validation CSV.")
    validation["label"] = validation["label"].astype(int)
    validation["text_hash"] = validation["text"].map(sha256_text)
    if "email_type" in metadata.columns:
        metadata_labels = metadata["email_type"].astype(str).str.strip().str.lower().map({
            "phishing email": 1, "safe email": 0, "phishing": 1, "safe": 0,
        })
        if metadata_labels.notna().all() and not np.array_equal(
            metadata_labels.to_numpy(dtype=int), validation["label"].to_numpy(dtype=int)
        ):
            raise ValueError("Validation metadata email_type does not align with CSV row labels.")

    metadata["source_category"] = metadata["source_category"].astype(str)
    metadata["template_id"] = metadata["template_id"].fillna("unknown").astype(str)
    metadata["has_url"] = metadata["has_url"].astype(str).str.lower().isin({"true", "1", "yes"})
    if not {"generated_v3", "original_v1"}.issubset(set(metadata["source_category"].unique())):
        raise ValueError("Expected generated_v3 and original_v1 source cohorts.")

    overlap_hashes = set(major["text_hash"]).intersection(set(validation["text_hash"]))
    overlap_mask = validation["text_hash"].isin(overlap_hashes)
    validation = validation.loc[~overlap_mask].reset_index(drop=True)
    metadata = metadata.loc[~overlap_mask].reset_index(drop=True)
    if len(validation) < 100 or len(np.unique(validation["label"])) != 2:
        raise ValueError("Insufficient external holdout rows or one class missing after overlap removal.")

    manifest = {
        "meajor": {
            **DATASET_INFO["meajor"],
            "sha256": sha256_file(major_path),
            "rows_before_deduplication": int(major_before),
            "rows_after_deduplication": int(len(major)),
            "duplicate_rows_removed": int(major_before - len(major)),
            "conflicting_duplicate_bodies_removed": int(len(conflicting_hashes)),
            "label_counts": {str(k): int(v) for k, v in major["label"].value_counts().sort_index().items()},
            "source_counts": {str(k): int(v) for k, v in major["source"].value_counts().items()},
            "body_column": body_col,
        },
        "validation_v3": {
            **DATASET_INFO["validation_v3"],
            "sha256": sha256_file(validation_path),
            "metadata_sha256": sha256_file(metadata_path),
            "rows_after_overlap_removal": int(len(validation)),
            "exact_text_overlap_rows_removed": int(np.sum(overlap_mask)),
            "label_counts": {str(k): int(v) for k, v in validation["label"].value_counts().sort_index().items()},
            "source_category_counts": {str(k): int(v) for k, v in metadata["source_category"].value_counts().items()},
            "template_count": int(metadata["template_id"].nunique()),
            "has_url_counts": {str(k): int(v) for k, v in metadata["has_url"].value_counts().items()},
            "provenance_caveat": (
                "The 100 original_v1 records have unverified provenance according to the dataset data dictionary; "
                "they are not described as verified real-world emails."
            ),
        },
    }
    return major, validation, metadata, manifest


def evaluate_tfidf_baseline(
    major: pd.DataFrame, validation: pd.DataFrame, labels: np.ndarray,
    metadata: pd.DataFrame, replicates: int, seed: int,
) -> dict[str, Any]:
    vectorizer = TfidfVectorizer(
        lowercase=True, strip_accents="unicode", ngram_range=(1, 2),
        min_df=2, max_features=150_000, sublinear_tf=True,
        token_pattern=r"(?u)\b\w+\b",
    )
    train_matrix = vectorizer.fit_transform(major["text"].tolist())
    classifier = LogisticRegression(
        C=2.0, class_weight="balanced", max_iter=1000,
        solver="liblinear", random_state=seed,
    )
    classifier.fit(train_matrix, major["label"].to_numpy(dtype=int))
    started = time.perf_counter()
    test_matrix = vectorizer.transform(validation["text"].tolist())
    probabilities = classifier.predict_proba(test_matrix)[:, 1]
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return {
        "model": "TF-IDF word bigrams + LogisticRegression",
        "training_dataset": "MeAJOR",
        "training_rows": int(len(major)),
        "threshold": 0.5,
        "external_holdout": evaluate_cohorts(labels, probabilities, metadata, 0.5, replicates, seed),
        "prediction_latency": {
            "wall_clock_ms": round(elapsed_ms, 3),
            "per_message_ms": round(elapsed_ms / max(len(validation), 1), 4),
            "measurement_scope": "GitHub Actions CPU benchmark; not production API latency",
        },
    }


def evaluate_url_rules(labels: np.ndarray, validation: pd.DataFrame, metadata: pd.DataFrame) -> dict[str, Any]:
    url_presence = metadata["has_url"].to_numpy(dtype=bool).astype(float)
    http_scheme = validation["text"].str.contains(r"(?i)http://", regex=True).to_numpy(dtype=bool).astype(float)
    return {
        "url_presence_only": calculate_metrics(labels, url_presence, 0.5),
        "http_scheme_only": calculate_metrics(labels, http_scheme, 0.5),
        "note": "Diagnostic baselines only; validation v3 includes URL-bearing safe messages.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible ZeroPhish email detection evaluation.")
    parser.add_argument("--meajor", type=Path, required=True)
    parser.add_argument("--validation", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--calibration-per-label-source", type=int, default=1000)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--bootstrap-replicates", type=int, default=500)
    parser.add_argument("--seed", type=int, default=20261205)
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    torch.set_num_threads(2)
    major, validation, metadata, manifest = load_datasets(args.meajor, args.validation, args.metadata)
    labels = validation["label"].to_numpy(dtype=int)
    calibration = calibration_sample(
        major, args.calibration_per_label_source, args.seed
    )

    tfidf = evaluate_tfidf_baseline(
        major, validation, labels, metadata, args.bootstrap_replicates, args.seed
    )
    url_rules = evaluate_url_rules(labels, validation, metadata)

    transformer_results = {}
    for registry in MODEL_REGISTRY:
        transformer_results[registry["key"]] = evaluate_transformer(
            registry, calibration, validation, labels, metadata,
            args.batch_size, args.max_length, args.bootstrap_replicates, args.seed,
        )

    result = {
        "schema_version": "1.0.0",
        "evaluation_status": "REPRODUCIBLE_DIAGNOSTIC",
        "performance_claims_allowed": False,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "repository_commit": os.getenv("GITHUB_SHA", "local-unpinned"),
        "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "device": "cpu",
            "batch_size": args.batch_size,
            "max_length": args.max_length,
            "bootstrap_replicates": args.bootstrap_replicates,
        },
        "datasets": manifest,
        "calibration_corpus": {
            "dataset": "MeAJOR",
            "sample_count": int(len(calibration)),
            "role": "Class-index diagnostic and threshold selection only; never final test.",
        },
        "external_holdout": {
            "dataset": "Phishing validation emails v3",
            "row_count": int(len(validation)),
            "cohort_counts": {str(k): int(v) for k, v in metadata["source_category"].value_counts().items()},
            "caveats": [
                "1,900 generated_v3 records are synthetic and grouped by template.",
                "100 original_v1 records have unverified provenance according to the data dictionary.",
                "The corpus contains short plain-text bodies only; no headers, attachments, or HTML.",
                "This is a stress-test holdout, not a representative production email distribution.",
            ],
        },
        "url_rule_baselines": url_rules,
        "tfidf_baseline": tfidf,
        "transformer_models": transformer_results,
        "model_card_conflicts": {
            "legacy_v2_1": "Model-card example maps class 1 to phishing_url, not phishing_email.",
            "candidate_v2_4_1": "Model-card example conflicts with the v2.0 dataset-card label mapping; class 1 is accepted only if MeAJOR calibration supports it.",
        },
    }

    (args.output_dir / "email_evaluation_results.json").write_text(
        json.dumps(result, indent=2, allow_nan=False), encoding="utf-8"
    )

    lines = [
        "# ZeroPhish — Reproducible Email Detection Evaluation",
        "",
        f"- Generated: {result['generated_at']}",
        f"- Commit: {result['repository_commit']}",
        f"- MeAJOR rows after exact deduplication: {manifest['meajor']['rows_after_deduplication']}",
        f"- External v3 holdout rows: {len(validation)}",
        "- Original v1 cohort provenance: unverified",
        "",
        "## URL-only diagnostic baselines",
        "",
        f"- URL presence accuracy: {url_rules['url_presence_only']['accuracy']:.4f}",
        f"- HTTP scheme accuracy: {url_rules['http_scheme_only']['accuracy']:.4f}",
        "",
        "## TF-IDF baseline",
        "",
    ]
    for cohort, values in tfidf["external_holdout"].items():
        metrics = values["metrics"]
        lines.append(
            f"- {cohort}: n={metrics['sample_count']}, accuracy={metrics['accuracy']:.4f}, "
            f"precision={metrics['precision']:.4f}, recall={metrics['recall']:.4f}, "
            f"F1={metrics['f1']:.4f}, FPR={metrics['false_positive_rate']}, FNR={metrics['false_negative_rate']}"
        )
    lines.extend(["", "## Transformer checkpoints", ""])
    for key, model in transformer_results.items():
        lines.append(f"### {key} — {model['model_id']} @ {model['revision']}")
        lines.append(
            f"- Mapping status: {model['mapping_status']}; expected class index "
            f"{model['email_phishing_class_index']}; calibration-best class "
            f"{model['best_class_index_on_meajor_calibration']}"
        )
        for cohort, values in model["external_holdout"]["threshold_0_50"].items():
            metrics = values["metrics"]
            lines.append(
                f"- {cohort} @ 0.50: n={metrics['sample_count']}, accuracy={metrics['accuracy']:.4f}, "
                f"precision={metrics['precision']:.4f}, recall={metrics['recall']:.4f}, "
                f"F1={metrics['f1']:.4f}, ROC-AUC={metrics['roc_auc']}, PR-AUC={metrics['pr_auc']}"
            )
        for cohort, values in model["external_holdout"]["threshold_calibrated_on_meajor"].items():
            metrics = values["metrics"]
            lines.append(
                f"- {cohort} @ MeAJOR-calibrated threshold {metrics['threshold']:.4f}: "
                f"accuracy={metrics['accuracy']:.4f}, precision={metrics['precision']:.4f}, "
                f"recall={metrics['recall']:.4f}, F1={metrics['f1']:.4f}, "
                f"FPR={metrics['false_positive_rate']}, FNR={metrics['false_negative_rate']}"
            )
        lines.append("")
    lines.extend([
        "## Interpretation limits",
        "",
        "- Model class mappings must be verified; public model-card examples conflict with dataset label documentation.",
        "- Thresholds are selected on MeAJOR calibration data, never on the v3 holdout.",
        "- Generated v3 messages are synthetic; template-cluster confidence intervals are reported.",
        "- The original_v1 cohort has unverified provenance and is reported separately.",
        "- CPU timings are benchmark measurements, not production API latency.",
        "- URLBERT/ONNX URL cascade results are not included; that path remains experimental and unmeasured.",
        "- Do not treat this report as production readiness or security certification.",
    ])
    (args.output_dir / "email_evaluation_report.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
