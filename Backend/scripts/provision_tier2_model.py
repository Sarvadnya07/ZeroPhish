"""Explicit, pinned provisioning script for the Tier 2 DistilBERT model.

This script separates model artifact installation from application runtime:
- Application runtime defaults to ``HF_MODEL_ALLOW_DOWNLOAD=false`` (DEF-02).
- CI and setup run this script explicitly to populate the local Hugging Face
  cache directory with an immutable model revision and verify integrity.

Usage:
    python scripts/provision_tier2_model.py --cache-dir ./models
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

DEFAULT_MODEL_ID = "cybersectony/phishing-email-detection-distilbert_v2.1"
DEFAULT_MODEL_REVISION = "e94292b10b4541660ef9b9c0be44937a2319eea0"
DEFAULT_WEIGHTS_FILE = "model.safetensors"
DEFAULT_WEIGHTS_SHA256 = "b094fc6cb10c9dd57d5a9e60a21254410fd4afa4c543ced8ec611bbc1bb241ef"
REQUIRED_FILES: List[str] = [
    "config.json",
    "model.safetensors",
    "tokenizer.json",
    "tokenizer_config.json",
]
ALLOW_PATTERNS: List[str] = [
    "config.json",
    "model.safetensors",
    "tokenizer.json",
    "tokenizer_config.json",
    "vocab.txt",
    "special_tokens_map.json",
]


def _repo_cache_dir(cache_dir: Path, model_id: str) -> Path:
    return cache_dir / f"models--{model_id.replace('/', '--')}"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_snapshot(
    snapshot_dir: Path,
    *,
    required_files: List[str],
    weights_file: str,
    expected_sha256: Optional[str],
) -> Dict[str, object]:
    missing = [name for name in required_files if not (snapshot_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(
            f"Missing required model file(s) in {snapshot_dir}: {', '.join(missing)}"
        )

    weights_path = snapshot_dir / weights_file
    actual_sha256 = _sha256_file(weights_path)
    if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
        raise ValueError(
            f"SHA-256 mismatch for {weights_file}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )

    # Validate config.json parses as a JSON object
    config_path = snapshot_dir / "config.json"
    config_data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config_data, dict):
        raise ValueError(f"Invalid config.json structure in {config_path}")

    return {
        "snapshot_dir": str(snapshot_dir),
        "weights_file": weights_file,
        "weights_bytes": weights_path.stat().st_size,
        "weights_sha256": actual_sha256,
        "sha256_verified": bool(expected_sha256),
        "files_present": sorted(p.name for p in snapshot_dir.iterdir() if p.is_file() or p.is_symlink()),
    }


def _write_main_ref(repo_dir: Path, revision: str) -> None:
    """Point refs/main to the verified immutable revision for offline loading."""
    refs_dir = repo_dir / "refs"
    refs_dir.mkdir(parents=True, exist_ok=True)
    main_ref = refs_dir / "main"
    main_ref.write_text(revision, encoding="utf-8")


def _verify_offline_load(model_id: str, cache_dir: Path) -> None:
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    AutoTokenizer.from_pretrained(model_id, cache_dir=str(cache_dir), local_files_only=True)
    AutoModelForSequenceClassification.from_pretrained(
        model_id, cache_dir=str(cache_dir), local_files_only=True
    )


def provision_model(
    *,
    model_id: str = DEFAULT_MODEL_ID,
    revision: str = DEFAULT_MODEL_REVISION,
    cache_dir: str | Path = "./models",
    weights_file: str = DEFAULT_WEIGHTS_FILE,
    expected_sha256: Optional[str] = DEFAULT_WEIGHTS_SHA256,
    skip_download: bool = False,
    verify_load: bool = True,
) -> Dict[str, object]:
    """Ensure the pinned model revision exists locally, verify integrity, and optionally test offline load."""
    from huggingface_hub import snapshot_download

    cache_path = Path(cache_dir).resolve()
    cache_path.mkdir(parents=True, exist_ok=True)

    repo_dir = _repo_cache_dir(cache_path, model_id)
    snapshot_dir = repo_dir / "snapshots" / revision
    downloaded = False

    try:
        info = _verify_snapshot(
            snapshot_dir,
            required_files=REQUIRED_FILES,
            weights_file=weights_file,
            expected_sha256=expected_sha256,
        )
    except FileNotFoundError:
        if skip_download:
            raise
        downloaded_path = snapshot_download(
            repo_id=model_id,
            revision=revision,
            cache_dir=str(cache_path),
            allow_patterns=ALLOW_PATTERNS,
        )
        downloaded = True
        snapshot_dir = Path(downloaded_path)
        info = _verify_snapshot(
            snapshot_dir,
            required_files=REQUIRED_FILES,
            weights_file=weights_file,
            expected_sha256=expected_sha256,
        )

    _write_main_ref(repo_dir, revision)

    if verify_load:
        _verify_offline_load(model_id, cache_path)

    return {
        "status": "ok",
        "model_id": model_id,
        "revision": revision,
        "cache_dir": str(cache_path),
        "downloaded": downloaded,
        "offline_load_verified": verify_load,
        **info,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision and verify the pinned Tier 2 DistilBERT model."
    )
    parser.add_argument(
        "--model-id",
        default=os.getenv("HF_MODEL_NAME", DEFAULT_MODEL_ID),
        help=f"Hugging Face model ID (default: {DEFAULT_MODEL_ID})",
    )
    parser.add_argument(
        "--revision",
        default=os.getenv("HF_MODEL_REVISION", DEFAULT_MODEL_REVISION),
        help=f"Immutable model commit SHA (default: {DEFAULT_MODEL_REVISION})",
    )
    parser.add_argument(
        "--cache-dir",
        default=os.getenv("HF_MODEL_CACHE_DIR", "./models"),
        help="Target Hugging Face cache directory (default: ./models)",
    )
    parser.add_argument(
        "--expected-sha256",
        default=DEFAULT_WEIGHTS_SHA256,
        help="Expected SHA-256 hex digest for model.safetensors",
    )
    parser.add_argument(
        "--skip-download",
        action="store_true",
        help="Fail instead of downloading if local snapshot is missing",
    )
    parser.add_argument(
        "--no-verify-load",
        action="store_true",
        help="Skip transformers offline load verification",
    )
    args = parser.parse_args(argv)

    try:
        result = provision_model(
            model_id=args.model_id,
            revision=args.revision,
            cache_dir=args.cache_dir,
            expected_sha256=args.expected_sha256 or None,
            skip_download=args.skip_download,
            verify_load=not args.no_verify_load,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "model_id": args.model_id,
                    "revision": args.revision,
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
