#!/usr/bin/env python3
"""
SecurAIty ML Training Pipeline

Trains a malware classifier on the EMBER dataset.
Exports to ONNX for on-device inference via the ort Rust crate.

Dataset: EMBER 2018 (https://github.com/elastic/ember)
Features: 2381-dim EMBER feature vector (PE file features)
Model: LightGBM → ONNX (fastest inference, smallest model)
Target: <10MB model, <5ms inference

Usage:
    # 1. Download EMBER dataset
    wget https://ember.elastic.co/ember_dataset_2018_2.tar.bz2
    tar xjf ember_dataset_2018_2.tar.bz2

    # 2. Install dependencies
    pip install -r requirements.txt

    # 3. Train and export
    python train.py --ember-path ./ember2018 --output ../models/

MIT License — SecurAIty
"""

import argparse
import json
import os
import sys
import time
import warnings
from pathlib import Path

import numpy as np

warnings.filterwarnings('ignore')

def check_dependencies():
    """Check all required packages are installed."""
    required = ['lightgbm', 'sklearn', 'onnx', 'skl2onnx', 'ember']
    missing = []
    for pkg in required:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        print(f"Missing packages: {', '.join(missing)}")
        print("Run: pip install -r requirements.txt")
        sys.exit(1)

def load_ember_data(ember_path: str):
    """Load EMBER 2018 training data."""
    import ember

    print(f"Loading EMBER data from {ember_path}...")
    X_train, y_train, X_test, y_test = ember.read_vectorized_features(
        ember_path,
        feature_version=2
    )

    # Filter out unlabeled samples (y == -1)
    labeled_train = y_train != -1
    X_train = X_train[labeled_train]
    y_train = y_train[labeled_train]

    labeled_test = y_test != -1
    X_test = X_test[labeled_test]
    y_test = y_test[labeled_test]

    print(f"Training set: {X_train.shape[0]:,} samples ({X_train.shape[1]} features)")
    print(f"Test set:     {X_test.shape[0]:,} samples")
    print(f"Malware (train): {y_train.sum():,} / {len(y_train):,} ({100*y_train.mean():.1f}%)")

    return X_train, y_train, X_test, y_test


def train_lightgbm(X_train, y_train, X_test, y_test):
    """Train LightGBM classifier. Best tradeoff: size/speed/accuracy."""
    import lightgbm as lgb
    from sklearn.metrics import roc_auc_score, accuracy_score, classification_report

    print("\nTraining LightGBM classifier...")
    print("Target: <10MB model, <5ms inference, >97% AUC")

    params = {
        # Accuracy
        'objective': 'binary',
        'metric': 'auc',
        'learning_rate': 0.05,
        'num_leaves': 512,
        'min_child_samples': 20,
        'feature_fraction': 0.8,
        'bagging_fraction': 0.8,
        'bagging_freq': 5,
        'reg_alpha': 0.1,
        'reg_lambda': 0.1,

        # Speed/size constraints (for on-device inference)
        'max_depth': 8,          # Depth limit → smaller model
        'n_estimators': 500,     # 500 trees is usually enough for EMBER

        # Performance
        'n_jobs': -1,
        'verbose': -1,
        'device': 'cpu',
    }

    # Use early stopping to prevent overfitting
    model = lgb.LGBMClassifier(**params)

    start_time = time.time()
    model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        eval_metric='auc',
        callbacks=[
            lgb.early_stopping(stopping_rounds=30, verbose=True),
            lgb.log_evaluation(period=50),
        ]
    )
    elapsed = time.time() - start_time
    print(f"\nTraining completed in {elapsed:.1f}s")

    # Evaluate
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    auc = roc_auc_score(y_test, y_prob)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nTest Results:")
    print(f"  AUC:      {auc:.4f}")
    print(f"  Accuracy: {acc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Clean', 'Malware']))

    return model


def train_xgboost(X_train, y_train, X_test, y_test):
    """Alternative: XGBoost (slightly slower, similar accuracy)."""
    import xgboost as xgb
    from sklearn.metrics import roc_auc_score

    print("\nTraining XGBoost classifier...")

    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        tree_method='hist',  # Faster training
        n_jobs=-1,
        eval_metric='auc',
        early_stopping_rounds=20,
        verbosity=1,
    )

    model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        verbose=50,
    )

    y_prob = model.predict_proba(X_test)[:, 1]
    auc = roc_auc_score(y_test, y_prob)
    print(f"XGBoost AUC: {auc:.4f}")

    return model


def export_to_onnx(model, feature_dim: int, output_path: str):
    """Export trained model to ONNX format for Rust ort inference."""
    from skl2onnx import convert_sklearn, to_onnx
    from skl2onnx.common.data_types import FloatTensorType
    import onnx
    from onnxmltools import convert_lightgbm
    from onnxmltools.utils import save_model

    print(f"\nExporting to ONNX: {output_path}")

    initial_type = [('input', FloatTensorType([None, feature_dim]))]

    # Convert LightGBM → ONNX
    onnx_model = convert_lightgbm(model, initial_types=initial_type, target_opset=12)
    save_model(onnx_model, output_path)

    # Verify and print model info
    model_size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"Model saved: {output_path}")
    print(f"Model size:  {model_size_mb:.2f} MB")

    if model_size_mb > 10:
        print(f"WARNING: Model size {model_size_mb:.1f}MB exceeds 10MB target!")
        print("Consider reducing n_estimators or max_depth")
    else:
        print(f"Model size within target (<10MB)")

    # Benchmark inference speed
    benchmark_inference(output_path, feature_dim)


def benchmark_inference(onnx_path: str, feature_dim: int):
    """Benchmark inference latency."""
    import onnxruntime as ort
    import time

    print("\nBenchmarking inference speed...")

    sess = ort.InferenceSession(onnx_path)
    input_name = sess.get_inputs()[0].name

    # Warm up
    dummy = np.random.randn(1, feature_dim).astype(np.float32)
    for _ in range(10):
        sess.run(None, {input_name: dummy})

    # Measure
    N = 1000
    start = time.perf_counter()
    for _ in range(N):
        sess.run(None, {input_name: dummy})
    elapsed = time.perf_counter() - start

    avg_ms = (elapsed / N) * 1000
    print(f"Average inference: {avg_ms:.2f}ms ({N} samples)")

    if avg_ms > 5:
        print(f"WARNING: {avg_ms:.1f}ms exceeds 5ms target!")
    else:
        print(f"Inference within target (<5ms)")


def train_anomaly_model(X_train, output_path: str):
    """
    Train a behavioral anomaly detector (unsupervised).
    Uses Isolation Forest — good for detecting novel/zero-day threats.
    """
    from sklearn.ensemble import IsolationForest
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType

    print("\nTraining anomaly detector (Isolation Forest)...")

    # Use only benign samples for anomaly baseline
    model = IsolationForest(
        n_estimators=100,
        max_samples=256,     # Small — fast inference
        contamination=0.01,  # 1% expected anomaly rate
        n_jobs=-1,
        random_state=42,
    )

    # Subsample for speed
    idx = np.random.choice(len(X_train), min(100_000, len(X_train)), replace=False)
    model.fit(X_train[idx])

    # Export to ONNX
    initial_type = [('input', FloatTensorType([None, X_train.shape[1]]))]
    onnx_model = convert_sklearn(model, initial_types=initial_type, target_opset=12)

    with open(output_path, 'wb') as f:
        f.write(onnx_model.SerializeToString())

    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"Anomaly model saved: {output_path} ({size_mb:.2f}MB)")


def main():
    parser = argparse.ArgumentParser(description='SecurAIty ML Training Pipeline')
    parser.add_argument('--ember-path', default='./ember2018', help='Path to EMBER dataset')
    parser.add_argument('--output', default='../models/', help='Output directory for models')
    parser.add_argument('--model', choices=['lightgbm', 'xgboost'], default='lightgbm')
    parser.add_argument('--skip-anomaly', action='store_true')
    args = parser.parse_args()

    check_dependencies()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load data
    X_train, y_train, X_test, y_test = load_ember_data(args.ember_path)
    feature_dim = X_train.shape[1]

    # Train classifier
    if args.model == 'lightgbm':
        model = train_lightgbm(X_train, y_train, X_test, y_test)
    else:
        model = train_xgboost(X_train, y_train, X_test, y_test)

    # Export classifier
    classifier_path = str(output_dir / 'classifier_v1.onnx')
    export_to_onnx(model, feature_dim, classifier_path)

    # Train + export anomaly detector
    if not args.skip_anomaly:
        anomaly_path = str(output_dir / 'anomaly_v1.onnx')
        train_anomaly_model(X_train[y_train == 0], anomaly_path)  # Benign-only baseline

    print("\nTraining complete!")
    print(f"Models saved to: {output_dir}")
    print("\nNext steps:")
    print("  1. Copy models to rules/ directory")
    print("  2. Rebuild agent: cargo build --release")
    print("  3. Test with: securaixty-agent --scan-file <test.exe>")


if __name__ == '__main__':
    main()
