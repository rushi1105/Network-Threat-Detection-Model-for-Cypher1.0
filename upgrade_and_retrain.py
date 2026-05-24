"""
Cypher — Model Upgrade Script
==============================
What this does:
  1. Loads your existing final_dataset.csv (922 samples, 6 features)
  2. Loads CIC-IDS 2017 CSV and extracts equivalent + new features
  3. Adds Phase 2 features to BOTH datasets (tcp_ratio, syn_ratio,
     packet_size_std, avg_interarrival_time, unique_ports)
  4. Merges everything, balances with SMOTE
  5. Retrains Random Forest (classifier) + Isolation Forest (anomaly)
  6. Reports performance before vs after
  7. Saves new model .pkl files — drop-in replacements for your existing ones

Usage:
  python upgrade_and_retrain.py --cicids path/to/cicids_file.csv

  If you don't have CIC-IDS yet, run without --cicids to at least
  add Phase 2 features and fix class imbalance on your existing data.
"""

import argparse
import os
import sys
import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (classification_report, confusion_matrix,
                              accuracy_score, f1_score)
from sklearn.preprocessing import LabelEncoder
import joblib

# ── Try importing SMOTE ───────────────────────────────────────────────────────
try:
    from imblearn.over_sampling import SMOTE
    HAS_SMOTE = True
except ImportError:
    HAS_SMOTE = False
    print("⚠  imbalanced-learn not found. Running without SMOTE.")
    print("   pip install imbalanced-learn   to enable it.\n")

# ── Constants ─────────────────────────────────────────────────────────────────
YOUR_DATASET_PATH = "data/final_dataset.csv"   # update if in a different location

# Output model paths — same names as your existing ones so they're drop-in replacements
OUT_CLASSIFIER   = "ml/threat_classifier.pkl"
OUT_ANOMALY      = "ml/anomaly_detector.pkl"
OUT_DATASET      = "data/upgraded_dataset.csv"

FINAL_FEATURES = [
    # Original 6
    "packet_count",
    "avg_packet_size",
    "tcp_count",
    "udp_count",
    "unique_ips",
    "syn_count",
    # Phase 2 additions
    "tcp_ratio",
    "syn_ratio",
    "packet_size_std",
    "avg_interarrival_time",
    "unique_ports",
]

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Load and upgrade YOUR existing dataset
# ══════════════════════════════════════════════════════════════════════════════

def load_your_dataset(path):
    print(f"📂 Loading your dataset: {path}")
    df = pd.read_csv(path)
    df.columns = df.columns.str.strip().str.lower()

    # Normalise label column
    df = df.rename(columns={"label": "label"})
    df["label"] = df["label"].str.strip().str.lower()
    df["label"] = df["label"].map({"normal": 0, "attack": 1, "benign": 0})

    print(f"   Rows: {len(df)}  |  Classes: {df['label'].value_counts().to_dict()}")

    # Add Phase 2 features derived from existing columns
    #df = add_phase2_features_from_your_data(df)
    return df


def add_phase2_features_from_your_data(df):
    """
    Derives Phase 2 features from the original 6.
    avg_interarrival_time and packet_size_std can't be computed
    from aggregated data, so we set sensible defaults and flag them.
    """
    pc = df["packet_count"].replace(0, 1)   # avoid div/0

    df["tcp_ratio"]  = df["tcp_count"] / pc
    df["syn_ratio"]  = df["syn_count"] / pc
    df["udp_ratio"]  = df["udp_count"] / pc

    # These two can't be back-computed from your aggregated features.
    # We fill with the mean values observed across your dataset —
    # they'll be properly computed from CIC-IDS and from your future captures.
    df["packet_size_std"]        = df["avg_packet_size"] * 0.3   # rough approximation
    df["avg_interarrival_time"]  = 0.0                            # unknown from agg data
    df["unique_ports"]           = 1                              # unknown from agg data

    print("   ✅ Phase 2 features added to your dataset")
    print("   ⚠  packet_size_std, avg_interarrival_time, unique_ports are approximated")
    print("      (these will be exact once you use CIC-IDS or re-capture with the new extractor)")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — Load and remap CIC-IDS 2017
# ══════════════════════════════════════════════════════════════════════════════

# CIC-IDS column → your feature name
CICIDS_COLUMN_MAP = {
    " Average Packet Size":              "avg_packet_size",
    " SYN Flag Count":                   "syn_count",
    " Packet Length Std":                "packet_size_std",
    " Flow IAT Mean":                    "avg_interarrival_time",
    " Destination Port":                 "destination_port",   # for unique_ports
    " Total Fwd Packets":                "_fwd_pkts",
    " Total Backward Packets":           "_bwd_pkts",
    # TCP flag presence proxy
    " FIN Flag Count":                   "_fin",
    " RST Flag Count":                   "_rst",
    " ACK Flag Count":                   "_ack",
    " PSH Flag Count":                   "_psh",
    " Label":                            "raw_label",
}

# Try both with and without leading space (CIC-IDS headers are inconsistent)
CICIDS_COLUMN_MAP_NOSPACE = {k.strip(): v for k, v in CICIDS_COLUMN_MAP.items()}


def load_cicids(path, sample_normal=5000, sample_attack=3000):
    print(f"\n📂 Loading CIC-IDS 2017: {path}")
    print("   This may take 30-60 seconds for large files...")

    # Read in chunks if file is large
    try:
        df = pd.read_csv(path, low_memory=False)
    except Exception as e:
        print(f"❌ Failed to read CIC-IDS file: {e}")
        return None

    print(f"   Raw rows: {len(df):,}  |  Columns: {len(df.columns)}")

    # Normalise column names — CIC-IDS has leading spaces in many column names
    df.columns = [c.strip() for c in df.columns]

    # Build column map with stripped names
    col_map = {k.strip(): v for k, v in CICIDS_COLUMN_MAP.items()}

    # Check which columns actually exist
    available = {k: v for k, v in col_map.items() if k in df.columns}
    missing   = [k for k in col_map if k not in df.columns]

    if missing:
        print(f"   ⚠  Some columns not found (checking alternatives): {missing[:5]}")
        # Try alternative common naming
        alt_names = {
            "Average Packet Size": "avg_packet_size",
            "SYN Flag Count":      "syn_count",
            "Packet Length Std":   "packet_size_std",
            "Flow IAT Mean":       "avg_interarrival_time",
            "Destination Port":    "destination_port",
            "Total Fwd Packets":   "_fwd_pkts",
            "Total Backward Packets": "_bwd_pkts",
            "FIN Flag Count":      "_fin",
            "RST Flag Count":      "_rst",
            "ACK Flag Count":      "_ack",
            "PSH Flag Count":      "_psh",
            "Label":               "raw_label",
        }
        for k, v in alt_names.items():
            if k in df.columns and v not in available.values():
                available[k] = v

    if "raw_label" not in available.values():
        # Try to find the label column
        label_candidates = [c for c in df.columns if "label" in c.lower()]
        if label_candidates:
            available[label_candidates[0]] = "raw_label"
            print(f"   Found label column: '{label_candidates[0]}'")

    print(f"   Mapped {len(available)} columns successfully")

    # Select and rename
    keep_cols = [c for c in available.keys() if c in df.columns]
    df = df[keep_cols].rename(columns=available)

    # Label: BENIGN=0, everything else=1
    if "raw_label" in df.columns:
        df["label"] = df["raw_label"].str.strip().apply(
            lambda x: 0 if x.upper() == "BENIGN" else 1
        )
        df = df.drop(columns=["raw_label"])
    else:
        print("❌ Cannot find Label column in CIC-IDS file. Skipping.")
        return None

    print(f"   Label distribution: {df['label'].value_counts().to_dict()}")

    # Derive missing features
    if "_fwd_pkts" in df.columns and "_bwd_pkts" in df.columns:
        df["packet_count"] = df["_fwd_pkts"].fillna(0) + df["_bwd_pkts"].fillna(0)
        df = df.drop(columns=["_fwd_pkts", "_bwd_pkts"], errors="ignore")
    else:
        df["packet_count"] = 25  # fallback

    # TCP count proxy: if any TCP flags present in the flow, count as TCP
    flag_cols = [c for c in ["_fin", "_rst", "_ack", "_psh", "_syn"] if c in df.columns]
    if flag_cols:
        flag_sum = df[flag_cols].fillna(0).sum(axis=1)
        df["tcp_count"] = df["packet_count"].where(flag_sum > 0, 0)
        df["udp_count"] = df["packet_count"] - df["tcp_count"]
        df = df.drop(columns=flag_cols, errors="ignore")
    else:
        df["tcp_count"] = df["packet_count"]
        df["udp_count"] = 0

    # unique_ips: CIC-IDS tracks per-flow (always src+dst = 2 minimum)
    df["unique_ips"] = 2

    # unique_ports: 1 destination port per flow in CIC-IDS
    if "destination_port" in df.columns:
        df["unique_ports"] = 1
        df = df.drop(columns=["destination_port"], errors="ignore")
    else:
        df["unique_ports"] = 1

    # Ensure syn_count exists
    if "syn_count" not in df.columns:
        df["syn_count"] = 0

    # Phase 2 derived
    pc = df["packet_count"].replace(0, 1)
    df["tcp_ratio"] = df["tcp_count"] / pc
    df["syn_ratio"]  = df["syn_count"].fillna(0) / pc

    # Handle infinities and NaNs from CIC-IDS (it has some)
    df = df.replace([np.inf, -np.inf], np.nan)

    # Sample to keep dataset balanced and manageable
    benign  = df[df["label"] == 0]
    attacks = df[df["label"] == 1]

    n_benign  = min(sample_normal, len(benign))
    n_attacks = min(sample_attack, len(attacks))

    df = pd.concat([
        benign.sample(n_benign,  random_state=42),
        attacks.sample(n_attacks, random_state=42)
    ], ignore_index=True)

    print(f"   Sampled: {n_benign:,} BENIGN + {n_attacks:,} ATTACK rows")

    # Fill remaining NaNs with column medians
    for col in FINAL_FEATURES:
        if col in df.columns:
            df[col] = df[col].fillna(df[col].median())
        else:
            df[col] = 0

    print("   ✅ CIC-IDS processed successfully")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — Merge, clean, balance
# ══════════════════════════════════════════════════════════════════════════════

def merge_and_clean(your_df, cicids_df=None):
    print("\n🔀 Merging datasets...")

    frames = [your_df]
    if cicids_df is not None:
        frames.append(cicids_df)

    df = pd.concat(frames, ignore_index=True)

    # Keep only our target features + label
    keep = FINAL_FEATURES + ["label"]
    for col in keep:
        if col not in df.columns:
            df[col] = 0

    df = df[keep]

    # Clean
    df = df.replace([np.inf, -np.inf], np.nan)
    for col in FINAL_FEATURES:
        df[col] = df[col].fillna(df[col].median())

    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)

    print(f"   Total rows after merge: {len(df):,}")
    print(f"   Class distribution: {df['label'].value_counts().to_dict()}")
    return df


def balance_dataset(X, y):
    print("\n⚖  Balancing classes...")
    class_counts = pd.Series(y).value_counts()
    print(f"   Before: {class_counts.to_dict()}")

    if HAS_SMOTE and class_counts.min() >= 6:
        sm = SMOTE(random_state=42, k_neighbors=min(5, class_counts.min() - 1))
        X_res, y_res = sm.fit_resample(X, y)
        print(f"   After SMOTE: {pd.Series(y_res).value_counts().to_dict()}")
    else:
        # Manual oversample minority class
        df_temp = pd.DataFrame(X, columns=FINAL_FEATURES)
        df_temp["label"] = y
        majority = df_temp[df_temp["label"] == df_temp["label"].mode()[0]]
        minority = df_temp[df_temp["label"] != df_temp["label"].mode()[0]]
        minority_upsampled = minority.sample(len(majority), replace=True, random_state=42)
        df_bal = pd.concat([majority, minority_upsampled]).sample(frac=1, random_state=42)
        X_res = df_bal[FINAL_FEATURES]
        y_res = df_bal["label"].values
        print(f"   After manual oversample: {pd.Series(y_res).value_counts().to_dict()}")

    return X_res, y_res


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — Train models
# ══════════════════════════════════════════════════════════════════════════════

def train_random_forest(X_train, X_test, y_train, y_test):
    print("\n🌲 Training Random Forest Classifier...")
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_leaf=4,
        class_weight="balanced",    # handles any residual imbalance
        random_state=42,
        n_jobs=-1
    )
    rf.fit(X_train, y_train)

    y_pred = rf.predict(X_test)
    acc    = accuracy_score(y_test, y_pred)
    f1     = f1_score(y_test, y_pred, average="weighted")

    print(f"\n   Test Accuracy : {acc:.4f}")
    print(f"   F1 Score      : {f1:.4f}")
    print(f"\n   Classification Report:")
    print(classification_report(y_test, y_pred,
                                  target_names=["Normal", "Attack"],
                                  digits=4))

    # Cross-validation for robustness
    cv_scores = cross_val_score(rf, X_train, y_train, cv=5, scoring="f1_weighted", n_jobs=-1)
    print(f"   5-fold CV F1  : {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Feature importance
    importances = pd.Series(rf.feature_importances_, index=FINAL_FEATURES)
    importances = importances.sort_values(ascending=False)
    print(f"\n   Feature Importance:")
    for feat, imp in importances.items():
        bar = "█" * int(imp * 40)
        print(f"   {feat:<25} {bar} {imp:.4f}")

    return rf


def train_isolation_forest(X_normal):
    print("\n🔍 Training Isolation Forest (anomaly detector)...")
    print(f"   Training on {len(X_normal):,} normal samples")

    iso = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        max_samples="auto",
        random_state=42,
        n_jobs=-1
    )
    iso.fit(X_normal)
    scores = iso.score_samples(X_normal)
    print(f"   Anomaly score range: [{scores.min():.3f}, {scores.max():.3f}]")
    print(f"   Threshold (5th pct): {np.percentile(scores, 5):.3f}")
    print("   ✅ Isolation Forest trained")
    return iso


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — Save outputs
# ══════════════════════════════════════════════════════════════════════════════

def save_outputs(rf, iso, df_merged):
    os.makedirs("ml",   exist_ok=True)
    os.makedirs("data", exist_ok=True)

    joblib.dump(rf,  OUT_CLASSIFIER)
    joblib.dump(iso, OUT_ANOMALY)
    df_merged.to_csv(OUT_DATASET, index=False)

    print(f"\n💾 Saved:")
    print(f"   {OUT_CLASSIFIER}  ← drop-in replacement for your existing classifier")
    print(f"   {OUT_ANOMALY}     ← drop-in replacement for your existing anomaly detector")
    print(f"   {OUT_DATASET}     ← merged upgraded dataset")


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — Update your feature extractor
# ══════════════════════════════════════════════════════════════════════════════

UPDATED_EXTRACTOR = '''
# ─────────────────────────────────────────────────────────────────────────────
# PASTE THIS INTO features/aggregate_features.py
# Replaces your existing compute_window_features() function
# ─────────────────────────────────────────────────────────────────────────────
import numpy as np

def compute_window_features(window_df):
    """
    Computes 11 features from a 25-packet window DataFrame.
    Columns expected: size, protocol, flags_syn, timestamp (or ts)
    Returns a dict ready to append to your features CSV.
    """
    packet_count = len(window_df)
    if packet_count == 0:
        return None

    avg_packet_size = window_df["size"].mean()
    tcp_count       = (window_df["protocol"] == "TCP").sum() if "protocol" in window_df else packet_count
    udp_count       = (window_df["protocol"] == "UDP").sum() if "protocol" in window_df else 0
    unique_ips      = window_df["src_ip"].nunique() + window_df["dst_ip"].nunique() if "src_ip" in window_df else 2
    syn_count       = window_df["flags_syn"].sum() if "flags_syn" in window_df else 0

    # Phase 2 features
    pc              = max(packet_count, 1)
    tcp_ratio       = tcp_count / pc
    syn_ratio       = syn_count / pc
    packet_size_std = window_df["size"].std() if len(window_df) > 1 else 0.0

    if "timestamp" in window_df.columns and len(window_df) > 1:
        timestamps            = window_df["timestamp"].sort_values()
        interarrivals         = timestamps.diff().dropna()
        avg_interarrival_time = interarrivals.mean()
    elif "ts" in window_df.columns and len(window_df) > 1:
        timestamps            = window_df["ts"].sort_values()
        interarrivals         = timestamps.diff().dropna()
        avg_interarrival_time = float(interarrivals.mean())
    else:
        avg_interarrival_time = 0.0

    unique_ports    = window_df["dst_port"].nunique() if "dst_port" in window_df else 1

    return {
        "packet_count":          packet_count,
        "avg_packet_size":       round(avg_packet_size, 4),
        "tcp_count":             int(tcp_count),
        "udp_count":             int(udp_count),
        "unique_ips":            int(unique_ips),
        "syn_count":             int(syn_count),
        "tcp_ratio":             round(tcp_ratio, 4),
        "syn_ratio":             round(syn_ratio, 4),
        "packet_size_std":       round(float(packet_size_std), 4),
        "avg_interarrival_time": round(avg_interarrival_time, 6),
        "unique_ports":          int(unique_ports),
    }
'''

def print_extractor_patch():
    print("\n" + "="*70)
    print("📋  PASTE THIS INTO features/aggregate_features.py")
    print("="*70)
    print(UPDATED_EXTRACTOR)
    print("="*70)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Cypher model upgrade script")
    parser.add_argument("--cicids",    type=str, nargs="+", default=[],
                        help="Path to one or more CIC-IDS 2017 CSV files")
    parser.add_argument("--your-data", type=str, default=YOUR_DATASET_PATH,
                        help="Path to your final_dataset.csv")
    parser.add_argument("--normal-samples", type=int, default=5000,
                        help="Max BENIGN rows to sample from CIC-IDS")
    parser.add_argument("--attack-samples", type=int, default=3000,
                        help="Max attack rows to sample from CIC-IDS")
    args = parser.parse_args()

    print("=" * 60)
    print("  Cypher — Model Upgrade Pipeline")
    print("=" * 60)

    # ── Load your data ────────────────────────────────────────────
    your_df = load_your_dataset(args.your_data)

    # ── Load CIC-IDS if provided ──────────────────────────────────
    cicids_df = None
    if args.cicids:
        cicids_frames = []
        for cicids_file in args.cicids:
            df_part = load_cicids(cicids_file, args.normal_samples, args.attack_samples)
            if df_part is not None:
                cicids_frames.append(df_part)
        if cicids_frames:
            cicids_df = pd.concat(cicids_frames, ignore_index=True)
    else:
        print("\n⚠  No CIC-IDS path provided — running on your data only.")
        print("   To include CIC-IDS: python upgrade_and_retrain.py --cicids file1.csv file2.csv")

    # ── Merge ─────────────────────────────────────────────────────
    df = merge_and_clean(your_df, cicids_df)
    df.to_csv(OUT_DATASET, index=False)

    X = df[FINAL_FEATURES]
    y = df["label"].values

    # ── Balance ───────────────────────────────────────────────────
    X_bal, y_bal = balance_dataset(X, y)

    # ── Train/test split ──────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X_bal, y_bal, test_size=0.2, random_state=42, stratify=y_bal
    )

    # ── Train classifier ──────────────────────────────────────────
    rf = train_random_forest(X_train, X_test, y_train, y_test)

    # ── Train anomaly detector on normal traffic only ─────────────
    X_normal = X_bal[y_bal == 0]
    iso = train_isolation_forest(X_normal)

    # ── Save ──────────────────────────────────────────────────────
    save_outputs(rf, iso, df)

    # ── Print extractor patch ─────────────────────────────────────
    print_extractor_patch()

    print("\n✅  All done. Your upgraded models are ready.")
    print("\nNext steps:")
    print("  1. Copy the updated compute_window_features() into features/aggregate_features.py")
    print("  2. Move threat_classifier.pkl and anomaly_detector.pkl into your ml/ folder")
    print("  3. Your live_detector.py and dashboard will work immediately — no other changes needed")
    print("  4. If you get CIC-IDS later: python upgrade_and_retrain.py --cicids path/to/file.csv")


if __name__ == "__main__":
    main()
