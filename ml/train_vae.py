"""
ml/train_vae.py
---------------
Trains the VAE anomaly detector on the synthetic IoT-23-like dataset.

Strategy (standard for VAE-based anomaly detection):
  1. Load sample_iot23_like_dataset.csv
  2. Engineer the 5 features that the live simulator produces
  3. Fit a MinMaxScaler on NORMAL samples only
  4. Train the VAE on NORMAL samples only (so it learns 'what normal looks like')
  5. Save  ml/vae_weights.pth   (model weights)
          ml/scaler.pkl         (feature scaler)

After training, vae_model.py loads these files and anomaly scores will be
properly calibrated: low for normal traffic, high for attacks.
"""

import os
import sys
import pickle
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import classification_report, roc_auc_score

# ── Resolve paths ─────────────────────────────────────────────────────────────
ROOT     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(ROOT, "sample_iot23_like_dataset.csv")
ML_DIR   = os.path.dirname(os.path.abspath(__file__))
WEIGHTS  = os.path.join(ML_DIR, "vae_weights.pth")
SCALER   = os.path.join(ML_DIR, "scaler.pkl")

sys.path.insert(0, ROOT)
from ml.vae_model import VAE

# ── Hyper-parameters ──────────────────────────────────────────────────────────
EPOCHS      = 80
BATCH_SIZE  = 16
LR          = 1e-3
LATENT_DIM  = 4       # matches VAE architecture
KL_WEIGHT   = 0.001   # beta-VAE style; keep small so reconstruction dominates

# ── Feature engineering ───────────────────────────────────────────────────────
SUSPICIOUS_IPS = {"185.244.25.10", "91.214.124.77"}

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Map CSV columns -> the 5 features the live simulator produces.

    packet_size            <- bytes_sent  (already in matching scale 50-1500+)
    payload_entropy        <- payload_entropy  (direct)
    dns_query_rate         <- dns_queries  (integer count; normal 0-4, attack 10-30)
    inter_arrival_time     <- derived from timestamp diff (30 s for this dataset)
    destination_ip_frequency <- rolling 10-row count of unique dst_ips per device
                                (high = many new destinations = suspicious)
    """
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["device_id", "timestamp"]).reset_index(drop=True)

    # inter_arrival_time: seconds between consecutive packets from same device
    df["inter_arrival_time"] = (
        df.groupby("device_id")["timestamp"]
          .diff()
          .dt.total_seconds()
          .fillna(30.0)          # first packet of device gets dataset default (30 s)
    )
    # Clip to realistic range (some datasets have gaps)
    df["inter_arrival_time"] = df["inter_arrival_time"].clip(0.01, 120.0)

    # destination_ip_frequency: rolling unique-dst-ip count per device (window=10)
    def rolling_unique_dst(group, window=10):
        freqs = []
        ips = group["dst_ip"].tolist()
        for i in range(len(ips)):
            window_ips = ips[max(0, i - window + 1): i + 1]
            freqs.append(len(set(window_ips)))
        return freqs

    df["destination_ip_frequency"] = 0.0
    for dev, grp in df.groupby("device_id"):
        freqs = rolling_unique_dst(grp)
        df.loc[grp.index, "destination_ip_frequency"] = freqs

    feat_cols = [
        "bytes_sent",               # -> packet_size
        "payload_entropy",
        "dns_queries",              # -> dns_query_rate
        "inter_arrival_time",
        "destination_ip_frequency",
    ]
    return df[feat_cols + ["label"]].rename(columns={
        "bytes_sent":  "packet_size",
        "dns_queries": "dns_query_rate",
    })

# ── VAE loss ──────────────────────────────────────────────────────────────────
def vae_loss(recon_x, x, mu, logvar, kl_weight=KL_WEIGHT):
    recon_loss = nn.functional.mse_loss(recon_x, x, reduction="mean")
    kl_loss    = -0.5 * torch.mean(1 + logvar - mu.pow(2) - logvar.exp())
    return recon_loss + kl_weight * kl_loss, recon_loss, kl_loss

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  Aegis-MUD  |  VAE Training Script")
    print("=" * 60)

    # 1. Load dataset
    print(f"\n[1/6] Loading dataset: {CSV_PATH}")
    df_raw = pd.read_csv(CSV_PATH)
    print(f"      Rows: {len(df_raw)}  |  Columns: {list(df_raw.columns)}")

    # 2. Feature engineering
    print("[2/6] Engineering features ...")
    df = engineer_features(df_raw)
    FEATURE_COLS = ["packet_size", "payload_entropy", "dns_query_rate",
                    "inter_arrival_time", "destination_ip_frequency"]

    print(f"      Features: {FEATURE_COLS}")
    print(f"\n      Label distribution:\n{df['label'].value_counts().to_string()}")
    print(f"\n      Feature stats (all rows):")
    print(df[FEATURE_COLS].describe().round(3).to_string())

    # 3. Split normal / all
    normal_df = df[df["label"] == "normal"]
    all_X     = df[FEATURE_COLS].values.astype(np.float32)
    normal_X  = normal_df[FEATURE_COLS].values.astype(np.float32)
    all_y     = (df["label"] == "anomaly").astype(int).values

    print(f"\n[3/6] Fitting MinMaxScaler on {len(normal_X)} normal samples ...")
    scaler = MinMaxScaler(feature_range=(0, 1))
    scaler.fit(normal_X)

    normal_X_scaled = scaler.transform(normal_X).astype(np.float32)
    all_X_scaled    = scaler.transform(all_X).astype(np.float32)

    # Save scaler
    with open(SCALER, "wb") as f:
        pickle.dump(scaler, f)
    print(f"      Scaler saved -> {SCALER}")

    # 4. Build DataLoader from normal samples only
    tensor_data = torch.tensor(normal_X_scaled)
    loader      = DataLoader(TensorDataset(tensor_data), batch_size=BATCH_SIZE, shuffle=True)

    # 5. Train VAE
    print(f"\n[4/6] Training VAE for {EPOCHS} epochs ...")
    model     = VAE(input_dim=5)
    optimizer = torch.optim.Adam(model.parameters(), lr=LR)
    model.train()

    for epoch in range(1, EPOCHS + 1):
        total_loss = 0.0
        for (batch,) in loader:
            optimizer.zero_grad()
            recon, mu, logvar = model(batch)
            loss, r_loss, k_loss = vae_loss(recon, batch, mu, logvar)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()

        if epoch == 1 or epoch % 10 == 0 or epoch == EPOCHS:
            print(f"      Epoch {epoch:3d}/{EPOCHS}  |  loss: {total_loss/len(loader):.6f}")

    # Save weights
    torch.save(model.state_dict(), WEIGHTS)
    print(f"\n[5/6] Model weights saved -> {WEIGHTS}")

    # 6. Evaluate: compute reconstruction error on ALL rows, then threshold
    print("\n[6/6] Evaluating on full dataset ...")
    model.eval()
    all_tensor = torch.tensor(all_X_scaled)
    scores = []
    with torch.no_grad():
        for i in range(len(all_tensor)):
            x = all_tensor[i].unsqueeze(0)
            recon, mu, logvar = model(x)
            err = nn.functional.mse_loss(recon, x).item()
            scores.append(err)

    scores = np.array(scores)

    # Auto-threshold: mean + 2*std on normal samples
    normal_scores = scores[all_y == 0]
    threshold     = normal_scores.mean() + 2 * normal_scores.std()
    preds         = (scores > threshold).astype(int)

    print(f"\n      Reconstruction error stats (normal samples):")
    print(f"        mean  = {normal_scores.mean():.6f}")
    print(f"        std   = {normal_scores.std():.6f}")
    print(f"        threshold (mean+2std) = {threshold:.6f}")

    auc = roc_auc_score(all_y, scores)
    print(f"\n      ROC-AUC score : {auc:.4f}")
    print(f"\n      Classification report (threshold = {threshold:.4f}):")
    print(classification_report(all_y, preds, target_names=["normal", "anomaly"]))

    # Save threshold alongside scaler for use in inference
    with open(SCALER, "rb") as f:
        scaler_obj = pickle.load(f)
    meta = {"scaler": scaler_obj, "threshold": float(threshold)}
    with open(SCALER, "wb") as f:
        pickle.dump(meta, f)
    print(f"      Threshold ({threshold:.6f}) saved into scaler.pkl")

    print("\n" + "=" * 60)
    print("  Training complete!")
    print(f"  Weights : {WEIGHTS}")
    print(f"  Scaler  : {SCALER}")
    print("  Restart the backend to apply the trained model.")
    print("=" * 60)

if __name__ == "__main__":
    main()
