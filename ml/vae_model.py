"""
ml/vae_model.py
---------------
VAE definition + inference helper used by the backend.

On import, attempts to load:
  - ml/vae_weights.pth  (trained weights)
  - ml/scaler.pkl       (MinMaxScaler + anomaly threshold)

If weights are not found (model not yet trained), falls back to random
weights and returns raw MSE * 100 as before. After running ml/train_vae.py
the anomaly scores will be properly calibrated (0-100 range).
"""

import os
import pickle
import torch
import torch.nn as nn

ML_DIR  = os.path.dirname(os.path.abspath(__file__))
WEIGHTS = os.path.join(ML_DIR, "vae_weights.pth")
SCALER  = os.path.join(ML_DIR, "scaler.pkl")


class VAE(nn.Module):
    def __init__(self, input_dim=5):
        super(VAE, self).__init__()
        self.fc1      = nn.Linear(input_dim, 16)
        self.fc2_mu   = nn.Linear(16, 4)
        self.fc2_logvar = nn.Linear(16, 4)
        self.fc3      = nn.Linear(4, 16)
        self.fc4      = nn.Linear(16, input_dim)

    def encode(self, x):
        h1 = torch.relu(self.fc1(x))
        return self.fc2_mu(h1), self.fc2_logvar(h1)

    def reparameterize(self, mu, logvar):
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        return mu + eps * std

    def decode(self, z):
        h3 = torch.relu(self.fc3(z))
        return self.fc4(h3)

    def forward(self, x):
        mu, logvar = self.encode(x)
        z = self.reparameterize(mu, logvar)
        return self.decode(z), mu, logvar


# ── Load model ────────────────────────────────────────────────────────────────
vae_model = VAE()

_trained = False
_scaler  = None
_threshold = None  # reconstruction-error threshold above which = anomaly

if os.path.exists(WEIGHTS):
    try:
        vae_model.load_state_dict(torch.load(WEIGHTS, weights_only=True))
        _trained = True
        print("[VAE] Trained weights loaded from", WEIGHTS)
    except Exception as e:
        print(f"[VAE] WARNING: could not load weights ({e}), using random init.")

if os.path.exists(SCALER):
    try:
        with open(SCALER, "rb") as f:
            meta = pickle.load(f)
        if isinstance(meta, dict) and "scaler" in meta:
            _scaler    = meta["scaler"]
            _threshold = meta.get("threshold", None)
            print(f"[VAE] Scaler loaded. Anomaly threshold = {_threshold:.6f}")
        else:
            # Legacy: bare scaler object (no threshold)
            _scaler = meta
            print("[VAE] Scaler loaded (no threshold metadata).")
    except Exception as e:
        print(f"[VAE] WARNING: could not load scaler ({e}).")

vae_model.eval()


def compute_anomaly_score(features: list) -> float:
    """
    Returns an anomaly score in the range [0, 100].

    If the model is trained:
      - Scale features with the fitted MinMaxScaler
      - Compute VAE reconstruction error
      - Map error to 0-100 using the calibrated threshold:
          score = min(100, (error / threshold) * 50)
        so a reconstruction error AT the threshold gives score ~50,
        and anything 2x the threshold gives ~100.

    If untrained (fallback):
      - Returns raw MSE * 100 (may be very large).
    """
    import numpy as np

    raw = list(features)  # [packet_size, payload_entropy, dns_query_rate,
                           #  inter_arrival_time, destination_ip_frequency]

    if _trained and _scaler is not None:
        try:
            import numpy as np
            scaled = _scaler.transform([raw])[0]
            x = torch.tensor(scaled, dtype=torch.float32).unsqueeze(0)
        except Exception:
            x = torch.tensor(raw, dtype=torch.float32).unsqueeze(0)
    else:
        x = torch.tensor(raw, dtype=torch.float32).unsqueeze(0)

    with torch.no_grad():
        recon_x, mu, logvar = vae_model(x)
        error = nn.functional.mse_loss(recon_x, x).item()

    if _trained and _threshold is not None and _threshold > 0:
        # Calibrated scoring: 50 at threshold, 100 at 2x threshold
        score = min(100.0, (error / _threshold) * 50.0)
    else:
        # Fallback: raw scale (will be large for untrained model)
        score = min(100.0, error * 100.0)

    return score
