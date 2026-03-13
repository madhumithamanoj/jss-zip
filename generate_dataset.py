# Generate a small synthetic IoT telemetry dataset similar to IoT-23 (for demo / ML testing)
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import os

random.seed(42)
np.random.seed(42)

rows = 200
start_time = datetime(2026, 1, 1, 8, 0, 0)

devices   = ["cam_01", "cam_02", "thermo_01", "lock_01", "sensor_01"]
protocols = ["TCP", "UDP", "DNS", "HTTP", "HTTPS"]
normal_ips     = ["34.120.10.5", "52.10.22.1", "18.205.93.2"]
suspicious_ips = ["185.244.25.10", "91.214.124.77"]

data = []

for i in range(rows):
    ts     = start_time + timedelta(seconds=i * 30)
    device = random.choice(devices)

    if random.random() < 0.15:          # ~15 % anomalies
        dst        = random.choice(suspicious_ips)
        bytes_sent = np.random.randint(5000, 20000)
        entropy    = round(np.random.uniform(6.5, 8.0), 2)
        label      = "anomaly"
    else:
        dst        = random.choice(normal_ips)
        bytes_sent = np.random.randint(100, 1500)
        entropy    = round(np.random.uniform(3.0, 5.5), 2)
        label      = "normal"

    row = {
        "timestamp"       : ts,
        "device_id"       : device,
        "src_ip"          : "192.168.1." + str(random.randint(2, 50)),
        "dst_ip"          : dst,
        "protocol"        : random.choice(protocols),
        "bytes_sent"      : int(bytes_sent),
        "bytes_received"  : int(np.random.randint(100, 3000)),
        "dns_queries"     : int(np.random.randint(0, 5)),
        "payload_entropy" : float(entropy),
        "label"           : label,
    }
    data.append(row)

df = pd.DataFrame(data)

# ── Save to the project folder (Windows-safe path) ──────────────────────────
out_dir  = os.path.dirname(os.path.abspath(__file__))
out_path = os.path.join(out_dir, "sample_iot23_like_dataset.csv")
df.to_csv(out_path, index=False)

# ── Quick stats ──────────────────────────────────────────────────────────────
print(f"\n[OK] Dataset saved to: {out_path}")
print(f"    Rows   : {len(df)}")
print(f"    Columns: {list(df.columns)}")
print(f"\nLabel distribution:")
print(df['label'].value_counts().to_string())
print(f"\nPer-device breakdown:")
print(df.groupby(['device_id','label']).size().unstack(fill_value=0).to_string())
print(f"\nSample rows:")
print(df.head(5).to_string(index=False))
