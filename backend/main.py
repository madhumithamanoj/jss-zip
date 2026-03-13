from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from typing import List, Dict, Any
import asyncio
import sys
import os

# Adjust path to import ml and simulator
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from simulator.generator import simulator, DEVICES, DEVICE_MAP
from ml.vae_model import compute_anomaly_score
from ml.drift import DriftDetector
from ml.trust import compute_trust_score, get_risk_level
from ml.explain import generate_evidence

@asynccontextmanager
async def lifespan(app: FastAPI):
    asyncio.create_task(background_telemetry())
    yield

app = FastAPI(title="Aegis-MUD Backend", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global State
devices_state = {
    dev: {
        "name": DEVICE_MAP[dev]["name"],
        "type": DEVICE_MAP[dev]["type"],
        "trust_score": 100, 
        "risk_level": "Trusted", 
        "evidence": [], 
        "alerts": [], 
        "drift_severity": 0.0, 
        "anomaly_score": 0.0, 
        "is_attack": False
    } for dev in DEVICES
}
drift_detectors = {dev: DriftDetector() for dev in DEVICES}
telemetry_history = []

def process_telemetry():
    data = simulator.generate_telemetry()
    for t in data:
        dev_id = t["device_id"]
        features = [t["packet_size"], t["payload_entropy"], t["dns_query_rate"], t["inter_arrival_time"], t["destination_ip_frequency"]]
        
        # 1. Anomaly Score
        anomaly_score = compute_anomaly_score(features)
        
        # 2. Drift Detection
        drift_severity, kl_drift, ph_drift = drift_detectors[dev_id].update(anomaly_score)
        
        # 3. Policy violations / Evidence
        evidence = generate_evidence(t)
        violations_count = len(evidence)
        
        if ph_drift:
            evidence.append("Distribution Drift Detected (Page-Hinkley)")
        if kl_drift > 1.0:
            evidence.append("Behavioral Distribution Shift (KL Divergence)")
            
        # 4. Trust Score
        t_score = compute_trust_score(anomaly_score, drift_severity, violations_count)
        r_level = get_risk_level(t_score)
        
        # Update state
        devices_state[dev_id].update({
            "trust_score": t_score,
            "risk_level": r_level,
            "evidence": evidence,
            "drift_severity": drift_severity,
            "anomaly_score": anomaly_score,
            "is_attack": t["is_attack_simulated"]
        })
        
        # History limits
        t_hist = {**t, "trust_score": t_score, "anomaly_score": anomaly_score}
        telemetry_history.append(t_hist)
        
    if len(telemetry_history) > 500:
        del telemetry_history[:100]

async def background_telemetry():
    while True:
        process_telemetry()
        await asyncio.sleep(2)


@app.post("/simulate_attack")
async def simulate_attack(enable: bool = Query(...)):
    simulator.enable_attack_mode(enable)
    return {"attack_mode": enable}

@app.get("/telemetry")
async def get_telemetry():
    return {"history": telemetry_history[-50:]}

@app.get("/devices")
async def get_devices():
    return devices_state

@app.get("/trust-score/{device_id}")
async def get_trust_score(device_id: str):
    if device_id in devices_state:
        return devices_state[device_id]
    return {"error": "Device not found"}

@app.get("/alerts")
async def get_alerts():
    alerts = []
    for dev, state in devices_state.items():
        if state["trust_score"] < 60:
            alerts.append({
                "device_id": dev, 
                "name": state.get("name", dev),
                "type": state.get("type", "Unknown"),
                "risk_level": state["risk_level"], 
                "evidence": state["evidence"]
            })
    return {"alerts": alerts}

# ── Remediation Knowledge Base ─────────────────────────────────────────────
REMEDIATION_MAP = {
    "Payload entropy increased": {
        "severity": "high",
        "threat": "Possible Data Exfiltration / Encrypted Malware C2",
        "steps": [
            "Isolate the device from the network immediately and quarantine it.",
            "Inspect outbound traffic using a packet capture tool (Wireshark / tcpdump).",
            "Check device firmware for unauthorized modifications or rootkits.",
            "Review all running processes — terminate unknown processes.",
            "Rotate all credentials (API keys, passwords) for this device.",
            "Re-flash firmware from a verified, trusted source.",
            "Apply allowlist-based firewall rules to restrict outbound destinations.",
        ],
    },
    "New destination IP detected": {
        "severity": "high",
        "threat": "Possible C2 Beaconing / Lateral Movement",
        "steps": [
            "Block the new destination IP at the firewall / gateway level immediately.",
            "Cross-reference the IP with threat intelligence feeds (VirusTotal, AbuseIPDB).",
            "Audit the device's network policy — enforce IP allowlisting.",
            "Enable geo-blocking if the IP resolves to an unexpected region.",
            "Check for DNS resolution changes — ensure no DNS hijacking has occurred.",
        ],
    },
    "DNS query rate abnormal": {
        "severity": "critical",
        "threat": "DNS Tunneling / C2 Over DNS",
        "steps": [
            "Apply per-device DNS rate limiting at the resolver or firewall.",
            "Inspect DNS query payloads for encoded data (Base64, hex subdomains).",
            "Switch to a DNS security service (Cisco Umbrella, Cloudflare Gateway).",
            "Restrict the device to use only an internal DNS resolver.",
            "Review queried domains for unusually long or random-looking subdomains.",
            "If confirmed tunneling: isolate, collect forensic image, re-provision from scratch.",
        ],
    },
    "Unusually large packet size": {
        "severity": "high",
        "threat": "Data Exfiltration / Protocol Abuse",
        "steps": [
            "Apply traffic shaping rules to cap maximum allowed packet sizes.",
            "Enable Deep Packet Inspection (DPI) to identify transmitted data.",
            "Check application-layer protocols for unauthorized protocol usage.",
            "Inspect device storage/memory for staged exfiltration data.",
            "Review scheduled tasks or cron jobs for automated transfer scripts.",
            "Segment the device into a restricted VLAN until root cause is found.",
        ],
    },
    "Suspiciously fast inter-arrival time": {
        "severity": "medium",
        "threat": "DoS Flooding / Scripted Bot Activity",
        "steps": [
            "Enable rate limiting at the network gateway for this device.",
            "Check for open remote access interfaces (Telnet, SSH, HTTP).",
            "Verify device configuration matches its known-good baseline snapshot.",
            "Update device firmware to patch known DoS vulnerabilities.",
            "Implement traffic policing — drop packets exceeding inter-arrival threshold.",
            "Inspect processes for automation scripts (Python loops, shell scripts).",
        ],
    },
    "Distribution Drift Detected (Page-Hinkley)": {
        "severity": "medium",
        "threat": "Behavioral Drift — Outside Normal Baseline",
        "steps": [
            "Compare current behavior profile against the original baseline snapshot.",
            "Check for recent firmware updates or configuration changes.",
            "Restart device in a controlled manner and monitor if behavior normalizes.",
            "If drift persists, re-provision the device with a clean configuration.",
            "Update the baseline model once the device is confirmed clean.",
        ],
    },
    "Behavioral Distribution Shift (KL Divergence)": {
        "severity": "high",
        "threat": "Long-term Behavioral Anomaly — Potential Compromise",
        "steps": [
            "Perform a full forensic audit — review all logs, changes, and network activity.",
            "Check for persistence mechanisms: startup scripts, modified init files, cron jobs.",
            "Compare current traffic patterns with pre-drift captures for root-cause analysis.",
            "Only update ML model baseline after device is verified clean.",
            "Increase monitoring frequency — reduce telemetry polling interval.",
            "Escalate to your SOC team — this severity warrants manual investigation.",
        ],
    },
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

def build_remediation(evidence: list) -> list:
    steps = []
    for ev in evidence:
        if ev in REMEDIATION_MAP:
            steps.append({"evidence": ev, **REMEDIATION_MAP[ev]})
    steps.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "low"), 9))
    return steps

@app.get("/remediation/{device_id}")
async def get_remediation(device_id: str):
    if device_id not in devices_state:
        return {"error": "Device not found"}
    state = devices_state[device_id]
    return {
        "device_id": device_id,
        "name": state.get("name", device_id),
        "type": state.get("type", "Unknown"),
        "trust_score": state["trust_score"],
        "risk_level": state["risk_level"],
        "requires_action": state["trust_score"] < 60,
        "remediations": build_remediation(state["evidence"]),
    }

@app.get("/remediation")
async def get_all_remediations():
    """Returns remediation steps for all devices currently below the trust threshold."""
    result = []
    for dev, state in devices_state.items():
        if state["trust_score"] < 60:
            result.append({
                "device_id": dev,
                "name": state.get("name", dev),
                "type": state.get("type", "Unknown"),
                "trust_score": state["trust_score"],
                "risk_level": state["risk_level"],
                "remediations": build_remediation(state["evidence"]),
            })
    result.sort(key=lambda x: x["trust_score"])  # most critical first
    return {"at_risk_devices": result}

@app.post("/devices/{device_id}/rectify")
async def rectify_device(device_id: str):
    """
    Software-side remediation: Resets the drift detector and clears 
    alerts/evidence for a specific device.
    """
    if device_id not in devices_state:
        return {"error": "Device not found"}
    
    # 1. STOP the simulated attack on this specific device
    from simulator.generator import simulator
    simulator.stop_attack_on_device(device_id)

    # 2. Reset ML drift detector
    if device_id in drift_detectors:
        drift_detectors[device_id].reset()
    
    # 3. Reset high-level state (preserve metadata)
    devices_state[device_id].update({
        "trust_score": 100,
        "risk_level": "Trusted",
        "evidence": [],
        "alerts": [],
        "drift_severity": 0.0,
        "anomaly_score": 0.0,
        "is_attack": False
    })
    
    return {"message": f"Device {device_id} successfully rectified and baseline reset in simulation."}
