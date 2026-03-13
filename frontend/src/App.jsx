import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { Line } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend
} from 'chart.js';
import {
  ShieldAlert, ShieldCheck, Shield, Activity,
  MonitorSmartphone, Bell, Wrench, AlertTriangle,
  CheckCircle, XCircle, Info, ChevronDown, ChevronUp
} from 'lucide-react';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Title, Tooltip, Legend);

const API_URL = 'http://127.0.0.1:8000';

// ─── Remediation Knowledge Base ─────────────────────────────────────────────
// Maps each evidence string (from ml/explain.py) to actionable remediation steps.
const REMEDIATION_MAP = {
  'Payload entropy increased': {
    severity: 'high',
    threat: 'Possible Data Exfiltration / Encrypted Malware C2',
    icon: '🔒',
    steps: [
      'Isolate the device from the network immediately and quarantine it.',
      'Inspect outbound traffic using a packet capture tool (Wireshark / tcpdump).',
      'Check the device firmware for unauthorized modifications or rootkits.',
      'Review all running processes and services — terminate any unknown processes.',
      'Rotate all credentials (API keys, passwords) associated with this device.',
      'Re-flash the device firmware from a verified, trusted source.',
      'Apply allowlist-based firewall rules to restrict outbound destinations.',
    ],
  },
  'New destination IP detected': {
    severity: 'high',
    threat: 'Possible C2 Beaconing / Lateral Movement',
    icon: '🌐',
    steps: [
      'Block the new destination IP immediately at the firewall / gateway level.',
      'Cross-reference the IP against threat intelligence feeds (e.g., VirusTotal, AbuseIPDB).',
      'Audit the device\'s network policy — only whitelisted IPs should be reachable.',
      'Enable geo-blocking if the IP resolves to an unexpected country/region.',
      'Check for DNS resolution changes — ensure no DNS hijacking has occurred.',
      'Review device logs for the timestamp of first contact with the new IP.',
    ],
  },
  'DNS query rate abnormal': {
    severity: 'critical',
    threat: 'DNS Tunneling / C2 Over DNS',
    icon: '📡',
    steps: [
      'Block excessive DNS queries at the DNS resolver or firewall — set a per-device rate limit.',
      'Inspect DNS query payloads for encoded data (Base64, hex-encoded subdomains).',
      'Switch to a DNS security service (e.g., Cisco Umbrella, Cloudflare Gateway) that detects tunneling.',
      'Disable or restrict the device\'s ability to reach external DNS servers — use an internal resolver only.',
      'Review queried domain names for unusually long or random-looking subdomains.',
      'Flush the device\'s DNS cache and monitor for recurrence.',
      'If confirmed tunneling: isolate device, collect forensic image, re-provision from scratch.',
    ],
  },
  'Unusually large packet size': {
    severity: 'high',
    threat: 'Data Exfiltration / Protocol Abuse',
    icon: '📦',
    steps: [
      'Apply traffic shaping rules to cap maximum packet sizes allowed per device.',
      'Enable Deep Packet Inspection (DPI) to identify what data is being transmitted.',
      'Check application-layer protocols — is the device using an unauthorized protocol?',
      'Inspect storage/memory of the device for staged data ready for exfiltration.',
      'Review scheduled tasks / cron jobs on the device for automated transfer scripts.',
      'Segment the device into a restricted VLAN until the root cause is identified.',
    ],
  },
  'Suspiciously fast inter-arrival time': {
    severity: 'medium',
    threat: 'DoS Flooding / Scripted Bot Activity',
    icon: '⚡',
    steps: [
      'Enable rate limiting on the network gateway for this device\'s traffic.',
      'Check if the device is under external control via an open remote access interface (Telnet, SSH, HTTP).',
      'Verify device configuration has not been changed — compare to known-good baseline snapshot.',
      'Update device firmware to patch any known DoS vulnerabilities.',
      'Implement traffic policing — drop or delay packets that exceed the inter-arrival threshold.',
      'Inspect process list for scripting engines (Python, Bash) running automated loops.',
    ],
  },
  'Distribution Drift Detected (Page-Hinkley)': {
    severity: 'medium',
    threat: 'Behavioral Drift — Device Operating Outside Normal Baseline',
    icon: '📊',
    steps: [
      'Compare current device behavior profile against the original baseline snapshot.',
      'Check for recent firmware updates, configuration changes, or new software installations.',
      'Restart the device in a controlled manner and monitor if behavior normalizes.',
      'If drift persists, consider re-provisioning the device with a clean configuration.',
      'Update the baseline model once the device is confirmed clean and stable.',
      'Enable automated alerts for any future baseline deviation above the threshold.',
    ],
  },
  'Behavioral Distribution Shift (KL Divergence)': {
    severity: 'high',
    threat: 'Long-term Behavioral Anomaly — Potential Compromise',
    icon: '📈',
    steps: [
      'Perform a full forensic audit of the device — review all logs, changes, and network activity.',
      'Check for persistence mechanisms: startup scripts, modified init files, scheduled tasks.',
      'Compare current traffic patterns with pre-drift captures for root-cause analysis.',
      'Update ML model baseline only after device is verified clean.',
      'Increase monitoring frequency for this device — reduce polling interval to 500ms.',
      'Consult your SOC team for investigation — this severity warrants manual review.',
    ],
  },
};

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function getRemediationSteps(evidence, riskLevel) {
  if (!evidence || evidence.length === 0) return [];
  return evidence
    .filter(ev => REMEDIATION_MAP[ev])
    .map(ev => ({ evidence: ev, ...REMEDIATION_MAP[ev] }))
    .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
}

function SeverityBadge({ severity }) {
  const styles = {
    critical: 'bg-red-600/30 text-red-300 border-red-500/40',
    high:     'bg-orange-600/30 text-orange-300 border-orange-500/40',
    medium:   'bg-yellow-600/30 text-yellow-300 border-yellow-500/40',
    low:      'bg-blue-600/30 text-blue-300 border-blue-500/40',
  };
  return (
    <span className={`text-xs font-bold uppercase tracking-widest border px-2 py-0.5 rounded ${styles[severity] || styles.low}`}>
      {severity}
    </span>
  );
}

function RemediationPanel({ device, deviceId }) {
  const [expanded, setExpanded] = useState({});

  if (!device) return null;
  const { trust_score, risk_level, evidence } = device;

  // Only show for Suspicious or High Risk devices
  if (trust_score >= 60) return null;

  const [isRectifying, setIsRectifying] = useState(false);
  const remediations = getRemediationSteps(evidence, risk_level);

  const handleRectify = async () => {
    setIsRectifying(true);
    try {
      await axios.post(`${API_URL}/devices/${deviceId}/rectify`);
      // The parent useEffect will pick up the update on next poll
    } catch (err) {
      console.error(err);
    } finally {
      setIsRectifying(false);
    }
  };


  if (remediations.length === 0) {
    return (
      <div className="bg-yellow-500/5 border border-yellow-500/20 p-6 rounded-2xl shadow-lg">
        <div className="flex items-center gap-3 mb-2">
          <Wrench className="w-5 h-5 text-yellow-400" />
          <h2 className="text-xl font-semibold text-yellow-300">Remediation Guide</h2>
          <SeverityBadge severity={trust_score < 40 ? 'critical' : 'high'} />
        </div>
        <p className="text-slate-400 text-sm italic">
          No specific evidence collected yet — monitor the device and wait for the next telemetry cycle.
        </p>
      </div>
    );
  }

  const toggle = (idx) => setExpanded(prev => ({ ...prev, [idx]: !prev[idx] }));

  return (
    <div className="bg-slate-800/40 border border-orange-500/30 rounded-2xl shadow-xl overflow-hidden">
      {/* Header */}
      <div className="flex items-start justify-between p-6 pb-4 border-b border-slate-700/50">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <div className="p-2 bg-orange-500/20 rounded-lg">
              <Wrench className="w-5 h-5 text-orange-400" />
            </div>
            <h2 className="text-xl font-semibold text-orange-300">Remediation Guide</h2>
            <span className={`text-xs font-bold uppercase tracking-widest border px-2 py-0.5 rounded ${
              trust_score < 40
                ? 'bg-red-600/30 text-red-300 border-red-500/40'
                : 'bg-orange-600/30 text-orange-300 border-orange-500/40'
            }`}>
              {risk_level}
            </span>
          </div>
          <p className="text-slate-400 text-sm ml-12">
            <span className="text-orange-300 font-semibold">{device.name || deviceId}</span> — {remediations.length} active threat{remediations.length > 1 ? 's' : ''} detected.
          </p>
        </div>
        <div className="flex flex-col items-end gap-3 shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-slate-400 text-xs">Trust:</span>
            <span className={`text-2xl font-bold ${trust_score < 40 ? 'text-red-400' : 'text-orange-400'}`}>{trust_score}</span>
          </div>
          <button
            onClick={handleRectify}
            disabled={isRectifying}
            className="flex items-center gap-2 px-4 py-2 bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-700 text-white text-xs font-bold uppercase tracking-widest rounded-lg shadow-lg hover:shadow-indigo-500/20 transition-all duration-200"
          >
            {isRectifying ? (
              <Activity className="w-3 h-3 animate-spin" />
            ) : (
              <CheckCircle className="w-3 h-3" />
            )}
            {isRectifying ? 'Rectifying...' : 'Rectify & Reset Status'}
          </button>
        </div>
      </div>

      {/* Remediation Cards */}
      <div className="p-4 space-y-3">
        {remediations.map((rem, idx) => (
          <div
            key={idx}
            className={`rounded-xl border overflow-hidden transition-all duration-300 ${
              rem.severity === 'critical'
                ? 'border-red-500/40 bg-red-950/30'
                : rem.severity === 'high'
                ? 'border-orange-500/30 bg-orange-950/20'
                : 'border-yellow-500/20 bg-yellow-950/10'
            }`}
          >
            {/* Card Header — clickable to expand */}
            <button
              onClick={() => toggle(idx)}
              className="w-full flex items-start gap-3 p-4 text-left hover:bg-white/5 transition-colors duration-200"
            >
              <span className="text-2xl shrink-0 mt-0.5">{rem.icon}</span>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap mb-1">
                  <SeverityBadge severity={rem.severity} />
                  <span className="text-slate-300 text-sm font-semibold truncate">{rem.evidence}</span>
                </div>
                <p className="text-slate-400 text-xs">{rem.threat}</p>
              </div>
              <div className="shrink-0 text-slate-500 mt-1">
                {expanded[idx]
                  ? <ChevronUp className="w-4 h-4" />
                  : <ChevronDown className="w-4 h-4" />}
              </div>
            </button>

            {/* Expanded Steps */}
            {expanded[idx] && (
              <div className="px-4 pb-4 border-t border-white/5">
                <p className="text-xs text-slate-500 font-semibold uppercase tracking-wider mt-3 mb-2">
                  Recommended Actions
                </p>
                <ol className="space-y-2">
                  {rem.steps.map((step, sIdx) => (
                    <li key={sIdx} className="flex items-start gap-3">
                      <span className={`shrink-0 w-5 h-5 rounded-full text-xs font-bold flex items-center justify-center mt-0.5 ${
                        rem.severity === 'critical'
                          ? 'bg-red-500/30 text-red-300'
                          : rem.severity === 'high'
                          ? 'bg-orange-500/30 text-orange-300'
                          : 'bg-yellow-500/30 text-yellow-300'
                      }`}>
                        {sIdx + 1}
                      </span>
                      <span className="text-slate-300 text-sm leading-relaxed">{step}</span>
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Footer note */}
      <div className="px-6 pb-5">
        <div className="flex items-start gap-2 bg-slate-700/30 border border-slate-600/30 rounded-xl p-3">
          <Info className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
          <p className="text-slate-400 text-xs leading-relaxed">
            These recommendations are generated based on real-time telemetry anomalies detected by the Aegis-MUD ML engine.
            Always validate findings with your security team before taking action in production environments.
          </p>
        </div>
      </div>
    </div>
  );
}

// ─── Main App ────────────────────────────────────────────────────────────────
function App() {
  const [devices, setDevices] = useState({});
  const [telemetry, setTelemetry] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [isAttackMode, setIsAttackMode] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const devRes = await axios.get(`${API_URL}/devices`);
        setDevices(devRes.data);
        if (!selectedDevice && Object.keys(devRes.data).length > 0) {
          setSelectedDevice(Object.keys(devRes.data)[0]);
        }

        const telRes = await axios.get(`${API_URL}/telemetry`);
        setTelemetry(telRes.data.history);

        const alertRes = await axios.get(`${API_URL}/alerts`);
        setAlerts(alertRes.data.alerts);
      } catch (err) {
        console.error(err);
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 2000);
    return () => clearInterval(interval);
  }, [selectedDevice]);

  const toggleAttack = async () => {
    try {
      const newMode = !isAttackMode;
      await axios.post(`${API_URL}/simulate_attack?enable=${newMode}`);
      setIsAttackMode(newMode);
    } catch (err) {
      console.error(err);
    }
  };

  const getRiskColor = (score) => {
    if (score >= 80) return 'text-green-400';
    if (score >= 60) return 'text-yellow-400';
    if (score >= 40) return 'text-orange-400';
    return 'text-red-500';
  };

  const getRiskBg = (score) => {
    if (score >= 80) return 'bg-green-500/10 border-green-500/20';
    if (score >= 60) return 'bg-yellow-500/10 border-yellow-500/20';
    if (score >= 40) return 'bg-orange-500/10 border-orange-500/20';
    return 'bg-red-500/10 border-red-500/20';
  };

  const deviceTelemetry = telemetry.filter(t => t.device_id === selectedDevice);

  const chartData = {
    labels: deviceTelemetry.map((_, i) => i),
    datasets: [
      {
        label: 'Anomaly Score',
        data: deviceTelemetry.map(t => Math.min(100, t.anomaly_score)),
        borderColor: 'rgba(239, 68, 68, 0.8)',
        backgroundColor: 'rgba(239, 68, 68, 0.1)',
        tension: 0.4,
        fill: true,
      },
      {
        label: 'Trust Score',
        data: deviceTelemetry.map(t => Math.round(t.trust_score)),
        borderColor: 'rgba(56, 189, 248, 0.8)',
        backgroundColor: 'rgba(56, 189, 248, 0.1)',
        tension: 0.4,
        fill: true,
      }
    ]
  };

  const chartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { position: 'top', labels: { color: '#f8fafc' } }
    },
    scales: {
      y: { min: 0, max: 100, ticks: { color: '#94a3b8' }, grid: { color: '#334155' } },
      x: { ticks: { color: '#94a3b8' }, grid: { color: '#334155' } }
    }
  };

  const selectedDeviceData = selectedDevice ? devices[selectedDevice] : null;
  const isAtRisk = selectedDeviceData && selectedDeviceData.trust_score < 60;

  return (
    <div className="min-h-screen bg-slate-900 text-slate-50 p-6 font-sans">
      <header className="flex justify-between items-center mb-8 bg-slate-800/50 p-6 rounded-2xl border border-slate-700/50 backdrop-blur-sm shadow-xl">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-blue-500/20 rounded-xl relative overflow-hidden">
            <div className="absolute inset-0 bg-blue-400 blur-xl opacity-20"></div>
            <Shield className="w-8 h-8 text-blue-400 relative z-10" />
          </div>
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-indigo-400 bg-clip-text text-transparent">Aegis-MUD</h1>
            <p className="text-slate-400 font-medium">IoT Trust & Drift Analytics Platform</p>
          </div>
        </div>
        <button
          onClick={toggleAttack}
          className={`px-6 py-3 rounded-xl font-bold transition-all duration-300 flex items-center gap-2 shadow-lg hover:shadow-xl ${
            isAttackMode
              ? 'bg-red-500 hover:bg-red-600 text-white shadow-red-500/20'
              : 'bg-emerald-500 hover:bg-emerald-600 text-white shadow-emerald-500/20'
          }`}
        >
          <Activity className="w-5 h-5" />
          {isAttackMode ? 'Stop Attack Simulation' : 'Simulate Attack'}
        </button>
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* ── Device List ── */}
        <div className="bg-slate-800/40 border border-slate-700/50 rounded-2xl p-5 backdrop-blur shadow-lg lg:col-span-1">
          <h2 className="text-xl font-semibold mb-4 text-slate-200 flex items-center gap-2">
            <MonitorSmartphone className="w-5 h-5 text-indigo-400" /> Devices
          </h2>
          <div className="flex flex-col gap-3">
            {Object.keys(devices).map(devId => (
              <div
                key={devId}
                onClick={() => setSelectedDevice(devId)}
                className={`p-4 rounded-xl cursor-pointer border transition-all duration-200 ${
                  selectedDevice === devId
                    ? 'border-indigo-500 bg-indigo-500/10 shadow-[0_0_15px_rgba(99,102,241,0.1)]'
                    : 'border-slate-700 hover:border-slate-500 bg-slate-800/60 hover:bg-slate-700/60'
                }`}
              >
                <div className="flex justify-between items-start mb-2">
                  <div className="flex flex-col">
                    <span className="font-semibold text-slate-200 leading-tight">{devices[devId].name || devId}</span>
                    <span className="text-[10px] text-slate-500 uppercase font-bold tracking-tighter">{devices[devId].type}</span>
                  </div>
                  <span className={`font-bold ${getRiskColor(devices[devId].trust_score)}`}>
                    {devices[devId].trust_score}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <div className={`w-2 h-2 rounded-full ${
                    devices[devId].trust_score >= 80 ? 'bg-green-500' :
                    devices[devId].trust_score >= 60 ? 'bg-yellow-500' :
                    devices[devId].trust_score >= 40 ? 'bg-orange-500' :
                    'bg-red-500 animate-pulse'
                  }`}></div>
                  <span className="text-xs text-slate-400 font-medium tracking-wide border border-slate-700 px-2 py-0.5 rounded uppercase">
                    {devices[devId].risk_level}
                  </span>
                  {devices[devId].trust_score < 60 && (
                    <AlertTriangle className="w-3 h-3 text-orange-400 ml-auto" />
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-3 flex flex-col gap-6">
          {/* Header for Selected Device */}
          {selectedDevice && selectedDeviceData && (
            <div className="flex items-end justify-between px-2">
              <div>
                <h2 className="text-2xl font-bold text-slate-100">{selectedDeviceData.name}</h2>
                <div className="flex items-center gap-2 mt-1">
                  <span className="text-xs bg-indigo-500/20 text-indigo-300 px-2 py-0.5 rounded-full font-bold uppercase tracking-widest border border-indigo-500/20">
                    {selectedDeviceData.type}
                  </span>
                  <span className="text-xs text-slate-500 font-mono">ID: {selectedDevice}</span>
                </div>
              </div>
            </div>
          )}

          {/* Score Cards */}
          {selectedDevice && selectedDeviceData && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className={`p-6 rounded-2xl border backdrop-blur flex justify-between items-center ${getRiskBg(selectedDeviceData.trust_score)}`}>
                <div>
                  <p className="text-slate-400 text-sm font-semibold uppercase tracking-wider mb-1">Trust Score</p>
                  <h3 className={`text-5xl font-bold ${getRiskColor(selectedDeviceData.trust_score)}`}>
                    {selectedDeviceData.trust_score}
                  </h3>
                </div>
                {selectedDeviceData.trust_score >= 80
                  ? <ShieldCheck className="w-12 h-12 text-green-500/50" />
                  : <ShieldAlert className="w-12 h-12 text-red-500/50" />}
              </div>

              <div className="bg-slate-800/40 border border-slate-700/50 p-6 rounded-2xl flex justify-between items-center shadow-lg">
                <div>
                  <p className="text-slate-400 text-sm font-semibold uppercase tracking-wider mb-1">Anomaly Score</p>
                  <h3 className="text-3xl font-bold text-slate-200">
                    {selectedDeviceData.anomaly_score.toFixed(2)}
                  </h3>
                </div>
                <Activity className="w-10 h-10 text-rose-400/50" />
              </div>

              <div className="bg-slate-800/40 border border-slate-700/50 p-6 rounded-2xl flex justify-between items-center shadow-lg">
                <div>
                  <p className="text-slate-400 text-sm font-semibold uppercase tracking-wider mb-1">Drift Severity</p>
                  <h3 className="text-3xl font-bold text-slate-200">
                    {selectedDeviceData.drift_severity.toFixed(2)}
                  </h3>
                </div>
                <Activity className="w-10 h-10 text-orange-400/50" />
              </div>
            </div>
          )}

          {/* ── REMEDIATION PANEL ── appears only when device is at risk */}
          {selectedDevice && isAtRisk && (
            <RemediationPanel device={selectedDeviceData} deviceId={selectedDevice} />
          )}

          {/* Chart */}
          <div className="bg-slate-800/40 border border-slate-700/50 p-6 rounded-2xl shadow-lg relative min-h-[350px]">
            <h2 className="text-xl font-semibold mb-6 text-slate-200">Behavioral Drift & Trust Analysis</h2>
            <div className="h-[280px]">
              <Line data={chartData} options={chartOptions} />
            </div>
          </div>

          {/* Evidence + Alerts */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-slate-800/40 border border-slate-700/50 p-6 rounded-2xl shadow-lg h-64 overflow-y-auto custom-scrollbar">
              <h2 className="text-xl font-semibold mb-4 text-slate-200 flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-indigo-400" /> Explainable Evidence
              </h2>
              {selectedDevice && selectedDeviceData?.evidence.length > 0 ? (
                <ul className="space-y-3">
                  {selectedDeviceData.evidence.map((ev, idx) => (
                    <li key={idx} className="flex items-start gap-3 p-3 bg-red-500/10 border border-red-500/20 rounded-xl">
                      <div className="w-2 h-2 mt-2 rounded-full bg-red-400 shrink-0"></div>
                      <span className="text-red-200 text-sm">{ev}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="h-full flex items-center justify-center p-8">
                  <p className="text-slate-400 italic text-sm">No anomalous behavior detected</p>
                </div>
              )}
            </div>

            <div className="bg-slate-800/40 border border-slate-700/50 p-6 rounded-2xl shadow-lg h-64 overflow-y-auto custom-scrollbar">
              <h2 className="text-xl font-semibold mb-4 text-slate-200 flex items-center gap-2">
                <Bell className="w-5 h-5 text-rose-400" /> System Alerts
              </h2>
              {alerts.length > 0 ? (
                <div className="space-y-3 pr-2">
                  {alerts.map((alert, idx) => (
                    <div key={idx} className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl relative overflow-hidden group">
                      <div className="absolute left-0 top-0 bottom-0 w-1 bg-red-500 group-hover:w-2 transition-all duration-300"></div>
                      <p className="font-bold text-red-400 mb-0.5 leading-tight">{alert.name || alert.device_id}</p>
                      <p className="text-[10px] text-slate-500 font-bold uppercase tracking-tighter mb-1">{alert.type}</p>
                      <p className="text-xs text-red-300 font-medium mb-2 border border-red-500 px-1 py-0.5 inline-block rounded">
                        {alert.risk_level}
                      </p>
                      <ul className="list-disc list-inside text-xs text-red-200/80">
                        {alert.evidence.map((e, i) => <li key={i}>{e}</li>)}
                      </ul>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="h-full flex items-center justify-center p-8">
                  <p className="text-slate-400 italic text-sm">No active alerts across the network</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
