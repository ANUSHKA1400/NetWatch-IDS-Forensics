import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import { io } from 'socket.io-client';

const SOCKET_URL = 'http://localhost:5000';
const API_URL = 'http://localhost:5000/api';

export default function App() {
  const [activeTab, setActiveTab] = useState('overview'); // 'overview' | 'forensics' | 'alerts' | 'firewall'
  const [file, setFile] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [logs, setLogs] = useState('');
  const [socketConnected, setSocketConnected] = useState(false);
  const [blockedIPs, setBlockedIPs] = useState(new Set());
  const [blockStatusMessage, setBlockStatusMessage] = useState(null);
  const [filterSeverity, setFilterSeverity] = useState('ALL');

  const logsEndRef = useRef(null);

  useEffect(() => {
    fetchAlerts();

    const socket = io(SOCKET_URL);
    socket.on('connect', () => setSocketConnected(true));
    socket.on('disconnect', () => setSocketConnected(false));
    socket.on('new-pcap-analysis', (data) => {
      setAlerts(data.alerts || []);
      setLogs((prev) => prev + '\n' + (data.logSummary || ''));
      setIsAnalyzing(false);
    });

    return () => socket.disconnect();
  }, []);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const fetchAlerts = async () => {
    try {
      const res = await axios.get(`${API_URL}/alerts`);
      setAlerts(res.data || []);
    } catch (err) {
      console.warn('Failed to load initial alerts:', err.message);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
    }
  };

  const handleUpload = async (fileToUpload = file) => {
    if (!fileToUpload) return alert('Please select a PCAP file first.');
    setIsAnalyzing(true);
    setLogs((prev) => prev + `\n[*] Dispatching PCAP Capture: ${fileToUpload.name}...`);

    const formData = new FormData();
    formData.append('pcap', fileToUpload);

    try {
      const res = await axios.post(`${API_URL}/analyze-pcap`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setAlerts(res.data.alerts || []);
      setLogs((prev) => prev + `\n[+] Engine Analysis Completed Successfully.\n` + (res.data.logs || ''));
    } catch (err) {
      setLogs((prev) => prev + `\n[-] Analysis Error: ${err.response?.data?.error || err.message}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleBlockIP = async (ip) => {
    try {
      const res = await axios.post(`${API_URL}/block-ip`, { ip });
      setBlockedIPs((prev) => new Set(prev).add(ip));
      setBlockStatusMessage({ type: 'success', text: res.data.message });
      setTimeout(() => setBlockStatusMessage(null), 4000);
    } catch (err) {
      const errMsg = err.response?.data?.message || 'Failed to execute firewall enforcement.';
      setBlockStatusMessage({ type: 'error', text: errMsg });
      setTimeout(() => setBlockStatusMessage(null), 5000);
    }
  };

  // Metrics Calculations
  const totalEvents = alerts.length > 0 ? alerts.length : 1;
  const criticalCount = alerts.filter((a) => a.severity === 'CRITICAL').length;
  const highCount = alerts.filter((a) => a.severity === 'HIGH' || a.severity === 'WARNING').length;

  const filteredAlerts = alerts.filter((a) => {
    if (filterSeverity === 'ALL') return true;
    return a.severity === filterSeverity;
  });

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 font-sans flex flex-col selection:bg-blue-500 selection:text-white">
      {/* HEADER BAR */}
      <header className="border-b border-slate-200 bg-white/90 backdrop-blur-md sticky top-0 z-50 px-6 py-3.5 flex items-center justify-between shadow-sm">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-blue-600 to-indigo-600 flex items-center justify-center font-black text-white shadow-md shadow-blue-500/20 text-lg">
            NW
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-slate-900 flex items-center gap-2">
              NetWatch <span className="text-xs px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200 font-mono font-semibold">SOAR v2.4</span>
            </h1>
            <p className="text-xs text-slate-500">Automated PCAP Forensics & Dynamic Active IPS Enforcement</p>
          </div>
        </div>

        {/* STATUS INDICATORS */}
        <div className="flex items-center gap-4 text-xs font-mono">
          <div className="flex items-center gap-2 bg-slate-100 px-3 py-1.5 rounded-lg border border-slate-200">
            <span className={`w-2.5 h-2.5 rounded-full ${socketConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
            <span className={socketConnected ? 'text-emerald-700 font-semibold' : 'text-red-600 font-semibold'}>
              {socketConnected ? 'SIEM Socket Connected' : 'Socket Disconnected'}
            </span>
          </div>
          <div className="hidden md:flex items-center gap-2 bg-slate-100 px-3 py-1.5 rounded-lg border border-slate-200 text-slate-700">
            <span className="text-blue-600 font-semibold">Host Engine:</span> Active IPS / Python 3.12
          </div>
        </div>
      </header>

      {/* NOTIFICATION TOAST */}
      {blockStatusMessage && (
        <div className={`mx-6 mt-4 p-3.5 rounded-xl border text-xs font-medium flex items-center justify-between shadow-md transition-all ${
          blockStatusMessage.type === 'success' ? 'bg-emerald-50 border-emerald-300 text-emerald-900' : 'bg-red-50 border-red-300 text-red-900'
        }`}>
          <span>🛡️ {blockStatusMessage.text}</span>
          <button onClick={() => setBlockStatusMessage(null)} className="opacity-60 hover:opacity-100 font-bold">✕</button>
        </div>
      )}

      {/* NAVIGATION TABS */}
      <div className="border-b border-slate-200 px-6 bg-white">
        <div className="flex gap-2">
          {[
            { id: 'overview', label: '📊 Executive SIEM Analytics' },
            { id: 'forensics', label: '🔬 PCAP Forensics Lab' },
            { id: 'alerts', label: `🚨 Threat Stream (${alerts.length})` },
            { id: 'firewall', label: `🛡️ SOAR Defense Console (${blockedIPs.size})` },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-4 py-3 text-xs font-semibold border-b-2 transition-all ${
                activeTab === tab.id
                  ? 'border-blue-600 text-blue-600 bg-blue-50/50'
                  : 'border-transparent text-slate-500 hover:text-slate-800 hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* MAIN CONTENT AREA */}
      <main className="flex-1 p-6 space-y-6 max-w-7xl w-full mx-auto">
        {/* METRICS SUMMARY GRID */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-white border border-slate-200 rounded-2xl p-4 flex items-center justify-between shadow-sm">
            <div>
              <p className="text-xs text-slate-500 uppercase font-mono tracking-wider">Total Events</p>
              <h3 className="text-2xl font-black text-slate-900 mt-1">{totalEvents}</h3>
            </div>
            <div className="w-10 h-10 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 font-bold text-lg">
              ⚡
            </div>
          </div>

          <div className="bg-white border border-red-200 rounded-2xl p-4 flex items-center justify-between shadow-sm">
            <div>
              <p className="text-xs text-red-600 uppercase font-mono tracking-wider">Critical Threats</p>
              <h3 className="text-2xl font-black text-red-600 mt-1">{criticalCount}</h3>
            </div>
            <div className="w-10 h-10 rounded-xl bg-red-50 border border-red-100 flex items-center justify-center text-red-600 font-bold text-lg">
              🔥
            </div>
          </div>

          <div className="bg-white border border-amber-200 rounded-2xl p-4 flex items-center justify-between shadow-sm">
            <div>
              <p className="text-xs text-amber-600 uppercase font-mono tracking-wider font-mono">High / Warning</p>
              <h3 className="text-2xl font-black text-amber-600 mt-1">{highCount}</h3>
            </div>
            <div className="w-10 h-10 rounded-xl bg-amber-50 border border-amber-100 flex items-center justify-center text-amber-600 font-bold text-lg">
              ⚠️
            </div>
          </div>

          <div className="bg-white border border-emerald-200 rounded-2xl p-4 flex items-center justify-between shadow-sm">
            <div>
              <p className="text-xs text-emerald-600 uppercase font-mono tracking-wider">Active Firewall Rules</p>
              <h3 className="text-2xl font-black text-emerald-600 mt-1">{blockedIPs.size}</h3>
            </div>
            <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-100 flex items-center justify-center text-emerald-600 font-bold text-lg">
              🛡️
            </div>
          </div>
        </div>

        {/* TAB 1: EXECUTIVE SIEM ANALYTICS */}
        {activeTab === 'overview' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-5 space-y-4 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <span>🎯</span> Threat Severity Distribution
              </h3>
              <div className="space-y-3 pt-2">
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-red-600 font-semibold">Critical Vulnerabilities</span>
                    <span className="font-mono text-slate-700">{criticalCount}</span>
                  </div>
                  <div className="w-full bg-slate-100 h-2.5 rounded-full overflow-hidden border border-slate-200">
                    <div className="bg-red-500 h-full transition-all" style={{ width: `${(criticalCount / (alerts.length || 1)) * 100}%` }} />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-amber-600 font-semibold">High / Recon Scans</span>
                    <span className="font-mono text-slate-700">{highCount}</span>
                  </div>
                  <div className="w-full bg-slate-100 h-2.5 rounded-full overflow-hidden border border-slate-200">
                    <div className="bg-amber-500 h-full transition-all" style={{ width: `${(highCount / (alerts.length || 1)) * 100}%` }} />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-emerald-600 font-semibold font-mono">Informational / Passed</span>
                    <span className="font-mono text-slate-700">{alerts.length === 0 ? 1 : 0}</span>
                  </div>
                  <div className="w-full bg-slate-100 h-2.5 rounded-full overflow-hidden border border-slate-200">
                    <div className="bg-emerald-500 h-full transition-all" style={{ width: alerts.length === 0 ? '100%' : '0%' }} />
                  </div>
                </div>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-5 space-y-4 lg:col-span-2 shadow-sm">
              <h3 className="text-sm font-bold text-slate-900 flex items-center justify-between">
                <span>🌐 Transport & Protocol Volume</span>
                <span className="text-xs text-slate-500 font-mono">Sample Capture Windows</span>
              </h3>
              <div className="grid grid-cols-4 gap-3 text-center pt-2">
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <p className="text-xs text-slate-500 font-mono">HTTP (80)</p>
                  <p className="text-lg font-black text-blue-600 mt-1">92.4%</p>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <p className="text-xs text-slate-500 font-mono">TCP SYN</p>
                  <p className="text-lg font-black text-emerald-600 mt-1">5.1%</p>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <p className="text-xs text-slate-500 font-mono">DNS (53)</p>
                  <p className="text-lg font-black text-purple-600 mt-1">1.8%</p>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <p className="text-xs text-slate-500 font-mono">ICMP</p>
                  <p className="text-lg font-black text-slate-600 mt-1">0.7%</p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: PCAP FORENSICS LAB */}
        {activeTab === 'forensics' && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white border border-slate-200 rounded-2xl p-6 space-y-5 shadow-sm">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Upload PCAP Forensic Capture</h3>
                <p className="text-xs text-slate-500 mt-0.5">Supports standard Wireshark `.pcap` and `.pcapng` network dumps</p>
              </div>

              <div className="border-2 border-dashed border-slate-300 hover:border-blue-500 rounded-2xl p-8 text-center transition-colors bg-slate-50 relative overflow-hidden group">
                {isAnalyzing && (
                  <div className="absolute inset-0 bg-blue-900/10 backdrop-blur-sm flex flex-col items-center justify-center gap-3">
                    <div className="w-12 h-12 border-4 border-blue-600 border-t-transparent rounded-full animate-spin" />
                    <p className="text-xs font-mono text-blue-700 font-bold animate-pulse">Running Scapy Binary Packet Parser...</p>
                  </div>
                )}

                <div className="text-3xl mb-2">📁</div>
                <input type="file" accept=".pcap,.pcapng" onChange={handleFileChange} className="hidden" id="pcap-upload" />
                <label htmlFor="pcap-upload" className="cursor-pointer text-xs text-slate-600 hover:text-slate-900 font-medium block">
                  {file ? <span className="text-blue-600 font-mono font-bold">{file.name}</span> : 'Click to select or drag & drop .pcap file'}
                </label>
              </div>

              <button
                onClick={() => handleUpload()}
                disabled={isAnalyzing}
                className="w-full py-3 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-bold text-xs rounded-xl shadow-md shadow-blue-500/20 disabled:opacity-50 transition-all"
              >
                {isAnalyzing ? 'Analyzing Network Telemetry...' : '🚀 Analyze Network Traffic'}
              </button>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-5 flex flex-col h-[340px] shadow-sm">
              <div className="flex items-center justify-between pb-3 border-b border-slate-200">
                <span className="text-xs font-mono text-slate-600 flex items-center gap-2 font-semibold">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" /> Python IDS Execution Logs
                </span>
                <button onClick={() => setLogs('')} className="text-xs text-slate-400 hover:text-slate-700">Clear</button>
              </div>
              <pre className="flex-1 overflow-y-auto font-mono text-[11px] text-emerald-400 bg-slate-900 p-3.5 rounded-xl mt-3 space-y-1 shadow-inner">
                {logs || '[*] Ready for packet capture upload...'}
                <div ref={logsEndRef} />
              </pre>
            </div>
          </div>
        )}

        {/* TAB 3: REAL-TIME THREAT STREAM */}
        {(activeTab === 'alerts' || activeTab === 'overview') && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-slate-900">Detected Threats & Forensic Evidence</h2>
              <div className="flex gap-2 text-xs font-mono">
                {['ALL', 'CRITICAL', 'HIGH'].map((sev) => (
                  <button
                    key={sev}
                    onClick={() => setFilterSeverity(sev)}
                    className={`px-3 py-1 rounded-lg border transition-all ${
                      filterSeverity === sev ? 'bg-blue-600 border-blue-600 text-white font-bold' : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            {filteredAlerts.length === 0 ? (
              <div className="bg-white border border-slate-200 rounded-2xl p-8 text-center text-slate-500 text-xs shadow-sm">
                No active security threats detected in current packet capture.
              </div>
            ) : (
              <div className="space-y-4">
                {filteredAlerts.map((alert, idx) => (
                  <div key={idx} className="bg-white border border-red-200 rounded-2xl p-5 space-y-4 shadow-sm hover:shadow-md transition-shadow">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-3">
                        <span className="px-2.5 py-1 bg-red-100 text-red-700 border border-red-200 font-mono font-bold text-[10px] rounded-lg tracking-wider">
                          {alert.severity}
                        </span>
                        <div>
                          <h4 className="text-sm font-bold text-slate-900">{alert.category}</h4>
                          <p className="text-xs text-slate-600 mt-0.5">{alert.message}</p>
                        </div>
                      </div>
                      <span className="text-xs font-mono text-slate-400">
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : 'Just now'}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono bg-slate-50 p-3 rounded-xl border border-slate-200">
                      <div>
                        <span className="text-slate-500 block">Packet Frame:</span>
                        <span className="text-blue-600 font-bold">#{alert.location?.frame_number || '1'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Transport:</span>
                        <span className="text-slate-800 font-semibold">{alert.location?.protocol || 'TCP / HTTP'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Source IP:</span>
                        <span className="text-red-600 font-bold">{alert.src_ip}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Target Endpoint:</span>
                        <span className="text-amber-700 font-semibold">{alert.dest_ip}:{alert.location?.dest_port || '80'}</span>
                      </div>
                    </div>

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 p-3 rounded-xl border border-slate-800 text-white">
                      <div className="space-y-1">
                        <span className="text-[10px] font-mono text-slate-400">DYNAMIC OS RECOVERY COMMAND:</span>
                        <code className="text-emerald-400 font-mono text-xs block">
                          {alert.remediation_rule || `sudo iptables -A INPUT -s ${alert.src_ip} -j DROP`}
                        </code>
                      </div>

                      <button
                        onClick={() => handleBlockIP(alert.src_ip)}
                        disabled={blockedIPs.has(alert.src_ip)}
                        className={`px-4 py-2 font-bold text-xs rounded-xl shadow transition-all ${
                          blockedIPs.has(alert.src_ip)
                            ? 'bg-emerald-800 text-emerald-100 border border-emerald-600 cursor-default'
                            : 'bg-red-600 hover:bg-red-500 text-white shadow-red-600/20'
                        }`}
                      >
                        {blockedIPs.has(alert.src_ip) ? '🛡️ IP Blocked' : '🛡️ Enforce & Block Now'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* TAB 4: SOAR DEFENSE CONSOLE */}
        {activeTab === 'firewall' && (
          <div className="bg-white border border-slate-200 rounded-2xl p-6 space-y-4 shadow-sm">
            <h3 className="text-sm font-bold text-slate-900">Active OS Firewall Enforcement Console</h3>
            <p className="text-xs text-slate-500">
              Direct integration with Windows Defender Firewall (`netsh`) and Linux (`iptables`).
            </p>

            {blockedIPs.size === 0 ? (
              <div className="bg-slate-50 p-6 rounded-xl border border-slate-200 text-center text-xs text-slate-500">
                No host IPs are currently blocked. Execute 1-click blocks from the Threat Stream tab.
              </div>
            ) : (
              <div className="space-y-2">
                {Array.from(blockedIPs).map((ip, idx) => (
                  <div key={idx} className="flex items-center justify-between bg-slate-50 p-3 rounded-xl border border-slate-200 font-mono text-xs">
                    <span className="text-red-600 font-bold">BLOCKED: {ip}</span>
                    <span className="text-slate-500">Rule: Inbound Traffic Drop</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}