import React, { useState } from 'react';
import axios from 'axios';

export default function App() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [analysis, setAnalysis] = useState(null);

  const handleFileUpload = async (e) => {
    e.preventDefault();
    if (!file) return;

    const formData = new FormData();
    formData.append('pcapFile', file);

    setLoading(true);
    try {
      const response = await axios.post('http://localhost:5000/api/upload-pcap', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      setAnalysis(response.data);
    } catch (err) {
      alert('Failed to analyze PCAP file. Please verify backend server status.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 font-sans">
      {/* App Header */}
      <header className="max-w-6xl mx-auto flex justify-between items-center pb-6 mb-6 border-b border-slate-800">
        <div>
          <h1 className="text-2xl font-bold text-cyan-400">🛡️ NetWatch — Regional Early Warning & PCAP Forensics</h1>
          <p className="text-xs text-slate-400 mt-1">Automated Binary PCAP Parsing, GeoIP Threat Mapping & Host Containment</p>
        </div>
        <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-xs px-3 py-1 rounded-full font-semibold">
          ● Baseline Shield Active
        </span>
      </header>

      <main className="max-w-6xl mx-auto space-y-6">

        {/* 🚨 Prominent Red Emergency Banner */}
        {analysis && analysis.threatsFound > 0 && (
          <div className="bg-red-950/80 border-2 border-red-600 rounded-xl p-5 shadow-xl shadow-red-950/40 animate-pulse">
            <div className="flex items-start gap-4">
              <span className="text-4xl">🚨</span>
              <div className="flex-1">
                <div className="flex justify-between items-center">
                  <h2 className="text-lg font-bold text-red-400 uppercase tracking-wide">
                    CRITICAL: Regional Cyber Attack Detected from [{analysis.topThreatRegion}]
                  </h2>
                  <span className="text-xs bg-red-900 text-red-200 px-2 py-0.5 rounded font-mono">
                    Target IP: {analysis.topThreatIp}
                  </span>
                </div>
                <p className="text-sm text-red-200 mt-1">
                  Attack Pattern: <strong>{analysis.primaryThreat}</strong> originating from {analysis.topThreatCountry}. Automated Baseline Shield rules (`netsh` / `iptables`) generated. Organization Webhook Gateway alert dispatched.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Drag & Drop PCAP File Upload Zone */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-6">
          <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider mb-4">Upload Network Capture File (.pcap / .pcapng)</h3>
          <form onSubmit={handleFileUpload} className="flex flex-col md:flex-row gap-4 items-center">
            <input 
              type="file" 
              accept=".pcap,.pcapng" 
              onChange={(e) => setFile(e.target.files[0])}
              className="file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-cyan-500/10 file:text-cyan-400 hover:file:bg-cyan-500/20 text-slate-400 text-sm w-full md:w-auto"
            />
            <button 
              type="submit" 
              disabled={loading || !file}
              className="bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 text-white font-semibold text-sm px-6 py-2 rounded-lg transition-all w-full md:w-auto"
            >
              {loading ? 'Processing Frames...' : 'Analyze PCAP & Evaluate Regional Threats'}
            </button>
          </form>
        </section>

        {/* Regional Threat Breakdown Summary Cards */}
        {analysis && (
          <section className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <span className="text-xs text-slate-400 font-semibold uppercase">Top Threat Origin</span>
              <p className="text-xl font-bold text-amber-400 mt-1">{analysis.topThreatRegion}</p>
              <p className="text-xs text-slate-500">{analysis.topThreatCountry}</p>
            </div>

            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <span className="text-xs text-slate-400 font-semibold uppercase">Threats Detected</span>
              <p className="text-2xl font-bold text-red-400 mt-1">{analysis.threatsFound}</p>
              <p className="text-xs text-slate-500">{analysis.totalFramesAnalyzed} Frames Parsed</p>
            </div>

            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <span className="text-xs text-slate-400 font-semibold uppercase">Baseline Shield</span>
              <p className="text-lg font-bold text-emerald-400 mt-1">Host Firewall Active</p>
              <p className="text-xs text-slate-500">netsh / iptables DROP</p>
            </div>

            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <span className="text-xs text-slate-400 font-semibold uppercase">Org Gateway</span>
              <p className="text-lg font-bold text-cyan-400 mt-1">Webhook Dispatched</p>
              <p className="text-xs text-slate-500">Alert payload delivered</p>
            </div>
          </section>
        )}

        {/* Automated Host Firewall Containment Command */}
        {analysis && analysis.remediationCmdNetsh && (
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Automated Baseline Shield Containment Rules</h3>
            <div className="space-y-2">
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between items-center font-mono text-xs text-emerald-400">
                <span><strong>Windows (netsh):</strong> <code>{analysis.remediationCmdNetsh}</code></span>
                <button 
                  onClick={() => navigator.clipboard.writeText(analysis.remediationCmdNetsh)}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1 rounded text-xs transition"
                >
                  Copy Rule
                </button>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between items-center font-mono text-xs text-emerald-400">
                <span><strong>Linux (iptables):</strong> <code>{analysis.remediationCmdIptables}</code></span>
                <button 
                  onClick={() => navigator.clipboard.writeText(analysis.remediationCmdIptables)}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1 rounded text-xs transition"
                >
                  Copy Rule
                </button>
              </div>
            </div>
          </section>
        )}

      </main>
    </div>
  );
}