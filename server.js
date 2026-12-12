const express = require('express');
const multer = require('multer');
const { exec } = require('child_process');
const path = require('path');
const axios = require('axios');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

const upload = multer({ dest: 'uploads/' });

// Enterprise Webhook URL (Slack / Discord / Custom Endpoint)
const WEBHOOK_URL = process.env.WEBHOOK_URL || "";

/**
 * Organization Notification Gateway: Dispatches automated alert payloads 
 * whenever high-severity threats are detected.
 */
async function dispatchOrganizationWebhook(data) {
    if (!data || data.threatsFound === 0) return;

    console.log(`🚨 Webhook Gateway Triggered: Attack originating from ${data.topThreatRegion}`);

    const payload = {
        username: "NetWatch Regional Threat Alert Gateway",
        content: `🚨 **CRITICAL REGIONAL ATTACK DETECTED** 🚨\n` +
                 `**Attack Type:** ${data.primaryThreat}\n` +
                 `**Origin Region:** ${data.topThreatRegion} (${data.topThreatCountry})\n` +
                 `**Attacking IP:** \`${data.topThreatIp}\`\n` +
                 `**Applied Baseline Shield:** Host OS Firewall Isolation (` +
                 `\`netsh\` / \`iptables\`)\n` +
                 `**Timestamp:** ${new Date().toISOString()}`
    };

    if (WEBHOOK_URL) {
        try {
            await axios.post(WEBHOOK_URL, payload);
            console.log("✅ Webhook notification dispatched to Organization endpoint.");
        } catch (err) {
            console.error("❌ Webhook dispatch failed:", err.message);
        }
    } else {
        console.log("ℹ️ WEBHOOK_URL not configured. Alert payload logged locally:", payload.content);
    }
}

// POST /api/upload-pcap — Endpoint for PCAP Upload and Processing
app.post('/api/upload-pcap', upload.single('pcapFile'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: "No .pcap or .pcapng file provided." });
    }

    const filePath = path.join(__dirname, req.file.path);
    const pythonScript = path.join(__dirname, 'core', 'pcap_parser.py');

    exec(`python "${pythonScript}" "${filePath}"`, async (error, stdout, stderr) => {
        if (error) {
            console.error("Parser execution error:", stderr);
            return res.status(500).json({ error: "Failed to parse PCAP binary." });
        }

        try {
            const analysisResult = JSON.parse(stdout);

            // Automatically dispatch webhook notification if high-severity threats are found
            if (analysisResult.threatsFound > 0) {
                await dispatchOrganizationWebhook(analysisResult);
            }

            res.json(analysisResult);
        } catch (parseErr) {
            console.error("JSON parse error:", parseErr);
            res.status(500).json({ error: "Invalid response format from Python core." });
        }
    });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 NetWatch IDS-Forensics Backend running on port ${PORT}`);
});