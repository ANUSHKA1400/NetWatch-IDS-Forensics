const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { spawn, exec } = require('child_process');
const os = require('os');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] }
});

// Middleware
app.use(cors());
app.use(express.json());

// Ensure upload and output directories exist
const uploadDir = path.join(__dirname, 'uploads');
const outputDir = path.join(__dirname, 'outputs');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });

// In-memory alert cache (prevents 404 on frontend load)
let recentAlerts = [];

// Multer Storage setup for PCAP uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname}`)
});
const upload = multer({ storage });

// Socket.io Connection
io.on('connection', (socket) => {
  console.log(`[+] Client connected to Socket.io: ${socket.id}`);
  socket.on('disconnect', () => console.log(`[-] Client disconnected: ${socket.id}`));
});

// Health Check Endpoint
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', engine: 'NetWatch IDS & Forensics' });
});

// GET Endpoint for Recent SIEM Alerts (Fixes 404 error in React App.jsx)
app.get('/api/alerts', (req, res) => {
  res.json(recentAlerts);
});

// PCAP Analysis Endpoint (Calls Python Security Core)
app.post('/api/analyze-pcap', upload.single('pcap'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No PCAP file uploaded.' });
  }

  const pcapPath = req.file.path;
  const outputPath = path.join(outputDir, `alerts-${Date.now()}.json`);

  console.log(`[*] Spawning Python IDS Engine for file: ${req.file.originalname}`);

  // Spawn Python child process
  const pythonProcess = spawn('python', ['main.py', '--pcap', pcapPath, '--output', outputPath]);

  let pythonLogs = '';
  pythonProcess.stdout.on('data', (data) => {
    pythonLogs += data.toString();
  });

  pythonProcess.stderr.on('data', (data) => {
    console.error(`[-] Python Error: ${data.toString()}`);
  });

  pythonProcess.on('close', (code) => {
    if (code !== 0) {
      return res.status(500).json({ error: 'Python execution failed', logs: pythonLogs });
    }

    // Read the generated JSON alerts
    fs.readFile(outputPath, 'utf8', (err, data) => {
      if (err) {
        return res.status(500).json({ error: 'Failed to read alert telemetry.' });
      }

      try {
        const alerts = JSON.parse(data);
        recentAlerts = alerts; // Update recent alert cache

        // Stream the alerts in real-time to all connected Socket.io clients
        io.emit('new-pcap-analysis', {
          filename: req.file.originalname,
          alerts,
          logSummary: pythonLogs
        });

        return res.json({
          message: 'Analysis complete',
          file: req.file.originalname,
          alertCount: alerts.length,
          alerts,
          logs: pythonLogs
        });
      } catch (parseErr) {
        return res.status(500).json({ error: 'Failed to parse alert JSON output.' });
      }
    });
  });
});

// POST Endpoint: Active OS Firewall Enforcement (1-Click Enforce & Block from React UI)
app.post('/api/block-ip', (req, res) => {
  const { ip } = req.body;
  if (!ip) {
    return res.status(400).json({ error: 'IP address is required for firewall enforcement.' });
  }

  const isWindows = os.platform() === 'win32';
  const blockCmd = isWindows
    ? `netsh advfirewall firewall add rule name="NetWatch Block ${ip}" dir=in action=block remoteip=${ip}`
    : `sudo iptables -A INPUT -s ${ip} -j DROP`;

  console.log(`[*] Executing OS Firewall Command (${os.platform()}): ${blockCmd}`);

  exec(blockCmd, (error, stdout, stderr) => {
    if (error) {
      console.error(`[-] OS Firewall Block Failed: ${error.message}`);
      return res.status(500).json({
        success: false,
        message: isWindows
          ? 'Firewall Block Failed: Node.js server must be running with Administrator privileges.'
          : `Firewall Block Failed: ${error.message}`,
        details: stderr || error.message
      });
    }

    console.log(`[+] Successfully executed firewall block for IP: ${ip}`);
    res.json({
      success: true,
      message: `Successfully blocked IP ${ip} in ${isWindows ? 'Windows Defender Firewall' : 'Linux iptables'}.`,
      command: blockCmd
    });
  });
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`[+] NetWatch Backend Server listening on http://localhost:${PORT}`);
  // Endpoint for Python Live Sniffer Agent to push real-time alerts
app.post('/api/live-alert', (req, res) => {
  const alert = req.body;
  console.log(`[🚨 LIVE THREAT DETECTED]: ${alert.category} from ${alert.src_ip}`);

  // Broadcast threat alert to all connected React clients in real time
  io.emit('threat_alert', alert);

  res.json({ success: true, message: 'Live threat alert broadcasted to SOC clients.' });
});
});