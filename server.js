require('dotenv').config();
const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const path = require('path');
const NetworkScanner = require('./src/scanner');
const { getNetworkInfo, sanitizeCIDR } = require('./src/utils');
const { analyzeDevice } = require('./src/ai');

// ─── Configuration ───────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || '127.0.0.1';

// ─── Express App ─────────────────────────────────────────────────────────────
const app = express();
const server = http.createServer(app);

// Parse JSON bodies
app.use(express.json());

// Serve static frontend files
app.use(express.static(path.join(__dirname, 'public')));

// In-memory AI analysis job store (survives client disconnects)
const aiJobs = new Map();

// API: Get network info
app.get('/api/network-info', (req, res) => {
  const info = getNetworkInfo();
  if (info) {
    res.json({
      success: true,
      data: info,
    });
  } else {
    res.json({
      success: false,
      error: 'Could not detect network interface. Are you connected to a network?',
    });
  }
});

// API: AI analysis for a device (starts background job or returns existing result)
app.post('/api/ai-analyze', (req, res) => {
  try {
    const { device, result, scanType, forceRefresh } = req.body;
    if (!device || !device.ip) {
      return res.status(400).json({ success: false, error: 'Missing device data' });
    }

    const ip = device.ip;

    if (forceRefresh) {
      aiJobs.delete(ip);
    }

    const existing = aiJobs.get(ip);
    if (existing) {
      return res.json({
        success: true,
        jobId: ip,
        status: existing.status,
        analysis: existing.status === 'completed' ? existing.result : undefined,
        error: existing.status === 'failed' ? existing.error : undefined,
      });
    }

    const job = {
      status: 'processing',
      result: null,
      error: null,
      createdAt: Date.now(),
    };
    aiJobs.set(ip, job);

    const netInfo = getNetworkInfo();
    const isSelf = netInfo && device.ip === netInfo.ip;

    analyzeDevice(device, result, isSelf, scanType || 'quick')
      .then(analysis => {
        job.status = 'completed';
        job.result = analysis;
        job.completedAt = Date.now();
        console.log(`[AI] Analysis completed for ${ip}`);
      })
      .catch(err => {
        job.status = 'failed';
        job.error = err.message;
        job.completedAt = Date.now();
        console.error(`[AI] Analysis failed for ${ip}:`, err.message);
      });

    res.json({
      success: true,
      jobId: ip,
      status: 'processing',
    });
  } catch (err) {
    console.error('[AI] API Error:', err.message);
    res.status(500).json({ success: false, error: err.message });
  }
});

// API: Check AI analysis job status
app.get('/api/ai-status/:ip', (req, res) => {
  const ip = req.params.ip;
  const job = aiJobs.get(ip);

  if (!job) {
    return res.json({ success: false, error: 'No analysis job found for this device' });
  }

  res.json({
    success: true,
    jobId: ip,
    status: job.status,
    analysis: job.status === 'completed' ? job.result : undefined,
    error: job.status === 'failed' ? job.error : undefined,
  });
});

// API: Check if Nmap is installed
app.get('/api/nmap-status', async (req, res) => {
  const scanner = new NetworkScanner();
  const status = await scanner.checkNmap();
  res.json(status);
});

// ─── WebSocket Server ────────────────────────────────────────────────────────
const wss = new WebSocketServer({ server });

// Track active scanner per connection
const activeScanners = new Map();

wss.on('connection', (ws) => {
  console.log('[WS] Client connected');
  const scanner = new NetworkScanner();
  activeScanners.set(ws, scanner);

  ws.on('message', async (rawMessage) => {
    let msg;
    try {
      msg = JSON.parse(rawMessage.toString());
    } catch {
      ws.send(JSON.stringify({ type: 'error', message: 'Invalid message format' }));
      return;
    }

    switch (msg.action) {
      case 'scan:start': {
        aiJobs.clear();

        // Determine target CIDR
        let cidr = msg.cidr;
        
        if (!cidr) {
          // Auto-detect
          const netInfo = getNetworkInfo();
          if (!netInfo) {
            ws.send(JSON.stringify({
              type: 'error',
              message: 'Could not auto-detect network. Please check your network connection.',
            }));
            return;
          }
          cidr = netInfo.cidr;
        }

        // Validate
        const safeCidr = sanitizeCIDR(cidr);
        if (!safeCidr) {
          ws.send(JSON.stringify({
            type: 'error',
            message: `Invalid or non-private CIDR range: ${cidr}. Only private networks (192.168.x.x, 10.x.x.x, 172.16-31.x.x) are allowed.`,
          }));
          return;
        }

        // Check if already scanning
        if (scanner.isScanning) {
          ws.send(JSON.stringify({
            type: 'error',
            message: 'A scan is already in progress. Please wait or abort the current scan.',
          }));
          return;
        }

        const scanType = msg.scanType || 'quick'; // Default to quick for speed
        console.log(`[SCAN] Starting ${scanType} scan on ${safeCidr}`);

        // Run the scan
        try {
          await scanner.fullScan(safeCidr, (event) => {
            if (ws.readyState === ws.OPEN) {
              ws.send(JSON.stringify(event));
            }
          }, scanType);
        } catch (err) {
          console.error('[SCAN] Error:', err.message);
          if (ws.readyState === ws.OPEN) {
            ws.send(JSON.stringify({
              type: 'error',
              message: err.message,
            }));
          }
        }
        break;
      }

      case 'scan:abort': {
        console.log('[SCAN] Aborting scan');
        scanner.abort();
        ws.send(JSON.stringify({
          type: 'aborted',
          message: 'Scan aborted by user.',
        }));
        break;
      }

      default:
        ws.send(JSON.stringify({
          type: 'error',
          message: `Unknown action: ${msg.action}`,
        }));
    }
  });

  ws.on('close', () => {
    console.log('[WS] Client disconnected');
    const s = activeScanners.get(ws);
    if (s) {
      s.abort();
      activeScanners.delete(ws);
    }
  });

  ws.on('error', (err) => {
    console.error('[WS] Error:', err.message);
  });
});

// ─── Start Server ────────────────────────────────────────────────────────────
server.listen(PORT, HOST, async () => {
  console.log(`\n  ╔══════════════════════════════════════════════╗`);
  console.log(`  ║        Network Scanner Web App               ║`);
  console.log(`  ╠══════════════════════════════════════════════╣`);
  console.log(`  ║  Server:  http://${HOST}:${PORT}            ║`);
  console.log(`  ╚══════════════════════════════════════════════╝\n`);

  // Check Nmap status
  const scanner = new NetworkScanner();
  const nmapStatus = await scanner.checkNmap();
  if (nmapStatus.available) {
    console.log(`  ✓ Nmap ${nmapStatus.version} detected`);
  } else {
    console.log(`  ✗ Nmap NOT found! Please install Nmap and ensure it's in PATH.`);
    console.log(`    Download: https://nmap.org/download.html`);
  }

  // Show network info
  const netInfo = getNetworkInfo();
  if (netInfo) {
    console.log(`  ✓ Network: ${netInfo.cidr} (${netInfo.interfaceName})`);
    console.log(`  ✓ Local IP: ${netInfo.ip}\n`);
  } else {
    console.log(`  ✗ No network interface detected.\n`);
  }
});
