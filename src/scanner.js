const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const xml2js = require('xml2js');
const { sanitizeCIDR, sanitizeIP } = require('./utils');

function findNmapPath() {
  if (process.env.NMAP_PATH && fs.existsSync(process.env.NMAP_PATH)) {
    return process.env.NMAP_PATH;
  }

  const candidates = [
    'C:\\Program Files (x86)\\Nmap\\nmap.exe',
    'C:\\Program Files\\Nmap\\nmap.exe',
    path.join(process.env.PROGRAMFILES || '', 'Nmap', 'nmap.exe'),
    path.join(process.env['PROGRAMFILES(X86)'] || '', 'Nmap', 'nmap.exe'),
  ];

  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return 'nmap';
}

const NMAP_PATH = findNmapPath();

class NetworkScanner {
  constructor() {
    this.isScanning = false;
    this.activeProcesses = new Set();
  }

  async checkNmap() {
    return new Promise((resolve) => {
      const proc = spawn(`"${NMAP_PATH}"`, ['--version'], { shell: true });
      let output = '';
      proc.stdout.on('data', (data) => { output += data.toString(); });
      proc.on('close', (code) => {
        if (code === 0 && output.includes('Nmap')) {
          const match = output.match(/Nmap version ([\d.]+)/);
          resolve({ available: true, version: match ? match[1] : 'unknown' });
        } else {
          resolve({ available: false, version: null });
        }
      });
      proc.on('error', () => {
        resolve({ available: false, version: null });
      });
    });
  }

  async discoverHosts(cidr, onProgress) {
    let safeCidr = sanitizeCIDR(cidr);
    if (!safeCidr) throw new Error('Invalid or non-private CIDR range');

    const [netAddr, prefix] = safeCidr.split('/');
    const prefixNum = parseInt(prefix, 10);
    if (prefixNum < 24) {
      const parts = netAddr.split('.').map(Number);
      safeCidr = `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
      onProgress?.({ phase: 'discovery', message: `Subnet too large (/${prefix}), reduced to ${safeCidr}` });
    }

    return new Promise((resolve, reject) => {
      const args = [
        '-sn', '-T5', '-n',
        '--min-parallelism', '100',
        '--max-retries', '1',
        '--stats-every', '2s',
        '-oX', '-',
        safeCidr,
      ];

      onProgress?.({ phase: 'discovery', message: `Discovering hosts on ${safeCidr}...` });

      const proc = spawn(`"${NMAP_PATH}"`, args, { shell: true });
      this.activeProcesses.add(proc);
      let xmlOutput = '';
      let stderrOutput = '';

      proc.stdout.on('data', (data) => {
        xmlOutput += data.toString();
      });

      proc.stderr.on('data', (data) => {
        stderrOutput += data.toString();
        const text = data.toString().trim();
        if (text.length > 0) {
          for (const line of text.split('\n').filter(l => l.trim())) {
            const percentMatch = line.match(/([\d.]+)% done/);
            if (percentMatch) {
              onProgress?.({ phase: 'discovery', message: `Discovery: ${percentMatch[1]}%`, percent: parseFloat(percentMatch[1]) });
            } else {
              onProgress?.({ phase: 'discovery', message: line.trim() });
            }
          }
        }
      });

      proc.on('close', async (code) => {
        this.activeProcesses.delete(proc);
        if (code !== 0 && !xmlOutput.includes('</nmaprun>')) {
          reject(new Error(`Discovery failed (exit ${code}): ${stderrOutput}`));
          return;
        }
        try {
          const hosts = await this.parseDiscoveryXML(xmlOutput);
          onProgress?.({ phase: 'discovery', message: `Found ${hosts.length} host(s)`, percent: 100 });
          resolve(hosts);
        } catch (err) {
          reject(new Error(`Parse error: ${err.message}`));
        }
      });

      proc.on('error', (err) => {
        this.activeProcesses.delete(proc);
        reject(new Error(`Failed to start Nmap: ${err.message}`));
      });
    });
  }

  async parseDiscoveryXML(xml) {
    const parser = new xml2js.Parser({ explicitArray: false });
    const result = await parser.parseStringPromise(xml);

    if (!result.nmaprun || !result.nmaprun.host) return [];

    const hosts = Array.isArray(result.nmaprun.host)
      ? result.nmaprun.host
      : [result.nmaprun.host];

    return hosts
      .filter(host => host.status?.$?.state === 'up')
      .map(host => {
        const addresses = Array.isArray(host.address) ? host.address : [host.address];
        const ipAddr = addresses.find(a => a.$?.addrtype === 'ipv4');
        const macAddr = addresses.find(a => a.$?.addrtype === 'mac');

        let hostname = null;
        if (host.hostnames?.hostname) {
          const hn = Array.isArray(host.hostnames.hostname)
            ? host.hostnames.hostname[0]
            : host.hostnames.hostname;
          hostname = hn.$?.name || null;
        }

        return {
          ip: ipAddr?.$?.addr || 'Unknown',
          mac: macAddr?.$?.addr || null,
          vendor: macAddr?.$?.vendor || null,
          hostname,
          status: 'up',
        };
      });
  }

  async scanHost(ip, onProgress, scanType = 'full') {
    const safeIP = sanitizeIP(ip);
    if (!safeIP) throw new Error('Invalid or non-private IP address');

    return new Promise((resolve, reject) => {
      let args;

      if (scanType === 'quick') {
        args = [
          '-sV', '-T5', '-F', '-n', '--open',
          '--version-intensity', '0',
          '--max-retries', '1',
          '--host-timeout', '30s',
          '--min-rate', '300',
          '--stats-every', '3s',
          '-oX', '-',
          safeIP,
        ];
      } else {
        args = [
          '-sV', '-T5', '-n', '--open',
          '--script', 'vuln',
          '--max-retries', '1',
          '--host-timeout', '90s',
          '--stats-every', '5s',
          '-oX', '-',
          safeIP,
        ];
      }

      onProgress?.({ phase: 'scanning', message: `Scanning ${safeIP}...`, targetIP: safeIP });

      const proc = spawn(`"${NMAP_PATH}"`, args, { shell: true });
      this.activeProcesses.add(proc);
      let xmlOutput = '';
      let stderrOutput = '';

      proc.stderr.on('data', (data) => {
        stderrOutput += data.toString();
        const text = data.toString().trim();
        if (text.length > 0) {
          for (const line of text.split('\n').filter(l => l.trim())) {
            const percentMatch = line.match(/([\d.]+)% done/);
            if (percentMatch) {
              onProgress?.({ phase: 'scanning', message: `${safeIP}: ${percentMatch[1]}%`, percent: parseFloat(percentMatch[1]), targetIP: safeIP });
            } else {
              onProgress?.({ phase: 'scanning', message: `[${safeIP}] ${line.trim()}`, targetIP: safeIP });
            }
          }
        }
      });

      proc.stdout.on('data', (data) => { xmlOutput += data.toString(); });

      proc.on('close', async () => {
        this.activeProcesses.delete(proc);
        try {
          const results = await this.parseVulnXML(xmlOutput, safeIP);
          resolve(results);
        } catch (err) {
          resolve({ ip: safeIP, ports: [], vulnerabilities: [], error: `Parse error: ${err.message}` });
        }
      });

      proc.on('error', (err) => {
        this.activeProcesses.delete(proc);
        reject(new Error(`Failed to start scan: ${err.message}`));
      });
    });
  }

  async parseVulnXML(xml, targetIP) {
    const parser = new xml2js.Parser({ explicitArray: false });

    let result;
    try {
      result = await parser.parseStringPromise(xml);
    } catch {
      return { ip: targetIP, ports: [], vulnerabilities: [], os: null };
    }

    if (!result.nmaprun?.host) {
      return { ip: targetIP, ports: [], vulnerabilities: [], os: null };
    }

    const host = Array.isArray(result.nmaprun.host)
      ? result.nmaprun.host[0]
      : result.nmaprun.host;

    const ports = [];
    if (host.ports?.port) {
      const portList = Array.isArray(host.ports.port) ? host.ports.port : [host.ports.port];
      for (const port of portList) {
        ports.push({
          port: port.$?.portid,
          protocol: port.$?.protocol,
          state: port.state?.$?.state,
          service: port.service?.$?.name || 'unknown',
          version: port.service?.$?.product
            ? `${port.service.$.product}${port.service.$.version ? ' ' + port.service.$.version : ''}`
            : null,
          extraInfo: port.service?.$?.extrainfo || null,
        });
      }
    }

    const vulnerabilities = [];
    if (host.ports?.port) {
      const portList = Array.isArray(host.ports.port) ? host.ports.port : [host.ports.port];
      for (const port of portList) {
        if (port.script) {
          const scripts = Array.isArray(port.script) ? port.script : [port.script];
          for (const script of scripts) {
            const scriptId = script.$?.id || 'unknown';
            const scriptOutput = script.$?.output || '';
            if (scriptOutput &&
                !scriptOutput.includes('NOT VULNERABLE') &&
                !scriptOutput.includes('ERROR') &&
                scriptOutput.trim().length > 0) {
              vulnerabilities.push({
                port: port.$?.portid,
                scriptId,
                title: this.formatScriptName(scriptId),
                output: scriptOutput.trim(),
                severity: this.estimateSeverity(scriptId, scriptOutput),
              });
            }
          }
        }
      }
    }

    if (host.hostscript?.script) {
      const scripts = Array.isArray(host.hostscript.script) ? host.hostscript.script : [host.hostscript.script];
      for (const script of scripts) {
        const scriptId = script.$?.id || 'unknown';
        const scriptOutput = script.$?.output || '';
        if (scriptOutput &&
            !scriptOutput.includes('NOT VULNERABLE') &&
            !scriptOutput.includes('ERROR') &&
            scriptOutput.trim().length > 0) {
          vulnerabilities.push({
            port: 'host',
            scriptId,
            title: this.formatScriptName(scriptId),
            output: scriptOutput.trim(),
            severity: this.estimateSeverity(scriptId, scriptOutput),
          });
        }
      }
    }

    let osInfo = null;
    if (host.os?.osmatch) {
      const osMatch = Array.isArray(host.os.osmatch) ? host.os.osmatch[0] : host.os.osmatch;
      osInfo = { name: osMatch.$?.name, accuracy: osMatch.$?.accuracy };
    }

    return { ip: targetIP, ports, vulnerabilities, os: osInfo };
  }

  formatScriptName(scriptId) {
    return scriptId
      .replace(/^(ssl-|http-|smb-|ftp-|ssh-|dns-)/, '')
      .replace(/-/g, ' ')
      .replace(/\b\w/g, c => c.toUpperCase());
  }

  estimateSeverity(scriptId, output) {
    const criticalPatterns = ['ms17-010', 'eternalblue', 'heartbleed', 'shellshock', 'rce', 'remote code execution'];
    const highPatterns = ['vuln', 'cve-', 'overflow', 'injection', 'xss', 'csrf'];
    const mediumPatterns = ['outdated', 'deprecated', 'weak', 'ssl-poodle', 'ssl-ccs'];
    const combined = `${scriptId} ${output}`.toLowerCase();
    if (criticalPatterns.some(p => combined.includes(p))) return 'critical';
    if (highPatterns.some(p => combined.includes(p))) return 'high';
    if (mediumPatterns.some(p => combined.includes(p))) return 'medium';
    return 'low';
  }

  async fullScan(cidr, onEvent, scanType = 'full') {
    if (this.isScanning) throw new Error('A scan is already in progress');
    this.isScanning = true;

    try {
      onEvent?.({ type: 'phase', phase: 'discovery', message: 'Discovering hosts...' });

      const hosts = await this.discoverHosts(cidr, (progress) => {
        onEvent?.({ type: 'progress', ...progress });
      });

      for (const host of hosts) {
        onEvent?.({ type: 'device', device: host });
      }

      if (hosts.length === 0) {
        onEvent?.({ type: 'complete', message: 'No hosts found.', devices: [], results: [], summary: { totalHosts: 0, totalPorts: 0, totalVulns: 0 } });
        return;
      }

      const label = scanType === 'quick' ? 'Quick scanning' : 'Vulnerability scanning';
      onEvent?.({ type: 'phase', phase: 'scanning', message: `${label} ${hosts.length} host(s)...` });

      const CONCURRENCY = scanType === 'quick' ? 8 : 4;
      const queue = [...hosts];
      let completed = 0;
      const allResults = [];

      const worker = async () => {
        while (queue.length > 0 && this.isScanning) {
          const host = queue.shift();
          if (!host) break;

          try {
            const result = await this.scanHost(host.ip, (p) => {
              onEvent?.({ type: 'progress', ...p });
            }, scanType);
            allResults.push(result);
            onEvent?.({ type: 'hostResult', result: { ...host, ...result } });
          } catch (err) {
            allResults.push({ ip: host.ip, ports: [], vulnerabilities: [], error: err.message });
            onEvent?.({ type: 'progress', phase: 'scanning', message: `Error scanning ${host.ip}: ${err.message}` });
          }

          completed++;
          onEvent?.({
            type: 'progress',
            phase: 'scanning',
            message: `Completed ${completed}/${hosts.length} hosts`,
            percent: Math.round((completed / hosts.length) * 100),
          });
        }
      };

      const workerCount = Math.min(CONCURRENCY, hosts.length);
      await Promise.all(Array.from({ length: workerCount }, () => worker()));

      onEvent?.({
        type: 'complete',
        message: 'Scan complete',
        devices: hosts,
        results: allResults,
        summary: {
          totalHosts: hosts.length,
          totalPorts: allResults.reduce((sum, r) => sum + (r.ports?.length || 0), 0),
          totalVulns: allResults.reduce((sum, r) => sum + (r.vulnerabilities?.length || 0), 0),
        },
      });
    } finally {
      this.isScanning = false;
    }
  }

  abort() {
    this.isScanning = false;
    for (const proc of this.activeProcesses) {
      try { proc.kill('SIGTERM'); } catch {}
    }
    this.activeProcesses.clear();
  }
}

module.exports = NetworkScanner;
