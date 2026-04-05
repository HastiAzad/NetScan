(function () {
  'use strict';

  const $ = (sel) => document.querySelector(sel);

  const els = {
    nmapDot: $('#nmapDot'),
    nmapLabel: $('#nmapLabel'),
    networkDot: $('#networkDot'),
    networkLabel: $('#networkLabel'),
    wsDot: $('#wsDot'),
    wsLabel: $('#wsLabel'),

    errorBanner: $('#errorBanner'),
    errorTitle: $('#errorTitle'),
    errorMessage: $('#errorMessage'),
    errorClose: $('#errorClose'),

    subnetDisplay: $('#subnetDisplay'),
    btnScan: $('#btnScan'),
    btnIcon: $('#btnIcon'),
    btnLabel: $('#btnLabel'),

    progressSection: $('#progressSection'),
    progressFill: $('#progressFill'),
    progressPhase: $('#progressPhase'),

    deviceList: $('#deviceList'),
    deviceCount: $('#deviceCount'),

    mainEmpty: $('#mainEmpty'),
    mainOverview: $('#mainOverview'),
    detailPanel: $('#detailPanel'),

    statHosts: $('#statHosts'),
    statPorts: $('#statPorts'),
    statVulns: $('#statVulns'),
    statDuration: $('#statDuration'),

    scanLog: $('#scanLog'),

    detailHeader: $('#detailHeader'),
    detailTabs: $('#detailTabs'),
    detailContent: $('#detailContent'),
  };

  let ws = null;
  let isScanning = false;
  let scanStartTime = null;
  let networkInfo = null;
  let scanType = 'quick';

  const deviceMap = new Map();
  const aiCache = new Map(); // Cache AI results per IP
  let selectedIP = null;
  let activeTab = 'overview';
  let localIP = null; // The user's own IP

  // ── Init ──────────────────────────────────────────────

  async function init() {
    await checkNmapStatus();
    await detectNetwork();
    connectWebSocket();
    // Store local IP for self-detection
    if (networkInfo) localIP = networkInfo.ip;

    els.btnScan.addEventListener('click', handleScanClick);
    els.errorClose.addEventListener('click', hideError);

    document.querySelectorAll('.scan-type-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.scan-type-btn').forEach(b => b.classList.remove('scan-type-btn--active'));
        btn.classList.add('scan-type-btn--active');
        scanType = btn.dataset.type;
      });
    });

    els.detailTabs.addEventListener('click', (e) => {
      const tab = e.target.closest('.tab');
      if (!tab) return;
      activeTab = tab.dataset.tab;
      updateTabHighlight();
      renderTabContent();
    });

    showView('empty');
  }

  // ── Views ─────────────────────────────────────────────

  function showView(view) {
    els.mainEmpty.style.display = view === 'empty' ? 'flex' : 'none';
    els.mainOverview.classList.toggle('main__overview--active', view === 'overview');
    els.detailPanel.classList.toggle('main__detail--active', view === 'detail');
  }

  // ── Device Selection ──────────────────────────────────

  function selectDevice(ip) {
    selectedIP = ip;
    activeTab = 'overview';
    updateDeviceListHighlight();
    renderDetailPanel();
    showView('detail');
  }

  function deselectDevice() {
    selectedIP = null;
    updateDeviceListHighlight();
    showView(deviceMap.size > 0 ? 'overview' : 'empty');
  }

  function updateDeviceListHighlight() {
    els.deviceList.querySelectorAll('.device-item').forEach(item => {
      item.classList.toggle('device-item--selected', item.dataset.ip === selectedIP);
    });
  }

  // ── Nmap Status ───────────────────────────────────────

  async function checkNmapStatus() {
    try {
      const res = await fetch('/api/nmap-status');
      const data = await res.json();
      if (data.available) {
        els.nmapDot.className = 'badge__dot badge__dot--ok';
        els.nmapLabel.textContent = `Nmap ${data.version}`;
      } else {
        els.nmapDot.className = 'badge__dot badge__dot--error';
        els.nmapLabel.textContent = 'No Nmap';
        showError('Nmap Not Installed', 'Install Nmap from nmap.org and restart.');
      }
    } catch {
      els.nmapDot.className = 'badge__dot badge__dot--error';
      els.nmapLabel.textContent = 'Error';
    }
  }

  // ── Network Detection ─────────────────────────────────

  async function detectNetwork() {
    try {
      const res = await fetch('/api/network-info');
      const data = await res.json();
      if (data.success) {
        networkInfo = data.data;
        els.networkDot.className = 'badge__dot badge__dot--ok';
        els.networkLabel.textContent = networkInfo.interfaceName;
        els.subnetDisplay.textContent = networkInfo.cidr;
        els.btnScan.disabled = false;
      } else {
        els.networkDot.className = 'badge__dot badge__dot--error';
        els.networkLabel.textContent = 'No network';
        els.subnetDisplay.textContent = 'N/A';
        showError('Network Error', data.error);
      }
    } catch {
      els.networkDot.className = 'badge__dot badge__dot--error';
      els.networkLabel.textContent = 'Error';
      els.subnetDisplay.textContent = 'Error';
    }
  }

  // ── WebSocket ─────────────────────────────────────────

  function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${protocol}//${window.location.host}`);

    ws.onopen = () => {
      els.wsDot.className = 'badge__dot badge__dot--ok';
      els.wsLabel.textContent = 'Live';
    };
    ws.onclose = () => {
      els.wsDot.className = 'badge__dot badge__dot--error';
      els.wsLabel.textContent = 'Offline';
      setTimeout(connectWebSocket, 3000);
    };
    ws.onerror = () => {
      els.wsDot.className = 'badge__dot badge__dot--error';
      els.wsLabel.textContent = 'Error';
    };
    ws.onmessage = (event) => {
      try { handleScanEvent(JSON.parse(event.data)); } catch {}
    };
  }

  // ── Scan Control ──────────────────────────────────────

  function handleScanClick() {
    if (isScanning) {
      if (ws?.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ action: 'scan:abort' }));
      }
      stopScanUI();
      return;
    }

    startScanUI();

    if (ws?.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({
        action: 'scan:start',
        cidr: networkInfo?.cidr || null,
        scanType,
      }));
    } else {
      showError('Connection Error', 'WebSocket not connected.');
      stopScanUI();
    }
  }

  function startScanUI() {
    isScanning = true;
    scanStartTime = Date.now();
    deviceMap.clear();
    aiCache.clear();
    clearAllAIPolling();
    selectedIP = null;

    els.btnScan.classList.add('btn-scan--scanning');
    els.btnIcon.textContent = '⏹';
    els.btnLabel.textContent = 'Stop';

    els.progressSection.classList.add('sidebar__progress--active');
    els.progressFill.style.width = '0%';
    els.progressFill.classList.add('progress-bar__fill--indeterminate');
    els.progressPhase.textContent = 'Initializing...';

    els.deviceList.innerHTML = '';
    els.deviceCount.textContent = '0';
    els.scanLog.innerHTML = '';

    els.statHosts.textContent = '0';
    els.statPorts.textContent = '0';
    els.statVulns.textContent = '0';
    els.statDuration.textContent = '0s';

    hideError();
    showView('overview');
    addLogEntry('Scan initiated');
  }

  function stopScanUI() {
    isScanning = false;
    els.btnScan.classList.remove('btn-scan--scanning');
    els.btnIcon.textContent = '⚡';
    els.btnLabel.textContent = 'Scan';
    els.progressFill.classList.remove('progress-bar__fill--indeterminate');
  }

  // ── Scan Events ───────────────────────────────────────

  function handleScanEvent(data) {
    switch (data.type) {
      case 'phase':
        els.progressPhase.textContent = data.message;
        els.progressFill.style.width = '0%';
        els.progressFill.classList.add('progress-bar__fill--indeterminate');
        addLogEntry(data.message);
        break;

      case 'progress':
        if (data.message) addLogEntry(data.message);
        if (data.percent !== undefined) {
          els.progressFill.classList.remove('progress-bar__fill--indeterminate');
          els.progressFill.style.width = `${data.percent}%`;
        }
        els.progressPhase.textContent = data.message || '';
        break;

      case 'device':
        addDeviceToList(data.device);
        break;

      case 'hostResult':
        updateDeviceResult(data.result);
        updateGlobalStats();
        break;

      case 'complete':
        stopScanUI();
        handleScanComplete(data);
        break;

      case 'aborted':
        stopScanUI();
        addLogEntry('Scan aborted');
        break;

      case 'error':
        stopScanUI();
        showError('Scan Error', data.message);
        addLogEntry(`Error: ${data.message}`);
        break;
    }
  }

  function handleScanComplete(data) {
    const duration = scanStartTime ? Math.round((Date.now() - scanStartTime) / 1000) : 0;
    els.progressFill.classList.remove('progress-bar__fill--indeterminate');
    els.progressFill.style.width = '100%';
    els.progressPhase.textContent = 'Complete';
    addLogEntry(`Scan complete in ${formatDuration(duration)}`);

    const summary = data.summary || {};
    els.statHosts.textContent = summary.totalHosts || deviceMap.size;
    els.statPorts.textContent = summary.totalPorts || 0;
    els.statVulns.textContent = summary.totalVulns || 0;
    els.statDuration.textContent = formatDuration(duration);

    if (!selectedIP) showView('overview');
  }

  // ── Device List ───────────────────────────────────────

  function addDeviceToList(device) {
    deviceMap.set(device.ip, { device, result: null });
    els.deviceCount.textContent = deviceMap.size;

    const isSelf = localIP && device.ip === localIP;
    const item = document.createElement('div');
    item.className = 'device-item';
    item.dataset.ip = device.ip;
    item.innerHTML = `
      <div class="device-item__icon">${getDeviceIcon(device)}</div>
      <div class="device-item__info">
        <div class="device-item__name">${esc(device.hostname || device.vendor || 'Unknown')}${isSelf ? ' <span class="you-badge">You</span>' : ''}</div>
        <div class="device-item__ip">${device.ip}</div>
      </div>
      <div class="device-item__badges" id="dbadge-${device.ip.replace(/\./g, '-')}"></div>
    `;
    item.addEventListener('click', () => selectDevice(device.ip));
    els.deviceList.appendChild(item);
  }

  function updateDeviceResult(result) {
    const entry = deviceMap.get(result.ip);
    if (entry) {
      entry.result = result;
      updateDeviceItemBadges(result.ip);
      if (selectedIP === result.ip) renderDetailPanel();
    }
  }

  function updateDeviceItemBadges(ip) {
    const entry = deviceMap.get(ip);
    if (!entry?.result) return;
    const el = document.getElementById(`dbadge-${ip.replace(/\./g, '-')}`);
    if (!el) return;

    const ports = entry.result.ports?.length || 0;
    const vulns = entry.result.vulnerabilities?.length || 0;
    let html = '';
    if (ports > 0) html += `<span class="device-item__port-badge">${ports}p</span>`;
    if (vulns > 0) html += `<span class="device-item__vuln-badge">${vulns}v</span>`;
    el.innerHTML = html;
  }

  function updateGlobalStats() {
    let totalPorts = 0, totalVulns = 0;
    for (const [, entry] of deviceMap) {
      if (entry.result) {
        totalPorts += entry.result.ports?.length || 0;
        totalVulns += entry.result.vulnerabilities?.length || 0;
      }
    }
    els.statHosts.textContent = deviceMap.size;
    els.statPorts.textContent = totalPorts;
    els.statVulns.textContent = totalVulns;
    if (scanStartTime) {
      els.statDuration.textContent = formatDuration(Math.round((Date.now() - scanStartTime) / 1000));
    }
  }

  // ── Detail Panel ──────────────────────────────────────

  function renderDetailPanel() {
    if (!selectedIP) return;
    const entry = deviceMap.get(selectedIP);
    if (!entry) return;

    const { device } = entry;
    els.detailHeader.innerHTML = `
      <div class="detail__device-icon">${getDeviceIcon(device)}</div>
      <div class="detail__device-info">
        <div class="detail__device-name">${esc(device.hostname || device.vendor || 'Unknown Device')}</div>
        <div class="detail__device-ip">${device.ip}</div>
      </div>
      <button class="detail__close" id="detailClose">×</button>
    `;
    document.getElementById('detailClose').addEventListener('click', deselectDevice);

    updateTabLabels(entry.result);
    updateTabHighlight();
    renderTabContent();
  }

  function updateTabLabels(result) {
    const tabs = els.detailTabs.querySelectorAll('.tab');
    tabs.forEach(tab => {
      const name = tab.dataset.tab;
      if (name === 'ports') {
        tab.textContent = `Ports${result?.ports ? ' (' + result.ports.length + ')' : ''}`;
      } else if (name === 'vulns') {
        tab.textContent = `Vulns${result?.vulnerabilities ? ' (' + result.vulnerabilities.length + ')' : ''}`;
      }
    });
  }

  function updateTabHighlight() {
    els.detailTabs.querySelectorAll('.tab').forEach(tab => {
      tab.classList.toggle('tab--active', tab.dataset.tab === activeTab);
    });
  }

  function renderTabContent() {
    const entry = deviceMap.get(selectedIP);
    if (!entry) return;

    switch (activeTab) {
      case 'overview': els.detailContent.innerHTML = renderOverviewTab(entry); break;
      case 'ports': els.detailContent.innerHTML = renderPortsTab(entry); break;
      case 'vulns': els.detailContent.innerHTML = renderVulnsTab(entry); break;
      case 'ai': renderAITab(entry); break;
    }
  }

  function renderOverviewTab({ device, result }) {
    const fields = [
      { label: 'Hostname', value: device.hostname || 'N/A' },
      { label: 'IP Address', value: device.ip, cls: 'info-item__value--accent' },
      { label: 'MAC Address', value: device.mac || 'N/A' },
      { label: 'Vendor', value: device.vendor || 'Unknown' },
      { label: 'Status', value: 'Online' },
    ];

    if (result?.os) fields.push({ label: 'OS', value: result.os.name });
    if (result?.ports) fields.push({ label: 'Open Ports', value: String(result.ports.length), cls: result.ports.length > 0 ? 'info-item__value--accent' : '' });
    if (result?.vulnerabilities) {
      fields.push({
        label: 'Vulnerabilities',
        value: String(result.vulnerabilities.length),
        cls: result.vulnerabilities.length > 0 ? 'info-item__value--danger' : '',
      });
    }

    let html = '<div class="info-grid">';
    for (const f of fields) {
      html += `<div class="info-item">
        <div class="info-item__label">${f.label}</div>
        <div class="info-item__value ${f.cls || ''}">${esc(f.value)}</div>
      </div>`;
    }
    html += '</div>';

    if (result?.ports?.length > 0) {
      html += '<div class="detail-section">';
      html += '<div class="detail-section__title">Open Ports</div>';
      html += '<div class="port-tags">';
      for (const p of result.ports) {
        html += `<span class="port-tag">${p.port}/${p.protocol} ${esc(p.service)}</span>`;
      }
      html += '</div></div>';
    }

    if (!result) {
      html += '<div class="detail-section"><div class="detail-section__title">Status</div><div style="font-size:0.75rem;color:var(--text-muted);padding:0.5rem 0;">Scan results pending...</div></div>';
    }

    return html;
  }

  function renderPortsTab({ result }) {
    if (!result?.ports || result.ports.length === 0) {
      return '<div class="tab-empty"><div class="tab-empty__icon">🔌</div>No open ports detected</div>';
    }

    let html = '<table class="port-table"><thead><tr>';
    html += '<th>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Version</th>';
    html += '</tr></thead><tbody>';
    for (const p of result.ports) {
      html += `<tr>
        <td class="port-num">${p.port}</td>
        <td>${p.protocol}</td>
        <td class="port-state">${p.state || 'open'}</td>
        <td>${esc(p.service)}</td>
        <td>${esc(p.version || '—')}</td>
      </tr>`;
    }
    html += '</tbody></table>';
    return html;
  }

  function renderVulnsTab({ result }) {
    if (!result?.vulnerabilities || result.vulnerabilities.length === 0) {
      return '<div class="tab-empty"><div class="tab-empty__icon">✅</div>No vulnerabilities detected</div>';
    }

    let html = '<div class="vuln-list">';
    for (const vuln of result.vulnerabilities) {
      html += `<div class="vuln-card">
        <div class="vuln-card__header" onclick="this.parentElement.classList.toggle('vuln-card--expanded')">
          <span class="vuln-card__severity vuln-card__severity--${vuln.severity}">${vuln.severity}</span>
          <div class="vuln-card__info">
            <div class="vuln-card__title">${esc(vuln.title)}</div>
            <div class="vuln-card__meta">Port ${vuln.port} · ${esc(vuln.scriptId)}</div>
          </div>
          <span class="vuln-card__chevron">▼</span>
        </div>
        <div class="vuln-card__body">
          <pre class="vuln-card__output">${esc(vuln.output)}</pre>
        </div>
      </div>`;
    }
    html += '</div>';
    return html;
  }

  // ── AI Analysis Tab ──────────────────────────────────

  const aiPollingTimers = new Map();

  function clearAllAIPolling() {
    for (const timer of aiPollingTimers.values()) {
      clearInterval(timer);
    }
    aiPollingTimers.clear();
  }

  async function renderAITab({ device, result }, forceRefresh = false) {
    const ip = device.ip;

    if (aiPollingTimers.has(ip)) {
      clearInterval(aiPollingTimers.get(ip));
      aiPollingTimers.delete(ip);
    }

    if (!forceRefresh && aiCache.has(ip)) {
      els.detailContent.innerHTML = renderAIContent(aiCache.get(ip));
      return;
    }

    els.detailContent.innerHTML = `
      <div class="ai-loading">
        <div class="ai-loading__spinner"></div>
        <div class="ai-loading__text">Analyzing device with AI...</div>
        <div class="ai-loading__sub">This may take a moment</div>
      </div>`;

    try {
      const res = await fetch('/api/ai-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ device, result, scanType, forceRefresh }),
      });

      const data = await res.json();

      if (!data.success) {
        if (selectedIP === ip && activeTab === 'ai') {
          els.detailContent.innerHTML = renderAIError(data.error || 'Unknown error');
        }
        return;
      }

      if (data.status === 'completed') {
        aiCache.set(ip, data.analysis);
        if (selectedIP === ip && activeTab === 'ai') {
          els.detailContent.innerHTML = renderAIContent(data.analysis);
        }
      } else if (data.status === 'failed') {
        if (selectedIP === ip && activeTab === 'ai') {
          els.detailContent.innerHTML = renderAIError(data.error || 'Analysis failed');
        }
      } else {
        pollAIStatus(ip);
      }
    } catch (err) {
      if (selectedIP === ip && activeTab === 'ai') {
        els.detailContent.innerHTML = renderAIError(err.message);
      }
    }
  }

  function pollAIStatus(ip) {
    if (aiPollingTimers.has(ip)) {
      clearInterval(aiPollingTimers.get(ip));
    }

    const interval = setInterval(async () => {
      try {
        const res = await fetch(`/api/ai-status/${encodeURIComponent(ip)}`);
        const data = await res.json();

        if (!data.success) {
          clearInterval(interval);
          aiPollingTimers.delete(ip);
          if (selectedIP === ip && activeTab === 'ai') {
            els.detailContent.innerHTML = renderAIError(data.error || 'Job not found');
          }
          return;
        }

        if (data.status === 'completed') {
          clearInterval(interval);
          aiPollingTimers.delete(ip);
          aiCache.set(ip, data.analysis);
          if (selectedIP === ip && activeTab === 'ai') {
            els.detailContent.innerHTML = renderAIContent(data.analysis);
          }
        } else if (data.status === 'failed') {
          clearInterval(interval);
          aiPollingTimers.delete(ip);
          if (selectedIP === ip && activeTab === 'ai') {
            els.detailContent.innerHTML = renderAIError(data.error || 'Analysis failed');
          }
        }
      } catch {
        // Network error, keep polling
      }
    }, 2000);

    aiPollingTimers.set(ip, interval);
  }

  function renderAIContent(markdown) {
    const html = markdownToHtml(markdown);
    return `
      <div class="ai-result">
        <div class="ai-result__header">
          <span class="ai-result__icon">✨</span>
          <span class="ai-result__title">AI Security Analysis</span>
          <button class="ai-result__refresh" onclick="document.dispatchEvent(new CustomEvent('ai-refresh'))">↻ Re-analyze</button>
        </div>
        <div class="ai-result__body">${html}</div>
      </div>`;
  }

  function markdownToHtml(md) {
    // Normalize line endings
    md = md.replace(/\r\n/g, '\n');

    // Extract code blocks first to protect them
    const codeBlocks = [];
    md = md.replace(/```(\w*)\n([\s\S]*?)```/g, (_, lang, code) => {
      codeBlocks.push(`<pre class="ai-code"><code>${escHtml(code.trim())}</code></pre>`);
      return `\x00CODE${codeBlocks.length - 1}\x00`;
    });

    const lines = md.split('\n');
    let out = '';
    let inUl = false, inOl = false, inTable = false, inBlockquote = false;
    let tableRows = [];

    function closeList() {
      if (inUl) { out += '</ul>'; inUl = false; }
      if (inOl) { out += '</ol>'; inOl = false; }
    }
    function closeTable() {
      if (inTable) {
        // Build table HTML
        let t = '<div class="ai-table-wrap"><table class="ai-table">';
        tableRows.forEach((row, i) => {
          const tag = i === 0 ? 'th' : 'td';
          const rowClass = i === 0 ? ' class="ai-table__head"' : '';
          t += `<tr${rowClass}>`;
          row.forEach(cell => { t += `<${tag}>${inline(cell.trim())}</${tag}>`; });
          t += '</tr>';
        });
        t += '</table></div>';
        out += t;
        inTable = false;
        tableRows = [];
      }
    }
    function closeBlockquote() {
      if (inBlockquote) { out += '</blockquote>'; inBlockquote = false; }
    }

    function inline(text) {
      return text
        // Inline code (must be before bold/italic)
        .replace(/`([^`]+)`/g, '<code class="ai-inline-code">$1</code>')
        // Bold + italic
        .replace(/\*\*\*(.+?)\*\*\*/g, '<strong><em>$1</em></strong>')
        // Bold
        .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
        // Italic
        .replace(/(?<!\*)\*([^*]+?)\*(?!\*)/g, '<em>$1</em>')
        // Strikethrough
        .replace(/~~(.+?)~~/g, '<del>$1</del>')
        // Links
        .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener" class="ai-link">$1</a>')
        // Restore code block placeholders
        .replace(/\x00CODE(\d+)\x00/g, (_, i) => codeBlocks[parseInt(i)]);
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();

      // Empty line
      if (trimmed === '') {
        closeList();
        closeTable();
        closeBlockquote();
        continue;
      }

      // Horizontal rule
      if (/^[-*_]{3,}$/.test(trimmed)) {
        closeList(); closeTable(); closeBlockquote();
        out += '<hr class="ai-hr">';
        continue;
      }

      // Table separator row (|---|---|)
      if (/^\|?\s*[-:]+[-|\s:]*$/.test(trimmed)) {
        continue; // skip separator, already handled header
      }

      // Table row
      if (trimmed.startsWith('|') && trimmed.endsWith('|')) {
        const cells = trimmed.slice(1, -1).split('|');
        // Check if next line is a separator → this is a header
        if (!inTable) {
          closeList(); closeBlockquote();
          inTable = true;
          tableRows = [];
        }
        tableRows.push(cells);
        continue;
      }

      // If we had a table going and this line isn't a table row, close it
      if (inTable) closeTable();

      // Headers
      const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        closeList(); closeBlockquote();
        const level = hMatch[1].length;
        const cls = ['', '', 'ai-h2', 'ai-h3', 'ai-h4'][level];
        out += `<h${level + 1} class="${cls}">${inline(hMatch[2])}</h${level + 1}>`;
        continue;
      }

      // Blockquote
      if (trimmed.startsWith('> ')) {
        closeList();
        if (!inBlockquote) { out += '<blockquote class="ai-blockquote">'; inBlockquote = true; }
        out += `<p>${inline(trimmed.slice(2))}</p>`;
        continue;
      }
      if (inBlockquote) closeBlockquote();

      // Unordered list
      if (/^[\-\*•]\s+/.test(trimmed)) {
        if (inOl) { out += '</ol>'; inOl = false; }
        if (!inUl) { out += '<ul class="ai-list">'; inUl = true; }
        out += `<li>${inline(trimmed.replace(/^[\-\*•]\s+/, ''))}</li>`;
        continue;
      }

      // Ordered list
      if (/^\d+[.)]\s+/.test(trimmed)) {
        if (inUl) { out += '</ul>'; inUl = false; }
        if (!inOl) { out += '<ol class="ai-list ai-list--ordered">'; inOl = true; }
        out += `<li>${inline(trimmed.replace(/^\d+[.)]\s+/, ''))}</li>`;
        continue;
      }

      // Sub-items (indented with - or *)
      if (/^\s{2,}[\-\*]\s+/.test(line)) {
        if (inUl || inOl) {
          out += `<li class="ai-sub-item">${inline(line.trim().replace(/^[\-\*]\s+/, ''))}</li>`;
        } else {
          out += `<p>${inline(trimmed)}</p>`;
        }
        continue;
      }

      // Code block placeholder
      if (/\x00CODE\d+\x00/.test(trimmed)) {
        closeList(); closeBlockquote();
        out += inline(trimmed);
        continue;
      }

      // Regular paragraph
      closeList();
      out += `<p>${inline(trimmed)}</p>`;
    }

    closeList();
    closeTable();
    closeBlockquote();

    return out;
  }

  function escHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function renderAIError(error) {
    return `
      <div class="ai-error">
        <div class="ai-error__icon">⚠️</div>
        <div class="ai-error__title">AI Analysis Failed</div>
        <div class="ai-error__message">${esc(error)}</div>
        <button class="ai-error__retry" onclick="document.dispatchEvent(new CustomEvent('ai-refresh'))">Try Again</button>
      </div>`;
  }

  // Listen for re-analyze events
  document.addEventListener('ai-refresh', () => {
    if (selectedIP && activeTab === 'ai') {
      aiCache.delete(selectedIP);
      const entry = deviceMap.get(selectedIP);
      if (entry) renderAITab(entry, true);
    }
  });

  // ── Log ───────────────────────────────────────────────

  function addLogEntry(message) {
    const entry = document.createElement('div');
    entry.className = 'scan-log__entry';
    const now = new Date();
    const time = now.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    entry.innerHTML = `<span class="scan-log__time">${time}</span><span class="scan-log__message">${esc(message)}</span>`;
    els.scanLog.appendChild(entry);
    els.scanLog.scrollTop = els.scanLog.scrollHeight;
  }

  // ── Error ─────────────────────────────────────────────

  function showError(title, message) {
    els.errorTitle.textContent = title;
    els.errorMessage.textContent = message;
    els.errorBanner.classList.add('error-banner--active');
  }

  function hideError() {
    els.errorBanner.classList.remove('error-banner--active');
  }

  // ── Helpers ───────────────────────────────────────────

  function getDeviceIcon(device) {
    const v = (device.vendor || '').toLowerCase();
    const h = (device.hostname || '').toLowerCase();
    if (h.includes('router') || h.includes('gateway') || v.includes('cisco') || v.includes('tp-link') || v.includes('netgear') || v.includes('asus') || v.includes('routerboard')) return '🌐';
    if (v.includes('apple') || h.includes('macbook') || h.includes('iphone') || h.includes('ipad')) return '🍎';
    if (v.includes('samsung') || v.includes('huawei') || v.includes('xiaomi')) return '📱';
    if (h.includes('printer') || v.includes('hp') || v.includes('epson') || v.includes('canon') || v.includes('brother')) return '🖨️';
    if (h.includes('tv') || v.includes('lg') || v.includes('sony') || h.includes('chromecast')) return '📺';
    if (h.includes('cam') || v.includes('hikvision') || v.includes('dahua')) return '📷';
    return '💻';
  }

  function formatDuration(seconds) {
    if (seconds < 60) return `${seconds}s`;
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    if (m < 60) return `${m}m ${s}s`;
    return `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  function esc(str) {
    if (!str) return '';
    const d = document.createElement('div');
    d.textContent = str;
    return d.innerHTML;
  }

  document.addEventListener('DOMContentLoaded', init);
})();
