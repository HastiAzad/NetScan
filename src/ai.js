const OpenAI = require('openai');
require('dotenv').config();

const client = new OpenAI({
  baseURL: process.env.AI_API_BASE_URL,
  apiKey: process.env.AI_API_KEY,
});

/**
 * Analyze a single device's scan results using AI
 * @param {object} device - Device info (ip, mac, vendor, hostname)
 * @param {object} result - Scan result (ports, vulnerabilities, os)
 * @param {boolean} isSelf - Whether this device is the scanner itself
 * @param {string} scanType - 'quick' or 'full'
 * @returns {Promise<string>} AI analysis text
 */
async function analyzeDevice(device, result, isSelf, scanType) {
  const ports = result?.ports || [];
  const vulns = result?.vulnerabilities || [];
  const hasMinimalData = ports.length === 0 && vulns.length === 0;

  // Build a detailed prompt
  let prompt = `You are a cybersecurity expert explaining network scan results to a non-technical person. Be clear, friendly, and use simple language. Use markdown formatting for your response (headers, bullet points, bold text, etc).

## Device Information
- **IP Address:** ${device.ip}
- **MAC Address:** ${device.mac || 'Unknown'}
- **Vendor/Manufacturer:** ${device.vendor || 'Unknown'}
- **Hostname:** ${device.hostname || 'N/A'}
- **Scan Type:** ${scanType === 'quick' ? 'Quick (port scan only)' : 'Full (ports + vulnerability assessment)'}
`;

  if (isSelf) {
    prompt += `- **⚠️ This is the device that ran the scan (the user's own machine).**\n`;
  }

  if (hasMinimalData) {
    prompt += `
## Scan Results
No open ports or vulnerabilities were detected for this device.

Please explain to the user in simple terms:
1. Why this device might show no data (firewall, scan blocked, filtering, etc.)
2. Whether this is good or bad
3. What it means for their security
${isSelf ? '4. Since this is their own device, mention that it is normal for a well-configured device to block external scans.' : ''}
`;
  } else {
    prompt += `
## Open Ports (${ports.length} found)
`;
    if (ports.length > 0) {
      for (const p of ports) {
        prompt += `- **Port ${p.port}/${p.protocol}** — Service: ${p.service || 'unknown'}${p.version ? `, Version: ${p.version}` : ''}${p.extraInfo ? ` (${p.extraInfo})` : ''}\n`;
      }
    }

    if (vulns.length > 0) {
      prompt += `\n## Vulnerabilities (${vulns.length} found)\n`;
      for (const v of vulns) {
        prompt += `- **[${v.severity.toUpperCase()}] ${v.title}** on port ${v.port} (script: ${v.scriptId})\n  Output: ${v.output.substring(0, 300)}${v.output.length > 300 ? '...' : ''}\n`;
      }
    } else {
      prompt += `\n## Vulnerabilities\nNo vulnerabilities were detected.\n`;
    }

    prompt += `
Please provide a comprehensive analysis for a non-technical user:
1. **What is this device?** — Based on the vendor, hostname, and open ports, explain what kind of device this likely is (router, computer, phone, smart device, etc.)
2. **What do the open ports mean?** — For each open port, explain in simple terms what the service does and whether it poses any risk. Be specific.
${isSelf ? '3. **This is your own device** — Some of these open ports may be visible because you are scanning yourself from this machine. Explain which ports are likely due to self-scanning.' : ''}
${vulns.length > 0 ? `3. **Vulnerabilities explained** — For each vulnerability, explain what it means, how serious it is, and what the user should do about it in simple, actionable steps.` : ''}
4. **Overall Security Rating** — Give a simple rating (Safe / Moderate Risk / High Risk) and explain why.
5. **Recommendations** — Provide 2-4 specific, actionable steps the user can take to improve this device's security.
`;
  }

  try {
    const response = await client.chat.completions.create({
      model: process.env.AI_MODEL || 'stepfun-ai/Step-3.5-Flash',
      messages: [{ role: 'user', content: prompt }],
      max_tokens: 2048,
    });

    return response.choices[0]?.message?.content || 'No analysis available.';
  } catch (err) {
    console.error('[AI] Error:', err.message);
    throw new Error(`AI analysis failed: ${err.message}`);
  }
}

module.exports = { analyzeDevice };
