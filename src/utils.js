const os = require('os');

/**
 * Get the primary local network interface info
 * Returns { ip, subnet, cidr } for the best non-internal IPv4 interface
 * Priority: RFC 1918 private IPs > link-local (169.254) > any non-internal
 */
function getNetworkInfo() {
  const interfaces = os.networkInterfaces();
  let bestCandidate = null;
  let fallbackCandidate = null;
  
  for (const [name, addrs] of Object.entries(interfaces)) {
    for (const addr of addrs) {
      if (addr.family === 'IPv4' && !addr.internal) {
        const ip = addr.address;
        const netmask = addr.netmask;
        const cidr = calculateCIDR(ip, netmask);
        const entry = { ip, netmask, cidr, interfaceName: name };
        
        if (ip.startsWith('169.254.')) {
          // Link-local — always fallback, even if isPrivateIP includes it
          if (!fallbackCandidate) fallbackCandidate = entry;
        } else if (isPrivateIP(ip)) {
          // RFC 1918 address — best choice
          if (!bestCandidate) bestCandidate = entry;
        } else if (!fallbackCandidate) {
          fallbackCandidate = entry;
        }
      }
    }
  }
  
  return bestCandidate || fallbackCandidate || null;
}


/**
 * Calculate CIDR notation from IP and netmask
 * e.g., 192.168.1.5 + 255.255.255.0 => 192.168.1.0/24
 */
function calculateCIDR(ip, netmask) {
  const ipParts = ip.split('.').map(Number);
  const maskParts = netmask.split('.').map(Number);
  
  // Calculate network address
  const networkParts = ipParts.map((part, i) => part & maskParts[i]);
  const networkAddr = networkParts.join('.');
  
  // Calculate prefix length
  const prefixLength = maskParts
    .map(octet => octet.toString(2).split('1').length - 1)
    .reduce((sum, bits) => sum + bits, 0);
  
  return `${networkAddr}/${prefixLength}`;
}

/**
 * Check if an IP address is in a private/local range
 * Includes RFC 1918 + link-local (169.254)
 */
function isPrivateIP(ip) {
  const parts = ip.split('.').map(Number);
  
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) {
    return false;
  }
  
  // 10.0.0.0/8
  if (parts[0] === 10) return true;
  
  // 172.16.0.0/12
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  
  // 192.168.0.0/16
  if (parts[0] === 192 && parts[1] === 168) return true;
  
  // 169.254.0.0/16 (link-local)
  if (parts[0] === 169 && parts[1] === 254) return true;
  
  return false;
}

/**
 * Validate and sanitize a CIDR notation input
 * Returns sanitized string or null if invalid
 */
function sanitizeCIDR(input) {
  if (typeof input !== 'string') return null;
  
  // Only allow: digits, dots, forward slash
  const cleaned = input.trim();
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/.test(cleaned)) {
    return null;
  }
  
  const [ip, prefix] = cleaned.split('/');
  const prefixNum = parseInt(prefix, 10);
  
  if (!isPrivateIP(ip)) return null;
  if (prefixNum < 16 || prefixNum > 30) return null; // Don't allow huge scans
  
  return cleaned;
}

/**
 * Sanitize a single IP address input
 */
function sanitizeIP(input) {
  if (typeof input !== 'string') return null;
  
  const cleaned = input.trim();
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(cleaned)) {
    return null;
  }
  
  if (!isPrivateIP(cleaned)) return null;
  
  return cleaned;
}

/**
 * Format bytes to human readable size
 */
function formatMac(mac) {
  if (!mac) return 'Unknown';
  return mac.toUpperCase();
}

module.exports = {
  getNetworkInfo,
  calculateCIDR,
  isPrivateIP,
  sanitizeCIDR,
  sanitizeIP,
  formatMac,
};
