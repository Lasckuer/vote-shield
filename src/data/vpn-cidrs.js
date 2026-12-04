// Local IP classification, subnet extraction, and known VPN/Datacenter/Tor CIDR database.

export const KNOWN_RISK_CIDRS = [
  // Well-known Tor exit / anonymity test ranges & major Tor exit subnets
  { cidr: '185.220.100.0/22', category: 'tor', label: 'Tor Exit Network (185.220.100.0/22)' },
  { cidr: '185.220.101.0/24', category: 'tor', label: 'Tor Exit Network (185.220.101.0/24)' },
  { cidr: '199.249.230.0/24', category: 'tor', label: 'Tor Exit Network (Emerald Onion)' },
  { cidr: '171.25.193.0/24', category: 'tor', label: 'Tor Exit Network (DFRI)' },
  { cidr: '192.42.116.0/22', category: 'tor', label: 'Tor Exit Network (Applied Privacy)' },
  // Well-known VPN providers
  { cidr: '193.138.218.0/24', category: 'vpn', label: 'Mullvad VPN' },
  { cidr: '185.213.154.0/24', category: 'vpn', label: 'Mullvad VPN' },
  { cidr: '185.159.156.0/22', category: 'vpn', label: 'ProtonVPN / Datacamp' },
  { cidr: '194.26.135.0/24', category: 'vpn', label: 'Commercial VPN (M247)' },
  { cidr: '198.51.100.0/24', category: 'vpn', label: 'TEST-NET-2 Simulated VPN Range' },
  // Major Cloud / Datacenter ranges commonly abused for bots
  { cidr: '3.0.0.0/9', category: 'datacenter', label: 'Amazon AWS EC2' },
  { cidr: '18.128.0.0/9', category: 'datacenter', label: 'Amazon AWS EC2' },
  { cidr: '52.0.0.0/11', category: 'datacenter', label: 'Amazon AWS EC2' },
  { cidr: '54.144.0.0/12', category: 'datacenter', label: 'Amazon AWS EC2' },
  { cidr: '34.64.0.0/10', category: 'datacenter', label: 'Google Cloud Platform' },
  { cidr: '35.184.0.0/13', category: 'datacenter', label: 'Google Cloud Platform' },
  { cidr: '20.0.0.0/11', category: 'datacenter', label: 'Microsoft Azure' },
  { cidr: '104.131.0.0/16', category: 'datacenter', label: 'DigitalOcean' },
  { cidr: '138.68.0.0/16', category: 'datacenter', label: 'DigitalOcean' },
  { cidr: '159.89.0.0/16', category: 'datacenter', label: 'DigitalOcean' },
  { cidr: '167.99.0.0/16', category: 'datacenter', label: 'DigitalOcean' },
  { cidr: '95.216.0.0/16', category: 'datacenter', label: 'Hetzner Online' },
  { cidr: '116.202.0.0/16', category: 'datacenter', label: 'Hetzner Online' },
  { cidr: '135.181.0.0/16', category: 'datacenter', label: 'Hetzner Online' },
  { cidr: '51.38.0.0/16', category: 'datacenter', label: 'OVHcloud' },
  { cidr: '51.68.0.0/16', category: 'datacenter', label: 'OVHcloud' },
  { cidr: '45.33.0.0/16', category: 'datacenter', label: 'Linode / Akamai Cloud' },
  { cidr: '45.76.0.0/16', category: 'datacenter', label: 'Vultr / Choopa' },
  { cidr: '108.61.0.0/16', category: 'datacenter', label: 'Vultr / Choopa' },
];

export const SUSPICIOUS_ASN_KEYWORDS = [
  'amazon',
  'aws',
  'digitalocean',
  'hetzner',
  'ovh',
  'linode',
  'vultr',
  'choopa',
  'm247',
  'datacamp',
  'nordvpn',
  'mullvad',
  'proton',
  'expressvpn',
  'surfshark',
  'tor exit',
  'proxy',
  'vpn',
  'hosting',
  'datacenter',
  'google cloud',
  'microsoft corporation',
  'oracle cloud',
  'alibaba',
  'scaleway',
  'contabo',
];

export function normalizeIp(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return '0.0.0.0';
  let ip = rawIp.trim();
  // Strip bracketed IPv6 with optional port: [::1]:8080 or [2001:db8::1]
  const bracketMatch = ip.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketMatch) {
    ip = bracketMatch[1];
  }
  // Strip port if IPv4:port
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(ip)) {
    ip = ip.split(':')[0];
  }
  // Strip IPv4-mapped IPv6 prefix (case-insensitive)
  if (/^::ffff:/i.test(ip)) {
    ip = ip.slice(7);
  }
  if (ip.includes(':')) {
    ip = ip.toLowerCase();
  }
  return ip;
}

export function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num;
}

export function matchIpv4Cidr(ip, cidr) {
  const [net, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  const ipInt = ipv4ToInt(ip);
  const netInt = ipv4ToInt(net);
  if (ipInt === null || netInt === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

export function isLoopbackOrPrivate(ip) {
  const clean = normalizeIp(ip);
  if (
    clean === '::1' ||
    clean === '::' ||
    clean === '0.0.0.0' ||
    clean === 'localhost' ||
    (clean.includes(':') && (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')))
  ) {
    return true;
  }
  const privateCidrs = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'];
  return privateCidrs.some((c) => matchIpv4Cidr(clean, c));
}

export function classifyIpLocal(rawIp) {
  const ip = normalizeIp(rawIp);
  if (isLoopbackOrPrivate(ip)) {
    return { ip, category: 'local', label: 'Local / Private Network', matchedCidr: null };
  }
  for (const entry of KNOWN_RISK_CIDRS) {
    if (matchIpv4Cidr(ip, entry.cidr)) {
      return { ip, category: entry.category, label: entry.label, matchedCidr: entry.cidr };
    }
  }
  return { ip, category: 'residential_or_unknown', label: 'Standard / Unknown Network', matchedCidr: null };
}

function expandIpv6Groups(ip) {
  const clean = ip.split('%')[0];
  if (clean.includes('::')) {
    const [leftRaw, rightRaw] = clean.split('::');
    const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
    const right = rightRaw ? rightRaw.split(':').filter(Boolean) : [];
    const missing = Math.max(0, 8 - (left.length + right.length));
    return [...left, ...Array(missing).fill('0'), ...right].slice(0, 8);
  }
  return clean.split(':').slice(0, 8);
}

export function extractSubnet(rawIp) {
  const ip = normalizeIp(rawIp);
  if (ipv4ToInt(ip) !== null) {
    const parts = ip.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (ip.includes(':')) {
    const groups = expandIpv6Groups(ip).map((g) => g.replace(/^0+/, '') || '0');
    if (groups.length >= 3) {
      return `${groups[0]}:${groups[1]}:${groups[2]}::/48`;
    }
    return `${ip}/48`;
  }
  return `${ip}/32`;
}

export function isSuspiciousAsnText(text) {
  if (!text || typeof text !== 'string') return false;
  const lower = text.toLowerCase();
  return SUSPICIOUS_ASN_KEYWORDS.some((kw) => lower.includes(kw));
}
