// Layer 4 collector: Timezone, UTC offset, Intl locale, languages, and non-blocking WebRTC ICE candidate probe.

function extractIpFromCandidate(candidateLine) {
  if (!candidateLine) return null;
  // Standard ICE candidate: candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type>
  const parts = candidateLine.split(' ');
  const ip = parts[4] || '';
  const typIdx = parts.indexOf('typ');
  const type = typIdx >= 0 ? parts[typIdx + 1] : 'unknown';
  if (!ip || ip.endsWith('.local')) {
    return { ip: null, type, mdns: ip.endsWith('.local') };
  }
  return { ip, type, mdns: false };
}

function probeWebRtcIps(timeoutMs = 1500) {
  return new Promise((resolve) => {
    const RTCPeer = window.RTCPeerConnection || window.webkitRTCPeerConnection;
    if (!RTCPeer) {
      return resolve({ supported: false, localIps: [], publicIps: [], candidateTypes: [] });
    }

    const localIps = new Set();
    const publicIps = new Set();
    const candidateTypes = new Set();
    let settled = false;
    let pc = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc?.close();
      } catch {
        // ignore
      }
      resolve({
        supported: true,
        localIps: [...localIps],
        publicIps: [...publicIps],
        candidateTypes: [...candidateTypes],
      });
    };

    const timer = setTimeout(finish, timeoutMs);

    try {
      pc = new RTCPeer({
        iceServers: [
          { urls: 'stun:stun.l.google.com:19302' },
          { urls: 'stun:stun.cloudflare.com:3478' },
        ],
      });
      pc.createDataChannel('vs');
      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timer);
          finish();
          return;
        }
        const parsed = extractIpFromCandidate(event.candidate.candidate);
        if (!parsed) return;
        if (parsed.type) candidateTypes.add(parsed.type);
        if (parsed.ip) {
          if (parsed.type === 'srflx' || parsed.type === 'relay') {
            publicIps.add(parsed.ip);
          } else {
            localIps.add(parsed.ip);
          }
        }
      };

      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish();
        });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}

export async function collectGeoEnvSignals() {
  let resolved = {};
  try {
    resolved = Intl.DateTimeFormat().resolvedOptions();
  } catch {
    resolved = {};
  }

  const webrtc = await probeWebRtcIps(1500);

  return {
    timezone: resolved.timeZone || '',
    timezoneOffset: new Date().getTimezoneOffset(),
    locale: resolved.locale || navigator.language || '',
    calendar: resolved.calendar || '',
    numberingSystem: resolved.numberingSystem || '',
    language: navigator.language || '',
    languages: Array.isArray(navigator.languages) ? [...navigator.languages] : [],
    webrtc,
  };
}
