// Pure Obsidian-style force-directed graph physics (shared by browser Canvas & Node tests)

export const DEFAULT_PHYSICS = {
  repulsion: 3400,
  linkForce: 0.032,
  linkDistance: 135,
  centerForce: 0.014,
};

export function hashString(str) {
  let h = 2166136261 >>> 0;
  const s = String(str || '');
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

export function seededUnit(seed) {
  let x = (seed >>> 0) || 1;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  return ((x >>> 0) % 1000000) / 1000000;
}

const RELATION_LENGTH_FACTORS = {
  uses_ip: 1.18,
  uses_device: 0.78,
  uses_storage: 1.38,
  uses_cookie: 0.92,
  uses_pattern: 1.52,
};

const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

export function createNodePhysicsProps(raw, totalCount = 10, seedSalt = 0, index = null) {
  const seed = (hashString(raw.id) ^ Math.imul((seedSalt >>> 0) + 1, 2654435761)) >>> 0;
  const idx = index !== null ? index : (seed % Math.max(1, totalCount));
  const angleJitter = (seededUnit(seed ^ 0x165667b1) - 0.5) * 0.95;
  const angle = idx * GOLDEN_ANGLE + (seedSalt % 1000) * 0.017 + angleJitter;
  const radSpread = 145 + Math.sqrt(Math.max(1, totalCount)) * 46;
  const radius = 56 + Math.sqrt((idx + 0.5) / Math.max(1, totalCount) * 0.65 + seededUnit(seed ^ 0xd3a2646c) * 0.35) * radSpread;

  const homeAngleJitter = (seededUnit(seed ^ 0xc2b2ae35) - 0.5) * 0.85;
  const homeAngle = idx * GOLDEN_ANGLE + (seedSalt % 997) * 0.029 + homeAngleJitter;
  const homeSpread = 125 + Math.sqrt(Math.max(1, totalCount)) * 38;
  const homeRadius = (0.42 + Math.sqrt(((idx + 0.5) / Math.max(1, totalCount)) * 0.6 + seededUnit(seed ^ 0x27d4eb2f) * 0.4) * 0.58) * homeSpread;

  return {
    x: Math.cos(angle) * radius * 1.12,
    y: Math.sin(angle) * radius * 0.94,
    vx: 0,
    vy: 0,
    homeX: Math.cos(homeAngle) * homeRadius * 1.12,
    homeY: Math.sin(homeAngle) * homeRadius * 0.92,
    mass: 0.82 + seededUnit(seed ^ 0x85ebca6b) * 0.48,
    chargeScale: 0.76 + seededUnit(seed ^ 0x9e3779b9) * 0.58,
    driftAngle: homeAngle,
  };
}

export function recenterHomeAnchors(nodes) {
  if (!nodes || nodes.length === 0) return;
  let sumX = 0;
  let sumY = 0;
  for (let i = 0; i < nodes.length; i++) {
    sumX += nodes[i].homeX || 0;
    sumY += nodes[i].homeY || 0;
  }
  const meanX = sumX / nodes.length;
  const meanY = sumY / nodes.length;
  for (let i = 0; i < nodes.length; i++) {
    nodes[i].homeX = (nodes[i].homeX || 0) - meanX;
    nodes[i].homeY = (nodes[i].homeY || 0) - meanY;
  }
}

export function createEdgePhysicsProps(edge) {
  const baseByRel = RELATION_LENGTH_FACTORS[edge.relation] || 1.0;
  const pairSeed = hashString(`${edge.source}|${edge.target}`);
  const jitter = 0.68 + seededUnit(pairSeed ^ 0x517cc1b7) * 0.68;
  const stiffnessFactor = 0.65 + seededUnit(pairSeed ^ 0x2f6e2b1) * 0.65;
  return {
    lengthFactor: baseByRel * jitter,
    stiffnessFactor,
  };
}

export function scatterNodes(nodes, salt = Date.now()) {
  const count = nodes.length;
  const order = Array.from({ length: count }, (_, i) => i);
  // Deterministic Fisher-Yates shuffle seeded by salt so every Shuffle produces a fresh organic topology
  for (let i = count - 1; i > 0; i--) {
    const j = Math.floor(seededUnit(((salt >>> 0) ^ Math.imul(i + 1, 2654435761)) >>> 0) * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }
  for (let i = 0; i < count; i++) {
    const n = nodes[i];
    if (n.pinned) continue;
    const props = createNodePhysicsProps(n, count, (salt + i * 31) >>> 0, order[i]);
    n.x = props.x;
    n.y = props.y;
    n.vx = 0;
    n.vy = 0;
    n.homeX = props.homeX;
    n.homeY = props.homeY;
    n.driftAngle = props.driftAngle;
  }
  recenterHomeAnchors(nodes);
}

export function stepForcePhysics(nodes, edges, physics, { alpha = 1, draggedNode = null, steps = 1 } = {}) {
  const count = nodes.length;
  let curAlpha = alpha;
  if (count === 0) return curAlpha;

  for (let s = 0; s < steps; s++) {
    const rep = physics.repulsion;
    const energy = draggedNode ? Math.max(curAlpha, 0.55) : curAlpha;

    // 1. Pairwise degree-weighted repulsion + elliptical label-clearance collision
    for (let i = 0; i < count; i++) {
      const a = nodes[i];
      const aDegBoost = 1 + Math.sqrt(Math.max(1, a.degree || 1)) * 0.22;
      const aCharge = a.chargeScale || 1;
      for (let j = i + 1; j < count; j++) {
        const b = nodes[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let distSq = dx * dx + dy * dy;
        if (distSq < 1) {
          const jitterAngle = ((a.driftAngle || 0) + (b.driftAngle || 1.7) + s) % (Math.PI * 2);
          dx = Math.cos(jitterAngle) * 2;
          dy = Math.sin(jitterAngle) * 2;
          distSq = dx * dx + dy * dy || 1;
        }
        const dist = Math.sqrt(distSq);
        if (dist > 820) continue;

        const bDegBoost = 1 + Math.sqrt(Math.max(1, b.degree || 1)) * 0.22;
        const bCharge = b.chargeScale || 1;
        const effRep = rep * aCharge * bCharge * Math.sqrt(aDegBoost * bDegBoost);
        let force = (effRep / (distSq + 260)) * energy;

        // Soft elliptical collision force so nodes & horizontal labels never stack tightly
        const minRx = (a.r || 8) + (b.r || 8) + 46;
        const minRy = (a.r || 8) + (b.r || 8) + 32;
        const normDist = Math.hypot(dx / minRx, dy / minRy);
        if (normDist < 1) {
          force += (1 - normDist) * 2.6 * Math.max(0.25, energy);
        }

        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (a !== draggedNode && !a.pinned) {
          const invMassA = 1 / (a.mass || 1);
          a.vx += fx * invMassA;
          a.vy += fy * invMassA;
        }
        if (b !== draggedNode && !b.pinned) {
          const invMassB = 1 / (b.mass || 1);
          b.vx -= fx * invMassB;
          b.vy -= fy * invMassB;
        }
      }
    }

    // 2. Degree-normalized Hooke's law springs with organic rest lengths (d3-force / Obsidian style)
    const kLink = physics.linkForce;
    const idealDist = physics.linkDistance;
    const linkEnergy = draggedNode ? Math.max(curAlpha, 0.85) : energy;

    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      const a = e.sourceNode;
      const b = e.targetNode;
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 0.001;

      const minDeg = Math.max(1, Math.min(a.degree || 1, b.degree || 1));
      const degNorm = 1 / Math.pow(minDeg, 0.85);
      const targetDist = idealDist * (e.lengthFactor || 1);
      const weightBoost = 1 + Math.min(0.7, ((e.weight || 1) - 1) * 0.18);
      const displacement = dist - targetDist;
      const force = displacement * kLink * degNorm * (e.stiffnessFactor || 1) * weightBoost * linkEnergy;

      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      if (a !== draggedNode && !a.pinned) {
        const invMassA = 1 / (a.mass || 1);
        a.vx += fx * invMassA;
        a.vy += fy * invMassA;
      }
      if (b !== draggedNode && !b.pinned) {
        const invMassB = 1 / (b.mass || 1);
        b.vx -= fx * invMassB;
        b.vy -= fy * invMassB;
      }
    }

    // 3. Per-node organic centering around zero-mean home anchors (prevents bipartite 1D collapse) + damped integration
    const cForce = physics.centerForce;
    const damping = 0.82;
    const maxSpeed = 26;

    for (let i = 0; i < count; i++) {
      const n = nodes[i];
      if (n === draggedNode || n.pinned) {
        n.vx = 0;
        n.vy = 0;
        continue;
      }
      const hx = n.homeX || 0;
      const hy = n.homeY || 0;
      // Blend toward personal organic pocket + global origin so clusters stay centered without collapsing into a line
      n.vx += ((hx - n.x) * 0.85 - n.x * 0.15) * cForce * energy;
      n.vy += ((hy - n.y) * 0.85 - n.y * 0.15) * cForce * energy;

      n.vx *= damping;
      n.vy *= damping;
      const spd = Math.hypot(n.vx, n.vy);
      if (spd > maxSpeed) {
        n.vx = (n.vx / spd) * maxSpeed;
        n.vy = (n.vy / spd) * maxSpeed;
      }
      n.x += n.vx;
      n.y += n.vy;
    }

    if (!draggedNode) {
      curAlpha = Math.max(0.002, curAlpha * 0.988);
    } else {
      curAlpha = Math.max(curAlpha, 0.55);
    }
  }

  return curAlpha;
}
