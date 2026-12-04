// Pure Obsidian-style force-directed graph physics (shared by browser Canvas & Node tests)

export const DEFAULT_PHYSICS = {
  repulsion: 3400,
  linkForce: 0.032,
  linkDistance: 135,
  centerForce: 0.012,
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
  uses_ip: 1.14,
  uses_device: 0.84,
  uses_storage: 1.32,
  uses_cookie: 0.94,
  uses_pattern: 1.5,
};

export function createNodePhysicsProps(raw, totalCount = 10, seedSalt = 0) {
  const seed = (hashString(raw.id) ^ Math.imul(seedSalt + 1, 2654435761)) >>> 0;
  const angle = seededUnit(seed ^ 0x165667b1) * Math.PI * 2;
  const radSpread = 155 + Math.sqrt(Math.max(1, totalCount)) * 46;
  const radius = 48 + Math.sqrt(0.14 + seededUnit(seed ^ 0xd3a2646c) * 0.86) * radSpread;

  return {
    x: Math.cos(angle) * radius * 1.18,
    y: Math.sin(angle) * radius * 0.92,
    vx: 0,
    vy: 0,
    mass: 0.85 + seededUnit(seed ^ 0x85ebca6b) * 0.45,
    chargeScale: 0.78 + seededUnit(seed ^ 0x9e3779b9) * 0.56,
    driftAngle: seededUnit(seed ^ 0xc2b2ae35) * Math.PI * 2,
    driftStrength: 0.35 + seededUnit(seed ^ 0x27d4eb2f) * 0.65,
  };
}

export function createEdgePhysicsProps(edge) {
  const baseByRel = RELATION_LENGTH_FACTORS[edge.relation] || 1.0;
  const pairSeed = hashString(`${edge.source}|${edge.target}`);
  const jitter = 0.78 + seededUnit(pairSeed ^ 0x517cc1b7) * 0.48;
  const stiffnessFactor = 0.72 + seededUnit(pairSeed ^ 0x2f6e2b1) * 0.56;
  return {
    lengthFactor: baseByRel * jitter,
    stiffnessFactor,
  };
}

export function scatterNodes(nodes, salt = Date.now()) {
  const count = nodes.length;
  for (let i = 0; i < count; i++) {
    const n = nodes[i];
    if (n.pinned) continue;
    const props = createNodePhysicsProps(n, count, (salt + i * 31) >>> 0);
    n.x = props.x;
    n.y = props.y;
    n.vx = 0;
    n.vy = 0;
    n.driftAngle = props.driftAngle;
  }
}

export function stepForcePhysics(nodes, edges, physics, { alpha = 1, draggedNode = null, steps = 1 } = {}) {
  const count = nodes.length;
  let curAlpha = alpha;
  if (count === 0) return curAlpha;

  for (let s = 0; s < steps; s++) {
    const rep = physics.repulsion;
    const repFloor = Math.max(0.22, curAlpha);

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
        if (dist > 780) continue;

        const bDegBoost = 1 + Math.sqrt(Math.max(1, b.degree || 1)) * 0.22;
        const bCharge = b.chargeScale || 1;
        const effRep = rep * aCharge * bCharge * Math.sqrt(aDegBoost * bDegBoost);
        let force = (effRep / (distSq + 260)) * repFloor;

        // Soft elliptical collision force so nodes & horizontal labels never stack tightly in a line
        const minRx = (a.r || 8) + (b.r || 8) + 46;
        const minRy = (a.r || 8) + (b.r || 8) + 30;
        const normDist = Math.hypot(dx / minRx, dy / minRy);
        if (normDist < 1) {
          force += (1 - normDist) * 2.5 * Math.max(0.35, curAlpha);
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

    // 2. Degree-normalized Hooke's law springs with per-edge organic rest lengths (d3-force / Obsidian style)
    const kLink = physics.linkForce;
    const idealDist = physics.linkDistance;
    const linkFloor = draggedNode ? 1.1 : Math.max(0.35, curAlpha);

    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      const a = e.sourceNode;
      const b = e.targetNode;
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 0.001;

      const minDeg = Math.max(1, Math.min(a.degree || 1, b.degree || 1));
      const degNorm = 1 / Math.pow(minDeg, 0.72);
      const targetDist = idealDist * (e.lengthFactor || 1);
      const weightBoost = 1 + Math.min(0.8, ((e.weight || 1) - 1) * 0.2);
      const displacement = dist - targetDist;
      const force = displacement * kLink * degNorm * (e.stiffnessFactor || 1) * weightBoost * linkFloor;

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

    // 3. Gentle center gravity + subtle symmetry-breaking organic drift + damped integration
    const cForce = physics.centerForce;
    const centerFloor = Math.max(0.25, curAlpha);
    const damping = 0.83;
    const maxSpeed = 26;

    for (let i = 0; i < count; i++) {
      const n = nodes[i];
      if (n === draggedNode || n.pinned) {
        n.vx = 0;
        n.vy = 0;
        continue;
      }
      n.vx += -n.x * cForce * centerFloor;
      n.vy += -n.y * cForce * centerFloor;

      // Tiny per-node organic nudge during warm simulation prevents symmetrical bipartite collapse
      if (curAlpha > 0.1) {
        const nudge = 0.18 * curAlpha * (n.driftStrength || 0.5);
        n.vx += Math.cos(n.driftAngle || 0) * nudge;
        n.vy += Math.sin(n.driftAngle || 0) * nudge;
      }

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
      curAlpha = Math.max(0.02, curAlpha * 0.992);
    } else {
      curAlpha = Math.max(curAlpha, 0.55);
    }
  }

  return curAlpha;
}
