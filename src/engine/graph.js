// Entity relation graph builder and connected-component cluster analyzer.

export function extractGraphEntities({ canonicalEmail, ip, subnet, deviceHash, canvasHash, storageToken, cookieToken, emailPrefixPattern }) {
  const entities = [];
  if (canonicalEmail) entities.push({ id: `email:${canonicalEmail}`, type: 'email', label: canonicalEmail });
  if (ip) entities.push({ id: `ip:${ip}`, type: 'ip', label: ip });
  if (subnet) entities.push({ id: `subnet:${subnet}`, type: 'subnet', label: subnet });
  if (deviceHash) entities.push({ id: `device:${deviceHash}`, type: 'device', label: `PC:${deviceHash.slice(0, 10)}` });
  if (canvasHash) entities.push({ id: `canvas:${canvasHash}`, type: 'canvas', label: `Canvas:${canvasHash.slice(0, 8)}` });
  if (storageToken) entities.push({ id: `storage:${storageToken}`, type: 'storage', label: `Store:${storageToken.slice(0, 10)}` });
  if (cookieToken && cookieToken !== storageToken) {
    entities.push({ id: `cookie:${cookieToken}`, type: 'cookie', label: `Cookie:${cookieToken.slice(0, 10)}` });
  }
  if (emailPrefixPattern) {
    entities.push({ id: `pattern:${emailPrefixPattern}`, type: 'pattern', label: `Pattern:${emailPrefixPattern}` });
  }
  return entities;
}

export async function analyzeGraphCluster(repo, entities, currentCanonicalEmail) {
  const { edges } = await repo.getAllGraphData();
  if (!edges.length || !entities.length) {
    return {
      linkedVoteIds: [],
      linkedEmails: [],
      sharedAttributes: [],
      clusterSize: 1,
      hopCount: 0,
    };
  }

  // Build adjacency list from existing edges (exclude broad subnet/pattern from 1-hop hard linkage unless shared with device/ip/storage)
  const adj = new Map();
  const nodeVotes = new Map();

  for (const e of edges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    if (!adj.has(e.target)) adj.set(e.target, []);
    adj.get(e.source).push({ node: e.target, relation: e.relation, voteId: e.vote_id });
    adj.get(e.target).push({ node: e.source, relation: e.relation, voteId: e.vote_id });

    if (!nodeVotes.has(e.source)) nodeVotes.set(e.source, new Set());
    if (!nodeVotes.has(e.target)) nodeVotes.set(e.target, new Set());
    nodeVotes.get(e.source).add(e.vote_id);
    nodeVotes.get(e.target).add(e.vote_id);
  }

  // Strong identity bridge nodes (exclude high-collision single canvas & broad subnet/pattern nodes)
  const strongTypes = new Set(['email', 'ip', 'device', 'storage', 'cookie']);
  const seeds = entities.filter((ent) => strongTypes.has(ent.type) && adj.has(ent.id));

  const visited = new Set();
  const queue = [];
  const sharedAttributes = [];

  for (const s of seeds) {
    visited.add(s.id);
    queue.push({ id: s.id, depth: 0 });
    if (s.type !== 'email') {
      sharedAttributes.push({ type: s.type, label: s.label, id: s.id });
    }
  }

  const linkedVoteIds = new Set();
  const linkedEmails = new Set();
  let maxDepth = 0;

  while (queue.length > 0) {
    const { id, depth } = queue.shift();
    if (depth > 4) continue;
    maxDepth = Math.max(maxDepth, depth);

    const vSet = nodeVotes.get(id);
    if (vSet) {
      for (const vid of vSet) linkedVoteIds.add(vid);
    }

    if (id.startsWith('email:')) {
      const em = id.slice(6);
      if (em !== currentCanonicalEmail) {
        linkedEmails.add(em);
      }
    }

    const neighbors = adj.get(id) || [];
    for (const n of neighbors) {
      // Do not expand through broad subnet or pattern nodes to prevent false mega-clusters
      const nType = n.node.split(':')[0];
      if (!strongTypes.has(nType)) continue;
      if (!visited.has(n.node)) {
        visited.add(n.node);
        queue.push({ id: n.node, depth: depth + 1 });
      }
    }
  }

  return {
    linkedVoteIds: [...linkedVoteIds],
    linkedEmails: [...linkedEmails],
    sharedAttributes,
    clusterSize: linkedEmails.size + 1,
    hopCount: maxDepth,
  };
}

export async function recordGraphForVote(repo, voteId, entities, nowMs) {
  const emailNode = entities.find((e) => e.type === 'email');
  if (!emailNode) return;

  const nodes = entities.map((ent) => ({
    id: ent.id,
    type: ent.type,
    label: ent.label,
    nowMs,
  }));
  const edges = entities
    .filter((ent) => ent.id !== emailNode.id)
    .map((ent) => ({
      source: emailNode.id,
      target: ent.id,
      relation: `uses_${ent.type}`,
      voteId,
      nowMs,
    }));

  const writeNodes =
    typeof repo.upsertGraphNodes === 'function'
      ? repo.upsertGraphNodes(nodes)
      : (async () => {
          for (const node of nodes) await repo.upsertGraphNode(node);
        })();

  const writeEdges =
    typeof repo.insertGraphEdges === 'function'
      ? repo.insertGraphEdges(edges)
      : (async () => {
          for (const edge of edges) await repo.insertGraphEdge(edge);
        })();

  await Promise.all([writeNodes, writeEdges]);
}

export async function buildAdminGraphView(repo) {
  const [{ nodes, edges }, votesData] = await Promise.all([
    repo.getAllGraphData(),
    repo.listVotes({ limit: 500 }),
  ]);
  const voteByEmail = new Map();
  for (const v of votesData.items) {
    if (!voteByEmail.has(v.canonicalEmail)) {
      voteByEmail.set(v.canonicalEmail, {
        verdict: v.verdict,
        riskScore: v.riskScore,
        voteCount: 1,
        primaryBlockingLayer: v.primaryBlockingLayer,
      });
    } else {
      const existing = voteByEmail.get(v.canonicalEmail);
      existing.voteCount++;
      existing.riskScore = Math.max(existing.riskScore, v.riskScore);
      const severity = (verdict) => {
        if (!verdict) return 0;
        if (verdict.includes('blocked') || verdict === 'manual_rejected') return 3;
        if (verdict === 'manual_review' || verdict === 'flagged') return 2;
        return 1;
      };
      if (severity(v.verdict) >= severity(existing.verdict)) {
        existing.verdict = v.verdict;
      }
    }
  }

  // Deduplicate edges by (source, target) and count multiplicity
  const edgeMap = new Map();
  for (const e of edges) {
    const key = `${e.source}|${e.target}`;
    if (!edgeMap.has(key)) {
      edgeMap.set(key, {
        source: e.source,
        target: e.target,
        relation: e.relation,
        weight: 1,
        voteIds: [e.vote_id],
      });
    } else {
      const item = edgeMap.get(key);
      item.weight++;
      item.voteIds.push(e.vote_id);
    }
  }

  // Compute node degree & connected components (strong nodes only for ring detection)
  const degree = new Map();
  for (const e of edgeMap.values()) {
    degree.set(e.source, (degree.get(e.source) || 0) + 1);
    degree.set(e.target, (degree.get(e.target) || 0) + 1);
  }

  const enrichedNodes = nodes.map((n) => {
    const meta = n.type === 'email' ? voteByEmail.get(n.label) : null;
    return {
      ...n,
      degree: degree.get(n.id) || 0,
      verdict: meta?.verdict || null,
      riskScore: meta?.riskScore ?? null,
      voteCount: meta?.voteCount || 0,
      primaryBlockingLayer: meta?.primaryBlockingLayer || null,
    };
  });

  // Compute suspicious clusters (shared visible non-email nodes connected to >= 2 emails)
  const sharedHubs = enrichedNodes
    .filter((n) => n.type !== 'email' && n.type !== 'subnet' && n.type !== 'canvas' && n.degree >= 2)
    .sort((a, b) => b.degree - a.degree);

  return {
    nodes: enrichedNodes,
    edges: [...edgeMap.values()],
    sharedHubs,
  };
}
