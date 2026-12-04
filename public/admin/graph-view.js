// Obsidian-style interactive force-directed physics relation graph (HiDPI Canvas)

export function createObsidianGraph({
  canvas,
  emptyOverlay,
  searchInput,
  pauseBtn,
  zoomInBtn,
  zoomOutBtn,
  fitBtn,
  resetPhysicsBtn,
  sliders = {},
  onSelectNode,
}) {
  const ctx = canvas.getContext('2d');
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches || false;

  // Physics parameters (Obsidian-style live tunable)
  const DEFAULT_PHYSICS = {
    repulsion: 2800,
    linkForce: 0.045,
    linkDistance: 115,
    centerForce: 0.014,
  };
  const physics = { ...DEFAULT_PHYSICS };

  // Camera state (world -> screen: sx = wx * scale + panX)
  const camera = {
    panX: 0,
    panY: 0,
    scale: 1,
    targetPanX: null,
    targetPanY: null,
    targetScale: null,
  };

  // Graph state
  let nodes = []; // { id, type, label, degree, verdict, riskScore, x, y, vx, vy, r, pinned, alphaVis }
  let nodeById = new Map();
  let edges = []; // { source, target, relation, weight, sourceNode, targetNode }
  let adjMap = new Map(); // nodeId -> Set<neighborId>
  let lastDataFingerprint = '';

  // Interaction state
  let hoveredNode = null;
  let selectedNodeId = null;
  let draggedNode = null;
  let dragMoved = false;
  let dragStartScreen = { x: 0, y: 0 };
  let isPanning = false;
  let panStart = { x: 0, y: 0, camX: 0, camY: 0 };
  let searchQuery = '';

  // Simulation loop state
  let paused = reducedMotion;
  let alpha = 1;
  let rafId = null;
  let width = 900;
  let height = 540;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  let isSized = false;
  let hasInitialFit = false;

  function syncPauseButton() {
    if (!pauseBtn) return;
    // Dynamic label without aria-pressed (WCAG 2.2.2 / modern-web-guidance: motion)
    pauseBtn.textContent = paused ? '▶ Запустить физику' : '⏸ Пауза физики';
    pauseBtn.setAttribute('aria-label', paused ? 'Запустить анимацию физики графа' : 'Поставить физику графа на паузу');
  }
  syncPauseButton();

  function resize() {
    const rect = canvas.parentElement?.getBoundingClientRect();
    if (!rect || rect.width < 10 || rect.height < 10) return;
    const nextW = Math.round(rect.width);
    const nextH = Math.round(rect.height);
    const nextDpr = Math.min(window.devicePixelRatio || 1, 2);
    const sizeChanged = nextW !== width || nextH !== height || nextDpr !== dpr;
    width = nextW;
    height = nextH;
    dpr = nextDpr;
    isSized = true;
    if (sizeChanged || canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    }
    if (!hasInitialFit && nodes.length > 0) {
      camera.panX = width / 2;
      camera.panY = height / 2;
      fitToView(false);
    } else if (camera.panX === 0 && camera.panY === 0) {
      camera.panX = width / 2;
      camera.panY = height / 2;
    }
    draw();
  }

  const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => resize()) : null;
  if (ro && canvas.parentElement) ro.observe(canvas.parentElement);

  function screenToWorld(sx, sy) {
    return {
      x: (sx - camera.panX) / camera.scale,
      y: (sy - camera.panY) / camera.scale,
    };
  }

  function worldToScreen(wx, wy) {
    return {
      x: wx * camera.scale + camera.panX,
      y: wy * camera.scale + camera.panY,
    };
  }

  function getPointerPos(e) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
    };
  }

  function nodeRadius(n) {
    const degBoost = Math.min(8, Math.sqrt(Math.max(0, n.degree || 0)) * 2.2);
    if (n.type === 'email') return 9 + degBoost * 0.7;
    if (n.degree >= 2) return 8.5 + degBoost * 0.85;
    return 6.5 + degBoost * 0.4;
  }

  function nodeColor(n) {
    if (n.type === 'email') {
      if (n.verdict && (n.verdict.includes('blocked') || n.verdict === 'manual_rejected')) return '#ef4444';
      if (n.verdict === 'manual_review' || n.verdict === 'flagged') return '#f59e0b';
      return '#22c55e';
    }
    if (n.type === 'ip') return '#38bdf8';
    if (n.type === 'device') return '#a855f7';
    if (n.type === 'storage' || n.type === 'cookie') return '#fb923c';
    return '#94a3b8';
  }

  function hitTest(sx, sy) {
    const w = screenToWorld(sx, sy);
    const pad = 6 / Math.max(0.4, camera.scale);
    // Iterate in reverse render order so topmost node wins
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const dx = w.x - n.x;
      const dy = w.y - n.y;
      const hitR = n.r + pad;
      if (dx * dx + dy * dy <= hitR * hitR) {
        return n;
      }
    }
    return null;
  }

  function reheat(energy = 0.85) {
    alpha = Math.max(alpha, energy);
    ensureLoop();
  }

  function stepPhysics(steps = 1) {
    const count = nodes.length;
    if (count === 0) return;

    for (let s = 0; s < steps; s++) {
      // 1. Pairwise repulsion (Coulomb-like with soft core)
      const rep = physics.repulsion;
      for (let i = 0; i < count; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < count; j++) {
          const b = nodes[j];
          let dx = a.x - b.x;
          let dy = a.y - b.y;
          let distSq = dx * dx + dy * dy;
          if (distSq < 1) {
            dx = (Math.random() - 0.5) * 2;
            dy = (Math.random() - 0.5) * 2;
            distSq = dx * dx + dy * dy || 1;
          }
          const dist = Math.sqrt(distSq);
          // Clamp max repulsion radius for performance and neat island separation
          if (dist > 650) continue;
          const force = (rep / (distSq + 180)) * alpha;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          if (a !== draggedNode && !a.pinned) {
            a.vx += fx;
            a.vy += fy;
          }
          if (b !== draggedNode && !b.pinned) {
            b.vx -= fx;
            b.vy -= fy;
          }
        }
      }

      // 2. Hooke's law spring attraction along edges
      const kLink = physics.linkForce;
      const idealDist = physics.linkDistance;
      for (let i = 0; i < edges.length; i++) {
        const e = edges[i];
        const a = e.sourceNode;
        const b = e.targetNode;
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 0.001;
        const weightBoost = 1 + Math.min(1.2, (e.weight - 1) * 0.25);
        const displacement = dist - idealDist;
        const force = displacement * kLink * weightBoost * (draggedNode ? 1.15 : Math.max(0.35, alpha));
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (a !== draggedNode && !a.pinned) {
          a.vx += fx;
          a.vy += fy;
        }
        if (b !== draggedNode && !b.pinned) {
          b.vx -= fx;
          b.vy -= fy;
        }
      }

      // 3. Gentle center gravity + velocity integration with damping
      const cForce = physics.centerForce;
      const damping = 0.82;
      const maxSpeed = 28;
      for (let i = 0; i < count; i++) {
        const n = nodes[i];
        if (n === draggedNode || n.pinned) {
          n.vx = 0;
          n.vy = 0;
          continue;
        }
        n.vx += -n.x * cForce * Math.max(0.25, alpha);
        n.vy += -n.y * cForce * Math.max(0.25, alpha);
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

      // Cool down gradually unless a node is actively being dragged
      if (!draggedNode) {
        alpha = Math.max(0.02, alpha * 0.992);
      } else {
        alpha = Math.max(alpha, 0.55);
      }
    }
  }

  function updateCameraAnimation() {
    let moving = false;
    if (camera.targetPanX !== null) {
      camera.panX += (camera.targetPanX - camera.panX) * 0.16;
      camera.panY += (camera.targetPanY - camera.panY) * 0.16;
      camera.scale += (camera.targetScale - camera.scale) * 0.16;
      if (
        Math.abs(camera.targetPanX - camera.panX) < 0.5 &&
        Math.abs(camera.targetPanY - camera.panY) < 0.5 &&
        Math.abs(camera.targetScale - camera.scale) < 0.004
      ) {
        camera.panX = camera.targetPanX;
        camera.panY = camera.targetPanY;
        camera.scale = camera.targetScale;
        camera.targetPanX = null;
        camera.targetPanY = null;
        camera.targetScale = null;
      } else {
        moving = true;
      }
    }
    return moving;
  }

  function drawGrid() {
    const gridSpacing = 44 * camera.scale;
    if (gridSpacing < 14) return;
    const offsetX = ((camera.panX % gridSpacing) + gridSpacing) % gridSpacing;
    const offsetY = ((camera.panY % gridSpacing) + gridSpacing) % gridSpacing;
    ctx.fillStyle = 'rgba(148, 163, 184, 0.11)';
    for (let x = offsetX; x < width; x += gridSpacing) {
      for (let y = offsetY; y < height; y += gridSpacing) {
        ctx.fillRect(x - 0.75, y - 0.75, 1.5, 1.5);
      }
    }
  }

  function draw() {
    ctx.save();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    // Subtle Obsidian radial background + dot grid
    drawGrid();

    if (nodes.length === 0) {
      ctx.restore();
      return;
    }

    const focusId = hoveredNode?.id || selectedNodeId || null;
    const focusNeighbors = focusId ? adjMap.get(focusId) || new Set() : null;
    const q = searchQuery.trim().toLowerCase();
    const searchMatches = q
      ? new Set(nodes.filter((n) => n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q)).map((n) => n.id))
      : null;

    const isNodeHighlighted = (n) => {
      if (focusId) return n.id === focusId || focusNeighbors.has(n.id);
      if (searchMatches) return searchMatches.has(n.id);
      return true;
    };

    ctx.translate(camera.panX, camera.panY);
    ctx.scale(camera.scale, camera.scale);

    // 1. Draw edges
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      const a = e.sourceNode;
      const b = e.targetNode;
      if (!a || !b) continue;

      const isFocusEdge = focusId ? e.source === focusId || e.target === focusId : false;
      const isSearchEdge = searchMatches ? searchMatches.has(e.source) || searchMatches.has(e.target) : false;

      let stroke;
      let lineW = Math.min(3.5, 0.9 + e.weight * 0.55) / Math.sqrt(Math.max(0.5, camera.scale));
      if (focusId) {
        if (isFocusEdge) {
          stroke = 'rgba(129, 140, 248, 0.85)';
          lineW *= 1.45;
        } else {
          stroke = 'rgba(148, 163, 184, 0.08)';
        }
      } else if (searchMatches) {
        stroke = isSearchEdge ? 'rgba(129, 140, 248, 0.65)' : 'rgba(148, 163, 184, 0.08)';
      } else {
        stroke = 'rgba(148, 163, 184, 0.28)';
      }

      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lineW;
      ctx.stroke();
    }

    // 2. Draw nodes & labels
    const showLabelsBase = camera.scale >= 0.55 || nodes.length <= 25;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const highlighted = isNodeHighlighted(n);
      const isActive = n.id === focusId || n === draggedNode;
      const isSharedHub = n.type !== 'email' && n.degree >= 2;
      const color = nodeColor(n);

      ctx.save();
      ctx.globalAlpha = highlighted ? 1 : 0.16;

      // Soft glow for active node or shared fraud hub
      if (isActive || (isSharedHub && highlighted)) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + (isActive ? 7 : 4.5), 0, Math.PI * 2);
        ctx.fillStyle = isActive ? 'rgba(129, 140, 248, 0.28)' : 'rgba(239, 68, 68, 0.18)';
        ctx.fill();
      }

      // Main node circle
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();

      // Node ring
      ctx.lineWidth = (isActive ? 2.4 : n.pinned ? 2.2 : 1.5) / Math.max(0.6, Math.sqrt(camera.scale));
      ctx.strokeStyle = isActive ? '#e0e7ff' : n.pinned ? '#f8fafc' : '#0b1020';
      ctx.stroke();

      // Pin dot indicator for double-click pinned nodes
      if (n.pinned) {
        ctx.beginPath();
        ctx.arc(n.x + n.r * 0.72, n.y - n.r * 0.72, 2.8, 0, Math.PI * 2);
        ctx.fillStyle = '#f8fafc';
        ctx.fill();
      }

      // Label rendering (Obsidian-style zoom-aware visibility)
      const shouldShowLabel = isActive || (highlighted && (showLabelsBase || isSharedHub || (searchMatches && searchMatches.has(n.id))));
      if (shouldShowLabel) {
        const fontSize = Math.max(9.5, Math.min(13, 11.5 / Math.pow(camera.scale, 0.35)));
        ctx.font = `${isActive ? '600' : '500'} ${fontSize.toFixed(1)}px system-ui, -apple-system, "Segoe UI", sans-serif`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        const maxChars = isActive ? 42 : 24;
        const text = n.label.length > maxChars ? `${n.label.slice(0, maxChars - 1)}…` : n.label;
        const labelY = n.y + n.r + 4.5;

        // Subtle dark text shadow for legibility over edges
        ctx.fillStyle = 'rgba(8, 13, 24, 0.85)';
        ctx.fillText(text, n.x + 0.8, labelY + 0.8);
        ctx.fillStyle = isActive ? '#ffffff' : '#cbd5e1';
        ctx.fillText(text, n.x, labelY);
      }

      ctx.restore();
    }

    ctx.restore();
  }

  function tick() {
    rafId = null;
    let needsMoreFrames = false;

    if (!paused && nodes.length > 0) {
      stepPhysics(1);
      // Keep running while moving noticeably or dragging
      let totalKinetic = 0;
      for (let i = 0; i < nodes.length; i++) {
        totalKinetic += Math.abs(nodes[i].vx) + Math.abs(nodes[i].vy);
      }
      if (draggedNode || alpha > 0.035 || totalKinetic > 0.08) {
        needsMoreFrames = true;
      }
    }

    if (updateCameraAnimation()) {
      needsMoreFrames = true;
    }

    draw();

    if (needsMoreFrames) {
      rafId = requestAnimationFrame(tick);
    }
  }

  function ensureLoop() {
    if (rafId === null) {
      rafId = requestAnimationFrame(tick);
    }
  }

  function requestDraw() {
    ensureLoop();
  }

  function fitToView(animate = true) {
    if (nodes.length === 0) return;
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of nodes) {
      minX = Math.min(minX, n.x - n.r - 30);
      maxX = Math.max(maxX, n.x + n.r + 30);
      minY = Math.min(minY, n.y - n.r - 20);
      maxY = Math.max(maxY, n.y + n.r + 35);
    }
    const spanX = Math.max(120, maxX - minX);
    const spanY = Math.max(120, maxY - minY);
    const pad = 42;
    const scale = Math.max(0.35, Math.min(1.65, Math.min((width - pad * 2) / spanX, (height - pad * 2) / spanY)));
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    const panX = width / 2 - cx * scale;
    const panY = height / 2 - cy * scale;

    if (isSized) hasInitialFit = true;
    if (animate && !reducedMotion) {
      camera.targetScale = scale;
      camera.targetPanX = panX;
      camera.targetPanY = panY;
      ensureLoop();
    } else {
      camera.scale = scale;
      camera.panX = panX;
      camera.panY = panY;
      camera.targetPanX = null;
      requestDraw();
    }
  }

  function zoomAt(factor, sx = width / 2, sy = height / 2) {
    camera.targetPanX = null;
    const nextScale = Math.max(0.25, Math.min(3.5, camera.scale * factor));
    const ratio = nextScale / camera.scale;
    camera.panX = sx - (sx - camera.panX) * ratio;
    camera.panY = sy - (sy - camera.panY) * ratio;
    camera.scale = nextScale;
    requestDraw();
  }

  function selectNode(node) {
    selectedNodeId = node ? node.id : null;
    if (node && onSelectNode) {
      const neighbors = [...(adjMap.get(node.id) || [])]
        .map((id) => nodeById.get(id))
        .filter(Boolean);
      onSelectNode(node, neighbors);
    }
    requestDraw();
  }

  function focusNode(nodeId) {
    const node = nodeById.get(nodeId);
    if (!node) return;
    selectNode(node);
    const targetScale = Math.max(camera.scale, 1.35);
    if (!reducedMotion) {
      camera.targetScale = targetScale;
      camera.targetPanX = width / 2 - node.x * targetScale;
      camera.targetPanY = height / 2 - node.y * targetScale;
    } else {
      camera.scale = targetScale;
      camera.panX = width / 2 - node.x * targetScale;
      camera.panY = height / 2 - node.y * targetScale;
    }
    ensureLoop();
  }

  // --- Pointer & Wheel events ---
  canvas.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    canvas.setPointerCapture(e.pointerId);
    camera.targetPanX = null;
    const pos = getPointerPos(e);
    dragStartScreen = pos;
    dragMoved = false;

    const hit = hitTest(pos.x, pos.y);
    if (hit) {
      draggedNode = hit;
      canvas.style.cursor = 'grabbing';
      if (!paused) reheat(0.65);
      else requestDraw();
    } else {
      isPanning = true;
      panStart = { x: pos.x, y: pos.y, camX: camera.panX, camY: camera.panY };
      canvas.style.cursor = 'grabbing';
    }
  });

  canvas.addEventListener('pointermove', (e) => {
    const pos = getPointerPos(e);

    if (draggedNode) {
      if (Math.hypot(pos.x - dragStartScreen.x, pos.y - dragStartScreen.y) > 3) {
        dragMoved = true;
      }
      const w = screenToWorld(pos.x, pos.y);
      draggedNode.x = w.x;
      draggedNode.y = w.y;
      draggedNode.vx = 0;
      draggedNode.vy = 0;
      // Live elastic reaction of connected nodes while dragging!
      if (!paused) reheat(0.65);
      else requestDraw();
      return;
    }

    if (isPanning) {
      if (Math.hypot(pos.x - dragStartScreen.x, pos.y - dragStartScreen.y) > 3) {
        dragMoved = true;
      }
      camera.panX = panStart.camX + (pos.x - panStart.x);
      camera.panY = panStart.camY + (pos.y - panStart.y);
      requestDraw();
      return;
    }

    const hit = hitTest(pos.x, pos.y);
    if (hit !== hoveredNode) {
      hoveredNode = hit;
      canvas.style.cursor = hit ? 'grab' : 'default';
      requestDraw();
    }
  });

  function finishPointer(e) {
    if (canvas.hasPointerCapture?.(e.pointerId)) {
      try {
        canvas.releasePointerCapture(e.pointerId);
      } catch {
        // ignore
      }
    }
    if (draggedNode) {
      const clicked = !dragMoved ? draggedNode : null;
      draggedNode = null;
      canvas.style.cursor = hoveredNode ? 'grab' : 'default';
      if (clicked) {
        selectNode(clicked);
      } else if (!paused) {
        reheat(0.45);
      }
    } else if (isPanning) {
      const wasClick = !dragMoved;
      isPanning = false;
      canvas.style.cursor = 'default';
      if (wasClick) {
        selectedNodeId = null;
        if (onSelectNode) onSelectNode(null, []);
        requestDraw();
      }
    }
  }

  canvas.addEventListener('pointerup', finishPointer);
  canvas.addEventListener('pointercancel', finishPointer);

  canvas.addEventListener('pointerleave', () => {
    if (!draggedNode && !isPanning && hoveredNode) {
      hoveredNode = null;
      canvas.style.cursor = 'default';
      requestDraw();
    }
  });

  // Double-click node to pin/unpin it in place (Obsidian / force-graph UX)
  canvas.addEventListener('dblclick', (e) => {
    const pos = getPointerPos(e);
    const hit = hitTest(pos.x, pos.y);
    if (hit) {
      hit.pinned = !hit.pinned;
      if (selectedNodeId === hit.id) selectNode(hit);
      if (!hit.pinned && !paused) reheat(0.5);
      else requestDraw();
    } else {
      fitToView(true);
    }
  });

  canvas.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      const pos = getPointerPos(e);
      const factor = e.deltaY < 0 ? 1.14 : 1 / 1.14;
      zoomAt(factor, pos.x, pos.y);
    },
    { passive: false }
  );

  // --- Controls wiring ---
  if (pauseBtn) {
    pauseBtn.addEventListener('click', () => {
      paused = !paused;
      syncPauseButton();
      if (!paused) reheat(0.7);
    });
  }

  if (zoomInBtn) zoomInBtn.addEventListener('click', () => zoomAt(1.25));
  if (zoomOutBtn) zoomOutBtn.addEventListener('click', () => zoomAt(0.8));
  if (fitBtn) fitBtn.addEventListener('click', () => fitToView(true));

  if (searchInput) {
    searchInput.addEventListener('input', () => {
      searchQuery = searchInput.value;
      if (searchQuery.trim() && selectedNodeId) {
        selectedNodeId = null;
        if (onSelectNode) onSelectNode(null, []);
      }
      requestDraw();
    });
    searchInput.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter') return;
      const q = searchQuery.trim().toLowerCase();
      if (!q) return;
      const match = nodes.find((n) => n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q));
      if (match) {
        e.preventDefault();
        focusNode(match.id);
      }
    });
  }

  const bindSlider = (el, key, valueEl, scaleDiv = 1) => {
    if (!el) return;
    el.addEventListener('input', () => {
      const val = Number(el.value);
      physics[key] = val / scaleDiv;
      if (valueEl) valueEl.textContent = scaleDiv === 1 ? String(val) : (val / scaleDiv).toFixed(3);
      if (paused) {
        paused = false;
        syncPauseButton();
      }
      reheat(0.8);
    });
  };

  bindSlider(sliders.repulsion, 'repulsion', sliders.repulsionVal, 1);
  bindSlider(sliders.linkForce, 'linkForce', sliders.linkForceVal, 1000);
  bindSlider(sliders.linkDistance, 'linkDistance', sliders.linkDistanceVal, 1);
  bindSlider(sliders.centerForce, 'centerForce', sliders.centerForceVal, 1000);

  if (resetPhysicsBtn) {
    resetPhysicsBtn.addEventListener('click', () => {
      Object.assign(physics, DEFAULT_PHYSICS);
      if (sliders.repulsion) sliders.repulsion.value = String(DEFAULT_PHYSICS.repulsion);
      if (sliders.repulsionVal) sliders.repulsionVal.textContent = String(DEFAULT_PHYSICS.repulsion);
      if (sliders.linkForce) sliders.linkForce.value = String(Math.round(DEFAULT_PHYSICS.linkForce * 1000));
      if (sliders.linkForceVal) sliders.linkForceVal.textContent = DEFAULT_PHYSICS.linkForce.toFixed(3);
      if (sliders.linkDistance) sliders.linkDistance.value = String(DEFAULT_PHYSICS.linkDistance);
      if (sliders.linkDistanceVal) sliders.linkDistanceVal.textContent = String(DEFAULT_PHYSICS.linkDistance);
      if (sliders.centerForce) sliders.centerForce.value = String(Math.round(DEFAULT_PHYSICS.centerForce * 1000));
      if (sliders.centerForceVal) sliders.centerForceVal.textContent = DEFAULT_PHYSICS.centerForce.toFixed(3);
      for (const n of nodes) n.pinned = false;
      if (selectedNodeId && nodeById.has(selectedNodeId)) {
        selectNode(nodeById.get(selectedNodeId));
      }
      paused = false;
      syncPauseButton();
      reheat(1.0);
    });
  }

  // --- Data update (incremental, preserves layout across 4s auto-refresh!) ---
  function update(data) {
    const visibleRaw = (data.nodes || [])
      .filter((n) => n.type !== 'subnet' && n.type !== 'canvas')
      .sort((a, b) => (b.degree || 0) - (a.degree || 0) || (b.first_seen_ms || 0) - (a.first_seen_ms || 0))
      .slice(0, 120);

    const visibleSet = new Set(visibleRaw.map((n) => n.id));
    const visibleEdgesRaw = (data.edges || []).filter((e) => visibleSet.has(e.source) && visibleSet.has(e.target));

    const fp = `${visibleRaw.map((n) => `${n.id}:${n.degree}:${n.verdict || ''}`).join('|')}##${visibleEdgesRaw
      .map((e) => `${e.source}-${e.target}:${e.weight}`)
      .join('|')}`;

    if (emptyOverlay) {
      emptyOverlay.hidden = visibleRaw.length > 0;
    }

    if (visibleRaw.length === 0) {
      nodes = [];
      edges = [];
      nodeById = new Map();
      adjMap = new Map();
      selectedNodeId = null;
      hoveredNode = null;
      lastDataFingerprint = '';
      hasInitialFit = false;
      requestDraw();
      return;
    }

    // If nothing changed during auto-refresh, don't disturb physics or user interaction!
    if (fp === lastDataFingerprint) {
      resize();
      return;
    }
    lastDataFingerprint = fp;

    const prevMap = nodeById;
    const isFresh = prevMap.size === 0;

    const nextNodes = visibleRaw.map((raw, idx) => {
      const existing = prevMap.get(raw.id);
      const r = nodeRadius(raw);
      if (existing) {
        // Mutate in place so active draggedNode / hoveredNode references stay live across 4s auto-refresh
        Object.assign(existing, raw, { r });
        return existing;
      }
      // Deterministic spiral spawn so new nodes emerge smoothly around center
      const angle = idx * 2.3999632; // golden angle
      const radius = raw.type === 'email' ? 120 + Math.sqrt(idx) * 28 : 65 + Math.sqrt(idx) * 20;
      return {
        ...raw,
        r,
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
        vx: 0,
        vy: 0,
        pinned: false,
      };
    });

    const nextById = new Map(nextNodes.map((n) => [n.id, n]));
    if (draggedNode) draggedNode = nextById.get(draggedNode.id) || null;
    if (hoveredNode) hoveredNode = nextById.get(hoveredNode.id) || null;
    if (selectedNodeId && !nextById.has(selectedNodeId)) {
      selectedNodeId = null;
      if (onSelectNode) onSelectNode(null, []);
    }
    const nextAdj = new Map(nextNodes.map((n) => [n.id, new Set()]));
    const nextEdges = visibleEdgesRaw
      .map((e) => {
        const s = nextById.get(e.source);
        const t = nextById.get(e.target);
        if (!s || !t) return null;
        nextAdj.get(s.id).add(t.id);
        nextAdj.get(t.id).add(s.id);
        return { ...e, sourceNode: s, targetNode: t };
      })
      .filter(Boolean);

    // Position newly added nodes near their already-placed neighbor if available
    if (!isFresh) {
      for (const n of nextNodes) {
        if (!prevMap.has(n.id)) {
          const neighbors = [...(nextAdj.get(n.id) || [])];
          const placed = neighbors.map((id) => prevMap.get(id)).find(Boolean);
          if (placed) {
            const a = Math.random() * Math.PI * 2;
            n.x = placed.x + Math.cos(a) * 65;
            n.y = placed.y + Math.sin(a) * 65;
          }
        }
      }
    }

    nodes = nextNodes;
    nodeById = nextById;
    edges = nextEdges;
    adjMap = nextAdj;

    resize();

    if (isFresh) {
      // Pre-settle a bit so the initial frame looks cohesive while still breathing dynamically
      alpha = 1.0;
      stepPhysics(reducedMotion ? 90 : 28);
      fitToView(false);
      draw();
      if (!reducedMotion) {
        alpha = 0.72;
        ensureLoop();
      }
    } else if (!paused) {
      draw();
      reheat(0.65);
    } else {
      draw();
    }
  }

  function destroy() {
    if (rafId !== null) cancelAnimationFrame(rafId);
    ro?.disconnect();
  }

  return {
    update,
    resize,
    fitToView,
    focusNode,
    reheat,
    destroy,
  };
}
