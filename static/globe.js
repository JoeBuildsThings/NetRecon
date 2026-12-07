(() => {
  "use strict";

  // Interactive orthographic globe drawn on a 2D canvas.
  // Geography: Natural Earth 1:110m countries (world-atlas), served from /static/data.
  // Projection and clipping: d3-geo, bundled locally in /static/vendor/geo.lib.js.
  // Nothing is loaded from a third party origin, so the strict self only CSP holds.

  const DATA_URL = "/static/data/countries-110m.json";
  const MIN_ZOOM = 0.85;
  const MAX_ZOOM = 8;
  const IDLE_SPIN = 0.06; // degrees per frame
  const FLY_MS = 1100;

  const COLORS = {
    halo: "rgba(57, 255, 136, 0.07)",
    sphereTop: "#121a16",
    sphereBottom: "#070a09",
    graticule: "rgba(138, 154, 146, 0.10)",
    equator: "rgba(57, 255, 136, 0.16)",
    land: "#16201b",
    landHover: "#1f3a2b",
    landTarget: "#173326",
    border: "rgba(138, 154, 146, 0.30)",
    coast: "rgba(160, 196, 176, 0.62)",
    rim: "rgba(57, 255, 136, 0.34)",
    accent: "#39ff88",
    accentSoft: "rgba(57, 255, 136, 0.55)",
    origin: "#f5b83d",
    history: "rgba(245, 184, 61, 0.75)",
    text: "#e6ede9",
    labelBg: "rgba(10, 15, 13, 0.92)"
  };

  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const easeInOut = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

  function wrapLon(lon) {
    let a = ((lon + 180) % 360 + 360) % 360 - 180;
    if (a === -180) a = 180;
    return a;
  }

  function readOrigin(canvas) {
    const raw = String(canvas.dataset.origin || "").split(",").map(Number);
    if (raw.length === 2 && raw.every(Number.isFinite)) {
      return { lat: raw[0], lon: raw[1], label: canvas.dataset.originLabel || "Probe origin" };
    }
    return null;
  }

  function createGlobe(canvas, options) {
    const opts = options || {};
    const lib = window.NetReconGeoLib;
    const ctx = canvas.getContext("2d");
    if (!lib || !ctx) {
      return createFallback();
    }

    const reducedMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const projection = lib.geoOrthographic().clipAngle(90).precision(0.4);
    const path = lib.geoPath(projection, ctx);
    const graticule = lib.geoGraticule10();
    const sphere = { type: "Sphere" };
    const equator = { type: "LineString", coordinates: [[-180, 0], [-90, 0], [0, 0], [90, 0], [180, 0]] };

    let width = 400;
    let height = 340;
    let dpr = 1;
    let baseScale = 150;

    let rotation = [-12, -18, 0]; // d3 rotate: [-lon, -lat, roll]
    let zoom = 1;
    let paused = reducedMotion;
    let visible = true;

    let countries = [];
    let borders = null;
    let land = null;
    let dataState = "loading";

    let hovered = null;
    let pointerLonLat = null;
    let target = null;
    let targetCountry = null;
    let arc = null;
    let arcProgress = 1;
    const origin = readOrigin(canvas);
    const history = [];

    let pulse = 0;
    let fly = null;
    let inertia = null;
    let frame = null;
    let lastInteraction = 0;

    const pointers = new Map();
    let drag = null;
    let pinch = null;
    let downAt = null;

    // Data
    fetch(DATA_URL, { credentials: "same-origin" })
      .then((res) => {
        if (!res.ok) throw new Error("geo data " + res.status);
        return res.json();
      })
      .then((topo) => {
        const fc = lib.feature(topo, topo.objects.countries);
        countries = fc.features.map((f) => ({
          type: f.type,
          geometry: f.geometry,
          properties: { name: (f.properties && f.properties.name) || "Unknown" }
        }));
        borders = lib.mesh(topo, topo.objects.countries, (a, b) => a !== b);
        land = lib.mesh(topo, topo.objects.countries, (a, b) => a === b);
        dataState = "ready";
        if (target) targetCountry = countryAt([target.lon, target.lat]);
        requestDraw();
      })
      .catch(() => {
        dataState = "failed";
        requestDraw();
      });

    function countryAt(lonLat) {
      if (!lonLat) return null;
      for (let i = 0; i < countries.length; i++) {
        if (lib.geoContains(countries[i], lonLat)) return countries[i];
      }
      return null;
    }

    // Layout
    function resize() {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(200, Math.round(rect.width || 400));
      height = Math.max(200, Math.round(rect.height || 340));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      baseScale = Math.min(width, height) * 0.43;
      requestDraw();
    }

    function applyProjection() {
      projection
        .translate([width / 2, height / 2])
        .scale(baseScale * zoom)
        .rotate(rotation);
    }

    // Drawing
    function draw() {
      applyProjection();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const cx = width / 2;
      const cy = height / 2;
      const r = projection.scale();

      const halo = ctx.createRadialGradient(cx, cy, r * 0.9, cx, cy, r * 1.16);
      halo.addColorStop(0, COLORS.halo);
      halo.addColorStop(1, "rgba(57, 255, 136, 0)");
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, r * 1.16, 0, Math.PI * 2);
      ctx.fill();

      const body = ctx.createRadialGradient(cx - r * 0.35, cy - r * 0.4, r * 0.1, cx, cy, r);
      body.addColorStop(0, COLORS.sphereTop);
      body.addColorStop(1, COLORS.sphereBottom);
      ctx.beginPath();
      path(sphere);
      ctx.fillStyle = body;
      ctx.fill();

      ctx.beginPath();
      path(graticule);
      ctx.lineWidth = 0.6;
      ctx.strokeStyle = COLORS.graticule;
      ctx.stroke();

      ctx.beginPath();
      path(equator);
      ctx.lineWidth = 0.8;
      ctx.strokeStyle = COLORS.equator;
      ctx.stroke();

      if (dataState === "ready") {
        ctx.beginPath();
        countries.forEach((c) => path(c));
        ctx.fillStyle = COLORS.land;
        ctx.fill();

        if (targetCountry) {
          ctx.beginPath();
          path(targetCountry);
          ctx.fillStyle = COLORS.landTarget;
          ctx.fill();
        }
        if (hovered && hovered !== targetCountry) {
          ctx.beginPath();
          path(hovered);
          ctx.fillStyle = COLORS.landHover;
          ctx.fill();
        }

        ctx.beginPath();
        path(borders);
        ctx.lineWidth = 0.55;
        ctx.strokeStyle = COLORS.border;
        ctx.stroke();

        ctx.beginPath();
        path(land);
        ctx.lineWidth = 0.9;
        ctx.strokeStyle = COLORS.coast;
        ctx.stroke();

        if (hovered) {
          ctx.beginPath();
          path(hovered);
          ctx.lineWidth = 1.2;
          ctx.strokeStyle = COLORS.accentSoft;
          ctx.stroke();
        }
      }

      drawHistory();
      drawArc();
      drawOrigin();
      drawTarget();

      ctx.beginPath();
      path(sphere);
      ctx.lineWidth = 1;
      ctx.strokeStyle = COLORS.rim;
      ctx.stroke();

      drawTicks(cx, cy, r);
    }

    function isFront(lon, lat) {
      const center = projection.invert([width / 2, height / 2]);
      if (!center) return false;
      return lib.geoDistance([lon, lat], center) < Math.PI / 2 - 0.02;
    }

    function drawTicks(cx, cy, r) {
      ctx.save();
      ctx.strokeStyle = "rgba(138, 154, 146, 0.18)";
      ctx.lineWidth = 1;
      for (let i = 0; i < 72; i++) {
        const a = (i * 5 * Math.PI) / 180;
        const inner = r + 6;
        const outer = r + (i % 6 === 0 ? 13 : 9);
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(a) * inner, cy + Math.sin(a) * inner);
        ctx.lineTo(cx + Math.cos(a) * outer, cy + Math.sin(a) * outer);
        ctx.stroke();
      }
      ctx.restore();
    }

    function drawDot(lon, lat, radius, fill) {
      if (!isFront(lon, lat)) return null;
      const p = projection([lon, lat]);
      if (!p) return null;
      ctx.beginPath();
      ctx.arc(p[0], p[1], radius, 0, Math.PI * 2);
      ctx.fillStyle = fill;
      ctx.fill();
      return p;
    }

    function drawHistory() {
      history.forEach((h) => {
        if (target && h.lat === target.lat && h.lon === target.lon) return;
        drawDot(h.lon, h.lat, 2.6, COLORS.history);
      });
    }

    function drawOrigin() {
      if (!origin || !target) return;
      const p = drawDot(origin.lon, origin.lat, 3.2, COLORS.origin);
      if (p) drawLabel(p, origin.label, COLORS.origin);
    }

    function drawArc() {
      if (!arc) return;
      const n = arc.length;
      const upto = Math.max(2, Math.round(n * clamp(arcProgress, 0, 1)));
      ctx.save();
      ctx.beginPath();
      path({ type: "LineString", coordinates: arc.slice(0, upto) });
      ctx.setLineDash([5, 4]);
      ctx.lineDashOffset = -pulse * 18;
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = COLORS.accentSoft;
      ctx.stroke();
      ctx.restore();

      if (arcProgress >= 1) {
        const idx = Math.floor(((pulse * 0.5) % 1) * (n - 1));
        const pt = arc[idx];
        if (pt) drawDot(pt[0], pt[1], 2.8, COLORS.text);
      }
    }

    function drawTarget() {
      if (!target) return;
      if (!isFront(target.lon, target.lat)) return;
      const p = projection([target.lon, target.lat]);
      if (!p) return;
      const t = pulse % 1;
      ctx.save();
      ctx.beginPath();
      ctx.arc(p[0], p[1], 6 + t * 20, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(57, 255, 136, " + (0.7 * (1 - t)).toFixed(3) + ")";
      ctx.lineWidth = 1.3;
      ctx.stroke();

      ctx.strokeStyle = COLORS.accent;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      [[-14, 0, -7, 0], [7, 0, 14, 0], [0, -14, 0, -7], [0, 7, 0, 14]].forEach((s) => {
        ctx.moveTo(p[0] + s[0], p[1] + s[1]);
        ctx.lineTo(p[0] + s[2], p[1] + s[3]);
      });
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(p[0], p[1], 4, 0, Math.PI * 2);
      ctx.fillStyle = COLORS.accent;
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = COLORS.sphereBottom;
      ctx.stroke();
      ctx.restore();

      if (target.label) drawLabel(p, target.label, COLORS.accent);
    }

    function drawLabel(p, text, edge) {
      const tag = String(text).slice(0, 28).toUpperCase();
      ctx.save();
      ctx.font = "500 11px 'JetBrains Mono', ui-monospace, monospace";
      const w = ctx.measureText(tag).width + 14;
      const h = 22;
      const left = p[0] + w + 22 > width;
      const x = left ? p[0] - w - 16 : p[0] + 16;
      const y = clamp(p[1] - h / 2, 6, height - h - 6);
      ctx.fillStyle = COLORS.labelBg;
      ctx.strokeStyle = edge;
      ctx.lineWidth = 1;
      ctx.fillRect(x, y, w, h);
      ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1);
      ctx.fillStyle = COLORS.text;
      ctx.fillText(tag, x + 7, y + 15);
      ctx.restore();
    }

    // Animation loop: runs only while something moves, otherwise idles.
    function needsFrames() {
      if (!visible || document.hidden) return false;
      if (fly || inertia || drag || pinch) return true;
      // Idle spin waits out the post interaction delay inside tick, so keep ticking.
      return !paused;
    }

    function tick(now) {
      frame = null;
      let changed = false;

      if (fly) {
        const t = clamp((now - fly.start) / FLY_MS, 0, 1);
        const k = easeInOut(t);
        const lonDelta = wrapLon(fly.to[0] - fly.from[0]);
        rotation = [fly.from[0] + lonDelta * k, fly.from[1] + (fly.to[1] - fly.from[1]) * k, 0];
        zoom = fly.fromZoom + (fly.toZoom - fly.fromZoom) * k;
        if (t >= 1) fly = null;
        changed = true;
      } else if (inertia) {
        rotation = [rotation[0] + inertia.vx, clamp(rotation[1] + inertia.vy, -89, 89), 0];
        inertia.vx *= 0.92;
        inertia.vy *= 0.92;
        if (Math.abs(inertia.vx) < 0.02 && Math.abs(inertia.vy) < 0.02) inertia = null;
        changed = true;
      } else if (!paused && !target && !drag && !pinch && Date.now() - lastInteraction > 2500) {
        rotation = [rotation[0] + IDLE_SPIN, rotation[1], 0];
        changed = true;
      }

      if (!paused && (target || arc)) {
        pulse = (pulse + 0.012) % 1000;
        if (arc && arcProgress < 1) arcProgress = Math.min(1, arcProgress + 0.03);
        changed = true;
      }

      if (changed) draw();
      if (needsFrames()) frame = window.requestAnimationFrame(tick);
    }

    function requestDraw() {
      if (frame) return;
      frame = window.requestAnimationFrame((now) => {
        frame = null;
        draw();
        if (needsFrames()) frame = window.requestAnimationFrame(tick);
      });
    }

    function kick() {
      if (!frame && needsFrames()) frame = window.requestAnimationFrame(tick);
    }

    function flyTo(lon, lat, toZoom) {
      inertia = null;
      fly = {
        start: performance.now(),
        from: rotation.slice(0, 2),
        to: [-lon, clamp(-lat, -80, 80)],
        fromZoom: zoom,
        toZoom: clamp(toZoom === undefined ? zoom : toZoom, MIN_ZOOM, MAX_ZOOM)
      };
      if (reducedMotion) {
        rotation = [fly.to[0], fly.to[1], 0];
        zoom = fly.toZoom;
        fly = null;
        requestDraw();
        return;
      }
      kick();
    }

    function setZoom(next) {
      zoom = clamp(next, MIN_ZOOM, MAX_ZOOM);
      lastInteraction = Date.now();
      requestDraw();
      emitView();
    }

    // Pointer, wheel and keyboard interaction
    function localPoint(event) {
      const rect = canvas.getBoundingClientRect();
      return [event.clientX - rect.left, event.clientY - rect.top];
    }

    function onSphere(pt) {
      const dx = pt[0] - width / 2;
      const dy = pt[1] - height / 2;
      return Math.hypot(dx, dy) <= projection.scale();
    }

    function updateHover(pt) {
      applyProjection();
      const lonLat = onSphere(pt) ? projection.invert(pt) : null;
      pointerLonLat = lonLat;
      const next = lonLat && dataState === "ready" ? countryAt(lonLat) : null;
      if (next !== hovered) {
        hovered = next;
        requestDraw();
      }
      canvas.style.cursor = drag ? "grabbing" : (lonLat ? "grab" : "default");
      emitPointer();
    }

    function emitPointer() {
      if (typeof opts.onPointer !== "function") return;
      opts.onPointer(pointerLonLat
        ? { lat: pointerLonLat[1], lon: pointerLonLat[0], country: hovered ? hovered.properties.name : "Open water" }
        : null);
    }

    function emitView() {
      if (typeof opts.onView === "function") opts.onView({ zoom });
    }

    function onPointerDown(event) {
      canvas.setPointerCapture(event.pointerId);
      pointers.set(event.pointerId, localPoint(event));
      lastInteraction = Date.now();
      fly = null;
      inertia = null;
      if (pointers.size === 1) {
        const pt = localPoint(event);
        drag = { last: pt, vx: 0, vy: 0, t: performance.now() };
        downAt = { pt, time: performance.now() };
      } else if (pointers.size === 2) {
        drag = null;
        const [a, b] = Array.from(pointers.values());
        pinch = { dist: Math.hypot(a[0] - b[0], a[1] - b[1]), zoom };
      }
      canvas.style.cursor = "grabbing";
    }

    function onPointerMove(event) {
      const pt = localPoint(event);
      if (!pointers.has(event.pointerId)) {
        if (event.pointerType === "mouse") updateHover(pt);
        return;
      }
      pointers.set(event.pointerId, pt);
      lastInteraction = Date.now();

      if (pinch && pointers.size >= 2) {
        const [a, b] = Array.from(pointers.values());
        const dist = Math.hypot(a[0] - b[0], a[1] - b[1]);
        if (pinch.dist > 0) setZoom(pinch.zoom * (dist / pinch.dist));
        return;
      }
      if (!drag) return;

      const dx = pt[0] - drag.last[0];
      const dy = pt[1] - drag.last[1];
      const degPerPx = 180 / (Math.PI * projection.scale());
      const vx = dx * degPerPx;
      const vy = -dy * degPerPx;
      rotation = [rotation[0] + vx, clamp(rotation[1] + vy, -89, 89), 0];
      drag.vx = vx;
      drag.vy = vy;
      drag.last = pt;
      drag.t = performance.now();
      requestDraw();
      if (event.pointerType === "mouse") updateHover(pt);
    }

    function onPointerUp(event) {
      const pt = localPoint(event);
      try { canvas.releasePointerCapture(event.pointerId); } catch (_e) { /* pointer already released */ }
      pointers.delete(event.pointerId);

      if (pinch && pointers.size < 2) {
        pinch = null;
        if (pointers.size === 1) {
          const remaining = Array.from(pointers.values())[0];
          drag = { last: remaining, vx: 0, vy: 0, t: performance.now() };
        }
        return;
      }

      if (drag) {
        const moved = downAt ? Math.hypot(pt[0] - downAt.pt[0], pt[1] - downAt.pt[1]) : 99;
        const quick = downAt ? performance.now() - downAt.time < 300 : false;
        const fresh = performance.now() - drag.t < 60;
        if (moved < 5 && quick) {
          handleTap(pt, event.pointerType);
        } else if (fresh && !reducedMotion && (Math.abs(drag.vx) > 0.05 || Math.abs(drag.vy) > 0.05)) {
          inertia = { vx: drag.vx, vy: drag.vy };
        }
        drag = null;
        downAt = null;
        kick();
      }
      canvas.style.cursor = "grab";
    }

    let lastTap = 0;
    function handleTap(pt, pointerType) {
      applyProjection();
      const now = performance.now();
      const isDouble = now - lastTap < 320;
      lastTap = now;
      if (!onSphere(pt)) return;
      const lonLat = projection.invert(pt);
      if (!lonLat) return;
      if (pointerType !== "mouse") {
        pointerLonLat = lonLat;
        hovered = dataState === "ready" ? countryAt(lonLat) : null;
        emitPointer();
      }
      if (isDouble) {
        flyTo(lonLat[0], lonLat[1], zoom * 1.8);
      }
      requestDraw();
    }

    function onWheel(event) {
      if (!onSphere(localPoint(event)) && !event.ctrlKey) return;
      event.preventDefault();
      const factor = Math.exp(-event.deltaY * (event.deltaMode === 1 ? 0.05 : 0.0018));
      fly = null;
      setZoom(zoom * factor);
    }

    function onLeave() {
      if (drag) return;
      pointerLonLat = null;
      if (hovered) {
        hovered = null;
        requestDraw();
      }
      emitPointer();
    }

    function onKey(event) {
      const step = 8 / zoom;
      let handled = true;
      fly = null;
      inertia = null;
      lastInteraction = Date.now();
      switch (event.key) {
        case "ArrowLeft": rotation = [rotation[0] + step, rotation[1], 0]; break;
        case "ArrowRight": rotation = [rotation[0] - step, rotation[1], 0]; break;
        case "ArrowUp": rotation = [rotation[0], clamp(rotation[1] - step, -89, 89), 0]; break;
        case "ArrowDown": rotation = [rotation[0], clamp(rotation[1] + step, -89, 89), 0]; break;
        case "+": case "=": setZoom(zoom * 1.25); break;
        case "-": case "_": setZoom(zoom / 1.25); break;
        case "0": api.resetView(); break;
        default: handled = false;
      }
      if (handled) {
        event.preventDefault();
        requestDraw();
      }
    }

    canvas.style.cursor = "grab";
    canvas.style.touchAction = "none";
    if (!canvas.hasAttribute("tabindex")) canvas.tabIndex = 0;
    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", onPointerUp);
    canvas.addEventListener("pointercancel", onPointerUp);
    canvas.addEventListener("pointerleave", onLeave);
    canvas.addEventListener("wheel", onWheel, { passive: false });
    canvas.addEventListener("keydown", onKey);

    const resizeObserver = typeof ResizeObserver !== "undefined" ? new ResizeObserver(resize) : null;
    if (resizeObserver) resizeObserver.observe(canvas);
    else window.addEventListener("resize", resize);

    const io = typeof IntersectionObserver !== "undefined"
      ? new IntersectionObserver((entries) => {
        visible = entries.some((e) => e.isIntersecting);
        kick();
      })
      : null;
    if (io) io.observe(canvas);
    const onVisibility = () => kick();
    document.addEventListener("visibilitychange", onVisibility);

    resize();

    const api = {
      plotTarget(next) {
        if (!next || !Number.isFinite(next.lat) || !Number.isFinite(next.lon)) {
          api.clearTarget();
          return;
        }
        const from = target ? { lat: target.lat, lon: target.lon } : origin;
        target = { lat: next.lat, lon: next.lon, label: next.label || "" };
        targetCountry = dataState === "ready" ? countryAt([target.lon, target.lat]) : null;
        if (from && lib.geoDistance([from.lon, from.lat], [target.lon, target.lat]) > 0.01) {
          const interp = lib.geoInterpolate([from.lon, from.lat], [target.lon, target.lat]);
          arc = [];
          for (let i = 0; i <= 64; i++) arc.push(interp(i / 64));
          arcProgress = paused ? 1 : 0;
        } else {
          arc = null;
        }
        if (!history.some((h) => h.lat === target.lat && h.lon === target.lon)) {
          history.push({ lat: target.lat, lon: target.lon });
          if (history.length > 8) history.shift();
        }
        flyTo(target.lon, target.lat, Math.max(zoom, 1.35));
      },
      clearTarget() {
        target = null;
        targetCountry = null;
        arc = null;
        requestDraw();
        kick();
      },
      togglePause() {
        paused = !paused;
        if (paused && arc) arcProgress = 1;
        lastInteraction = 0;
        kick();
        requestDraw();
        return paused;
      },
      isPaused() {
        return paused;
      },
      zoomIn() {
        setZoom(zoom * 1.35);
      },
      zoomOut() {
        setZoom(zoom / 1.35);
      },
      resetView() {
        if (target) flyTo(target.lon, target.lat, 1.35);
        else flyTo(12, 18, 1);
        emitView();
      },
      destroy() {
        if (frame) window.cancelAnimationFrame(frame);
        if (resizeObserver) resizeObserver.disconnect();
        if (io) io.disconnect();
        document.removeEventListener("visibilitychange", onVisibility);
        canvas.removeEventListener("pointerdown", onPointerDown);
        canvas.removeEventListener("pointermove", onPointerMove);
        canvas.removeEventListener("pointerup", onPointerUp);
        canvas.removeEventListener("pointercancel", onPointerUp);
        canvas.removeEventListener("pointerleave", onLeave);
        canvas.removeEventListener("wheel", onWheel);
        canvas.removeEventListener("keydown", onKey);
      }
    };
    return api;
  }

  function createFallback() {
    const noop = () => {};
    return {
      plotTarget: noop,
      clearTarget: noop,
      togglePause: () => true,
      isPaused: () => true,
      zoomIn: noop,
      zoomOut: noop,
      resetView: noop,
      destroy: noop
    };
  }

  window.NetReconGlobe = { createGlobe };
})();
