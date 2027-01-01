(() => {
  "use strict";

  const PROTOCOL_COLORS = {
    "HTTPS/TLS": "#22c55e",
    TCP: "#38bdf8",
    UDP: "#a855f7",
    DNS: "#f59e0b",
    ICMP: "#14b8a6",
    Other: "#94a3b8",
  };

  class NetPulse3DScene {
    constructor(canvas, options = {}) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.onNodeClick = options.onNodeClick || null;
      this.onHoverChange = options.onHoverChange || null;

      this.rotY = 0.45;
      this.rotX = 0.28;
      this.zoom = 1.0;
      this.autoRotate = true;
      this.isDragging = false;
      this.dragMoved = false;
      this.lastMouse = { x: 0, y: 0 };
      this.hoveredNode = null;

      this.nodes = [];
      this.links = [];
      this.pulses = [];
      this.alertedIps = new Set();
      this.nodeMap = new Map();
      this.projectedNodes = [];

      this._rafId = null;
      this._lastTime = performance.now();

      this._bindCanvasEvents();
      this._seedDefaultNodes();
      this.resize();
      this._startLoop();
    }

    _seedDefaultNodes() {
      this.updateFromStats(null, []);
    }

    _bindCanvasEvents() {
      this.canvas.addEventListener("pointerdown", (e) => {
        this.isDragging = true;
        this.dragMoved = false;
        this.lastMouse = { x: e.clientX, y: e.clientY };
        this.canvas.setPointerCapture(e.pointerId);
      });

      this.canvas.addEventListener("pointermove", (e) => {
        const rect = this.canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;

        if (this.isDragging) {
          const dx = e.clientX - this.lastMouse.x;
          const dy = e.clientY - this.lastMouse.y;
          if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
            this.dragMoved = true;
          }
          this.rotY += dx * 0.007;
          this.rotX = Math.max(-1.15, Math.min(1.15, this.rotX + dy * 0.007));
          this.lastMouse = { x: e.clientX, y: e.clientY };
          return;
        }

        // Hit-test projected nodes (closest first)
        let hit = null;
        for (let i = this.projectedNodes.length - 1; i >= 0; i--) {
          const p = this.projectedNodes[i];
          const dist = Math.hypot(mx - p.sx, my - p.sy);
          if (dist <= p.radius + 7) {
            hit = p.node;
            break;
          }
        }
        if (this.hoveredNode !== hit) {
          this.hoveredNode = hit;
          this.canvas.style.cursor = hit && hit.filterKey ? "pointer" : "grab";
          if (this.onHoverChange) this.onHoverChange(hit);
        }
      });

      this.canvas.addEventListener("pointerup", (e) => {
        if (!this.dragMoved && this.hoveredNode && this.hoveredNode.filterKey && this.onNodeClick) {
          this.onNodeClick(this.hoveredNode.filterKey);
        }
        this.isDragging = false;
        try {
          this.canvas.releasePointerCapture(e.pointerId);
        } catch {
          // ignore
        }
      });

      this.canvas.addEventListener("pointerleave", () => {
        this.isDragging = false;
        if (this.hoveredNode) {
          this.hoveredNode = null;
          if (this.onHoverChange) this.onHoverChange(null);
        }
      });

      this.canvas.addEventListener(
        "wheel",
        (e) => {
          if (e.ctrlKey) return;
          // Allow normal page scrolling unless holding Shift or clicking inside zoomed controls
          if (e.shiftKey) {
            e.preventDefault();
            this.zoom = Math.max(0.65, Math.min(1.65, this.zoom - e.deltaY * 0.001));
          }
        },
        { passive: false }
      );
    }

    resize() {
      const parent = this.canvas.parentElement;
      if (!parent) return;
      const rect = parent.getBoundingClientRect();
      const width = Math.max(300, Math.floor(rect.width));
      const height = Math.max(260, Math.floor(rect.height));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);

      this.canvas.width = Math.floor(width * dpr);
      this.canvas.height = Math.floor(height * dpr);
      this.width = width;
      this.height = height;
      this.dpr = dpr;
    }

    setAutoRotate(enabled) {
      this.autoRotate = Boolean(enabled);
    }

    resetView() {
      this.rotY = 0.45;
      this.rotX = 0.28;
      this.zoom = 1.0;
    }

    _project(x, y, z) {
      const cosY = Math.cos(this.rotY);
      const sinY = Math.sin(this.rotY);
      const x1 = x * cosY - z * sinY;
      const z1 = x * sinY + z * cosY;

      const cosX = Math.cos(this.rotX);
      const sinX = Math.sin(this.rotX);
      const y2 = y * cosX - z1 * sinX;
      const z2 = y * sinX + z1 * cosX;

      const fov = 560 * this.zoom;
      const dist = fov + z2 + 210;
      const scale = dist > 20 ? fov / dist : 0.1;

      return {
        sx: this.width / 2 + x1 * scale,
        sy: this.height / 2 + y2 * scale,
        z: z2,
        scale,
      };
    }

    updateFromStats(stats, alerts = []) {
      this.alertedIps = new Set((alerts || []).map((a) => a.src_ip).filter(Boolean));

      const centerNode = {
        id: "host",
        label: "NetPulse Core",
        sub: "Local Host",
        x: 0,
        y: 0,
        z: 0,
        baseRadius: 16,
        color: "#38bdf8",
        packets: stats ? Number(stats.total_packets || 0) : 0,
        filterKey: null,
        isCenter: true,
      };

      const endpoints = [];
      const seenIds = new Set(["host"]);

      const convs = (stats && stats.top_conversations) || [];
      for (const c of convs) {
        const key = c.endpoint_b || c.endpoint_a;
        if (!key || seenIds.has(key)) continue;
        seenIds.add(key);
        const isAlert = this.alertedIps.has(c.endpoint_a) || this.alertedIps.has(c.endpoint_b);
        const proto = c.encrypted ? "HTTPS/TLS" : (c.protocols && c.protocols[0]) || "TCP";
        endpoints.push({
          id: key,
          label: c.domain || key,
          sub: c.domain ? key : c.scope_b || proto,
          packets: Number(c.packets || 1),
          color: isAlert ? "#ef4444" : PROTOCOL_COLORS[proto] || "#38bdf8",
          filterKey: c.domain || key,
          isAlert,
          encrypted: Boolean(c.encrypted),
        });
      }

      const talkers = (stats && stats.top_source_ips) || [];
      for (const t of talkers) {
        if (!t.ip || seenIds.has(t.ip)) continue;
        seenIds.add(t.ip);
        const isAlert = this.alertedIps.has(t.ip);
        endpoints.push({
          id: t.ip,
          label: t.ip,
          sub: t.scope || "Host",
          packets: Number(t.packets || 1),
          color: isAlert ? "#ef4444" : t.scope === "Public" ? "#22c55e" : "#38bdf8",
          filterKey: t.ip,
          isAlert,
          encrypted: false,
        });
      }

      // Placeholder standby nodes when idle so the 3D globe immediately looks alive
      if (endpoints.length === 0) {
        const standby = [
          { id: "tls", label: "HTTPS / TLS", sub: "Encrypted Web", color: "#22c55e", packets: 1, filterKey: null },
          { id: "dns", label: "DNS Resolver", sub: "Name Lookup", color: "#f59e0b", packets: 1, filterKey: null },
          { id: "lan", label: "LAN Gateway", sub: "Local Wi-Fi", color: "#38bdf8", packets: 1, filterKey: null },
          { id: "guard", label: "Threat Shield", sub: "Anomaly Guard", color: "#a855f7", packets: 1, filterKey: null },
          { id: "icmp", label: "Probe / Ping", sub: "Reachability", color: "#14b8a6", packets: 1, filterKey: null },
        ];
        endpoints.push(...standby);
      }

      const limited = endpoints.slice(0, 12);
      const goldenAngle = Math.PI * (3 - Math.sqrt(5));
      const newNodes = [centerNode];
      const newLinks = [];
      this.nodeMap.clear();
      this.nodeMap.set("host", centerNode);

      const maxPkts = Math.max(1, ...limited.map((e) => e.packets));

      limited.forEach((item, idx) => {
        const n = limited.length;
        const yNorm = n === 1 ? 0 : 1 - (idx / (n - 1)) * 2;
        const ringR = Math.sqrt(Math.max(0.08, 1 - yNorm * yNorm));
        const theta = goldenAngle * idx;
        const orbitRadius = 155 + (idx % 2) * 28;

        const node = {
          ...item,
          x: Math.cos(theta) * ringR * orbitRadius,
          y: yNorm * (orbitRadius * 0.62),
          z: Math.sin(theta) * ringR * orbitRadius,
          baseRadius: 7 + Math.round((item.packets / maxPkts) * 6),
        };
        newNodes.push(node);
        this.nodeMap.set(node.id, node);
        newLinks.push({
          from: centerNode,
          to: node,
          color: node.color,
          isAlert: Boolean(node.isAlert),
        });
      });

      this.nodes = newNodes;
      this.links = newLinks;
    }

    emitPacket(pkt) {
      if (!pkt || this.nodes.length < 2) return;
      const center = this.nodes[0];
      const target =
        this.nodeMap.get(pkt.dst_ip) ||
        this.nodeMap.get(pkt.src_ip) ||
        this.nodes[1 + (pkt.id % (this.nodes.length - 1))];
      if (!target || target === center) return;

      const color = this.alertedIps.has(pkt.src_ip)
        ? "#ef4444"
        : PROTOCOL_COLORS[pkt.protocol] || "#38bdf8";

      this.pulses.push({
        from: center,
        to: target,
        t: 0,
        speed: 0.9 + Math.random() * 0.7,
        color,
        arcLift: 24 + Math.random() * 28,
      });
      if (this.pulses.length > 40) {
        this.pulses.shift();
      }
    }

    _drawOrbitalRings(ctx) {
      const rings = [
        { radius: 175, tiltX: 0.15, color: "rgba(56, 189, 248, 0.12)" },
        { radius: 125, tiltX: -0.45, color: "rgba(34, 197, 94, 0.10)" },
      ];
      const steps = 48;

      for (const ring of rings) {
        ctx.beginPath();
        for (let i = 0; i <= steps; i++) {
          const a = (i / steps) * Math.PI * 2;
          const rx = Math.cos(a) * ring.radius;
          const ry = Math.sin(a) * ring.radius * Math.sin(ring.tiltX);
          const rz = Math.sin(a) * ring.radius * Math.cos(ring.tiltX);
          const p = this._project(rx, ry, rz);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = ring.color;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }

    _drawSphere(ctx, x, y, r, color, isHighlighted, isAlert) {
      if (isAlert || isHighlighted) {
        ctx.beginPath();
        ctx.arc(x, y, r * 2.1, 0, Math.PI * 2);
        ctx.fillStyle = isAlert ? "rgba(239, 68, 68, 0.20)" : "rgba(56, 189, 248, 0.22)";
        ctx.fill();
      }

      const grad = ctx.createRadialGradient(x - r * 0.32, y - r * 0.32, r * 0.12, x, y, r);
      grad.addColorStop(0, "#ffffff");
      grad.addColorStop(0.35, color);
      grad.addColorStop(1, "#09101f");

      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fillStyle = grad;
      ctx.fill();

      ctx.strokeStyle = isHighlighted ? "#ffffff" : "rgba(255,255,255,0.22)";
      ctx.lineWidth = isHighlighted ? 1.8 : 1;
      ctx.stroke();
    }

    _render(now) {
      const dt = Math.min(0.05, (now - this._lastTime) / 1000);
      this._lastTime = now;

      if (this.autoRotate && !this.isDragging) {
        this.rotY += dt * 0.24;
      }

      const ctx = this.ctx;
      if (!ctx || !this.width || !this.height) return;

      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      ctx.clearRect(0, 0, this.width, this.height);

      // Subtle radial core glow
      const bgGrad = ctx.createRadialGradient(
        this.width / 2,
        this.height / 2,
        10,
        this.width / 2,
        this.height / 2,
        Math.max(this.width, this.height) * 0.55
      );
      bgGrad.addColorStop(0, "rgba(14, 165, 233, 0.11)");
      bgGrad.addColorStop(1, "rgba(7, 11, 20, 0)");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, this.width, this.height);

      this._drawOrbitalRings(ctx);

      // Project all nodes
      const projectedMap = new Map();
      const projectedList = this.nodes.map((node) => {
        const proj = this._project(node.x, node.y, node.z);
        const radius = Math.max(4, node.baseRadius * proj.scale);
        const entry = { node, ...proj, radius };
        projectedMap.set(node.id, entry);
        return entry;
      });

      // Draw 3D connection arcs
      for (const link of this.links) {
        const pFrom = projectedMap.get(link.from.id);
        const pTo = projectedMap.get(link.to.id);
        if (!pFrom || !pTo) continue;

        ctx.beginPath();
        ctx.moveTo(pFrom.sx, pFrom.sy);
        const midX = (pFrom.sx + pTo.sx) / 2;
        const midY = (pFrom.sy + pTo.sy) / 2 - 18 * ((pFrom.scale + pTo.scale) / 2);
        ctx.quadraticCurveTo(midX, midY, pTo.sx, pTo.sy);
        ctx.strokeStyle = link.isAlert
          ? "rgba(239, 68, 68, 0.45)"
          : "rgba(148, 163, 184, 0.22)";
        ctx.lineWidth = link.isAlert ? 1.6 : 1;
        ctx.stroke();
      }

      // Advance & draw 3D packet pulses
      const activePulses = [];
      for (const pulse of this.pulses) {
        pulse.t += dt * pulse.speed;
        if (pulse.t >= 1) continue;
        activePulses.push(pulse);

        const pFrom = projectedMap.get(pulse.from.id);
        const pTo = projectedMap.get(pulse.to.id);
        if (!pFrom || !pTo) continue;

        const t = pulse.t;
        const omt = 1 - t;
        const ctrlX = (pFrom.sx + pTo.sx) / 2;
        const ctrlY = (pFrom.sy + pTo.sy) / 2 - 18 * ((pFrom.scale + pTo.scale) / 2);
        const px = omt * omt * pFrom.sx + 2 * omt * t * ctrlX + t * t * pTo.sx;
        const py = omt * omt * pFrom.sy + 2 * omt * t * ctrlY + t * t * pTo.sy;

        ctx.beginPath();
        ctx.arc(px, py, 3.8, 0, Math.PI * 2);
        ctx.fillStyle = pulse.color;
        ctx.shadowColor = pulse.color;
        ctx.shadowBlur = 10;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
      this.pulses = activePulses;

      // Sort nodes back-to-front by Z for true 3D occlusion
      projectedList.sort((a, b) => b.z - a.z);
      this.projectedNodes = projectedList;

      for (const item of projectedList) {
        const isHovered = this.hoveredNode === item.node;
        const alpha = Math.max(0.45, Math.min(1, 0.85 - item.z / 500));
        ctx.globalAlpha = alpha;

        this._drawSphere(
          ctx,
          item.sx,
          item.sy,
          item.radius,
          item.node.color,
          isHovered,
          Boolean(item.node.isAlert)
        );

        // Crisp readable label
        if (item.scale > 0.62 || isHovered || item.node.isCenter) {
          ctx.font = item.node.isCenter ? "600 12px Inter, Segoe UI, sans-serif" : "500 11px Consolas, monospace";
          ctx.fillStyle = isHovered ? "#ffffff" : "#cbd5e1";
          ctx.textAlign = "center";
          const shortLabel =
            item.node.label.length > 22
              ? item.node.label.slice(0, 19) + "..."
              : item.node.label;
          ctx.fillText(shortLabel, item.sx, item.sy + item.radius + 14);
        }
      }

      ctx.globalAlpha = 1;
      ctx.restore();
    }

    _startLoop() {
      const tick = (now) => {
        this._render(now);
        this._rafId = window.requestAnimationFrame(tick);
      };
      this._rafId = window.requestAnimationFrame(tick);
    }
  }

  window.NetPulse3DScene = NetPulse3DScene;
})();
