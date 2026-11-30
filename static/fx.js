/* Decorative cyber effects — pure canvas/DOM, no data, no network. Disabled for reduced motion. */
(() => {
  const reduce = window.apxReduce ? window.apxReduce() : matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);

  // ---- terminal typing line
  const out = $("term-txt");
  if (out) {
    const cmds = [
      "apexsec scan --target your-site.com",
      "check tls --legacy --cert-expiry",
      "analyze headers --csp --hsts --cors",
      "probe exposure --env --git --backup",
      "generate fixes --nginx --apache --flask",
    ];
    if (reduce) out.textContent = cmds[0];
    else {
      let i = 0, j = 0, del = false;
      const tick = () => {
        const c = cmds[i];
        out.textContent = c.slice(0, j);
        if (!del && j < c.length) { j++; return setTimeout(tick, 55 + Math.random() * 45); }
        if (!del) { del = true; return setTimeout(tick, 1500); }
        if (j > 0) { j--; return setTimeout(tick, 22); }
        del = false; i = (i + 1) % cmds.length; setTimeout(tick, 350);
      };
      tick();
    }
  }

  // ---- constellation network background (mouse-reactive, very light)
  const cv = $("rain");
  if (cv && !reduce && (navigator.hardwareConcurrency || 4) > 2) {
    const ctx = cv.getContext("2d");
    let w, h, nodes = [], mx = -999, my = -999, running = true;
    const fit = () => {
      const dpr = Math.min(devicePixelRatio || 1, 1.5);
      w = innerWidth; h = innerHeight;
      cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const n = Math.max(24, Math.min(80, Math.round((w * h) / 20000)));
      nodes = Array.from({ length: n }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .35, vy: (Math.random() - .5) * .35, r: Math.random() * 1.4 + .8 }));
    };
    fit(); addEventListener("resize", fit);
    addEventListener("pointermove", (e) => { mx = e.clientX; my = e.clientY; }, { passive: true });
    addEventListener("pointerleave", () => { mx = my = -999; });
    document.addEventListener("visibilitychange", () => { running = !document.hidden; if (running) requestAnimationFrame(draw); });
    function draw() {
      if (!running) return;
      requestAnimationFrame(draw);
      const light = document.documentElement.dataset.theme === "light", c = light ? "10,157,144" : "51,224,207";
      ctx.clearRect(0, 0, w, h);
      for (const n of nodes) {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > w) n.vx *= -1; if (n.y < 0 || n.y > h) n.vy *= -1;
      }
      ctx.lineWidth = 1;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d < 130) { ctx.strokeStyle = `rgba(${c},${(1 - d / 130) * .55})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); }
        }
        const dm = Math.hypot(a.x - mx, a.y - my);
        if (dm < 170) { ctx.strokeStyle = `rgba(59,130,246,${(1 - dm / 170) * .9})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mx, my); ctx.stroke(); }
        ctx.fillStyle = `rgba(${c},.9)`; ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 7); ctx.fill();
      }
    }
    requestAnimationFrame(draw);
  }

  // ---- ticker of what the scanner checks (real checks)
  const tk = $("tk-track");
  if (tk) {
    const items = ["TLS 1.0/1.1", "HSTS", "CSP", "X-Frame-Options", "CORS", "Cookies", "SRI", "Mixed content", "SPF", "DMARC", "CAA", ".env", ".git", "Backups", "phpinfo", "Debug consoles", "Swagger", "WordPress users", "Outdated JS libs", "Directory listing", "security.txt", "HTTP methods"];
    const html = items.map((x) => `<span>${x}</span>`).join("");
    tk.innerHTML = html + html;
  }

  // ---- animated counters
  const counters = document.querySelectorAll("[data-count]");
  const runCount = (el) => window.fxCount && window.fxCount(el, +el.dataset.count, 1400);
  if ("IntersectionObserver" in window && counters.length) {
    const io2 = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { runCount(e.target); io2.unobserve(e.target); } }), { threshold: 0.4 });
    counters.forEach((c) => io2.observe(c));
  } else counters.forEach(runCount);

  // ---- magnetic primary button
  const btn = $("scan-btn");
  if (btn && !reduce) {
    addEventListener("pointermove", (e) => {
      const r = btn.getBoundingClientRect(), dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height / 2);
      const d = Math.hypot(dx, dy);
      btn.style.transform = d < 140 ? `translate(${(dx / 140) * 6}px,${(dy / 140) * 4}px)` : "";
    }, { passive: true });
  }

  // ---- scan-progress terminal log
  window.fxLog = (line, reset) => {
    const el = $("term-log"); if (!el) return;
    if (reset) el.textContent = "";
    const d = document.createElement("div"); d.textContent = "› " + line; el.appendChild(d);
    while (el.children.length > 4) el.removeChild(el.firstChild);
  };

  // ---- score count-up
  window.fxCount = (el, to, ms = 900) => {
    if (reduce) { el.textContent = to; return; }
    const t0 = performance.now();
    const step = (t) => {
      const k = Math.min(1, (t - t0) / ms), e = 1 - Math.pow(1 - k, 3);
      el.textContent = Math.round(to * e);
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };

  // ---- reusable security-bot illustrations (original, decorative)
  const ICON = {
    scan:  '<path d="M43 78l5 5 10-11" class="bk"/>',
    happy: '<path d="M43 78l5 5 10-11" class="bk"/>',
    alert: '<path d="M50 70v9M50 84v.5" class="bk"/>',
    build: '<g class="b-gear"><circle cx="50" cy="78" r="6" class="bk2"/><path d="M50 68v4M50 84v4M40 78h4M56 78h4M43 71l3 3M54 82l3 3M57 71l-3 3M46 82l-3 3" class="bk2"/></g>',
    lock:  '<rect x="42" y="76" width="16" height="11" rx="3" class="bk2"/><path d="M45 76v-4a5 5 0 0 1 10 0v4" class="bk2"/>',
  };
  const EYES = {
    scan:  '<g class="b-scan"><rect x="33" y="31" width="8" height="12" rx="4" class="b-eye"/></g>',
    happy: '<path d="M36 40q4-8 8 0M56 40q4-8 8 0" class="b-smile"/>',
    alert: '<circle cx="41" cy="37" r="4.5" class="b-eye al"/><circle cx="59" cy="37" r="4.5" class="b-eye al"/>',
    build: '<rect x="35" y="32" width="9" height="10" rx="4" class="b-eye"/><rect x="56" y="32" width="9" height="10" rx="4" class="b-eye"/>',
    lock:  '<rect x="35" y="32" width="9" height="10" rx="4" class="b-eye"/><rect x="56" y="32" width="9" height="10" rx="4" class="b-eye"/>',
  };
  window.fxBotSVG = (mood) => {
    mood = ICON[mood] ? mood : "scan";
    return `<svg viewBox="0 0 100 100" class="bot m-${mood}" focusable="false" aria-hidden="true">
      <g class="b-bob">
        <line x1="50" y1="12" x2="50" y2="20" class="b-line"/><circle cx="50" cy="10" r="3.5" class="b-ant"/>
        <rect x="24" y="20" width="52" height="36" rx="13" class="b-head"/>
        <rect x="30" y="27" width="40" height="20" rx="10" class="b-visor"/>
        ${EYES[mood]}
        <rect x="17" y="30" width="6" height="14" rx="3" class="b-ear"/><rect x="77" y="30" width="6" height="14" rx="3" class="b-ear"/>
        <path d="M50 60 L72 68 V84 C72 94 62 100 50 104 C38 100 28 94 28 84 V68 Z" class="b-shield2"/>
        ${ICON[mood]}
      </g></svg>`;
  };
  window.fxBot = (el, mood) => { if (el) el.innerHTML = window.fxBotSVG(mood); };
  document.querySelectorAll("[data-bot]").forEach((el) => window.fxBot(el, el.dataset.bot));

  // ---- reveal-on-scroll for page sections
  if (!reduce && "IntersectionObserver" in window) {
    const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), { threshold: 0.12 });
    document.querySelectorAll(".section h2, .st, .feat, .faq").forEach((el, i) => {
      el.classList.add("rv"); el.style.transitionDelay = (i % 3) * 90 + "ms"; io.observe(el);
    });
  }

  // ---- wireframe globe with pulsing nodes (decorative; wide screens only, fixed at the margin)
  const gv = $("globe");
  if (gv && !reduce && innerWidth >= 1500 && (navigator.hardwareConcurrency || 4) > 2) {
    const ctx = gv.getContext("2d"), S = 340, dpr = Math.min(devicePixelRatio || 1, 2);
    gv.width = gv.height = S * dpr; gv.style.width = gv.style.height = S + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const rad = (d) => (d * Math.PI) / 180, pts = [];
    for (let lat = -80; lat <= 80; lat += 8) { const step = 8 / Math.max(Math.cos(rad(lat)), 0.2); for (let lon = 0; lon < 360; lon += step) pts.push([lat, lon]); }
    const nodes = [[33, 44], [51, 10], [35, 139], [-23, -46], [40, -74], [-33, 151], [25, 55], [1, 103]];
    const arcs = [[0, 1], [0, 2], [1, 4], [6, 0], [7, 5], [3, 4], [2, 5]];
    const proj = (lat, lon, rot, k = 1) => {
      const la = rad(lat), lo = rad(lon + rot);
      const x = Math.cos(la) * Math.sin(lo), y = Math.sin(la), z = Math.cos(la) * Math.cos(lo);
      return [S / 2 + x * (S / 2 - 12) * k, S / 2 - y * (S / 2 - 12) * k, z];
    };
    let rot = 0, run = true;
    document.addEventListener("visibilitychange", () => { run = !document.hidden; if (run) requestAnimationFrame(frame); });
    function frame(t) {
      if (!run) return;
      requestAnimationFrame(frame);
      rot += 0.18;
      const light = document.documentElement.dataset.theme === "light", c = light ? "10,157,144" : "51,224,207";
      ctx.clearRect(0, 0, S, S);
      ctx.strokeStyle = `rgba(${c},.25)`; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(S / 2, S / 2, S / 2 - 12, 0, 7); ctx.stroke();
      for (const [la, lo] of pts) { const [x, y, z] = proj(la, lo, rot); if (z <= 0) continue; ctx.fillStyle = `rgba(${c},${0.12 + z * 0.5})`; ctx.fillRect(x, y, 1.6, 1.6); }
      ctx.lineWidth = 1.2;
      arcs.forEach(([a, b], i) => {
        const A = nodes[a], B = nodes[b], N = 28, prog = ((t / 2200 + i * 0.37) % 1);
        ctx.beginPath(); let started = false;
        for (let k = 0; k <= N * prog; k++) {
          const f = k / N, lat = A[0] + (B[0] - A[0]) * f, lon = A[1] + (B[1] - A[1]) * f, lift = 1 + Math.sin(Math.PI * f) * 0.16;
          const [x, y, z] = proj(lat, lon, rot, lift);
          if (z < 0) { started = false; continue; }
          started ? ctx.lineTo(x, y) : ctx.moveTo(x, y); started = true;
        }
        ctx.strokeStyle = `rgba(59,130,246,${light ? .7 : .85})`; ctx.stroke();
      });
      nodes.forEach(([la, lo], i) => {
        const [x, y, z] = proj(la, lo, rot); if (z <= 0) return;
        const p = ((t / 1400 + i * 0.3) % 1);
        ctx.fillStyle = `rgba(${c},1)`; ctx.beginPath(); ctx.arc(x, y, 2.6, 0, 7); ctx.fill();
        ctx.strokeStyle = `rgba(${c},${1 - p})`; ctx.beginPath(); ctx.arc(x, y, 3 + p * 11, 0, 7); ctx.stroke();
      });
    }
    requestAnimationFrame(frame);
  }

  // ---- cursor spotlight on cards
  if (!reduce) document.addEventListener("pointermove", (e) => {
    const el = e.target.closest && e.target.closest(".card, .feat, .st, .mode");
    if (!el) return;
    const r = el.getBoundingClientRect();
    el.style.setProperty("--mx", e.clientX - r.left + "px"); el.style.setProperty("--my", e.clientY - r.top + "px");
  }, { passive: true });

  // ---- scroll progress, back-to-top
  const bar = $("top-progress"), up = $("to-top");
  const onScroll = () => {
    const h = document.documentElement, max = h.scrollHeight - innerHeight, y = scrollY;
    if (bar) bar.style.transform = `scaleX(${max > 0 ? Math.min(1, y / max) : 0})`;
    if (up) up.classList.toggle("show", y > 700);
  };
  addEventListener("scroll", onScroll, { passive: true }); onScroll();
  if (up) up.onclick = () => scrollTo({ top: 0, behavior: reduce ? "auto" : "smooth" });

  // ---- 3D tilt of the hero bot following the pointer (fine pointers only)
  const art = $("hero-art");
  if (art && !reduce && matchMedia("(pointer:fine)").matches) {
    const svg = art.querySelector("svg");
    addEventListener("pointermove", (e) => {
      const r = art.getBoundingClientRect();
      if (r.bottom < 0 || r.top > innerHeight) return;
      const nx = (e.clientX - (r.left + r.width / 2)) / innerWidth, ny = (e.clientY - (r.top + r.height / 2)) / innerHeight;
      svg.style.transform = `rotateY(${nx * 22}deg) rotateX(${-ny * 16}deg)`;
    }, { passive: true });
  }

  // ---- click ripple on buttons
  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest(".primary, .ghost");
    if (!b || reduce) return;
    const r = b.getBoundingClientRect(), d = Math.max(r.width, r.height) * 1.6, s = document.createElement("span");
    s.className = "rip"; s.style.cssText = `width:${d}px;height:${d}px;left:${e.clientX - r.left - d / 2}px;top:${e.clientY - r.top - d / 2}px`;
    b.appendChild(s); setTimeout(() => s.remove(), 650);
  });

  // ---- typed sample config window (starts when scrolled into view)
  const win = $("win-body");
  if (win) {
    const lines = [
      "# generated by ApexSec — copy & paste",
      'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
      'add_header X-Content-Type-Options "nosniff" always;',
      'add_header X-Frame-Options "DENY" always;',
      'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
      "add_header Content-Security-Policy \"default-src 'self'\" always;",
      "# ✔ headers applied",
    ];
    const paint = (n, partial) => {
      win.textContent = lines.slice(0, n).join("\n") + (partial ? (n ? "\n" : "") + partial : "");
      win.innerHTML = win.innerHTML.replace(/^(#.*)$/gm, '<span class="cm">$1</span>').replace(/(add_header)/g, '<span class="kw">$1</span>');
    };
    const play = async () => {
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        for (let c = 1; c <= l.length; c += 3) { paint(i, l.slice(0, c)); await new Promise((r) => setTimeout(r, 14)); }
        paint(i + 1, "");
        await new Promise((r) => setTimeout(r, 260));
      }
    };
    if (reduce || !("IntersectionObserver" in window)) paint(lines.length, "");
    else {
      const io3 = new IntersectionObserver((es) => { if (es[0].isIntersecting) { io3.disconnect(); play(); } }, { threshold: 0.35 });
      io3.observe($("win"));
    }
  }
})();
