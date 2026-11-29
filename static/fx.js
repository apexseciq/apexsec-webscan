/* Decorative cyber effects — pure canvas/DOM, no data, no network. Disabled for reduced motion. */
(() => {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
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

  // ---- matrix-style code rain behind the page (very faint)
  const cv = $("rain");
  if (cv && !reduce && (navigator.hardwareConcurrency || 4) > 2) {
    const ctx = cv.getContext("2d");
    const glyphs = "01{}<>/;=&#$%ABCDEF";
    let w, h, cols, drops, size = 14, last = 0, running = true;
    const fit = () => {
      const dpr = Math.min(devicePixelRatio || 1, 1.5);
      w = innerWidth; h = innerHeight;
      cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cols = Math.ceil(w / size);
      drops = Array.from({ length: cols }, () => Math.random() * -50);
    };
    fit(); addEventListener("resize", fit);
    document.addEventListener("visibilitychange", () => { running = !document.hidden; if (running) requestAnimationFrame(draw); });
    function draw(t) {
      if (!running) return;
      requestAnimationFrame(draw);
      if (t - last < 55) return; last = t;
      const light = document.documentElement.dataset.theme === "light";
      ctx.fillStyle = light ? "rgba(245,248,252,.14)" : "rgba(7,11,18,.14)";
      ctx.fillRect(0, 0, w, h);
      ctx.font = size + "px monospace";
      for (let i = 0; i < cols; i++) {
        if (Math.random() > 0.55) { drops[i] += 0.5; continue; }
        const y = drops[i] * size;
        ctx.fillStyle = light ? "rgba(10,157,144,.55)" : "rgba(51,224,207,.75)";
        ctx.fillText(glyphs[(Math.random() * glyphs.length) | 0], i * size, y);
        if (y > h && Math.random() > 0.975) drops[i] = Math.random() * -20;
        drops[i]++;
      }
    }
    requestAnimationFrame(draw);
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
})();
