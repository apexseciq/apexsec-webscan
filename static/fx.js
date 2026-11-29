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
})();
