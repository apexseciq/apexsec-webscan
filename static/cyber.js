/* Cyber layer: threat radar + simulated live feed. Purely illustrative (demo data), no network. */
(() => {
  const reduce = window.apxReduce ? window.apxReduce() : matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
  const P = {
    ar: { snT: "رادار التهديدات", snD: "محاكاة توضيحية لكيف يرصد الفاحص الهجمات الشائعة ويصنّفها: الأحمر تهديد، والأخضر طلب سليم.",
      snBad: "تهديد", snOk: "طلب سليم", snFeed: "سجل مباشر", snDemo: "محاكاة", snBlocked: "محجوب", snPass: "سليم" },
    en: { snT: "Threat radar", snD: "An illustrative simulation of how a scanner spots and classifies common attacks: red is a threat, green is a normal request.",
      snBad: "Threat", snOk: "Normal request", snFeed: "Live feed", snDemo: "Simulation", snBlocked: "Blocked", snPass: "Passed" },
  };
  const paint = () => document.querySelectorAll("[data-c]").forEach((e) => { e.textContent = P[L()][e.dataset.c] || ""; });
  paint();
  new MutationObserver(paint).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });

  const cv = $("sn-canvas"), log = $("sn-log");
  if (!cv || !log) return;
  const ATT = ["SQL Injection", "XSS", "Path Traversal", "Brute Force", "Port Scan", "CSRF", "Clickjacking", "SSRF", "RCE probe", "Credential Stuffing"];
  const OKS = ["GET /", "GET /about", "POST /login", "GET /api/v1/status", "GET /pricing"];
  const IPS = ["203.0.113.", "198.51.100.", "192.0.2."];                // reserved documentation ranges
  const rnd = (n) => Math.floor(Math.random() * n);
  const ip = () => IPS[rnd(3)] + (1 + rnd(250));
  const clock = () => new Date().toTimeString().slice(0, 8);
  let nb = 0, np = 0;
  const blips = [];

  const scramble = (el, text) => {
    if (reduce) { el.textContent = text; return; }
    const ch = "01ABCDEF#$%<>/", t0 = performance.now();
    const step = (now) => {
      const p = Math.min(1, (now - t0) / 420), k = Math.floor(text.length * p);
      el.textContent = text.slice(0, k) + Array.from(text.slice(k), (c) => (c === " " ? " " : ch[rnd(ch.length)])).join("");
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  const addLine = () => {
    const bad = Math.random() < 0.62, type = bad ? ATT[rnd(ATT.length)] : OKS[rnd(OKS.length)];
    const li = document.createElement("li"); li.className = bad ? "bad" : "ok";
    const tm = document.createElement("span"); tm.className = "t"; tm.textContent = clock();
    const tg = document.createElement("span"); tg.className = "g"; tg.textContent = bad ? "BLOCKED" : "PASS";
    const ty = document.createElement("span"); ty.className = "y";
    const ad = document.createElement("span"); ad.className = "a"; ad.textContent = ip();
    li.append(tm, tg, ty, ad); log.prepend(li);
    scramble(ty, type);
    while (log.children.length > 7) log.lastChild.remove();
    if (bad) nb++; else np++;
    $("sn-blocked").textContent = nb; $("sn-pass").textContent = np;
    blips.push({ a: Math.random() * Math.PI * 2, r: 0.25 + Math.random() * 0.68, bad, born: performance.now(), shown: false, label: bad ? type : "" });
    if (blips.length > 14) blips.shift();
  };

  // ---- radar canvas
  const ctx = cv.getContext("2d");
  let S = 360, dpr = 1, vis = true, ang = 0, last = performance.now();
  const size = () => {
    S = Math.min(cv.parentElement.clientWidth - 40, 400); dpr = Math.min(devicePixelRatio || 1, 2);
    cv.style.width = cv.style.height = S + "px"; cv.width = cv.height = Math.round(S * dpr); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  const col = () => { const cs = getComputedStyle(document.documentElement); const g = (n, d) => (cs.getPropertyValue(n).trim() || d); return { acc: g("--acc", "#33e0cf"), line: g("--line2", "#26394f"), crit: g("--crit", "#ff4d6a"), ok: g("--ok", "#3ddc97"), txt: g("--mut", "#8aa0b6") }; };
  const draw = (now) => {
    const c = col(), R = S / 2 - 6, cx = S / 2, cy = S / 2;
    ctx.clearRect(0, 0, S, S);
    ctx.lineWidth = 1; ctx.strokeStyle = c.line;
    for (let i = 1; i <= 4; i++) { ctx.beginPath(); ctx.arc(cx, cy, (R * i) / 4, 0, 7); ctx.stroke(); }
    ctx.beginPath(); ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy); ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R); ctx.stroke();
    for (let i = 0; i < 72; i++) { const a = (i / 72) * Math.PI * 2, l = i % 6 === 0 ? 9 : 4; ctx.beginPath(); ctx.moveTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R); ctx.lineTo(cx + Math.cos(a) * (R - l), cy + Math.sin(a) * (R - l)); ctx.stroke(); }
    // sweep trail
    for (let i = 0; i < 40; i++) {
      const a1 = ang - i * 0.025, a0 = a1 - 0.025;
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a0, a1); ctx.closePath();
      ctx.fillStyle = c.acc; ctx.globalAlpha = 0.20 * (1 - i / 40); ctx.fill();
    }
    ctx.globalAlpha = 1; ctx.strokeStyle = c.acc; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(ang) * R, cy + Math.sin(ang) * R); ctx.stroke();
    // blips
    for (const b of blips) {
      const x = cx + Math.cos(b.a) * b.r * R, y = cy + Math.sin(b.a) * b.r * R;
      const diff = ((ang - b.a) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2);
      if (!b.shown && diff < 0.3) { b.shown = true; b.hit = now; }
      if (!b.hit) continue;
      const age = (now - b.hit) / 1000, fade = Math.max(0, 1 - age / 5);
      if (fade <= 0) continue;
      const colr = b.bad ? c.crit : c.ok;
      ctx.globalAlpha = fade; ctx.fillStyle = colr; ctx.beginPath(); ctx.arc(x, y, 3.2, 0, 7); ctx.fill();
      ctx.strokeStyle = colr; ctx.lineWidth = 1.5; ctx.globalAlpha = fade * Math.max(0, 1 - age / 1.2); ctx.beginPath(); ctx.arc(x, y, 3 + age * 14, 0, 7); ctx.stroke();
      if (b.bad && b.label && age < 2.6) { ctx.globalAlpha = Math.min(fade, 1 - age / 2.6); ctx.fillStyle = c.txt; ctx.font = "600 10px ui-monospace,Menlo,monospace"; ctx.textAlign = x > cx ? "left" : "right"; ctx.fillText(b.label, x + (x > cx ? 8 : -8), y - 6); }
    }
    ctx.globalAlpha = 1; ctx.fillStyle = c.acc; ctx.beginPath(); ctx.arc(cx, cy, 3.5, 0, 7); ctx.fill();
  };
  const loop = (now) => {
    if (!vis || document.hidden) { last = now; requestAnimationFrame(loop); return; }
    ang = (ang + (now - last) * 0.0018) % (Math.PI * 2); last = now; draw(now); requestAnimationFrame(loop);
  };
  size(); addEventListener("resize", size);
  if (reduce) {
    for (let i = 0; i < 6; i++) addLine();
    blips.forEach((b) => { b.shown = true; b.hit = performance.now(); b.label = b.label; }); ang = 1; draw(performance.now());
    return;
  }
  for (let i = 0; i < 4; i++) addLine();
  if ("IntersectionObserver" in window) new IntersectionObserver((es) => { vis = es[0].isIntersecting; }, { threshold: 0.1 }).observe($("sonar"));
  requestAnimationFrame(loop);
  setInterval(() => { if (vis && !document.hidden) addLine(); }, 1500);
})();
