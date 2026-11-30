/* Wow layer: OWASP coverage map + cinematic result reveal. Decorative; no data, no network. */
(() => {
  const reduce = window.apxReduce ? window.apxReduce() : matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
  const P = {
    ar: { owT: "تغطية OWASP Top 10", owD: "نكون صريحين: الفحص السلبي ما يغطي كل شي. هذي خريطة واضحة لشنو نغطي وشنو لا.",
      st_full: "مغطّى", st_part: "جزئي", st_none: "خارج النطاق",
      o_A01: "التحكم بالوصول", o_A02: "فشل التشفير", o_A03: "الحقن", o_A04: "التصميم غير الآمن", o_A05: "إعدادات خاطئة", o_A06: "مكوّنات قديمة", o_A07: "فشل المصادقة", o_A08: "سلامة البرمجيات", o_A09: "التسجيل والمراقبة", o_A10: "SSRF",
      n_A01: "ملفات مكشوفة، فهرسة المجلدات، CORS. لا نختبر الصلاحيات.", n_A02: "TLS وHSTS والكوكيز والمحتوى المختلط.", n_A03: "ندقق دفاعات مثل CSP فقط، بدون حقن فعلي.",
      n_A04: "يحتاج مراجعة بشرية للتصميم.", n_A05: "الترويسات، كشف الإصدارات، ملفات debug والطرق الخطرة.", n_A06: "مكتبات الواجهة القديمة فقط.",
      n_A07: "علامات الكوكيز فقط، بدون اختبار تسجيل دخول.", n_A08: "SRI للسكربتات الخارجية.", n_A09: "ما يُرى من الخارج.", n_A10: "ما نختبره من جهتك." },
    en: { owT: "OWASP Top 10 coverage", owD: "Let's be honest: a passive scan can't cover everything. This map shows exactly what we cover and what we don't.",
      st_full: "Covered", st_part: "Partial", st_none: "Out of scope",
      o_A01: "Broken Access Control", o_A02: "Cryptographic Failures", o_A03: "Injection", o_A04: "Insecure Design", o_A05: "Security Misconfiguration", o_A06: "Outdated Components", o_A07: "Auth Failures", o_A08: "Integrity Failures", o_A09: "Logging & Monitoring", o_A10: "SSRF",
      n_A01: "Exposed files, directory listing, CORS. No permission testing.", n_A02: "TLS, HSTS, cookies and mixed content.", n_A03: "Only checks defences like CSP, no real injection.",
      n_A04: "Needs a human design review.", n_A05: "Headers, version disclosure, debug files, risky methods.", n_A06: "Outdated front-end libraries only.",
      n_A07: "Cookie flags only, no login testing.", n_A08: "SRI on third-party scripts.", n_A09: "Not visible from outside.", n_A10: "Not tested from outside." },
  };
  const paint = () => document.querySelectorAll("[data-w]").forEach((e) => { e.textContent = P[L()][e.dataset.w] || ""; });
  paint();
  new MutationObserver(paint).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });

  const tiles = document.querySelectorAll(".ow");
  if (tiles.length) {
    if (reduce || !("IntersectionObserver" in window)) tiles.forEach((t) => t.classList.add("in"));
    else {
      const io = new IntersectionObserver((es) => es.forEach((e) => {
        if (e.isIntersecting) { const i = [...tiles].indexOf(e.target); setTimeout(() => e.target.classList.add("in"), (i % 5) * 90); io.unobserve(e.target); }
      }), { threshold: 0.25 });
      tiles.forEach((t) => io.observe(t));
    }
  }

  // ---- cinematic result reveal (once per result object)
  const seen = new WeakSet();
  let cv = null;
  window.fxResult = (d) => {
    if (!d || seen.has(d) || reduce) return;
    seen.add(d);
    const ring = $("ring"); if (!ring) return;
    setTimeout(() => {
      const r = ring.getBoundingClientRect(); if (r.bottom < 0 || r.top > innerHeight) return;
      const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      const good = d.score >= 80, mid = d.score >= 50;
      const pal = good ? ["#33e0cf", "#3ddc97", "#7dffb0", "#3b82f6"] : mid ? ["#ffb84d", "#ff9a3c", "#ffd98a"] : ["#ff4d6a", "#ff7a8a", "#ffb3bd"];
      if (!cv) { cv = document.createElement("canvas"); cv.className = "fx-burst"; cv.setAttribute("aria-hidden", "true"); document.body.append(cv); }
      const dpr = Math.min(devicePixelRatio || 1, 2); cv.width = innerWidth * dpr; cv.height = innerHeight * dpr;
      const ctx = cv.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const n = good ? 70 : mid ? 40 : 55;
      const ps = Array.from({ length: n }, () => {
        const a = Math.random() * Math.PI * 2, sp = (good ? 2.5 : 1.6) + Math.random() * (good ? 5 : 3.5);
        return { x: cx, y: cy, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp - (good ? 1.2 : 0), s: 1.5 + Math.random() * 3, c: pal[Math.floor(Math.random() * pal.length)], life: 1 };
      });
      document.body.classList.remove("fx-alert"); if (!mid) { void document.body.offsetWidth; document.body.classList.add("fx-alert"); setTimeout(() => document.body.classList.remove("fx-alert"), 1400); }
      const t0 = performance.now();
      const step = (now) => {
        const el = now - t0; ctx.clearRect(0, 0, innerWidth, innerHeight);
        ctx.globalCompositeOperation = "lighter";
        ps.forEach((p) => { p.x += p.vx; p.y += p.vy; p.vy += good ? 0.06 : 0.1; p.vx *= 0.985; p.life = Math.max(0, 1 - el / 1700); ctx.globalAlpha = p.life; ctx.fillStyle = p.c; ctx.beginPath(); ctx.arc(p.x, p.y, p.s * (0.4 + p.life), 0, 7); ctx.fill(); });
        const k = Math.max(0, 1 - el / 900); ctx.globalAlpha = 0.5 * k; ctx.strokeStyle = pal[0]; ctx.lineWidth = 3; ctx.beginPath(); ctx.arc(cx, cy, 30 + (1 - k) * 260, 0, 7); ctx.stroke();
        if (el < 1750) requestAnimationFrame(step); else ctx.clearRect(0, 0, innerWidth, innerHeight);
      };
      requestAnimationFrame(step);
    }, 350);
  };
})();
