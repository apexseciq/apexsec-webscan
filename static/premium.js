/* Premium layer: cinematic intro, live sample report, checks grid, nav polish. Decorative; no data, no network. */
(() => {
  const reduce = window.apxReduce ? window.apxReduce() : matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
  const P = {
    ar: {
      nSample: "تقرير مثال", nChecks: "الفحوصات", nShield: "الحماية",
      ctaScan: "ابدأ الفحص الآن", ctaSample: "شوف تقرير مثال",
      smT: "هيج يبين تقريرك", smD: "تقرير توضيحي لموقع تجريبي: درجة، مشاكل مرتبة بالخطورة، وكل واحدة معها حل.",
      smBadge: "مثال توضيحي", smCta: "افحص موقعك أنت", smReplay: "أعد العرض",
      ckT: "شنو نفحص بالضبط", ckD: "نقاط فحص مقسّمة على فئات أمنية، كلها غير تدخّلية للفحص الأساسي.",
      cat_exposure: "ملفات ومسارات مكشوفة", cd_exposure: ".env، .git، النسخ الاحتياطية، لوحات الإدارة (فحص عميق بإثبات ملكية).",
      cat_headers: "ترويسات الحماية", cd_headers: "HSTS وCSP وXFO والكوكيز وسياسات المتصفح.",
      cat_transport: "الاتصال والتشفير", cd_transport: "شهادة TLS، البروتوكولات القديمة، إعادة التوجيه لـ HTTPS.",
      cat_content: "محتوى الصفحة", cd_content: "محتوى مختلط، نماذج غير آمنة، مكتبات قديمة، SRI.",
      cat_config: "إعدادات السيرفر", cd_config: "كشف الإصدارات، الطرق الخطرة، CORS، CAA.",
      cat_email: "حماية البريد", cd_email: "سجلات SPF وDMARC لمنع انتحال نطاقك.",
      cat_cookies: "الكوكيز", cd_cookies: "علامات Secure وHttpOnly وSameSite للجلسات.",
      sev_critical: "حرج", sev_high: "عالي", sev_medium: "متوسط", sev_low: "منخفض",
      s1: "ملف .env مكشوف للعامة", s2: "غياب سياسة CSP", s3: "HSTS غير مفعّل", s4: "مكتبة jQuery 1.12 قديمة", s5: "ترويسة Referrer-Policy ناقصة",
      intro: "جاري تجهيز الفاحص…", skip: "تخطي",
    },
    en: {
      nSample: "Sample report", nChecks: "Checks", nShield: "Protection",
      ctaScan: "Start scanning", ctaSample: "See a sample report",
      smT: "This is what your report looks like", smD: "A demo report for a fictional site: a score, issues ranked by severity, each with a fix.",
      smBadge: "Demo", smCta: "Scan your own site", smReplay: "Replay",
      ckT: "What exactly we check", ckD: "Checks grouped by security category; the basic scan is entirely non-intrusive.",
      cat_exposure: "Exposed files & paths", cd_exposure: ".env, .git, backups, admin panels (deep scan, ownership proof required).",
      cat_headers: "Security headers", cd_headers: "HSTS, CSP, XFO, cookies and browser policies.",
      cat_transport: "Transport & encryption", cd_transport: "TLS certificate, legacy protocols, HTTPS redirect.",
      cat_content: "Page content", cd_content: "Mixed content, unsafe forms, outdated libraries, SRI.",
      cat_config: "Server configuration", cd_config: "Version disclosure, risky methods, CORS, CAA.",
      cat_email: "Email protection", cd_email: "SPF and DMARC records to stop spoofing of your domain.",
      cat_cookies: "Cookies", cd_cookies: "Secure, HttpOnly and SameSite flags on session cookies.",
      sev_critical: "Critical", sev_high: "High", sev_medium: "Medium", sev_low: "Low",
      s1: ".env file publicly exposed", s2: "No CSP policy", s3: "HSTS not enabled", s4: "Outdated jQuery 1.12", s5: "Referrer-Policy header missing",
      intro: "Warming up the scanner…", skip: "Skip",
    },
  };
  const tr = (k) => (P[L()][k] != null ? P[L()][k] : k);
  const paintText = () => document.querySelectorAll("[data-p]").forEach((el) => { el.textContent = tr(el.dataset.p); });

  // ---- sample report (static demo data)
  const FIND = [["critical", "s1", 33], ["high", "s2", 24], ["medium", "s3", 14], ["medium", "s4", 12], ["low", "s5", 4]];
  const SEVC = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" };
  const list = $("sm-list"), fill = $("sm-fill"), sc = $("sm-score"), gr = $("sm-grade");
  const C = 2 * Math.PI * 52;
  let run = 0, started = false;
  const buildList = () => {
    if (!list) return;
    list.innerHTML = "";
    FIND.forEach(([sev, k], i) => {
      const li = document.createElement("li");
      li.style.setProperty("--d", i * 220 + "ms");
      const chip = document.createElement("span"); chip.className = "sm-chip"; chip.style.setProperty("--c", SEVC[sev]); chip.textContent = tr("sev_" + sev);
      const txt = document.createElement("span"); txt.className = "sm-txt"; txt.textContent = tr(k);
      li.append(chip, txt); list.append(li);
    });
  };
  const play = () => {
    if (!list) return;
    const id = ++run; started = true;
    buildList();
    fill.style.strokeDasharray = C; fill.style.transition = "none"; fill.style.strokeDashoffset = C; sc.textContent = "0"; gr.textContent = "—";
    const target = 58, dur = reduce ? 0 : 1500;
    const lis = list.querySelectorAll("li");
    if (reduce) lis.forEach((l) => l.classList.add("on"));
    else lis.forEach((l, i) => setTimeout(() => run === id && l.classList.add("on"), 250 + i * 220));
    requestAnimationFrame(() => {
      fill.style.transition = reduce ? "none" : `stroke-dashoffset ${dur}ms cubic-bezier(.2,.8,.2,1)`;
      fill.style.strokeDashoffset = C * (1 - target / 100);
    });
    const t0 = performance.now();
    const tick = (now) => {
      if (run !== id) return;
      const p = dur ? Math.min(1, (now - t0) / dur) : 1;
      sc.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick); else gr.textContent = "D";
    };
    requestAnimationFrame(tick);
  };
  const sample = $("sample");
  if (sample && "IntersectionObserver" in window) {
    const io = new IntersectionObserver((es) => { if (es[0].isIntersecting) { io.disconnect(); play(); } }, { threshold: 0.35 });
    io.observe(sample);
  } else play();
  $("sm-replay") && ($("sm-replay").onclick = play);

  const goScan = () => { const u = $("url"); if (!u) return; u.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" }); setTimeout(() => u.focus({ preventScroll: true }), reduce ? 0 : 450); };
  ["sm-cta", "cta-scan"].forEach((id) => $(id) && ($(id).onclick = goScan));

  // ---- checks grid: count-up
  const cks = document.querySelectorAll(".ck");
  if (cks.length) {
    const count = (el) => {
      const to = +el.dataset.pc || 0; if (reduce) { el.textContent = to; return; }
      const t0 = performance.now();
      const step = (now) => { const p = Math.min(1, (now - t0) / 900); el.textContent = Math.round(to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    };
    if ("IntersectionObserver" in window && !reduce) {
      const io2 = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); count(e.target.querySelector("b")); io2.unobserve(e.target); } }), { threshold: 0.3 });
      cks.forEach((c, i) => { c.style.transitionDelay = (i % 4) * 80 + "ms"; io2.observe(c); });
    } else cks.forEach((c) => { c.classList.add("in"); count(c.querySelector("b")); });
  }

  // ---- nav: scrolled state + active section
  const bar = document.querySelector(".topbar");
  const onScroll = () => bar && bar.classList.toggle("scrolled", scrollY > 8);
  addEventListener("scroll", onScroll, { passive: true }); onScroll();
  const links = [...document.querySelectorAll(".nav a[href^='#']")];
  if (links.length && "IntersectionObserver" in window) {
    const map = new Map(links.map((a) => [a.getAttribute("href").slice(1), a]));
    const io3 = new IntersectionObserver((es) => es.forEach((e) => {
      if (e.isIntersecting) { links.forEach((a) => a.classList.remove("active")); const a = map.get(e.target.id); if (a) a.classList.add("active"); }
    }), { rootMargin: "-45% 0px -50% 0px" });
    map.forEach((_, id) => { const s = $(id); if (s) io3.observe(s); });
  }

  // ---- cinematic intro (once per session, skippable, never on share links)
  const showIntro = () => {
    if (reduce || /[?&]url=/.test(location.search)) return;
    try { if (sessionStorage.getItem("apx-intro")) return; sessionStorage.setItem("apx-intro", "1"); } catch (e) { return; }
    const o = document.createElement("div"); o.className = "intro"; o.setAttribute("aria-hidden", "true");
    o.innerHTML = '<svg class="in-shield" viewBox="0 0 64 72"><path class="in-p" d="M32 4 L58 14 V36 C58 52 46 63 32 68 C18 63 6 52 6 36 V14 Z"/><path class="in-c" d="M20 36 L29 45 L45 27"/></svg>'
      + '<div class="in-name">ApexSec</div><div class="in-sub"></div><div class="in-bar"><i></i></div><button type="button" class="in-skip"></button>';
    o.querySelector(".in-sub").textContent = tr("intro"); o.querySelector(".in-skip").textContent = tr("skip");
    document.body.append(o);
    let gone = false;
    const end = () => { if (gone) return; gone = true; o.classList.add("out"); setTimeout(() => o.remove(), 650); };
    o.addEventListener("click", end); addEventListener("keydown", end, { once: true });
    setTimeout(end, 2300);
  };

  paintText();
  new MutationObserver(() => { paintText(); if (started) { buildList(); list.querySelectorAll("li").forEach((l) => l.classList.add("on")); } }).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });
  showIntro();
})();
