/* Interactive guide: a helper bot that explains any highlighted element on tap/click. No data, no network. */
(() => {
  const reduce = window.apxReduce ? window.apxReduce() : matchMedia("(prefers-reduced-motion: reduce)").matches;
  const L = () => (document.documentElement.lang === "en" ? "en" : "ar");
  const STEPS = [
    { sel: ".modes", ar: ["اختيار الوضع", "اختار شنو تريد: «كشف» يفحص ويعرضلك المشاكل بس، و«كشف + إصلاح» يعطيك هم الحل جاهز تنسخه."],
      en: ["Choose a mode", "“Detect” only finds problems. “Detect + Fix” also gives you ready-to-copy fixes."] },
    { sel: ".input-card .row", ar: ["رابط الموقع", "اكتب رابط موقعك هنا (مثل example.com) وادوس «افحص». الفحص الأساسي ما يحتاج أي إذن وما يغيّر شي بالموقع."],
      en: ["Your website", "Type your site address (like example.com) and press Scan. The basic scan needs no permission and changes nothing."] },
    { sel: ".deep", ar: ["الفحص الأعمق", "يفحص ملفات حساسة مثل .env والنسخ الاحتياطية. لهيك لازم تثبت إنك صاحب الموقع بلصق سطر صغير بصفحتك."],
      en: ["Deeper scan", "Looks for exposed files like .env and backups. That is why you must prove you own the site by pasting one small line."] },
    { sel: "#verify", ar: ["إثبات الملكية", "انسخ السطر وحطه بصفحة موقعك، وبعدين دوس «تحقق». القفل يتسكّر أخضر لما ينجح."],
      en: ["Ownership proof", "Copy the line into your site's page, then press Verify. The padlock closes in green on success."] },
    { sel: "#ring", ar: ["درجة الأمان", "رقم من 100: كل ما أعلى كل ما أحسن. تنزل إذا لكينا ثغرات، والخطيرة تنزلها أكثر."],
      en: ["Security score", "A number out of 100: higher is better. Findings lower it, serious ones lower it more."] },
    { sel: "#cats-card", ar: ["الفئات", "يبيّن وين الضعف: الاتصال، الترويسات، الكوكيز، الملفات المكشوفة وغيرها."],
      en: ["Categories", "Shows where the weakness is: connection, headers, cookies, exposed files and more."] },
    { sel: "#road-card", ar: ["خارطة الإصلاح", "أهم خطوات ترتّب عليها أولاً حتى ترتفع درجتك بأسرع وقت."],
      en: ["Fix roadmap", "The most valuable steps to do first so your score rises fastest."] },
    { sel: "#findings", ar: ["النتائج بالتفصيل", "كل نتيجة معها شرح بسيط وخطورتها وطريقة الحل. دوس عليها حتى تنفتح."],
      en: ["Detailed findings", "Each finding has a plain explanation, its severity and how to fix it. Tap one to expand."] },
    { sel: "#shield", ar: ["كيف نحميك", "رسم يوضح كيف تنحجب الطلبات الخبيثة، وتحته إعدادات جاهزة تنسخها لسيرفرك."],
      en: ["How we protect you", "A diagram of blocked attacks, plus ready-made server settings you can copy."] },
    { sel: "#lang-btn", ar: ["اللغة", "بدّل بين العربي والإنجليزي بأي وقت."], en: ["Language", "Switch between Arabic and English any time."] },
    { sel: "#theme-btn", ar: ["المظهر", "بدّل بين الوضع الداكن والفاتح."], en: ["Theme", "Switch between dark and light mode."] },
  ];
  const UI = {
    ar: { hi: "هلا! أني مساعدك 👋", intro: "دوس على أي عنصر مضيء بالصفحة وأشرحلك شنو يسوي، أو ابدأ جولة سريعة.", start: "ابدأ الجولة", next: "التالي", prev: "السابق", done: "خلصت", close: "إغلاق", btn: "اشرحلي", of: "من", off: "إيقاف الشرح" },
    en: { hi: "Hi! I'm your guide 👋", intro: "Tap any glowing element on the page and I'll explain it, or take a quick tour.", start: "Start tour", next: "Next", prev: "Back", done: "Done", close: "Close", btn: "Guide me", of: "of", off: "Turn off guide" },
  };
  const mk = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };

  const btn = mk("button", "g-btn"); btn.type = "button"; btn.id = "guide-btn";
  const ic = mk("span", "g-ic"); if (window.fxBotSVG) ic.innerHTML = window.fxBotSVG("happy");
  const lb = mk("span", "g-lb"); btn.append(ic, lb);
  const card = mk("section", "g-card"); card.id = "guide-card"; card.setAttribute("role", "dialog"); card.hidden = true;
  const head = mk("div", "g-head"), ttl = mk("b", "g-ttl"), x = mk("button", "g-x", "×"); x.type = "button";
  head.append(ttl, x);
  const body = mk("p", "g-body"), foot = mk("div", "g-foot");
  const prev = mk("button", "g-nav ghost"), next = mk("button", "g-nav primary"), cnt = mk("span", "g-cnt");
  prev.type = next.type = "button";
  foot.append(prev, cnt, next);
  card.append(head, body, foot);
  document.body.append(btn, card);

  let on = false, idx = -1, cur = null;
  const vis = (el) => el && !el.closest(".hidden") && el.getClientRects().length > 0;
  const live = () => STEPS.map((s, i) => ({ ...s, i, el: document.querySelector(s.sel) })).filter((s) => vis(s.el));
  const clearActive = () => { if (cur) cur.classList.remove("g-active"); cur = null; };
  const paintTargets = () => { document.querySelectorAll(".g-target").forEach((e) => e.classList.remove("g-target")); if (on) live().forEach((s) => s.el.classList.add("g-target")); };

  const place = (el) => {
    const r = el.getBoundingClientRect();
    const mid = r.top + r.height / 2;
    card.classList.toggle("top", mid > innerHeight * 0.52);
  };
  const show = (i) => {
    const u = UI[L()], list = live();
    idx = i; clearActive();
    if (i < 0) {
      ttl.textContent = u.hi; body.textContent = u.intro; cnt.textContent = "";
      prev.hidden = true; next.hidden = false; next.textContent = u.start;
      card.classList.remove("top"); return;
    }
    const s = list[i]; if (!s) return show(-1);
    cur = s.el; cur.classList.add("g-active");
    cur.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" });
    const t = STEPS[s.i][L()];
    ttl.textContent = t[0]; body.textContent = t[1];
    cnt.textContent = (i + 1) + " " + u.of + " " + list.length;
    prev.hidden = false; prev.textContent = u.prev; next.hidden = false; next.textContent = i === list.length - 1 ? u.done : u.next;
    setTimeout(() => cur && place(cur), reduce ? 0 : 420);
  };
  const explain = (el) => {
    const list = live(), k = list.findIndex((s) => s.el === el || s.el.contains(el));
    if (k >= 0) show(k);
  };
  const setOn = (v) => {
    on = v; document.body.classList.toggle("guide-on", on);
    card.hidden = !on; btn.setAttribute("aria-pressed", on ? "true" : "false");
    if (on) { paintTargets(); show(-1); } else { clearActive(); paintTargets(); }
    lab();
  };
  const lab = () => { const u = UI[L()]; lb.textContent = on ? u.off : u.btn; x.setAttribute("aria-label", u.close); card.setAttribute("aria-label", u.hi); btn.setAttribute("aria-label", on ? u.off : u.btn); };

  btn.onclick = () => setOn(!on);
  x.onclick = () => setOn(false);
  next.onclick = () => { const n = live().length; if (idx === n - 1) setOn(false); else show(idx + 1); };
  prev.onclick = () => show(Math.max(-1, idx - 1));
  document.addEventListener("keydown", (e) => { if (on && e.key === "Escape") setOn(false); });

  // In guide mode a tap explains instead of acting.
  const trap = (e) => {
    if (!on || e.target.closest("#guide-card,#guide-btn")) return;
    const t = live().find((s) => s.el === e.target || s.el.contains(e.target));
    if (!t) return;
    e.preventDefault(); e.stopPropagation();
    if (e.type === "click") explain(e.target);
  };
  document.addEventListener("mousedown", trap, true);
  document.addEventListener("click", trap, true);

  new MutationObserver(() => { lab(); if (on) show(idx); }).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });
  // new sections (report) appear after a scan
  new MutationObserver(() => { if (on) paintTargets(); }).observe(document.getElementById("report") || document.body, { attributes: true, attributeFilter: ["class"] });
  lab();
})();
