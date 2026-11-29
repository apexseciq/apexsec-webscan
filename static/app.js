const $ = (id) => document.getElementById(id);
const T = {
  ar: {
    tag: "ماسح الثغرات", online: "الخدمة تعمل",
    h1: "اكتشف ثغرات موقعك وعالجها بدقة عالية",
    sub: "فحص أمني ذكي غير تدخّلي: يكشف نقاط الضعف، يشرحها بالعربي والإنكليزي، ويعطيك الحل والكود الجاهز.",
    m1t: "كشف الثغرات", m1d: "تقرير دقيق بالثغرات مع الأدلة ودرجة الثقة",
    m2t: "كشف ومعالجة", m2d: "كل ثغرة معها الحل وكود جاهز (Nginx / Apache / Node / Flask)",
    target: "رابط الموقع", scan: "ابدأ الفحص",
    consent: "أؤكد أنني أملك هذا الموقع أو لدي إذن رسمي بفحصه.",
    deepT: "فحص عميق (أدق)", deepD: "يتطلب إثبات ملكية النطاق — يفحص الملفات الحساسة المكشوفة وطرق HTTP.",
    vHow: "لإثبات ملكيتك، افعل أحد الأمرين ثم اضغط تحقق:",
    vA: "الخيار 1 — أنشئ ملفاً على موقعك بهذا المسار ومحتواه الرمز:", vB: "الخيار 2 — أضف هذا الوسم داخل <head> في الصفحة الرئيسية:",
    vCheck: "تحقق من الملكية", vOk: "✔ تم التحقق من الملكية", vNo: "✖ لم يتم العثور على الرمز بعد",
    note: "الفحص غير تدخّلي: لا حقن ولا اختراق، يقرأ فقط ما يعرضه الخادم علناً. ممنوع فحص مواقع الآخرين دون إذن.",
    steps: ["جارٍ التحقق من الهدف…", "قراءة ترويسات الأمان…", "فحص شهادة TLS…", "تحليل الكوكيز والمحتوى…", "فحص الملفات الحساسة…", "حساب الدرجة وبناء التقرير…"],
    score: "درجة الأمان", grades: { A: "ممتاز", B: "جيد", C: "مقبول", D: "ضعيف", F: "حرج" },
    high: "عالية", medium: "متوسطة", low: "منخفضة", conf: { high: "ثقة عالية", medium: "ثقة متوسطة", low: "ثقة منخفضة" },
    evidence: "الدليل", fix: "الحل", exJson: "تصدير JSON", exPrint: "طباعة / PDF", copy: "نسخ", copied: "تم ✔",
    clean: "🎉 لا توجد ثغرات ظاهرة — الموقع اجتاز كل الفحوصات.",
    deepOn: "✔ تم الفحص العميق (الملكية موثّقة).", deepOff: "ملاحظة: تم الفحص السطحي فقط. للفحص العميق أثبت ملكية النطاق.",
    fixpackT: "حزمة الإصلاح الجاهزة", fixpackD: "انسخ هذا الكود مرة واحدة ليعالج كل ترويسات الأمان الناقصة:",
    errors: { rate: "طلبات كثيرة، حاول بعد دقيقة.", url: "اكتب رابط الموقع.", consent: "يجب تأكيد الملكية أو الإذن قبل الفحص.",
      blocked: "هذا الهدف غير مسموح فحصه", net: "تعذّر الاتصال بالخادم." },
    f1t: "دقة عالية", f1d: "نتحقق من محتوى الملفات لا من رمز الحالة فقط — لتقليل الإنذارات الكاذبة.",
    f2t: "ثنائي اللغة", f2d: "كل ثغرة وحلّها بالعربية والإنكليزية.",
    f3t: "آمن ومسؤول", f3d: "فحص غير تدخّلي مع إثبات ملكية للفحص العميق.",
    foot: "ApexSec — أداة فحص أمني مصرّح به. غير مخصصة لمهاجمة أنظمة الآخرين.", target_s: "الهدف",
  },
  en: {
    tag: "VULN SCANNER", online: "Service online",
    h1: "Find your website's vulnerabilities and fix them — accurately",
    sub: "Smart non-intrusive security scan: detects weaknesses, explains them in Arabic & English, and gives you ready-to-use fixes.",
    m1t: "Detect vulnerabilities", m1d: "Precise report with evidence and confidence level",
    m2t: "Detect & fix", m2d: "Every issue comes with a fix and ready code (Nginx / Apache / Node / Flask)",
    target: "Website URL", scan: "Start scan",
    consent: "I confirm I own this website or have explicit permission to test it.",
    deepT: "Deep scan (more accurate)", deepD: "Requires domain-ownership proof — checks exposed sensitive files and HTTP methods.",
    vHow: "To prove ownership, do ONE of the following, then press Verify:",
    vA: "Option 1 — create a file on your site at this path containing the token:", vB: "Option 2 — add this tag inside <head> of your homepage:",
    vCheck: "Verify ownership", vOk: "✔ Ownership verified", vNo: "✖ Token not found yet",
    note: "Non-intrusive: no injection or exploitation; it only reads what your server publicly returns. Never scan sites you don't own.",
    steps: ["Validating target…", "Reading security headers…", "Inspecting TLS certificate…", "Analyzing cookies & content…", "Probing sensitive files…", "Scoring and building report…"],
    score: "Security score", grades: { A: "Excellent", B: "Good", C: "Fair", D: "Weak", F: "Critical" },
    high: "High", medium: "Medium", low: "Low", conf: { high: "High confidence", medium: "Medium confidence", low: "Low confidence" },
    evidence: "Evidence", fix: "Fix", exJson: "Export JSON", exPrint: "Print / PDF", copy: "Copy", copied: "Done ✔",
    clean: "🎉 No visible vulnerabilities — the site passed all checks.",
    deepOn: "✔ Deep scan completed (ownership verified).", deepOff: "Note: surface scan only. Verify domain ownership for a deep scan.",
    fixpackT: "Ready-made fix pack", fixpackD: "Copy this once to fix all missing security headers:",
    errors: { rate: "Too many requests, retry in a minute.", url: "Enter a website URL.", consent: "You must confirm ownership/permission first.",
      blocked: "This target is not allowed", net: "Could not reach the server." },
    f1t: "High accuracy", f1d: "We validate file contents, not just status codes — fewer false positives.",
    f2t: "Bilingual", f2d: "Every finding and fix in Arabic and English.",
    f3t: "Safe & responsible", f3d: "Non-intrusive scan; ownership proof required for deep checks.",
    foot: "ApexSec — authorized security assessment tool. Not for attacking systems you don't own.", target_s: "Target",
  },
};

let lang = "ar", mode = "detect", last = null, sevFilter = null, verified = false;
try { lang = localStorage.getItem("lang") || (navigator.language || "").startsWith("ar") ? "ar" : "en"; } catch (e) {}
try { const s = localStorage.getItem("lang"); if (s) lang = s; } catch (e) {}

const t = (k) => T[lang][k];
const esc = (s) => { const d = document.createElement("div"); d.textContent = s ?? ""; return d.innerHTML; };

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  $("lang-btn").textContent = lang === "ar" ? "EN" : "AR";
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  try { localStorage.setItem("lang", lang); } catch (e) {}
  if (last) renderReport(last);
  updateVerifyStatus();
}

$("lang-btn").onclick = () => { lang = lang === "ar" ? "en" : "ar"; applyLang(); };
document.querySelectorAll(".mode").forEach((b) => (b.onclick = () => {
  document.querySelectorAll(".mode").forEach((x) => x.classList.remove("active"));
  b.classList.add("active"); mode = b.dataset.mode;
}));

async function api(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  return r.json().catch(() => ({ ok: false, error: "net" }));
}
const showErr = (code, detail) => {
  const msg = T[lang].errors[code] || code;
  $("error").textContent = msg + (detail ? ` (${detail})` : "");
  $("error").classList.remove("hidden");
};

// ---------- ownership verification
$("deep").onchange = async () => {
  if (!$("deep").checked) return $("verify").classList.add("hidden");
  const url = $("url").value.trim();
  if (!url) { $("deep").checked = false; return showErr("url"); }
  const d = await api("/api/verify", { url });
  if (!d.ok) { $("deep").checked = false; return showErr(d.error, d.detail); }
  $("v-file").textContent = `https://${d.host}${d.file}\n${d.token}`;
  $("v-meta").textContent = d.meta;
  $("verify").classList.remove("hidden");
};
function updateVerifyStatus() {
  const s = $("v-status");
  if (!s.dataset.state) return;
  s.textContent = s.dataset.state === "ok" ? t("vOk") : t("vNo");
}
$("v-check").onclick = async () => {
  const d = await api("/api/verify/check", { url: $("url").value.trim() });
  verified = !!d.verified;
  const s = $("v-status");
  s.dataset.state = verified ? "ok" : "no";
  s.className = "vstatus " + (verified ? "ok" : "no");
  updateVerifyStatus();
};

// ---------- scan
$("scan-btn").onclick = runScan;
$("url").addEventListener("keydown", (e) => { if (e.key === "Enter") runScan(); });

async function runScan() {
  $("error").classList.add("hidden"); $("report").classList.add("hidden");
  const url = $("url").value.trim();
  if (!url) return showErr("url");
  if (!$("auth").checked) return showErr("consent");
  $("scan-btn").disabled = true;
  $("progress").classList.remove("hidden");
  let i = 0;
  const step = () => { $("step").textContent = "› " + t("steps")[Math.min(i, 5)]; $("bar-fill").style.width = Math.min(92, 12 + i * 16) + "%"; i++; };
  step(); const timer = setInterval(step, 1100);
  const d = await api("/api/scan", { url, mode, authorized: true, deep: $("deep").checked });
  clearInterval(timer);
  $("bar-fill").style.width = "100%";
  setTimeout(() => $("progress").classList.add("hidden"), 350);
  $("scan-btn").disabled = false;
  if (!d.ok) return showErr(d.error, d.detail);
  last = d; sevFilter = null; renderReport(d);
  $("report").scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------- report
function renderReport(d) {
  $("report").classList.remove("hidden");
  $("score").textContent = d.score;
  $("grade").textContent = `${d.grade} · ${t("grades")[d.grade]}`;
  const fill = $("ring-fill");
  fill.style.strokeDashoffset = 326.7 * (1 - d.score / 100);
  fill.style.stroke = d.score >= 80 ? "var(--ok)" : d.score >= 50 ? "var(--med)" : "var(--high)";
  $("sum-title").textContent = t("score");
  $("meta").textContent = `${d.target}  [HTTP ${d.meta.status}]` + (d.meta.tls ? `  ${d.meta.tls}` : "");

  const chips = $("chips"); chips.innerHTML = "";
  [["high", "h"], ["medium", "m"], ["low", "l"]].forEach(([s, c]) => {
    const b = document.createElement("button");
    b.className = `chip ${c}` + (sevFilter === s ? " on" : "");
    b.innerHTML = `<b>${d.counts[s]}</b>${esc(t(s))}`;
    b.onclick = () => { sevFilter = sevFilter === s ? null : s; renderReport(d); };
    chips.appendChild(b);
  });

  const banner = $("deep-banner");
  banner.classList.remove("hidden");
  banner.className = "banner " + (d.meta.deep ? "good" : "");
  banner.textContent = d.meta.deep ? t("deepOn") : t("deepOff");

  const fp = $("fixpack");
  if (d.fixpack) {
    fp.classList.remove("hidden");
    fp.innerHTML = `<h3>${esc(t("fixpackT"))}</h3><p>${esc(t("fixpackD"))}</p>`;
    fp.appendChild(codeTabs(d.fixpack));
  } else fp.classList.add("hidden");

  const wrap = $("findings"); wrap.innerHTML = "";
  const list = d.findings.filter((f) => !sevFilter || f.severity === sevFilter);
  if (!d.findings.length) { wrap.innerHTML = `<div class="card ok-card">${esc(t("clean"))}</div>`; return; }
  list.forEach((f, idx) => wrap.appendChild(findingEl(f, idx === 0)));
}

function findingEl(f, open) {
  const el = document.createElement("div");
  el.className = `f ${f.severity}` + (open ? " open" : "");
  const head = document.createElement("div");
  head.className = "f-head";
  head.innerHTML = `<h3>${esc(f.title[lang])}</h3><div class="badges">
    <span class="badge conf">${esc(t("conf")[f.confidence])}</span>
    <span class="badge ${f.severity}">${esc(t(f.severity))}</span></div>`;
  head.onclick = () => el.classList.toggle("open");
  const body = document.createElement("div");
  body.className = "f-body";
  body.innerHTML = `<p>${esc(f.detail[lang])}</p>` +
    (f.evidence ? `<div class="ev">${esc(t("evidence"))}: ${esc(f.evidence)}</div>` : "");
  if (f.fix) {
    const fb = document.createElement("div");
    fb.className = "fixbox";
    fb.innerHTML = `<div class="fx">✔ ${esc(t("fix"))}: ${esc(f.fix[lang])}</div>`;
    if (Object.keys(f.snippets || {}).length) fb.appendChild(codeTabs(f.snippets));
    body.appendChild(fb);
  }
  el.append(head, body);
  return el;
}

function codeTabs(map) {
  const pref = ['nginx','apache','express','flask'];
  const names = Object.keys(map).sort((a, b) => (pref.indexOf(a) + 1 || 9) - (pref.indexOf(b) + 1 || 9));
  const box = document.createElement("div");
  const tabs = document.createElement("div"); tabs.className = "tabs";
  const code = document.createElement("div"); code.className = "code";
  const pre = document.createElement("pre");
  const cp = document.createElement("button"); cp.className = "copy"; cp.textContent = t("copy");
  code.append(pre, cp);
  const show = (n) => {
    pre.textContent = map[n];
    tabs.querySelectorAll(".tab").forEach((b) => b.classList.toggle("on", b.textContent === n));
  };
  names.forEach((n) => { const b = document.createElement("button"); b.className = "tab"; b.textContent = n; b.onclick = () => show(n); tabs.appendChild(b); });
  cp.onclick = async () => {
    try { await navigator.clipboard.writeText(pre.textContent); cp.textContent = t("copied"); setTimeout(() => (cp.textContent = t("copy")), 1400); } catch (e) {}
  };
  show(names[0]);
  box.append(tabs, code);
  return box;
}

$("btn-json").onclick = () => {
  if (!last) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(last, null, 2)], { type: "application/json" }));
  a.download = "apexsec-report.json"; a.click();
};
$("btn-print").onclick = () => window.print();

applyLang();
