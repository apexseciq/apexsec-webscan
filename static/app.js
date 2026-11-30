const $ = (id) => document.getElementById(id);
// Motion: the OS "reduce motion" setting stops every animation; the user may opt in to animations anyway.
const OS_REDUCE = matchMedia("(prefers-reduced-motion: reduce)").matches;
try { if (localStorage.getItem("motion") === "on") document.documentElement.classList.add("motion-on"); } catch (e) {}
window.apxReduce = () => OS_REDUCE && !document.documentElement.classList.contains("motion-on");
const T = {
  ar: {
    tag: "ماسح الثغرات", online: "الخدمة تعمل", navHow: "كيف يعمل", navFaq: "الأسئلة الشائعة",
    pill: "تقييم أمني بمعايير CVSS و OWASP",
    h1: "افحص أمان موقعك بضغطة زر",
    sub: "الصق رابط موقعك، ونطلعلك درجة أمان من 100، وشنو المشاكل الموجودة، وشلون تصلحها خطوة بخطوة.",
    defT: "كيف يحميك الموقع", defD: "رسم توضيحي: الطلبات الخبيثة تنصدّ عند طبقة الحماية، والطلبات السليمة تمر. وهذا نوع الإعدادات اللي نعطيك كودها الجاهز.", defBad: "هجوم محجوب", defGood: "طلب سليم",
    st1: "نقطة فحص", st2: "فئات أمنية", st3: "لغات",
    tr1: "غير تدخّلي", tr2: "تقييم CVSS", tr3: "عربي / English", tr4: "بدون تسجيل",
    m1t: "فحص فقط", m1d: "اعرف شنو المشاكل بموقعي",
    m2t: "فحص + الحل", m2d: "كل مشكلة معها الحل وكود جاهز تنسخه",
    target: "اكتب رابط الموقع (مثال: example.com)", scan: "افحص الآن",
    consent: "أؤكد أنني أملك هذا الموقع أو لدي إذن رسمي بفحصه.",
    deepT: "فحص أعمق (للمواقع اللي تملكها فقط)", deepD: "يدور على ملفات خطيرة ممكن تكون مكشوفة بالغلط (مثل ملفات كلمات السر والنسخ الاحتياطية). نطلب منك تثبت أن الموقع موقعك.",
    vTitle: "أثبت أن الموقع موقعك (دقيقة وحدة)", vS1: "١) انسخ هذا السطر", vS2: "٢) الصقه داخل <head> بالصفحة الرئيسية لموقعك", vS3: "٣) نتحقق تلقائياً — ما تسوي شي",
    vPlat: "شلون ألصقه؟ (حسب نوع موقعك)", vWP: "WordPress: ثبّت إضافة «Insert Headers and Footers» ثم الصقه في خانة Header.", vWix: "Wix: الإعدادات ← Custom Code ← Add Code ← اختار Head.", vBlog: "Blogger: Theme ← Edit HTML ← الصقه مباشرة بعد وسم <head>.", vShopify: "موقع مبرمج: افتح ملف الصفحة الرئيسية (index.html أو layout) والصقه داخل <head>.",
    vA: "ما تكدر تعدل كود الصفحة؟ استخدم ملف بدله", vFileHow: "ارفع ملف نصي على موقعك بهذا العنوان، ويكون داخله الرمز اللي تحته فقط:",
    vBlocked: "✖ موقعك يمنع الفاحص من الدخول (حماية/جدار ناري). استخدم طريقة الملف أو اسمح للفاحص مؤقتاً", vMissing: "⚠ وصلنا لموقعك لكن السطر مو موجود بالصفحة الرئيسية. تأكد أنك نشرته (وامسح الكاش إذا عندك إضافة كاش) وجرّب بعد دقيقة", vCheck: "تحقق الآن", vOk: "✔ تم إثبات الملكية — اضغط «افحص الآن» للفحص الأعمق", vWait: "⏳ ننتظر السطر على موقعك… (نتحقق كل ثواني)", vWrong: "⚠ لقينا سطر تحقق لكن الرمز مختلف — انسخ السطر من فوق من جديد", vNo: "✖ ما كدرنا نوصل لموقعك، تأكد أن الرابط صحيح ويشتغل", vNeed: "أثبت ملكية الموقع أولاً (الخطوات ١–٣ فوق) أو الغِ الفحص الأعمق.",
    note: "الفحص آمن: ما نخرّب ولا نخترق شي، فقط نقرأ المعلومات اللي موقعك يعرضها للكل. استخدمه لمواقعك أنت.",
    recent: "آخر الفحوصات",
    steps: ["جارٍ التحقق من الهدف…", "قراءة ترويسات الأمان…", "فحص شهادة TLS والبروتوكولات…", "تحليل الكوكيز والمكتبات والمحتوى…", "فحص سجلات DNS والبريد…", "حساب المخاطر وبناء خطة الإصلاح…"],
    score: "درجة الأمان", grades: { A: "ممتاز", B: "جيد", C: "مقبول", D: "ضعيف", F: "حرج" },
    risk: { critical: "مستوى الخطر: حرج", high: "مستوى الخطر: مرتفع", moderate: "مستوى الخطر: متوسط", low: "مستوى الخطر: منخفض" },
    riskText: {
      critical: "يوجد ثغرات حرجة قد تُستغل مباشرة. يُنصح بمعالجتها فوراً قبل أي شيء آخر.",
      high: "توجد مشاكل مهمة تحتاج معالجة قريبة لتقليل فرصة الاستغلال.",
      moderate: "الوضع مقبول لكن هناك تحسينات أمنية مهمة يمكن تطبيقها بسهولة.",
      low: "الموقع بحالة أمنية جيدة. تابع المراجعة الدورية.",
    },
    critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة",
    conf: { high: "ثقة عالية", medium: "ثقة متوسطة", low: "ثقة منخفضة" },
    evidence: "الدليل", fix: "الحل", exJson: "تصدير JSON", exPrint: "طباعة / PDF", copy: "نسخ", skip: "تخطّي إلى خانة الفحص", again: "فحص مرة ثانية", share: "نسخ رابط الفحص", shared: "تم نسخ الرابط ✔",
    brief: { head: "ملخص:", found: "وجدنا {n} ملاحظة ({c} حرجة، {h} عالية، {m} متوسطة، {l} منخفضة).", clean: "ما وجدنا أي ملاحظة ظاهرة.", first: "أهم خطوة: «{t}» — ترفع درجتك بحوالي {g} نقطة.", after: "إذا طبّقت أول ٣ إصلاحات تصير درجتك حوالي {s}." }, copied: "تم النسخ ✔", copyManual: "ظلّل السطر وانسخه يدوياً",
    clean: "🎉 لا توجد ثغرات ظاهرة — الموقع اجتاز كل الفحوصات.",
    findingsT: "الثغرات المكتشفة", showing: "المعروض",
    deepOn: "✔ تم الفحص العميق (الملكية موثّقة).", deepOff: "ملاحظة: تم الفحص السطحي فقط. للفحص العميق أثبت ملكية النطاق.",
    fixpackT: "حزمة الإصلاح الجاهزة", fixpackD: "انسخ هذا الكود مرة واحدة ليعالج كل ترويسات الأمان الناقصة:",
    catsT: "الدرجة حسب الفئة",
    cats: { transport: "النقل والتشفير", headers: "ترويسات الأمان", cookies: "الكوكيز", content: "المحتوى", exposure: "التعرّض", config: "الإعدادات", email: "حماية البريد" },
    roadT: "خطة الإصلاح بالأولوية", roadSub: "رتّبناها حسب الأثر على الدرجة مقابل صعوبة التنفيذ. بعد إصلاح أول 3 ستصبح درجتك تقريباً:",
    effort: { easy: "سهل", medium: "متوسط", hard: "صعب" },
    techT: "التفاصيل التقنية",
    kv: { url: "الرابط النهائي", status: "حالة HTTP", redirects: "عدد التحويلات", tls: "إصدار TLS", cert: "صلاحية الشهادة", issuer: "جهة الإصدار", mail: "نطاق البريد", at: "وقت الفحص" },
    days: "يوم",
    howT: "كيف يعمل", s1t: "الصق رابط موقعك", s1d: "واضغط «افحص الآن»، ما يحتاج تسجيل.",
    s2t: "ننتظر ثواني", s2d: "نفحص الحماية والتشفير والكوكيز والإيميل. الفحص الأعمق اختياري ويحتاج تثبت أن الموقع موقعك.",
    s3t: "تشوف النتيجة والحل", s3d: "درجة أمان، المشاكل مرتبة من الأهم، وكود جاهز تنسخه.",
    faqT: "الأسئلة الشائعة",
    q1: "هل الفحص يؤذي موقعي؟", a1: "لا. الفحص غير تدخّلي: نقرأ فقط ما يعرضه الخادم علناً (ترويسات، شهادة، صفحات عامة). لا نرسل حقن ولا هجمات.",
    q2: "لماذا أحتاج إثبات الملكية؟", a2: "الفحص العميق يختبر مسارات حساسة، لذلك نشترط أن تثبت أنك صاحب النطاق بملف أو وسم بسيط، حتى لا تُستخدم الأداة ضد مواقع الآخرين.",
    q3: "كيف تُحسب الدرجة؟", a3: "لكل ثغرة تقييم CVSS ودرجة ثقة. نجمعها بنموذج مخاطر يعطي الثغرة الأخطر وزناً كاملاً والبقية وزناً متناقصاً، فتبقى الدرجة بين 0 و 100.",
    q4: "ماذا عن الإنذارات الكاذبة؟", a4: "نتحقق من محتوى الملفات المكشوفة (مثل صيغة .env) لا من رمز الحالة فقط، ونتجاهل صفحات 404 المموّهة، ونعرض درجة ثقة لكل نتيجة.",
    errors: { rate: "طلبات كثيرة، حاول بعد دقيقة.", url: "اكتب رابط موقع صحيح، مثل example.com", 
      blocked: "هذا الهدف غير مسموح فحصه", net: "تعذّر الاتصال بالخادم.", busy: "الخدمة مشغولة، حاول بعد قليل.",
      unreachable: "ما كدرنا نوصل للموقع. تأكد أن الرابط صحيح وأن الموقع يشتغل.", server: "صار خطأ بالخدمة، حاول مرة ثانية.", too_large: "الطلب كبير جداً.", method: "طلب غير مدعوم.", not_found: "الصفحة غير موجودة." },
    f1t: "دقة عالية", f1d: "نتحقق من محتوى الملفات لا من رمز الحالة فقط — لتقليل الإنذارات الكاذبة.",
    f2t: "ثنائي اللغة", f2d: "كل ثغرة وحلّها بالعربية والإنكليزية.",
    f3t: "آمن ومسؤول", f3d: "فحص غير تدخّلي مع إثبات ملكية للفحص العميق.",
    foot: "ApexSec — أداة فحص أمني مصرّح به. غير مخصصة لمهاجمة أنظمة الآخرين.",
  },
  en: {
    tag: "VULN SCANNER", online: "Service online", navHow: "How it works", navFaq: "FAQ",
    pill: "Security assessment aligned with CVSS & OWASP",
    h1: "Check your website's security in one click",
    sub: "Paste your site address. You get a security score out of 100, what's wrong, and how to fix it step by step.",
    defT: "How your site gets protected", defD: "Illustration: malicious requests are stopped at the protection layer while legitimate ones pass. This is the kind of configuration we give you ready-made code for.", defBad: "attack blocked", defGood: "legit request",
    st1: "security checks", st2: "categories", st3: "languages",
    tr1: "Non-intrusive", tr2: "CVSS scoring", tr3: "Arabic / English", tr4: "No sign-up",
    m1t: "Scan only", m1d: "See what problems my site has",
    m2t: "Scan + fixes", m2d: "Every problem comes with a fix and code you can copy",
    target: "Enter your website address (e.g. example.com)", scan: "Scan now",
    consent: "I confirm I own this website or have explicit permission to test it.",
    deepT: "Deeper scan (only for sites you own)", deepD: "Looks for dangerous files that may be exposed by mistake (like password files and backups). We ask you to prove the site is yours.",
    vTitle: "Prove the site is yours (one minute)", vS1: "1) Copy this line", vS2: "2) Paste it inside <head> of your homepage", vS3: "3) We check automatically — nothing to do",
    vPlat: "How do I paste it? (by site type)", vWP: "WordPress: install the \"Insert Headers and Footers\" plugin and paste it in the Header box.", vWix: "Wix: Settings → Custom Code → Add Code → choose Head.", vBlog: "Blogger: Theme → Edit HTML → paste right after the <head> tag.", vShopify: "Custom site: open your homepage file (index.html or layout) and paste it inside <head>.",
    vA: "Can't edit your page code? Use a file instead", vFileHow: "Upload a text file to your site at this address, containing only the code below it:",
    vBlocked: "✖ Your site blocks the checker (firewall/bot protection). Use the file method or allow it temporarily", vMissing: "⚠ We reached your site but the line is not on the homepage. Make sure it is published (clear your cache plugin) and try again in a minute", vCheck: "Check now", vOk: "✔ Ownership proven — press \"Scan now\" for the deeper scan", vWait: "⏳ Waiting for the line on your site… (checking every few seconds)", vWrong: "⚠ Found a verification line but the code differs — copy the line above again", vNo: "✖ We couldn't reach your site — check the address is correct and online", vNeed: "Prove ownership first (steps 1–3 above) or turn off the deeper scan.",
    note: "Safe scan: we don't break or hack anything, we only read what your site already shows to everyone. Use it on your own sites.",
    recent: "Recent scans",
    steps: ["Validating target…", "Reading security headers…", "Inspecting TLS certificate & protocols…", "Analyzing cookies, libraries & content…", "Checking DNS & email records…", "Scoring risk and building fix plan…"],
    score: "Security score", grades: { A: "Excellent", B: "Good", C: "Fair", D: "Weak", F: "Critical" },
    risk: { critical: "Risk level: CRITICAL", high: "Risk level: HIGH", moderate: "Risk level: MODERATE", low: "Risk level: LOW" },
    riskText: {
      critical: "Critical flaws that may be directly exploitable. Fix these first, before anything else.",
      high: "Important issues that should be fixed soon to reduce the chance of exploitation.",
      moderate: "Acceptable posture, but several worthwhile hardening steps are easy to apply.",
      low: "The site is in good shape. Keep reviewing periodically.",
    },
    critical: "Critical", high: "High", medium: "Medium", low: "Low",
    conf: { high: "High confidence", medium: "Medium confidence", low: "Low confidence" },
    evidence: "Evidence", fix: "Fix", exJson: "Export JSON", exPrint: "Print / PDF", copy: "Copy", skip: "Skip to scan box", again: "Scan again", share: "Copy scan link", shared: "Link copied ✔",
    brief: { head: "Summary:", found: "We found {n} issue(s) ({c} critical, {h} high, {m} medium, {l} low).", clean: "No visible issues found.", first: "Top fix: \"{t}\" — raises your score by about {g} points.", after: "Applying the top 3 fixes would bring you to about {s}." }, copied: "Copied ✔", copyManual: "Select the line and copy it manually",
    clean: "🎉 No visible vulnerabilities — the site passed all checks.",
    findingsT: "Findings", showing: "Showing",
    deepOn: "✔ Deep scan completed (ownership verified).", deepOff: "Note: surface scan only. Verify domain ownership for a deep scan.",
    fixpackT: "Ready-made fix pack", fixpackD: "Copy this once to fix all missing security headers:",
    catsT: "Score by category",
    cats: { transport: "Transport & TLS", headers: "Security headers", cookies: "Cookies", content: "Content", exposure: "Exposure", config: "Configuration", email: "Email security" },
    roadT: "Prioritized fix roadmap", roadSub: "Ranked by score impact versus effort. After fixing the top 3, your score would be about:",
    effort: { easy: "Easy", medium: "Medium", hard: "Hard" },
    techT: "Technical details",
    kv: { url: "Final URL", status: "HTTP status", redirects: "Redirects", tls: "TLS version", cert: "Certificate validity", issuer: "Issuer", mail: "Mail domain", at: "Scanned at" },
    days: "days",
    howT: "How it works", s1t: "Paste your site address", s1d: "and press \"Scan now\". No sign-up needed.",
    s2t: "Wait a few seconds", s2d: "We check protection, encryption, cookies and email. The deeper scan is optional and needs proof the site is yours.",
    s3t: "See results and fixes", s3d: "A security score, problems ranked by importance, and code ready to copy.",
    faqT: "FAQ",
    q1: "Will the scan harm my site?", a1: "No. It is non-intrusive: we only read what your server publicly returns (headers, certificate, public pages). No injection or attacks are sent.",
    q2: "Why do I need to prove ownership?", a2: "The deep scan probes sensitive paths, so we require a simple file or meta-tag proof that you own the domain, preventing misuse against other people's sites.",
    q3: "How is the score calculated?", a3: "Each finding has a CVSS score and a confidence level. We combine them with a risk model where the worst issue counts fully and the rest progressively less, keeping the score between 0 and 100.",
    q4: "What about false positives?", a4: "We validate the content of exposed files (e.g. .env syntax), ignore disguised 404 pages, and show a confidence level on every result.",
    errors: { rate: "Too many requests, retry in a minute.", url: "Enter a valid website, e.g. example.com",
      blocked: "This target is not allowed", net: "Could not reach the server.", busy: "Service is busy, try again shortly.",
      unreachable: "We could not reach the site. Check the address and that the site is online.", server: "Something went wrong on our side, please retry.", too_large: "Request too large.", method: "Unsupported request.", not_found: "Page not found." },
    f1t: "High accuracy", f1d: "We validate file contents, not just status codes — fewer false positives.",
    f2t: "Bilingual", f2d: "Every finding and fix in Arabic and English.",
    f3t: "Safe & responsible", f3d: "Non-intrusive scan; ownership proof required for deep checks.",
    foot: "ApexSec — authorized security assessment tool. Not for attacking systems you don't own.",
  },
};

let lang = "ar", mode = "detect", last = null, sevFilter = null, verified = false;
try { const s = localStorage.getItem("lang"); lang = s || ((navigator.language || "").startsWith("ar") ? "ar" : "en"); } catch (e) {}

const t = (k) => T[lang][k];
const esc = (s) => { const d = document.createElement("div"); d.textContent = s ?? ""; return d.innerHTML; };
const SEVS = ["critical", "high", "medium", "low"];
const SEV_COLOR = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" };
const scoreColor = (n) => (n >= 80 ? "var(--ok)" : n >= 50 ? "var(--med)" : n >= 30 ? "var(--high)" : "var(--crit)");

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  $("lang-btn").textContent = lang === "ar" ? "EN" : "AR";
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  try { localStorage.setItem("lang", lang); } catch (e) {}
  if (last) renderReport(last);
  paintVerify(); renderHistory();
}
$("lang-btn").onclick = () => { lang = lang === "ar" ? "en" : "ar"; applyLang(); };
document.querySelectorAll(".mode").forEach((b) => (b.onclick = () => {
  document.querySelectorAll(".mode").forEach((x) => x.classList.remove("active"));
  b.classList.add("active"); mode = b.dataset.mode;
}));

async function api(path, body) {
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    try { return await r.json(); }
    catch (e) { return { ok: false, error: r.status === 403 ? "blocked" : "net" }; }
  } catch (e) { return { ok: false, error: "net" }; }
}
const showErr = (code, detail) => {
  $("error").textContent = (T[lang].errors[code] || code) + (detail && code !== "unreachable" ? ` (${detail})` : "");
  $("error").classList.remove("hidden");
};

// ---------- history (local to the browser)
function getHist() { try { return JSON.parse(localStorage.getItem("hist") || "[]"); } catch (e) { return []; } }
function saveHist(d) {
  try {
    const h = getHist().filter((x) => x.url !== d.target);
    h.unshift({ url: d.target, score: d.score, at: d.scanned_at });
    localStorage.setItem("hist", JSON.stringify(h.slice(0, 5)));
  } catch (e) {}
  renderHistory();
}
function renderHistory() {
  const box = $("history"), h = getHist();
  if (!h.length) return box.classList.add("hidden");
  box.classList.remove("hidden");
  box.innerHTML = `<b>${esc(t("recent"))}</b>`;
  h.forEach((x) => {
    const b = document.createElement("button");
    b.className = "hist";
    b.innerHTML = `<em style="color:${scoreColor(x.score)}">${x.score}</em>${esc(x.url.replace(/^https?:\/\//, "").slice(0, 38))}`;
    b.onclick = () => { $("url").value = x.url; $("url").focus(); };
    box.appendChild(b);
  });
}

// ---------- ownership verification
let vTimer = null, vPolls = 0, vWhy = "wait", vHttp = null;
function stopPoll() { if (vTimer) { clearInterval(vTimer); vTimer = null; } }
function paintVerify() {
  const el = $("v-status");
  const st = verified ? "ok" : vWhy === "wrong-token" ? "wrong" : (vWhy === "unreachable" || vWhy === "blocked") ? "no" : vWhy === "not-found" ? "wrong" : "wait";
  el.className = "vstatus " + st;
  const pl = $("padlock"); if (pl) pl.classList.toggle("locked", verified);
  const key = verified ? "vOk" : vWhy === "wrong-token" ? "vWrong" : vWhy === "blocked" ? "vBlocked" : vWhy === "unreachable" ? "vNo" : vWhy === "not-found" ? "vMissing" : "vWait";
  el.textContent = t(key) + (key === "vBlocked" && vHttp ? ` (HTTP ${vHttp})` : "");
}
async function checkVerify() {
  const d = await api("/api/verify/check", { url: $("url").value.trim() });
  if (d.error === "rate") return;
  if (!d.ok) { vWhy = "unreachable"; return paintVerify(); }
  verified = !!d.verified;
  vWhy = d.reason || "wait"; vHttp = d.http;
  paintVerify();
  if (verified) stopPoll();
}
function focusVerify() {
  const v = $("verify");
  v.scrollIntoView({ behavior: "smooth", block: "center" });
  v.classList.remove("pulse"); void v.offsetWidth; v.classList.add("pulse");
}
function closeVerify() { stopPoll(); verified = false; vWhy = "wait"; $("verify").classList.add("hidden"); }
$("deep").onchange = async () => {
  stopPoll();
  if (!$("deep").checked) return closeVerify();
  const url = $("url").value.trim();
  if (!url) { $("deep").checked = false; return showErr("url"); }
  const d = await api("/api/verify", { url });
  if (!d.ok) { $("deep").checked = false; return showErr(d.error, d.detail); }
  $("v-file").value = `https://${d.host}${d.file}\n${d.token}`;
  $("v-meta").value = d.meta;
  verified = false; vWhy = "wait"; paintVerify();
  $("verify").classList.remove("hidden");
  focusVerify();
  checkVerify();
  vPolls = 0;
  vTimer = setInterval(() => { if (++vPolls > 45) return stopPoll(); checkVerify(); }, 8000);
};
$("url").addEventListener("input", () => { if ($("deep").checked) { $("deep").checked = false; closeVerify(); } });
$("v-check").onclick = checkVerify;
async function copyText(el) {
  const txt = el.value;
  try { await navigator.clipboard.writeText(txt); return true; } catch (e) {}
  try { el.focus(); el.select(); el.setSelectionRange(0, txt.length); if (document.execCommand("copy")) return true; } catch (e) {}
  return false;
}
$("v-copy").onclick = async () => {
  const ok = await copyText($("v-meta"));
  const b = $("v-copy"); b.textContent = ok ? t("copied") : t("copyManual");
  setTimeout(() => { b.textContent = t("copy"); }, 2500);
};
["v-meta", "v-file"].forEach((id) => { $(id).addEventListener("focus", (e) => e.target.select()); $(id).addEventListener("click", (e) => e.target.select()); });

// ---------- scan
$("scan-btn").onclick = runScan;
$("url").addEventListener("keydown", (e) => { if (e.key === "Enter") runScan(); });

async function runScan() {
  $("error").classList.add("hidden"); $("report").classList.add("hidden");
  const url = $("url").value.trim();
  if (!url) return showErr("url");
  if ($("deep").checked && !verified) { showErr(t("vNeed")); focusVerify(); return; }
  $("scan-btn").disabled = true;
  $("progress").classList.remove("hidden");
  let i = 0;
  const step = () => { $("step").textContent = "› " + t("steps")[Math.min(i, 5)]; if (window.fxLog) window.fxLog(t("steps")[Math.min(i, 5)], i === 0); $("bar-fill").style.width = Math.min(92, 12 + i * 16) + "%"; i++; };
  step(); const timer = setInterval(step, 1300);
  const d = await api("/api/scan", { url, mode, authorized: true, deep: $("deep").checked });
  clearInterval(timer);
  $("bar-fill").style.width = "100%";
  setTimeout(() => $("progress").classList.add("hidden"), 350);
  $("scan-btn").disabled = false;
  if (!d.ok) return showErr(d.error, d.detail);
  last = d; sevFilter = null; saveHist(d); renderReport(d);
  $("report").scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------- report
const RADAR_KEYS = ["transport", "headers", "cookies", "content", "exposure", "config", "email"];
function renderRadar(d) {
  const cx = 130, cy = 112, R = 78, n = RADAR_KEYS.length;
  const pt = (i, r) => { const a = -Math.PI / 2 + (i * 2 * Math.PI) / n; return [cx + r * Math.cos(a), cy + r * Math.sin(a)]; };
  const poly = (f) => RADAR_KEYS.map((k, i) => pt(i, R * f(k)).map((v) => v.toFixed(1)).join(",")).join(" ");
  const val = (k) => (d.categories[k] ? d.categories[k].score : 100) / 100;
  let g = [0.25, 0.5, 0.75, 1].map((f) => `<polygon points="${poly(() => f)}" class="rd-grid"/>`).join("");
  g += RADAR_KEYS.map((k, i) => { const [x, y] = pt(i, R); return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" class="rd-axis"/>`; }).join("");
  g += `<polygon points="${poly(val)}" class="rd-area"/>`;
  g += RADAR_KEYS.map((k, i) => { const [x, y] = pt(i, R * val(k)); const bad = val(k) < 0.8; return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.2" class="rd-dot${bad ? " bad" : ""}"/>`; }).join("");
  g += RADAR_KEYS.map((k, i) => { const [x, y] = pt(i, R + 15); const a = x < cx - 6 ? "end" : x > cx + 6 ? "start" : "middle"; return `<text x="${x.toFixed(1)}" y="${(y + 3).toFixed(1)}" text-anchor="${a}" class="rd-lbl">${esc(t("cats")[k] || k)}</text>`; }).join("");
  $("radar").innerHTML = `<svg viewBox="0 0 260 226" role="img" aria-label="${esc(t("catsT"))}">${g}</svg>`;
}
function renderReport(d) {
  $("report").classList.remove("hidden");
  if (window.fxCount) window.fxCount($("score"), d.score); else $("score").textContent = d.score;
  $("grade").textContent = `${d.grade} · ${t("grades")[d.grade]}`;
  const fill = $("ring-fill");
  fill.style.strokeDashoffset = 326.7 * (1 - d.score / 100);
  fill.style.stroke = scoreColor(d.score);
  fill.style.filter = `drop-shadow(0 0 7px ${scoreColor(d.score)})`;
  if (window.fxResult) window.fxResult(d);
  if (window.fxBot) window.fxBot($("sum-bot"), d.score >= 80 ? "happy" : d.score >= 50 ? "build" : "alert");
  $("sum-title").textContent = t("score");
  const rk = $("risk"); rk.className = "risk " + d.risk; rk.textContent = t("risk")[d.risk];
  $("sum-text").textContent = t("riskText")[d.risk];
  (() => {
    const b = t("brief"), n = d.findings.length, f = (x, o) => x.replace(/\{(\w+)\}/g, (_, k) => o[k]);
    let txt = n ? f(b.found, { n, c: d.counts.critical, h: d.counts.high, m: d.counts.medium, l: d.counts.low }) : b.clean;
    if (d.roadmap.length) txt += " " + f(b.first, { t: d.roadmap[0].title[lang], g: d.roadmap[0].gain });
    if (d.roadmap.length > 2) txt += " " + f(b.after, { s: d.score_after_top3 });
    $("sum-brief").textContent = txt;
  })();
  $("meta").textContent = `${d.target}  [HTTP ${d.meta.status}]`;
  $("print-meta").textContent = `${d.target} · ${d.scanned_at}`;

  const chips = $("chips"); chips.innerHTML = "";
  SEVS.forEach((s) => {
    const b = document.createElement("button");
    b.className = `chip ${s[0]}` + (sevFilter === s ? " on" : "");
    b.innerHTML = `<b>${d.counts[s]}</b>${esc(t(s))}`;
    b.onclick = () => { sevFilter = sevFilter === s ? null : s; renderReport(d); };
    chips.appendChild(b);
  });

  // severity distribution bar
  const total = SEVS.reduce((a, k) => a + d.counts[k], 0);
  $("sevbar").innerHTML = total ? SEVS.map((k) => d.counts[k] ? `<i class="${k}" style="flex:${d.counts[k]}"></i>` : "").join("") : "";
  renderRadar(d);

  const banner = $("deep-banner");
  banner.className = "banner " + (d.meta.deep ? "good" : "");
  banner.textContent = d.meta.deep ? t("deepOn") : t("deepOff");

  // categories
  const cats = $("cats"); cats.innerHTML = "";
  Object.entries(d.categories).forEach(([k, v]) => {
    const row = document.createElement("div"); row.className = "cat";
    row.innerHTML = `<span>${esc(t("cats")[k] || k)}</span><div class="track"><i style="width:${v.score}%;background:${scoreColor(v.score)}"></i></div><b>${v.score}</b>`;
    cats.appendChild(row);
  });
  $("cats-card").classList.remove("hidden");

  // roadmap
  const road = $("road"); road.innerHTML = "";
  $("road-sub").textContent = `${t("roadSub")} ${d.score_after_top3}`;
  d.roadmap.forEach((r) => {
    const el = document.createElement("div"); el.className = "rd";
    el.innerHTML = `<span class="gain">+${r.gain}</span><span class="t">${esc(r.title[lang])}</span><span class="eff">${esc(t("effort")[r.effort])}</span>`;
    road.appendChild(el);
  });
  $("road-card").classList.toggle("hidden", !d.roadmap.length);

  const fp = $("fixpack");
  if (d.fixpack) {
    fp.classList.remove("hidden");
    fp.innerHTML = `<h3>${esc(t("fixpackT"))}</h3><p>${esc(t("fixpackD"))}</p>`;
    fp.appendChild(codeTabs(d.fixpack));
  } else fp.classList.add("hidden");

  $("find-title").textContent = `${t("findingsT")} (${d.findings.length})`;
  const wrap = $("findings"); wrap.innerHTML = "";
  if (!d.findings.length) { wrap.innerHTML = `<div class="card ok-card"><span class="ok-bot">${window.fxBotSVG ? window.fxBotSVG("happy") : ""}</span>${esc(t("clean"))}</div>`; }
  else d.findings.filter((f) => !sevFilter || f.severity === sevFilter).forEach((f, idx) => wrap.appendChild(findingEl(f, idx === 0)));

  // technical details
  const m = d.meta, kv = t("kv"), rows = [
    [kv.url, d.target], [kv.status, m.status], [kv.redirects, m.redirects], [kv.tls, m.tls],
    [kv.cert, m.cert_days_left != null ? `${m.cert_days_left} ${t("days")}` : null], [kv.issuer, m.cert_issuer],
    [kv.mail, m.dns && m.dns.mail_domain], [kv.at, d.scanned_at],
  ].filter((r) => r[1] !== null && r[1] !== undefined && r[1] !== "");
  $("tech-body").innerHTML = `<div class="kv">${rows.map((r) => `<span>${esc(r[0])}</span><b>${esc(String(r[1]))}</b>`).join("")}</div>`;
}

function findingEl(f, open) {
  const el = document.createElement("div");
  el.className = `f ${f.severity}` + (open ? " open" : "");
  const head = document.createElement("div");
  head.className = "f-head";
  head.innerHTML = `<h3>${esc(f.title[lang])}</h3><div class="badges">
    <span class="badge meta">CVSS ${f.cvss.toFixed(1)}</span>
    <span class="badge conf">${esc(t("conf")[f.confidence])}</span>
    <span class="badge ${f.severity}">${esc(t(f.severity))}</span></div>`;
  head.onclick = () => el.classList.toggle("open");
  const body = document.createElement("div");
  body.className = "f-body";
  const tags = [f.cwe, f.ref].filter(Boolean).map((x) => `<span class="badge meta">${esc(x)}</span>`).join(" ");
  body.innerHTML = `<p>${esc(f.detail[lang])}</p>` +
    (f.evidence ? `<div class="ev">${esc(t("evidence"))}: ${esc(f.evidence)}</div>` : "") +
    (tags ? `<div class="badges tagrow">${tags}</div>` : "");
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
  const pref = ["nginx", "apache", "express", "flask"];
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
$("btn-again").onclick = () => runScan();
$("btn-share").onclick = async () => {
  const u = `${location.origin}/?url=${encodeURIComponent($("url").value.trim())}&mode=${mode}`;
  try { await navigator.clipboard.writeText(u); }
  catch (e) { const ta = document.createElement("textarea"); ta.value = u; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e2) {} ta.remove(); }
  const b = $("btn-share"); b.textContent = t("shared"); setTimeout(() => { b.textContent = t("share"); }, 1800);
};
// theme
function setTheme(th) {
  document.documentElement.dataset.theme = th;
  $("theme-btn").textContent = th === "light" ? "🌙" : "☀";
  try { localStorage.setItem("theme", th); } catch (e) {}
}
let _th = null; try { _th = localStorage.getItem("theme"); } catch (e) {}
setTheme(_th || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
$("theme-btn").onclick = () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
// prefill from shared link
(() => {
  const q = new URLSearchParams(location.search), u = q.get("url");
  if (u && u.length < 300) $("url").value = u;
  if (q.get("mode") === "fix") { const b = document.querySelector('.mode[data-mode="fix"]'); if (b) b.click(); }
})();

applyLang();

(() => {
  const b = $("motion-btn");
  if (!b || !OS_REDUCE) return;
  b.classList.remove("hidden");
  const on = () => document.documentElement.classList.contains("motion-on");
  const paint = () => {
    const ar = document.documentElement.lang !== "en";
    b.textContent = on() ? (ar ? "إيقاف الحركة" : "Stop motion") : (ar ? "▶ شغّل الحركات" : "▶ Enable motion");
    b.title = ar ? "جهازك مفعّل عليه «تقليل الحركة» لذلك الحركات متوقفة" : "Your device has “reduce motion” on, so animations are paused";
  };
  b.onclick = () => { try { localStorage.setItem("motion", on() ? "off" : "on"); } catch (e) {} location.reload(); };
  paint();
  new MutationObserver(paint).observe(document.documentElement, { attributes: true, attributeFilter: ["lang"] });
})();
