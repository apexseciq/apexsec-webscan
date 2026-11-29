# ApexSec WebScan

ماسح أمني ذكي غير تدخّلي + اكتشاف الثغرات ومعالجتها. موديول يندمج وية منصة ApexSec.

## شنو يسوي
- يفحص **المواقع اللي تملكها أو عندك إذن بفحصها** فقط (خطوة تأكيد إلزامية).
- فحوصات غير تدخّلية: شهادة TLS، security headers، أعلام الكوكيز، إعادة توجيه HTTPS، ملفات حساسة مكشوفة، كشف إصدارات.
- لكل ثغرة: شرح + درجة خطورة + **الحل والكود المصحّح**.
- حماية SSRF (يمنع فحص العناوين الداخلية)، rate limiting، timeouts.

## التشغيل محلياً
```bash
pip install -r requirements.txt
python app.py
# افتح http://localhost:5000
```

## النشر على Render
- ارفع المجلد على GitHub.
- Render → New → Blueprint، أو خدمة Web جديدة:
  - Build: `pip install -r requirements.txt`
  - Start: `gunicorn app:app --timeout 120 --workers 2`
- أو استخدم `render.yaml` الموجود مباشرة.

## الدمج وية ApexSec الحالي
- انسخ مجلد `scanner/` داخل مشروعك.
- أضف route `/api/scan` من `app.py` إلى تطبيقك الحالي.
- أضف صفحة `templates/index.html` كتبويب "فحص المواقع".

## التطوير القادم (اختياري)
- `scanner/remediation.py → explain_with_ai()`: اربط Anthropic API لشرح عربي/إنكليزي ذكي.
- أضف urlscan.io / VirusTotal للجهة الدفاعية.
- احفظ تقارير الفحص بقاعدة بيانات لحساب المستخدمين.

## حدود الاستخدام
الأداة للفحص الذاتي المصرّح به فقط. ممنوع فحص أنظمة الآخرين بدون إذن رسمي.
