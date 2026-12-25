<div dir="rtl" align="center">

# Mekrov

**موتور مستقل تونل رمزنگاری‌شده و مدیریت حرفه‌ای لینوکس**

[English](README.md) · [دانلود نسخه‌ها](https://github.com/Mahansimon/mekrov/releases)

</div>

## نصب آنلاین

برای لینوکس x86_64 با systemd؛ روی هر دو سرور اجرا کنید.

```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.0-rc2/Mekrov-0.2.0-rc2.sh -o mekrov.sh && \
echo 'af8ee8a09ff1b64aa68b2a3da3fbdf0883cd1bd25e66cf453cf8c0e1230cd059  mekrov.sh' | sha256sum -c - && \
sudo bash mekrov.sh
```

## نصب آفلاین

فایل تکی نصب را از [Releases](https://github.com/Mahansimon/mekrov/releases) دانلود و به سرور منتقل کنید.

```bash
sudo bash Mekrov-0.2.0-rc2.sh
```

برای ورود مجدد به منو: `sudo mekrov`

## امکانات

- تونل مستقیم و معکوس TCP/UDP با انتقال پورت و لینک اتصال یک‌مرحله‌ای.
- Mekrov TCP مستقل با Noise، کلید X25519 و انتخاب ChaCha20-Poly1305 یا AES-256-GCM.
- امکان لایهٔ رمزنگاری Noise در WSS، HTTP/2 و HTTP/3 استاندارد و تبادل کلید ترکیبی X25519+ML-KEM-768 در TLS.
- ترنسپورت‌های QUIC، DTLS، KCP، TCP/TLS، انتخاب هوشمند مسیر و حالت گیمینگ.
- شبکه خصوصی TUN با IPv4/IPv6 و فورواردینگ، FRP، بنچمارک.
- تنظیمات پیشرفته، ویرایش کانفیگ، وضعیت اتصال و لاگ زنده، عیب‌یابی و بازگشت امن.

## ایجاد تونل

روی سرور شنونده گزینهٔ Create Server را انتخاب کنید و اطلاعات پورت و ترنسپورت را وارد کنید. با Enter مقدار پیش‌فرض حفظ می‌شود. در سرور دیگر لینک خصوصی را در Create Client وارد کنید. برای تنظیمات مشترکِ تغییرکرده، لینک جدید لازم است.

لینک اتصال حاوی اطلاعات احراز هویت است؛ آن را عمومی نکنید.

## بررسی واقعی دو سرور

این نسخه پیش‌انتشار است؛ آزمون محلی انجام شده و آزمون نهایی systemd، TUN و WAN روی میزبان واقعی باقی مانده است. نامرئی بودن قطعی در برابر DPI تضمین نمی‌شود.

- ایران: `sudo bash Mekrov-0.2.0-rc2.sh --test-iran`
- خارج: `sudo bash Mekrov-0.2.0-rc2.sh --test-foreign`

[سورس و راهنمای ساخت](docs/BUILD.md)
