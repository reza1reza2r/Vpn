# Reza VPN (اندروید) — کلاینت V2Box-مانند با Xray-core

اپلیکیشن بومی اندروید (Kotlin + Jetpack Compose + Material 3) برای اتصال به کانفیگ‌های V2Ray/Xray، با ظاهر تیره/سایان مینیمال الهام‌گرفته از V2Box.

## دانلود APK
- آخرین خروجی: بخش [Releases](../../releases) → فایل `Reza-debug.apk` (arm64-v8a، سازگار با اندروید 7+ / API 24+)

## امکانات
- **هستهٔ واقعی:** Xray-core از طریق `libv2ray.aar` (نسخهٔ تأییدشدهٔ [`2dust/AndroidLibXrayLite` v26.12.22](https://github.com/2dust/AndroidLibXrayLite/releases/tag/v26.12.22)) با inbound از نوع `tun` (بدون نیاز به NDK یا tun2socks)
- **پروتکل‌ها:** VLESS (با Reality/Vision)، VMess، Trojan، Shadowsocks، SOCKS، HTTP، WireGuard و JSON خام
- **صفحهٔ Home:** نام `Reza`، دکمه‌های `Community` (→ `https://t.me/Reza_S86`) و `Routing`، کارت کانفیگ انتخابی، تایمر اتصال، Upload/Download زنده، سوئیچ `Smart Connect` — بدون هیچ بنر تبلیغاتی و بدون دکمهٔ Upgrade
- **صفحهٔ Configs:** اسکنر QR (دوربین)، منوی `+` برای ایمپورت URI/JSON از کلیپ‌بورد، ایمپورت فایل `.conf` وایرگارد، افزودن سابسکریپشن، افزودن دستی، آپدیت همهٔ سابسکریپشن‌ها، حذف کانفیگ‌های نامعتبر؛ نوار حجم/روز باقی‌مانده از هدر `Subscription-Userinfo`؛ `Ping All`؛ مرتب‌سازی بر اساس Ping/Name؛ ویرایش/اشتراک‌گذاری/حذف
- **تنظیمات:** زبان، Device ID پایدار (UUID)، Tunnel & Proxy (AllowInsecure، local proxy، IPv6، LAN، پورت‌های SOCKS5/HTTP، Per-app proxy)، DNS (Local DNS / Fake DNS / VPN DNS)، Route Settings (Bypass Iran/LAN، Global، Bypass LAN + قوانین دلخواه)، Subscription Settings (Auto Update، Announcements، HWID، User-Agent)، Speed Test (Connection / TCP، تایم‌اوت، وب‌سایت)
- **نوار پایین شیشه‌ای (glassmorphic)** با سه تب Home/Configs/Settings، متن وضعیت اتصال و دکمهٔ پاور شناور

## ساخت از سورس
```bash
# نیاز: JDK 17 و Android SDK (platform 35, build-tools 35.0.0)
./gradlew :app:testDebugUnitTest :app:assembleDebug
```
فایل `app/libs/libv2ray.aar` از قبل در ریپو نیست و در بیلد باید از ریلیز رسمی دانلود شود:
```bash
mkdir -p app/libs
curl -fL -o app/libs/libv2ray.aar \
  https://github.com/2dust/AndroidLibXrayLite/releases/download/v26.12.22/libv2ray.aar
```

ورک‌فلو آمادهٔ GitHub Actions در فایل `ci/build-apk.yml` قرار دارد. برای فعال‌سازی بیلد خودکار، محتوای آن را در گیت‌هاب روی مسیر `.github/workflows/build-apk.yml` کپی کنید (افزودن مستقیم فایل ورک‌فلو با توکن ربات ممکن نیست و مجوز `workflows` می‌خواهد). ورک‌فلو تست‌ها را اجرا می‌کند، APK را می‌سازد و به Release نسخهٔ `v1.0.0` آپلود می‌کند.
