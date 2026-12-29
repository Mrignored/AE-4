# اطلاعات ساخت باینری‌ها

دو باینری استاتیک Linux همراه پروژه است:

- `aestun-linux-amd64` — برای x86-64
- `aestun-linux-arm64` — برای ARM64 / AArch64

## روش ساخت

از همین سورس، با Go 1.27.5 و وابستگی‌های داخل `vendor/`:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "-s -w" -o aestun-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "-s -w" -o aestun-linux-arm64 .
```

نسخه‌ها: `golang.org/x/crypto v0.54.0`، `golang.org/x/sys v0.47.0`، `github.com/refraction-networking/utls v1.8.2`.

## چه چیزی آزمایش شده

- `go vet` و `go test -race` روی amd64: موفق.
- `test/netns.sh` با باینری amd64: همهٔ حامل‌ها، ریستارت هر دو طرف، چرخش پورت و اتصال، اسکنر TCP، و سازگاری با باینری ساخته‌شده از سورس قبلی.
- روش‌های ضد DPI (`desync`، `split`، `junk`، `hop`، `spoof`) سرتاسری و با یک روتر بین دو سرور.
- همهٔ حامل‌ها و روش‌های بالا با آشکارساز race: هیچ گزارشی نداشت.
- fuzz روی بخش‌هایی که دادهٔ غریبه می‌خوانند (QUIC، WebSocket، ICMP، رمزگشایی، FEC): چند میلیون ورودی، بدون کرش.
- `aestun-mp.sh`: failover و multipath با قطع عمدی پروتکل‌ها (با `systemctl` ساختگی).
- اسکریپت‌های نصب و زنجیرهٔ کامل Shadowsocks → dokodemo → تانل → Shadowsocks-2022 با Xray واقعی.
- باینری **arm64 فقط ساخته شده و اجرا نشده است**.
- روی مسیر واقعی ایران–آلمان آزمایش نشده است.

## بررسی هش

```bash
sha256sum -c SHA256SUMS
```
