# WiFi Security Toolkit — پښتو لارښود

دا وسیله یوازې د خپل WiFi او خپلې شبکې د امنیت کتلو لپاره ده. د بل چا په
شبکه یې مه کاروه، مګر که د شبکې مالک په ښکاره ډول اجازه درکړې وي.

دا وسیله:

- نږدې WiFi شبکې ښيي، که Android اجازه ورکړي
- د WPA2/WPA3 امنیت ګوري
- خلاصې، WEP او کمزورې شبکې پېژني
- په خپله شبکه کې وصل وسایل لټوي
- Router/Gateway ګوري
- د پاسورډ قوت په موبایل کې دننه ګوري؛ پاسورډ نه ساتي
- راپور جوړوي

دا وسیله د بل چا WiFi پاسورډ نه ماتوي، برید نه کوي او packet injection نه کوي.

## په Termux کې نصبول

لومړی **Termux** او **Termux:API** دواړه له یو ځای څخه نصب کړه. F-Droid ښه دی.

ZIP فایل د موبایل **Downloads** ته کاپي کړه، بیا په Termux کې دا ټول کاپي کړه:

```bash
termux-setup-storage
cd ~/storage/downloads
unzip -o WIFI-SECURITY-TOOLKIT.zip
cp -r WIFI-SECURITY-TOOLKIT ~/
cd ~/WIFI-SECURITY-TOOLKIT
bash install.sh
python main.py
```

که `unzip` نه وي، لومړی دا وچلوه:

```bash
pkg install unzip
```

## WiFi Scanner لپاره مهم

1. WiFi چالان کړه.
2. د موبایل Location چالان کړه.
3. Termux:API ته Location اجازه ورکړه.
4. بیا دا وچلوه:

```bash
python main.py --scan
```

Android په Termux کې عموماً monitor mode او packet injection نه ورکوي. دا
وسیله ورته اړتیا نه لري.

## مهم کمانډونه

```bash
python main.py
python main.py --system
python main.py --scan
python main.py --network
python main.py --audit
python main.py --diagnostics
python main.py --password-check
python main.py --report
python main.py --selected-audit
python main.py --signal-history
python main.py --channel
python main.py --generate-password
python main.py --wifi-qr
python main.py --speed-test
python main.py --history
python main.py --language ps
```

د خپلې شبکې وسایل:

```bash
python main.py --devices --yes-authorized
```

خپل Router کتل:

```bash
python main.py --router --yes-authorized
```

## راپور Downloads ته کاپي کول

```bash
cp reports/*.md ~/storage/downloads/
cp reports/*.json ~/storage/downloads/
```

راپور کې پاسورډ نشته، خو SSID، BSSID، IP او MAC پکې کېدای شي؛ له هر چا سره یې مه شریکوه.

## که ستونزه وي

- که شبکې نه ښکاري: WiFi او Location چالان کړه او Termux:API ته اجازه ورکړه.
- که `termux-wifi-scaninfo` نشته: `pkg install termux-api` وچلوه او Termux:API اپ هم نصب کړه.
- که ځینې وسایل نه ښکاري: ځینې موبایلونه ping بندوي؛ د Router د وصل وسایلو پاڼه وګوره.
- که Gateway نه موندل کېږي: خپل WiFi سره وصل شه او VPN لنډ وخت بند کړه.


## v1.1 نوي فیچرونه

- پښتو، دري او انګلیسي مینو: په Menu کې `L` ووهه
- یوه WiFi ټاکل او تفصیلي امنیتي کتنه؛ پاسورډ نه اټکل کوي
- Signal History او د ښه Channel وړاندیز
- د وسایلو Vendor پېژندل او نوی Device خبرتیا
- Router IP په لاس ورکول
- قوي پاسورډ جوړول
- د خپل WiFi QR
- Speed، Ping او DNS ازموینه
- Scan History او پرتله
- Markdown، JSON، HTML او PDF راپور
