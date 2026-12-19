# Nexa VPN (Android) v1.0.0

**[Download the latest release](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)** — every update ships as an APK in Releases. Older installers are kept, not deleted.

**Telegram channel: https://t.me/nexa_vpn_app — updates & tips**

A phone-first Android VPN client (formerly QingFeng VPN, renamed Nexa VPN; same package name, so it upgrades in place), with 12 interface languages. No built-in nodes, no nodes for sale, no data collection — your configuration stays on your phone. Bring your own subscription or nodes.
Supported protocols: **WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / ShadowTLS / SOCKS / HTTP** (incl. XHTTP transport with extra options; sing-box core + the official WireGuard library; this release package is arm64 / 64-bit).

## Traveling in China with no working internet? Read this first

Many services you use at home (Google, Gmail, WhatsApp, Instagram, YouTube, ChatGPT, etc.) are blocked on Chinese networks. Hotel Wi-Fi and a Chinese SIM card are both filtered the same way, so arriving first and fixing it later often fails — app stores, VPN websites and download links may already be unreachable. Prepare **before you fly**:

1. **Install a VPN client and import your subscription before departure.** Download Nexa VPN below, open the Proxy page, tap **+ Add config**, choose Paste, and paste your subscription link, and test the connection at home. Once you are in China, the download page itself may not open.
2. **Bring a foreign SIM or eSIM with roaming.** Roaming data from a non-Chinese carrier usually routes outside China's firewall, so your usual apps keep working without a VPN. It costs more and can be slower, but it is the most reliable backup. Check your carrier's China roaming price and data cap before you go.
3. **Know the limits of local options.** Hotel Wi-Fi and Chinese SIMs are filtered; a Chinese SIM also needs real-name registration with your passport. Some hotels' "international" networks are still filtered — do not count on them.
4. **Download offline essentials in advance:** offline maps (e.g. Amap/Gaode offline packs), an offline translation pack, and set up payment — Alipay and WeChat Pay both accept many foreign bank cards; add your card and verify identity before the trip, because SMS verification abroad can be unreliable. Screenshot your hotel address in Chinese for taxi drivers.
5. **Use Nexa VPN in China:** open the app → make sure your subscription is imported (Proxy → **+ Add config** → Paste / QR code / File / Subscription link) → pick **Rule mode** on the home screen (Chinese sites go direct, foreign sites go through the proxy — this keeps local apps like maps and payment fast) → slide the long connect switch on Home → allow the system VPN permission. If one node is slow, switch nodes on the Proxy page or tap the lightning speed-test button.
6. **No subscription yet?** Nexa VPN includes no nodes. You can get a subscription here and import it into the app: https://app.yue.to/r/fast

Honest limits: no tool can guarantee access — networks and blocking rules change, and connections can be slow or drop. Keep the roaming SIM as a backup, and follow local laws and regulations during your stay. The developer is not responsible for misuse.

## Where to get a subscription

Nexa VPN includes no nodes. If you have no subscription, you can register for one through the link in the travel guide above, then import it into Nexa VPN.

## Features
- Three modes: Rule (China direct / abroad via proxy) / Global / Direct, one tap on the home screen
- Rules: built-in China domain + IP lists, custom rules (domain suffix / keyword / IP range → direct / proxy / reject)
  - sing-box nodes do real split routing with built-in geoip-cn/geosite-cn rule sets; WireGuard excludes China ranges via AllowedIPs
- Node speed: batch latency test (concurrent), sort by latency, auto-pick fastest, download speed test (current connection)
- Import: paste config, subscription links (WireGuard/VLESS/VMess/Trojan/SS links, base64, Clash YAML), QR-code images, config backup export
- Subscriptions: multiple subscriptions (one per line, updated independently), traffic/expiry display, one-tap update, auto-update interval (6/12/24 h); plain-http subscriptions need confirmation
- Clash rules basic subset import (DOMAIN/SUFFIX/KEYWORD/IP-CIDR/GEOIP,CN/GEOSITE,CN/MATCH), unsupported count shown; confirmation before overwriting rules/groups
- Per-app dual mode: exclude apps from VPN / only selected apps use VPN
- Node management: group filter, favorites, notes, long-press menu, protocol tags
- Settings: dark mode, DNS (Cloudflare/Google/AliDNS/DNSPod anti-leak), IPv6, LAN bypass, per-app proxy, Kill Switch, failover auto-switch, start on boot, separate Wi-Fi/mobile modes
- Stats: today/total traffic, last-7-days chart, connection history, log filtering
- Quick-settings tile, home-screen widget, notification disconnect button
- Surge/Clash config import & export, text config editing, confirmation before import overwrite, no field loss on export
- Encrypted DNS (DoH/DoT) and local hosts mapping (really effective on sing-box nodes)
- Event log: connection/switch/failure events, filterable and exportable
- Proxy groups: manual / lowest-latency / failover / load-balance + custom groups, batch test to pick fastest
- 12 languages: Chinese/English/Russian/Spanish/Portuguese/Japanese/Korean/German/French/Arabic/Indonesian/Vietnamese, follows system + manual switch
- In-app update check: checks the latest GitHub Release, pops up to download, can mute this version
- Request list: per-connection domain/outbound/matched rule/traffic, filterable (WireGuard shows a clear notice when unavailable)
- “My” page grouped by category (subscription management / diagnostics & repair / appearance / connection / network sharing / text editor / DNS / rules & recovery), first-run 3-step guide, pauses refresh when screen is off to save battery

- ShadowTLS protocol (shadowtls:// links, Clash shadow-tls / Shadowsocks plugin conversion)
- WireGuard domain rules (arm64: WireGuard runs as a sing-box endpoint, so domain force-proxy/reject/ad-block rules and the request list really apply to WireGuard)
- LAN proxy sharing (mixed HTTP/SOCKS on port 18081 with username/password, QR code for other devices)
- One-tap ad blocking (built-in ad domain rules, routing + DNS)
- Node QR-code sharing and copy share link (with credential warning)
- DNS leak self-check (exit IP / system DNS / encrypted DNS / IPv6 / clock, plain-language report)
- One-tap pick fastest (batch latency + anti-flap: only switches when clearly faster; most-stable mode)
- Deep-link import (nexa:// / clash://install-config), clipboard one-tap import, QR-image import
- Subscription auto-update on a schedule, expiry/low-traffic reminders, plain-language subscription errors
- XHTTP transport with extra options (headers/xmux etc.; separate downloadSettings is reported as unsupported)
- Multi-architecture packages (arm64 main package + universal fallback)

- Node regions & scoring: nodes grouped by 19 regions (name/flag/city/hostname detection), 1–10 line score, show-available-only filter, sort by score, selected node row highlighted grey
- Built-in rule packs, no download needed: China direct always on, AI services, streaming, social & common foreign sites, ad blocking — each category switchable; smart split = China direct, everything else via proxy
- Connection diagnostics & auto-recovery: one-tap check of network / node / permission / battery whitelist / private DNS / encrypted DNS / auto-recovery / legacy device, with plain-language conclusion, one-tap fixes and a copyable report (no node credentials); auto-recovery on by default (reconnect on drop, failover, reconnect when network returns, recover after process kill)
- Compact YueLink-style layout: tighter grids and rows, subscription expands to name + latency only, bottom bar lower and slimmer, no bottom Import tab
- Home: transparent app-icon logo (no background), centered slide-to-connect switch with sound (tap or drag), lower activity card, connection status with node name and latency coloured green/yellow/red, network card (SSID, outbound rule decision, device–gateway–internet line, local IP + gateway, IPv4/IPv6 selectable, external IP via multiple sources)
- “My” page (formerly More): small text, tight spacing, uniform category rows, every item opens its own page instead of a popup; subscription management (update one/all, copy link, delete with nodes, auto-update, add), network sharing, text editor
- DNS page: tap to open settings, plain/encrypted DNS presets + custom input pre-filled with current values (Cloudflare by default), split-DNS switch, local hosts mapping entry
- Global routing (renamed from policy mode): policy nodes grouped by region with score order and a lightning speed-test button; smart selection keeps its original behaviour
- Latency test methods: TCP / ICMP / CONNECT selectable plus URL test settings (4 presets + custom pre-filled + restore default); CONNECT really tests the currently connected node, other nodes honestly fall back to TCP/ICMP and say so
- Log filter: General / Network switch / DHCP + Script start / finish / timeout / error / output, unchecked items excluded; log lines coloured green = normal, red = error
- Text editor: edit config (Surge text pre-filled, validated on save), subscriptions (one link per line), rules (type,content,action[,group] per line) and policies (group,type,member|member per line); format errors report the line number and do not save
- Offline import fixes: links embedded in chat text/Markdown, base64 content, Surge text, clipboard and QR-code tolerance; subscription/https/VLESS recognition fixes
- v1.0.0 layout: Proxy top keeps only **+ Add config**; subscription groups in one column with nodes in two columns below, region node blocks also in two columns; speed-test and sort icon buttons sit above the node area; node-selection methods expanded; no global-routing row on Proxy (it is on Home)
- Config: outbound mode above built-in rule packs; "My rules" block removed (custom rules still editable in the text editor); small header text with no background
- My: transparent header, text editor and DNS above diagnostics, Language and Appearance as separate items, sun icon in light mode turning into a moon in dark mode, 6 gradient desktop-icon colours, Join Telegram group at the very bottom
- This 64-bit (arm64) package does not support 32-bit phones; older 32-bit devices need the separate 32-bit (armeabi-v7a) package
- Latency colours: under 200 ms green, 200 ms and above yellow, no network red

## Known limits (honest list)
- WireGuard cannot enforce domain force-proxy/reject rules at tunnel level (needs local DNS interception); these rules really work on sing-box nodes
- DoH/DoT/split DNS/hosts mapping really work in the sing-box core; WireGuard only supports plain DNS servers
- Auto-reconnect uses backoff + reminder; **do not enable** Android "Always-on VPN + block connections without VPN": if the core hangs, the system blocks all traffic and the app cannot recover by itself — you must turn it off manually in system settings
- Start-on-boot is unreliable: most systems block background starts / VPN permission needs manual confirmation; open the app after boot to confirm
- Download speed test measures the current connection; per-node download speed needs connecting to each node

## Install (phone steps)
1. Send `NexaVPN-v1.0.0.apk` (32,507,969 bytes, arm64 / 64-bit) to your Android phone, tap to install, allow "unknown sources"
2. Open "Nexa VPN" → open Proxy → **+ Add config** → Paste / QR code / File / Subscription link
3. Pick a mode on the home screen (Rule by default) → slide the long connect switch → allow the system VPN permission

## Privacy & compliance
No data is collected or uploaded; configuration stays on your phone. Please use legally obtained nodes and follow the laws and regulations of your country/region. The developer is not responsible for misuse.

## Build
- Source `app/src/main/java/com/jianbin/vpn/` (Kotlin, Android Views)
- Manual build `./build-manual.sh` (JDK17 + SDK build-tools 35 + kotlinc + tunnel/libbox/zxing in deps)
- Core: official WireGuard tunnel library + sing-box libbox (single gomobile core; do not add Xray/libv2ray, go.Seq conflict)

## What's new in v1.0.0 (2026-12-19)

- Official v1.0.0 release (version numbering reset from v4.2.0; same package name, upgrades in place)
- Home: centered slide switch (lengthened by 1/4 from the shortened bar, taller), slide sound, transparent 3D logo fading/flipping in every 15 seconds, quick nodes and top-right VPN+ removed
- Proxy: only **+ Add config** on top (larger text); subscription groups one column, nodes two columns, region blocks two columns; speed-test/sort icons above nodes; selection methods expanded; no global-routing row
- Config: outbound mode above built-in rule packs, "My rules" block removed, small header text no background
- My: transparent header, text editor/DNS above diagnostics, Language and Appearance separate, sun→moon icon with dark mode, 6 gradient desktop icons, Join Telegram group at the bottom
- Latency colours under 200 ms green / 200 ms+ yellow / no network red; UI polish across Home, Config, Proxy and My (softer gradient, card shadows, section spacing)
- Unit tests 161/161, code checks passed; real-device connection still needs an arm64 phone to verify, stated honestly. This package is arm64 / 64-bit only and does not support 32-bit phones; older 32-bit devices need the separate 32-bit (armeabi-v7a) package.

## What's new in v4.2.0 (2026-12-18)

- Node region categories (19), 1–10 line scoring, show-available-only, sort by score, selected node row highlighted grey
- Built-in rule packs (China direct / AI / streaming / social & common foreign sites / ad blocking), no download; smart split: China direct, everything else via proxy
- Connection diagnostics with one-tap fixes and copyable report; auto-recovery on by default (reconnect, failover, network-return reconnect, process-kill recovery)
- Compact YueLink-style layout: tighter spacing, lower rows, subscription expands to name + latency only, removed the big card at the top of proxy groups, removed rule testing, removed QR sharing from the proxy node menu, bottom bar lower/slimmer, bottom Import tab removed
- Home: app-icon logo, top-right **+** add-config page (Paste / QR code / File / Subscription link), long slide-to-connect switch, lower activity card, removed dashboard and current-node cards, connection status with node name + latency green/yellow/red, network card (SSID, outbound rule decision, device–gateway–internet, local IP + gateway, IPv4/IPv6 selectable)
- External IP detection fixed: multiple sources (Cloudflare trace through the proxy for the real exit, direct trace, ipify, ipapi.co with UA, ip-api); any success is used
- “More” renamed “My”: grouped categories with uniform row sizes, tap opens a page (no popups), subscription management added, network sharing added, text editor added; removed “follow your habits”; switches show function + switch only
- DNS: tap to expand/open settings, presets + custom input pre-filled (Cloudflare by default), split-DNS switch, local mapping entry
- Policy mode renamed Global routing; policy nodes grouped by region; lightning speed-test button; smart selection unchanged (auto-fastest change was reverted)
- Latency test methods TCP/ICMP/CONNECT + URL test settings, really wired to speed tests; CONNECT tests the connected node, others fall back honestly
- Log filter (General / Network switch / DHCP / Script events), log lines green = normal, red = error
- Text editor for config / subscriptions / rules / policies with line-number format errors
- Offline import and subscription/https/VLESS recognition fixes carried in
- Unit tests 161/161, code checks passed; real-device connection still needs an arm64 phone to verify, stated honestly. This package is arm64 / 64-bit only and does not support 32-bit phones; older 32-bit devices need the separate 32-bit (armeabi-v7a) package.

## Screenshots

![v1.0.0 real interface (actual emulator screenshots)](screenshots/v100-main-pages.png)

## Version history

The `releases/` folder in this repo holds only the latest installer; older installers are not imported there.

Older installers are kept, not deleted; new versions are added on top. Each version's APK is in its Release assets.

| Version | Date | File | Release |
| --- | --- | --- | --- |
| v1.0.0 | 2026-12-19 | NexaVPN-v1.0.0.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v1.0.0 |
| v4.2.0 | 2026-12-18 | NexaVPN-v4.2.0.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.2.0 |
| v4.1 | 2026-12-18 | NexaVPN-v4.1.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.1 |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |

---

# Nexa VPN（安卓）v1.0.0

**[下载最新版](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)**：每次更新都在 Release 放最新版 APK 安装包。旧版安装包都留着不删。

**Telegram频道：https://t.me/nexa_vpn_app — 更新与使用技巧**

手机优先的安卓 VPN 客户端（原清风 VPN 改名 Nexa VPN，包名不变可覆盖升级），支持多语言 12 种。不内置节点、不卖节点、不收集数据，配置只存本机。需自备订阅/节点。
支持协议：**WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / ShadowTLS / SOCKS / HTTP**（含 XHTTP 传输及 extra 高级参数；sing-box 单核心 + WireGuard 官方库；本版安装包为 arm64 / 64位）。

## 外国人在中国旅行没有网络怎么办

很多在家常用的服务（Google、Gmail、WhatsApp、Instagram、YouTube、ChatGPT 等）在中国网络下打不开。酒店 WiFi 和中国 SIM 卡走的都是同样的过滤，到了再想办法往往来不及——应用商店、VPN 官网和下载链接可能已经打不开了。**出发前**先准备好：

1. **出发前装好 VPN 客户端并导入订阅。** 在下面下载 Nexa VPN，打开代理页点「＋ 添加配置」→「粘贴」，粘贴订阅链接，在家先测通。到了中国，下载页面本身可能就打不开。
2. **备好境外 SIM / eSIM 漫游。** 境外运营商的漫游流量通常不经过中国防火墙，常用 App 不开 VPN 也能用。缺点是贵、可能慢，但它是最可靠的后备。出发前查清运营商的中国漫游价格和流量上限。
3. **认清本地选项的限制。** 酒店 WiFi 和中国 SIM 都被过滤；中国 SIM 还要用护照实名登记。有些酒店号称「国际网络」其实照样过滤，别指望它。
4. **提前下好离线必需品：** 离线地图（如高德离线包）、离线翻译包，并提前设好支付——支付宝和微信支付都支持很多境外银行卡，出发前绑好卡、做完身份验证，因为在国外收短信验证码经常不靠谱。把酒店中文地址截图存好，给出租车司机看。
5. **在中国用 Nexa VPN：** 打开 App → 确认订阅已导入（代理页「＋ 添加配置」→ 粘贴 / 二维码 / 文件 / 订阅链接）→ 首页选**规则模式**（国内网站直连、国外网站走代理，地图支付等本地 App 不卡）→ 滑动首页长条连接开关 → 允许系统 VPN 授权。某个节点慢，就在代理页换节点，或点闪电测速按钮。
6. **还没有订阅？** Nexa VPN 不内置节点。可通过此链接获取订阅，再导入 App 使用：https://app.yue.to/r/fast

实话说清：没有任何工具能保证一定连得上——网络和封锁规则会变，连接可能慢或断。漫游 SIM 留作后备，旅行期间遵守当地法律法规。开发者不对违规使用负责。

## 订阅来源

Nexa VPN 不内置节点。没有订阅的，可通过上面旅行指南里的链接获取订阅，再导入 Nexa VPN 使用。

## 功能
- 三种模式：规则（国内直连/国外代理）/ 全局 / 直连，首页一键切换
- 规则：内置国内域名+国内IP段，自定义规则（域名后缀/关键词/IP段 → 直连/代理/拒绝）
  - sing-box 节点用内置 geoip-cn/geosite-cn 规则集真分流；WireGuard 用 AllowedIPs 排除国内段真分流
- 节点测速：批量测延迟（并发）、按延迟排序、自动选最快、下载测速（当前连接）
- 导入：粘贴配置、订阅链接（WireGuard/VLESS/VMess/Trojan/SS 链接、base64、Clash YAML）、二维码图片、配置备份导出
- 订阅：多条订阅（每行一条，独立更新不互相冲）、流量/到期展示、一键更新、自动更新间隔（6/12/24小时）；明文 http 订阅需确认
- Clash rules 基础子集导入（DOMAIN/SUFFIX/KEYWORD/IP-CIDR/GEOIP,CN/GEOSITE,CN/MATCH），不支持条数明示；覆盖规则/组前弹确认
- 分应用双模式：不走VPN（排除）/ 只走VPN（包含）
- 节点管理：分组筛选、收藏、备注、长按菜单、协议标签
- 设置：深色模式、DNS（Cloudflare/Google/阿里/DNSPod 防泄漏）、IPv6、局域网绕过、分应用代理、Kill Switch、故障自动切换、开机自启、WiFi/移动网络分别模式
- 统计：今日/累计流量、近7天流量图表、连接历史、日志筛选
- 快捷开关磁贴、桌面小组件、通知栏断开按钮
- Surge/Clash 配置导入导出、文本配置编辑，导入覆盖前弹确认，导出不丢字段
- 加密 DNS（DoH/DoT）与本地 hosts 映射（sing-box 节点真生效）
- 事件日志：连接/切换/故障事件记录，可筛选导出
- 策略组：手动选择/延迟优选/故障转移/负载均衡 + 自定义组，批量测速选最快
- 多语言 12 种：中/英/俄/西/葡/日/韩/德/法/阿拉伯/印尼/越南，跟随系统+手动切换
- 弹窗检查更新：查 GitHub 最新 Release，有新版弹窗下载，可不再提醒本版
- 请求列表：单条连接的域名/出口/命中规则/流量，可筛选（WireGuard 拿不到会明示）
- 「我的」按大类分组（订阅管理 / 诊断修复 / 外观 / 连接 / 网络共享 / 文本编辑 / DNS / 规则与恢复）、首次三步引导、息屏停刷新省电

- ShadowTLS 协议（shadowtls:// 链接、Clash shadow-tls / Shadowsocks plugin 转换）
- WireGuard 域名规则（arm64：WG 降为 sing-box 出口，域名强制代理/拒绝/去广告规则与请求列表对 WG 真生效）
- 局域网共享代理（18081 端口 mixed HTTP/SOCKS，带账号密码，可扫码给其他设备用）
- 一键去广告（内置广告域名规则，路由+DNS 双拦截）
- 节点二维码分享、复制分享链接（分享前警告含凭据）
- DNS 泄漏自检（出口IP/系统DNS/加密DNS/IPv6/系统时间，人话报告）
- 一键选最快（批量测延迟+防抖，只在明显更快时切换；最稳定模式）
- 深链接导入（nexa:// / clash://install-config）、剪贴板一键导入、二维码图片导入
- 订阅定时自动更新、到期/流量不足提醒、订阅错误人话提示
- XHTTP 传输及 extra 高级参数（headers/xmux 等；独立 downloadSettings 明确报错不支持）
- 多架构分包（arm64 主包 + universal 通用包）

- 节点地区与评分：19 类地区分类（名称/国旗/城市/主机名识别）、1–10 分线路评分、只看可用、按评分排序、选定节点整行灰底
- 内置规则包不用下载：中国直连常开、AI 服务、流媒体、社交与常用国外站、广告拦截，分类开关；智能分流＝国内直连、其他走代理
- 连接诊断与自动恢复：一键查网络/节点/授权/电池白名单/私有 DNS/加密 DNS/自动恢复/老机，结论人话+一键修复+可复制报告（不含节点凭据）；自动恢复默认开（断线重连+故障切换+网络恢复重连+进程被杀后恢复）
- 紧凑排版（模仿 YueLink）：格子间隙缩小、行高降低、订阅展开只显示名字和延迟、底栏下移变矮、取消底部导入
- 首页：logo 无背景、居中滑动连接开关带音效（可点可拖）、活动卡高度降低、连接状态显示节点名+左下延迟（低绿/中黄/高或无网红）、网络卡（SSID、出站规则判定、设备—网关—互联网三点线、本地 IP+网关、IPv4/IPv6 可选、外部 IP 多源检测）
- 「我的」（原更多）：小字小间距、大类统一尺寸、每项点开进下一界面不弹窗；订阅管理（更新单个/全部、复制链接、删除连节点、自动更新、添加）、网络共享、文本编辑
- DNS：点开进设置页，普通/加密 DNS 预设单选+自定义输入预填当前值（没填过预填 Cloudflare），分流 DNS 开关、本地映射入口
- 全局路由（原策略模式改名）：策略节点按地区分组、评分排序、闪电测速按钮；智能选择按原功能
- 延迟测试方法：TCP/ICMP/CONNECT 单选+URL 测试设置（4 个预设+自定义预填+恢复默认）；CONNECT 真测当前连接节点，其他节点降级 TCP/ICMP 并明示，不冒充
- 日志过滤器：通用/网络切换/DHCP+脚本开始/完成/超时/异常/输出多选，未勾选排除；日志绿=正常、红=异常
- 文本编辑器：编辑配置（Surge 文本预填、保存校验）、订阅（每行一条链接）、规则（一行一条 类型,内容,动作[,组]）、策略（一行一组 组名,类型,成员|成员）；格式不对报行号不保存
- 离线导入修复：链接夹在聊天文字/Markdown 里、base64 内容、Surge 文本、剪贴板与二维码容错；订阅/https/VLESS 识别修复
- v1.0.0 版式：代理顶部只留「＋ 添加配置」；订阅分组单列、下面节点两列，地区节点块也两列；测速与排序图形按钮在节点区上方；节点选择方式直接展开；代理页不显示全局路由（主页已有）
- 配置：出站模式在内置规则包上面；删「我的规则」整块（自定义规则仍可在文本编辑里改）；顶部小字无背景
- 我的：顶部无白色背景，文本编辑和 DNS 在诊断修复上面，语言和外观分开两项，浅色太阳图标、系统变暗后变月亮，桌面图标 6 种渐变色，加入 Telegram 群在最底下
- 本包为 64 位（arm64），不支持 32 位手机；32 位老机需单独的 32 位（armeabi-v7a）包
- 测速颜色：低于 200ms 绿色、200ms 及以上黄色、无网络红色

## 已知边界（说实话）
- WireGuard 域名强制代理/拒绝规则隧道层做不到（需本地DNS拦截）；sing-box 节点这些规则真生效
- DoH/DoT/分流DNS/hosts 映射在 sing-box 核心真生效；WireGuard 只支持普通 DNS 服务器
- 断线自动重连为退避重连+提醒；**不要开**安卓「始终开启VPN+无VPN时阻断连接」：核心卡死时系统会阻断全部流量且 App 无法自恢复，只能手动在系统设置里关
- 开机自启不可靠：多数系统拦截后台启动/VPN 授权需手动确认，开机后打开 App 确认
- 下载测速测当前连接，逐节点下载速度需逐个连接测

## 安装（手机步骤）
1. 把 `NexaVPN-v1.0.0.apk`（32,507,969 字节，arm64 / 64位）发到安卓手机，点开安装，允许「未知来源」
2. 打开「Nexa VPN」→ 点代理页「＋ 添加配置」→ 粘贴 / 二维码 / 文件 / 订阅链接
3. 首页选模式（默认规则）→ 滑动长条连接开关 → 系统 VPN 授权点「确定」

## 隐私与合规
不收集、不上传任何数据；配置只保存在本机。请使用合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。

## 构建
- 源码 `app/src/main/java/com/jianbin/vpn/`（Kotlin，Android Views）
- 手动构建 `./build-manual.sh`（JDK17 + SDK build-tools 35 + kotlinc + deps 里的 tunnel/libbox/zxing）
- 核心：WireGuard 官方 tunnel 库 + sing-box libbox（单 gomobile 核心，禁止再引入 Xray/libv2ray，go.Seq 冲突）

## v1.0.0 更新内容（2026-12-19）

- v1.0.0 正式版（版本号由 v4.2.0 重置，包名不变可覆盖升级）
- 首页：滑动条居中（在缩短基础上长度增 1/4、高度增加）、滑动音效、左上立体图标每15秒隐身淡入翻转出现，删快捷节点和右上角 VPN+
- 代理：顶部只留「＋ 添加配置」大字体；订阅分组单列、节点两列、地区节点块两列；测速/排序图形按钮在节点上方；节点选择方式直接展开；不显示全局路由
- 配置：出站模式在内置规则包上面，删「我的规则」整块，顶部小字无背景
- 我的：顶部无白色背景，文本编辑/DNS 在诊断修复上面，语言和外观分开，浅色太阳、变暗月亮，桌面图标 6 种渐变色，加入 Telegram 群在最底下
- 测速颜色低于 200ms 绿、200ms 及以上黄、无网络红；首页/配置/代理/我的 UI 精修（柔和渐变、卡片阴影、标题间距）
- 单测 161/161，代码检查通过；真机连接仍需 arm64 手机验证，如实标注。本包为 arm64 / 64位，不支持 32 位手机；32 位老机需单独的 32 位（armeabi-v7a）包。

## v4.2.0 更新内容（2026-12-18）

- 节点地区分类 19 类、1–10 分线路评分、只看可用、按评分排序、选定节点整行灰底
- 内置规则包（中国直连/AI/流媒体/社交与常用国外站/广告拦截）不用下载；智能分流：国内直连、其他走代理
- 连接诊断（一键修复+可复制报告）；自动恢复默认开（断线重连、故障切换、网络恢复重连、进程被杀后恢复）
- 紧凑排版模仿 YueLink：间隙缩小、行高降低、订阅展开只显示名字和延迟、删代理组顶部大卡、删规则测试、代理节点菜单删二维码分享、底栏下移变矮、取消底部导入
- 首页：logo 用 App 图标、右上角＋添加配置页（粘贴/二维码/文件/订阅链接）、长条滑动连接开关、活动卡高度降低、删仪表盘和当前节点卡、连接状态节点名+延迟绿/黄/红、网络卡（SSID、出站规则判定、设备—网关—互联网、本地 IP+网关、IPv4/IPv6 可选）
- 外部 IP 检测失败修复：多源检测（连接时经代理查 Cloudflare trace 真出口、直连 trace、ipify、ipapi.co 带 UA、ip-api），任一成功即用
- 「更多」改「我的」：大类分组尺寸统一、点开进下一界面不弹窗、加订阅管理、加网络共享、加文本编辑器；删「按你的习惯来」；开关只留功能+开关
- DNS：点开展开/进设置页，预设+自定义预填（默认 Cloudflare），分流 DNS 开关、本地映射入口
- 策略模式改名「全局路由」；策略节点按地区分组；闪电测速按钮；智能选择按原功能（自动切最快已撤回）
- 延迟测试方法 TCP/ICMP/CONNECT+URL 测试设置，真接测速；CONNECT 真测当前连接节点，其他降级并明示
- 日志过滤器（通用/网络切换/DHCP/脚本事件），日志绿=正常、红=异常
- 文本编辑器：配置/订阅/规则/策略可编辑，格式错误报行号
- 带入离线导入与订阅/https/VLESS 识别修复
- 单测 161/161，代码检查通过；真机连接仍需 arm64 手机验证，如实标注。本包为 arm64 / 64位，不支持 32 位手机；32 位老机需单独的 32 位（armeabi-v7a）包。

## 界面预览

![v1.0.0 实际界面（真实模拟器截图）](screenshots/v100-main-pages.png)

## 版本历史

仓库 `releases/` 目录只放最新版安装包，旧版安装包不导入。

旧版安装包都留着不删，以后新版往上加。各版本 APK 在对应 Release 附件中。

| 版本号 | 更新日期 | 文件名 | Release |
| --- | --- | --- | --- |
| v1.0.0 | 2026-12-19 | NexaVPN-v1.0.0.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v1.0.0 |
| v4.2.0 | 2026-12-18 | NexaVPN-v4.2.0.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.2.0 |
| v4.1 | 2026-12-18 | NexaVPN-v4.1.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.1 |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |
