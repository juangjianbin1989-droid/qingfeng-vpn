# Nexa VPN (Android) v4.1

**[Download the latest release](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)** — every update ships as an APK in Releases. Older installers are kept, not deleted.

**Telegram channel: https://t.me/nexa_vpn_app — updates & tips**

A phone-first Android VPN client (formerly QingFeng VPN, renamed Nexa VPN; same package name, so it upgrades in place), with 12 interface languages. No built-in nodes, no nodes for sale, no data collection — your configuration stays on your phone. Bring your own subscription or nodes.
Supported protocols: **WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / ShadowTLS / SOCKS / HTTP** (incl. XHTTP transport with extra options; sing-box core + the official WireGuard library; sing-box ships arm64 only).

## Traveling in China with no working internet? Read this first

Many services you use at home (Google, Gmail, WhatsApp, Instagram, YouTube, ChatGPT, etc.) are blocked on Chinese networks. Hotel Wi-Fi and a Chinese SIM card are both filtered the same way, so arriving first and fixing it later often fails — app stores, VPN websites and download links may already be unreachable. Prepare **before you fly**:

1. **Install a VPN client and import your subscription before departure.** Download Nexa VPN below, open **Import**, paste your subscription link, and test the connection at home. Once you are in China, the download page itself may not open.
2. **Bring a foreign SIM or eSIM with roaming.** Roaming data from a non-Chinese carrier usually routes outside China's firewall, so your usual apps keep working without a VPN. It costs more and can be slower, but it is the most reliable backup. Check your carrier's China roaming price and data cap before you go.
3. **Know the limits of local options.** Hotel Wi-Fi and Chinese SIMs are filtered; a Chinese SIM also needs real-name registration with your passport. Some hotels' "international" networks are still filtered — do not count on them.
4. **Download offline essentials in advance:** offline maps (e.g. Amap/Gaode offline packs), an offline translation pack, and set up payment — Alipay and WeChat Pay both accept many foreign bank cards; add your card and verify identity before the trip, because SMS verification abroad can be unreliable. Screenshot your hotel address in Chinese for taxi drivers.
5. **Use Nexa VPN in China:** open the app → make sure your subscription is imported (Import page) → pick **Rule mode** on the home screen (Chinese sites go direct, foreign sites go through the proxy — this keeps local apps like maps and payment fast) → tap the round power button → allow the system VPN permission. If one node is slow, switch nodes on the Proxy page or run a batch latency test and pick the fastest.
6. **No subscription yet?** Nexa VPN includes no nodes. You can get a subscription here and import it into the app: https://app.yue.to/r/fast

Honest limits: no tool can guarantee access — networks and blocking rules change, and connections can be slow or drop. Keep the roaming SIM as a backup, and follow local laws and regulations during your stay. The developer is not responsible for misuse.

## Where to get a subscription

Nexa VPN includes no nodes. If you have no subscription, you can register for one through the link in the travel guide above, then import it into Nexa VPN.

## Features
- Three modes: Rule (China direct / abroad via proxy) / Global / Direct, one tap on the home screen
- Rules: built-in China domain + IP lists, custom rules (domain suffix / keyword / IP range → direct / proxy / reject), rule testing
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
- Settings in four groups, first-run 3-step guide, pauses refresh when screen is off to save battery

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

## Known limits (honest list)
- WireGuard cannot enforce domain force-proxy/reject rules at tunnel level (needs local DNS interception); these rules really work on sing-box nodes
- DoH/DoT/split DNS/hosts mapping really work in the sing-box core; WireGuard only supports plain DNS servers
- Auto-reconnect uses backoff + reminder; **do not enable** Android "Always-on VPN + block connections without VPN": if the core hangs, the system blocks all traffic and the app cannot recover by itself — you must turn it off manually in system settings
- Start-on-boot is unreliable: most systems block background starts / VPN permission needs manual confirmation; open the app after boot to confirm
- Download speed test measures the current connection; per-node download speed needs connecting to each node

## Install (phone steps)
1. Send `NexaVPN-v4.1.apk` (about 35 MB) to your Android phone, tap to install, allow "unknown sources"
2. Open "Nexa VPN" → "Import", paste your config/subscription link, or pick a QR-code image
3. Pick a mode on the home screen (Rule by default) → tap the big round button → allow the system VPN permission

## Privacy & compliance
No data is collected or uploaded; configuration stays on your phone. Please use legally obtained nodes and follow the laws and regulations of your country/region. The developer is not responsible for misuse.

## Build
- Source `app/src/main/java/com/jianbin/vpn/` (Kotlin, Android Views)
- Manual build `./build-manual.sh` (JDK17 + SDK build-tools 35 + kotlinc + tunnel/libbox/zxing in deps)
- Core: official WireGuard tunnel library + sing-box libbox (single gomobile core; do not add Xray/libv2ray, go.Seq conflict)

## What's new in v4.1 (2026-12-18)

- ShadowTLS protocol added (links + Clash conversion)
- WireGuard domain rules: on arm64, WireGuard traffic goes through sing-box first, so domain force-proxy/reject/ad-block rules and the request list really apply
- LAN proxy sharing with username/password and QR code
- One-tap ad blocking, node QR-code sharing, DNS leak self-check
- One-tap pick fastest (anti-flap / most-stable), per-app proxy one-tap reconnect, quick tile shows current node
- Subscription expiry/low-traffic reminders, scheduled auto-update, plain-language errors
- Deep-link import (nexa:// / clash://), clipboard one-tap import
- XHTTP extra options (headers/xmux etc.); separate downloadSettings reported as unsupported
- Multi-architecture packages (arm64 + universal)
- Unit tests 141/141, emulator tested; real connections need an arm64 device to verify, stated honestly

## Screenshots

![v4.1 real interface (actual screenshots)](screenshots/v41-main-pages.png)

## Version history

The `releases/` folder in this repo holds only the latest installer; older installers are not imported there.

Older installers are kept, not deleted; new versions are added on top. Each version's APK is in its Release assets.

| Version | Date | File | Release |
| --- | --- | --- | --- |
| v4.1 | 2026-12-18 | NexaVPN-v4.1.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.1 |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |

---

# Nexa VPN（安卓）v4.1

**[下载最新版](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)**：每次更新都在 Release 放最新版 APK 安装包。旧版安装包都留着不删。

**Telegram频道：https://t.me/nexa_vpn_app — 更新与使用技巧**

手机优先的安卓 VPN 客户端（原清风 VPN 改名 Nexa VPN，包名不变可覆盖升级），支持多语言 12 种。不内置节点、不卖节点、不收集数据，配置只存本机。需自备订阅/节点。
支持协议：**WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / ShadowTLS / SOCKS / HTTP**（含 XHTTP 传输及 extra 高级参数；sing-box 单核心 + WireGuard 官方库；sing-box 只带 arm64）。

## 外国人在中国旅行没有网络怎么办

很多在家常用的服务（Google、Gmail、WhatsApp、Instagram、YouTube、ChatGPT 等）在中国网络下打不开。酒店 WiFi 和中国 SIM 卡走的都是同样的过滤，到了再想办法往往来不及——应用商店、VPN 官网和下载链接可能已经打不开了。**出发前**先准备好：

1. **出发前装好 VPN 客户端并导入订阅。** 在下面下载 Nexa VPN，打开「导入」粘贴订阅链接，在家先测通。到了中国，下载页面本身可能就打不开。
2. **备好境外 SIM / eSIM 漫游。** 境外运营商的漫游流量通常不经过中国防火墙，常用 App 不开 VPN 也能用。缺点是贵、可能慢，但它是最可靠的后备。出发前查清运营商的中国漫游价格和流量上限。
3. **认清本地选项的限制。** 酒店 WiFi 和中国 SIM 都被过滤；中国 SIM 还要用护照实名登记。有些酒店号称「国际网络」其实照样过滤，别指望它。
4. **提前下好离线必需品：** 离线地图（如高德离线包）、离线翻译包，并提前设好支付——支付宝和微信支付都支持很多境外银行卡，出发前绑好卡、做完身份验证，因为在国外收短信验证码经常不靠谱。把酒店中文地址截图存好，给出租车司机看。
5. **在中国用 Nexa VPN：** 打开 App → 确认订阅已导入（导入页）→ 首页选**规则模式**（国内网站直连、国外网站走代理，地图支付等本地 App 不卡）→ 点圆形电源按钮 → 允许系统 VPN 授权。某个节点慢，就在代理页换节点，或批量测速选最快的。
6. **还没有订阅？** Nexa VPN 不内置节点。可通过此链接获取订阅，再导入 App 使用：https://app.yue.to/r/fast

实话说清：没有任何工具能保证一定连得上——网络和封锁规则会变，连接可能慢或断。漫游 SIM 留作后备，旅行期间遵守当地法律法规。开发者不对违规使用负责。

## 订阅来源

Nexa VPN 不内置节点。没有订阅的，可通过上面旅行指南里的链接获取订阅，再导入 Nexa VPN 使用。

## 功能
- 三种模式：规则（国内直连/国外代理）/ 全局 / 直连，首页一键切换
- 规则：内置国内域名+国内IP段，自定义规则（域名后缀/关键词/IP段 → 直连/代理/拒绝），规则测试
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
- 设置分四组、首次三步引导、息屏停刷新省电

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

## 已知边界（说实话）
- WireGuard 域名强制代理/拒绝规则隧道层做不到（需本地DNS拦截）；sing-box 节点这些规则真生效
- DoH/DoT/分流DNS/hosts 映射在 sing-box 核心真生效；WireGuard 只支持普通 DNS 服务器
- 断线自动重连为退避重连+提醒；**不要开**安卓「始终开启VPN+无VPN时阻断连接」：核心卡死时系统会阻断全部流量且 App 无法自恢复，只能手动在系统设置里关
- 开机自启不可靠：多数系统拦截后台启动/VPN 授权需手动确认，开机后打开 App 确认
- 下载测速测当前连接，逐节点下载速度需逐个连接测

## 安装（手机步骤）
1. 把 `NexaVPN-v4.1.apk`（约35MB）发到安卓手机，点开安装，允许「未知来源」
2. 打开「Nexa VPN」→「导入」粘贴配置/订阅链接，或选二维码图片
3. 首页选模式（默认规则）→ 点大圆按钮 → 系统 VPN 授权点「确定」

## 隐私与合规
不收集、不上传任何数据；配置只保存在本机。请使用合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。

## 构建
- 源码 `app/src/main/java/com/jianbin/vpn/`（Kotlin，Android Views）
- 手动构建 `./build-manual.sh`（JDK17 + SDK build-tools 35 + kotlinc + deps 里的 tunnel/libbox/zxing）
- 核心：WireGuard 官方 tunnel 库 + sing-box libbox（单 gomobile 核心，禁止再引入 Xray/libv2ray，go.Seq 冲突）

## v4.1 更新内容（2026-12-18）

- 新增 ShadowTLS 协议（链接+Clash 转换）
- WireGuard 域名规则：arm64 上 WG 流量先过 sing-box，域名强制代理/拒绝/去广告与请求列表真生效
- 局域网共享代理（账号密码+二维码）
- 一键去广告、节点二维码分享、DNS 泄漏自检
- 一键选最快（防抖/最稳定）、每应用代理一键重连、快捷磁贴显示当前节点
- 订阅到期/流量不足提醒、定时自动更新、错误人话提示
- 深链接导入（nexa:// / clash://）、剪贴板一键导入
- XHTTP extra 高级参数（headers/xmux 等）；独立 downloadSettings 明确报错不支持
- 多架构分包（arm64 + universal）
- 单测 141/141，模拟器实测；真连需 arm64 真机验证，如实标注

## 界面预览

![v4.1 实际界面（真实截图）](screenshots/v41-main-pages.png)

## 版本历史

仓库 `releases/` 目录只放最新版安装包，旧版安装包不导入。

旧版安装包都留着不删，以后新版往上加。各版本 APK 在对应 Release 附件中。

| 版本号 | 更新日期 | 文件名 | Release |
| --- | --- | --- | --- |
| v4.1 | 2026-12-18 | NexaVPN-v4.1.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.1 |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |
