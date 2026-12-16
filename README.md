# Nexa VPN（安卓）v4.0

**[下载最新版](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)**：每次更新都在 Release 放最新版 APK 安装包。旧版安装包都留着不删。

手机优先的安卓 VPN 客户端（原清风 VPN 改名 Nexa VPN，包名不变可覆盖升级），支持多语言 12 种。不内置节点、不卖节点、不收集数据，配置只存本机。需自备订阅/节点。
支持协议：**WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / SOCKS / HTTP**（sing-box 单核心 + WireGuard 官方库；sing-box 只带 arm64）。

## 订阅来源

Nexa VPN 不内置节点。没有订阅的，可通过此链接注册悦通获取订阅，再导入 Nexa VPN 使用：https://app.yue.to/r/fast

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
- 设置：深色模式、DNS（Cloudflare/Google/阿里/DNSPod 防泄漏）、IPv6、局域网绕过、分应用代理、
  Kill Switch、故障自动切换、开机自启、WiFi/移动网络分别模式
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

## 已知边界（说实话）
- WireGuard 域名强制代理/拒绝规则隧道层做不到（需本地DNS拦截）；sing-box 节点这些规则真生效
- DoH/DoT/分流DNS/hosts 映射在 sing-box 核心真生效；WireGuard 只支持普通 DNS 服务器
- 断线自动重连为退避重连+提醒；**不要开**安卓「始终开启VPN+无VPN时阻断连接」：核心卡死时系统会阻断全部流量且 App 无法自恢复，只能手动在系统设置里关
- 开机自启不可靠：多数系统拦截后台启动/VPN 授权需手动确认，开机后打开 App 确认
- 下载测速测当前连接，逐节点下载速度需逐个连接测

## 安装（手机步骤）
1. 把 `NexaVPN-v4.0.apk`（约35MB）发到安卓手机，点开安装，允许「未知来源」
2. 打开「Nexa VPN」→「导入」粘贴配置/订阅链接，或选二维码图片
3. 首页选模式（默认规则）→ 点大圆按钮 → 系统 VPN 授权点「确定」

## 隐私与合规
不收集、不上传任何数据；配置只保存在本机。请使用合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。

## 构建
- 源码 `app/src/main/java/com/jianbin/vpn/`（Kotlin，Android Views）
- 手动构建 `./build-manual.sh`（JDK17 + SDK build-tools 35 + kotlinc + deps 里的 tunnel/libbox/zxing）
- 核心：WireGuard 官方 tunnel 库 + sing-box libbox（单 gomobile 核心，禁止再引入 Xray/libv2ray，go.Seq 冲突）

## v4.0 更新内容（2026-12-17）

- 改名 Nexa VPN，新图标（竖条 N 左粉右青），包名不变可覆盖升级
- 多语言 12 种：中/英/俄/西/葡/日/韩/德/法/阿拉伯/印尼/越南，跟随系统+手动切换
- 弹窗检查更新：查 GitHub 最新 Release，有新版弹窗下载，可不再提醒本版
- 请求列表：单条连接的域名/出口/命中规则/流量，可筛选（WireGuard 拿不到会明示）
- 立体开关按键、活动图粗圆柱上下双排（上蓝下载/下橙上传）
- 设置分四组、首次三步引导、息屏停刷新省电
- 单测 125/125，模拟器实测；sing-box/WireGuard 真连需 arm64 真机验证，如实标注

## 界面预览

![v4.0 实际界面（真实截图）](screenshots/v40-main-pages.png)






## 版本历史

仓库 `releases/` 目录只放最新版安装包，旧版安装包不导入。

旧版安装包都留着不删，以后新版往上加。各版本 APK 在对应 Release 附件中。

| 版本号 | 更新日期 | 文件名 | Release |
| --- | --- | --- | --- |
| v4.0 | 2026-12-17 | NexaVPN-v4.0.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v4.0 |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |
