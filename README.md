# 清风 VPN（安卓）v3.9

**[下载最新版](https://github.com/qwenyunan/qingfeng-vpn/releases/latest)**：每次更新都在 Release 放最新版 APK 安装包。旧版安装包都留着不删。

中文界面、手机优先的 VPN 客户端。不内置节点、不卖节点、不收集数据，配置只存本机。
支持协议：**WireGuard / VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / SOCKS / HTTP**（sing-box 单核心 + WireGuard 官方库；sing-box 只带 arm64）。

## 订阅来源

清风 VPN 不内置节点。没有订阅的，可通过此链接注册悦通获取订阅，再导入清风 VPN 使用：https://app.yue.to/r/fast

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
- Surge 配置导入导出、文本配置编辑，导入覆盖前弹确认，导出不丢字段
- 加密 DNS（DoH/DoT）与本地 hosts 映射（sing-box 节点真生效）
- 事件日志：连接/切换/故障事件记录，可筛选导出
- 策略组：手动选择/延迟优选/故障转移/负载均衡 + 自定义组，批量测速选最快

## 已知边界（说实话）
- WireGuard 域名强制代理/拒绝规则隧道层做不到（需本地DNS拦截）；sing-box 节点这些规则真生效
- DoH/DoT/分流DNS/hosts 映射在 sing-box 核心真生效；WireGuard 只支持普通 DNS 服务器
- 断线自动重连为退避重连+提醒；**不要开**安卓「始终开启VPN+无VPN时阻断连接」：核心卡死时系统会阻断全部流量且 App 无法自恢复，只能手动在系统设置里关
- 开机自启不可靠：多数系统拦截后台启动/VPN 授权需手动确认，开机后打开 App 确认
- 下载测速测当前连接，逐节点下载速度需逐个连接测

## 安装（手机步骤）
1. 把 `QingFengVPN-debug.apk`（约35MB）发到安卓手机，点开安装，允许「未知来源」
2. 打开「清风 VPN」→「导入」粘贴配置/订阅链接，或选二维码图片
3. 首页选模式（默认规则）→ 点大圆按钮 → 系统 VPN 授权点「确定」

## 隐私与合规
不收集、不上传任何数据；配置只保存在本机。请使用合法取得的节点，并遵守所在国家/地区的法律法规。开发者不对违规使用负责。

## 构建
- 源码 `app/src/main/java/com/jianbin/vpn/`（Kotlin，Android Views）
- 手动构建 `./build-manual.sh`（JDK17 + SDK build-tools 35 + kotlinc + deps 里的 tunnel/libbox/zxing）
- 核心：WireGuard 官方 tunnel 库 + sing-box libbox（单 gomobile 核心，禁止再引入 Xray/libv2ray，go.Seq 冲突）

## v2.1（2026-12-14）
- Surge 风 UI：活动流量图、运行状态卡、网络卡、底部悬浮导航（首页/配置/代理/导入/更多）
- 三内核：WireGuard + Xray（VLESS/VMess/Trojan/SS）+ sing-box（Hysteria2/TUIC，libbox 1.14.9 开源 fork，GPL-3.0；只带 arm64）
- DNS：预设/自定义/DoH/DoT/分流DNS/本地 hosts 映射
- 策略组：手动选择/延迟优选/故障转移/负载均衡 + 自定义组，Clash proxy-groups 导入，规则可指向策略组
- APK 78MB。安装：传到安卓手机点开安装（允许未知来源）→ 导入自己的节点/订阅 → 首页点电源授权 VPN

## v3.9 更新内容（2026-12-16）

模拟器精简实测 63 项关键项全过后统一修复，单元测试 120/120 通过：

- Surge 导入覆盖前弹确认，不再提前覆盖原配置
- 导出/备份不丢字段，不再静默降级
- 删节点/策略组/hosts 加确认，防误删
- 子页面返回键回上一页，不再直接退出 App
- 没选节点不再先弹 VPN 授权
- 策略组名过长重启不消失
- 流量历史脏日期不再崩溃
- 订阅 URL 校验加强
- SOCKS/HTTP 节点支持补全（白名单、归一、用户名）
- 外部 IP 查询失败不覆盖旧值
- 日志筛选与导出一致
- 窄屏文案挤压修复；非 arm64 设备导入页事前提示

## 界面预览

![v3.8 全部主要页面](screenshots/v38-all-pages.png)

![v3.8 界面总览](screenshots/v38-contact-sheet.png)
![首页已连接](screenshots/v38-01-home-connected.png)

![首页未连接](screenshots/v38-02-home-disconnected.png)



## 版本历史

仓库 `releases/` 目录只放最新版安装包，旧版安装包不导入。

旧版安装包都留着不删，以后新版往上加。各版本 APK 在对应 Release 附件中。

| 版本号 | 更新日期 | 文件名 | Release |
| --- | --- | --- | --- |
| v3.9 | 2026-12-16 | QingFengVPN-v3.9.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.9 |
| v3.8 | 2026-12-16 | QingFengVPN-v3.8.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.8 |
| v3.7 | 2026-12-16 | QingFengVPN-v3.7.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.7 |
| v3.6 | 2026-12-16 | QingFengVPN-v3.6.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.6 |
| v3.5 | 2026-12-16 | QingFengVPN-v3.5.apk | https://github.com/qwenyunan/qingfeng-vpn/releases/tag/v3.5 |
