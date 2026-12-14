# sing-box libbox.aar 评估报告（2026-12-14）

## 结论
- 官方 SagerNet/sing-box v1.14.9 release **不发 libbox.aar**，只有 SFA APK（各架构）+ 桌面包；Maven Central 无 libbox（search.maven.org numFound=0）。
- 已下载可信开源 fork 的现成 aar 并验通结构/API/d8/Kotlin 编译，可直接集成 Hysteria2/TUIC。
- 自编译官方版可行但当前内存不够（available ~166–357MB），未尝试，避免拖垮整机；估算见下。

## 已交付文件（~/workspace/tools/android/deps/）
| 文件 | 大小 | 来源 |
|---|---|---|
| libbox-1.14.9-lx.56.aar | 122MB | Leadaxe/sing-box-lx（SagerNet/sing-box 的 fork，327 stars）release v1.14.9-lx.56，基于官方 v1.14.9，额外 with_xhttp/with_awg 等 tag |
| libbox-1.14.9-lx.56.SHA256SUMS | - | 发布方校验和；本地 sha256=a744b82774a5560f8f3556487f45bcff1ee5b64d898abaea1af3704781136538，与发布方一致 |
| SFA-1.14.9-arm64-v8a.apk | 36MB | 官方 SagerNet/sing-box v1.14.9（对照用，内含 lib/arm64-v8a/libbox.so 79MB + classes.dex 中 210 个 io.nekohasekai.libbox 类） |
| libbox-platform-stub.kt.example | - | PlatformInterface(27方法)+CommandServerHandler 最小存根，已 kotlinc 编译通过 |

备选 fork：PavelLizunov/sing-box-vpnctl v1.14.7-vpnctl.1 也有 libbox.aar(100.6MB，含 sha256)，但 0 stars、非 GitHub fork 关系，可信度低于 Leadaxe，未下载。

## aar 结构（已验）
- classes.jar 296KB：io/nekohasekai/libbox/* 265 个类 + go/Seq* 等 gomobile 类；AndroidManifest package=go.libbox.gojni, minSdk 24（清风 min26，无碍）。
- jni 四架构 libbox.so：arm64-v8a 80.3MB / armeabi-v7a 72.9MB / x86 77.8MB / x86_64 85.1MB（未压缩；aar 内压缩各约 29–32MB）。含 with_quic（strings 验到 Hysteria2/TUIC、版本串 1.14.9-lx.56）。
- 体积影响：只带 arm64 时 APK 约 +29MB（现 APK 50MB → 约 79MB）；带 arm64+v7a+x86_64 约 +89MB。建议只带 arm64（+可选 v7a），x86_64 仅模拟器需要。

## 与 libv2ray 共存（关键，已实测）
两者都是 gomobile 产物，都含 go/Seq*、go/Universe、go/error：
- 两 jar 原样一起 d8 → 实测报错 `Type go.Seq$GoObject is defined multiple times`。
- 解法（实测 d8 成功，dex 246KB）：**剥掉 libv2ray classes.jar 里的 go/*，保留 libbox 的 go/Seq**（libbox 版 destroyRef 是 public，libv2ray 版是包私有；反过来剥会让 libbox 类 IllegalAccess）。两版 Seq 公开 API 相同。
- 运行时同进程风险：libgojni.so 与 libbox.so 的 JNI_OnLoad 都会注册 go.Seq 的 native 方法，后加载的覆盖先加载的，两个 Go runtime 的引用计数会串。**必须分进程**：XrayService 与 SingBoxService 各加 android:process=":xray" / ":singbox"，每进程只加载自己的 .so；主进程不要调用 Libbox.*/Libv2ray.*（touch 即加载 .so），配置校验 Libbox.checkConfig 放到 singbox 进程内做。WireGuard tunnel aar 非 gomobile，不受影响。

## 关键 API（1.14 版，已 javap 核对；注意没有旧版 newService/BoxService）
```kotlin
val opt = SetupOptions()          // io.nekohasekai.libbox.SetupOptions
opt.basePath = filesDir.absolutePath
opt.workingPath = filesDir.absolutePath
opt.tempPath = cacheDir.absolutePath
opt.fixAndroidStack = true
Libbox.setup(opt)                 // 全局一次
val server = Libbox.newCommandServer(handler /*CommandServerHandler 7方法*/, platform /*PlatformInterface 27方法*/)
server.start()
server.startOrReloadService(configJson, OverrideOptions())  // 传完整 sing-box 配置 JSON
// 停止: server.closeService(); server.close()
Libbox.version() // "1.14.9-lx.56"；Libbox.checkConfig(json) 可预检
```
- TUN fd 不是外部传入，而是回调：核心按配置 tun inbound 调 `platform.openTun(options: TunOptions): Int`，在里面用 VpnService.Builder 按 options 建 TUN（getMTU/getInet4Address/getInet4RouteAddress/getDNSServerAddress/getIncludePackage/getExcludePackage 等迭代器），`builder.establish()!!.detachFd()` 返回 fd；保存 ParcelFileDescriptor 防 GC，停止时关闭。配置里 tun inbound 必须 `auto_route:true` 才会走 openTun。
- `platform.autoDetectInterfaceControl(fd)` 里调 `vpnService.protect(fd)`，防出站回环；`usePlatformAutoDetectInterfaceControl()` 返回 true。
- 其余 PlatformInterface 方法可存根（见 libbox-platform-stub.kt.example，已编译通过）：getInterfaces 建议真实现（用 ConnectivityManager/NetworkInterface 枚举），否则接口变化/默认路由感知差；localDNSTransport/readWIFIState/findConnectionOwner 等可返回 null，tailscale/ssh/bridge/shell 相关返回 false/抛 unsupported。
- CommandServerHandler：serviceStop/serviceReload/writeDebugMessage 等 7 方法，存根即可，serviceStop 里停服务。

## 配置 JSON 要点（官方 v1.14.9 docs 核对）
```json
{
  "log": {"level": "info"},
  "dns": {"servers": [{"type":"udp","tag":"dns-remote","server":"1.1.1.1"}], "final": "dns-remote"},
  "inbounds": [{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"mtu":1500,"auto_route":true,"strict_route":true,"stack":"system"}],
  "outbounds": [
    {"type":"hysteria2","tag":"proxy","server":"example.com","server_port":443,
     "password":"xxx","up_mbps":50,"down_mbps":100,
     "obfs":{"type":"salamander","password":"yyy"},
     "tls":{"enabled":true,"server_name":"example.com"}},
    {"type":"direct","tag":"direct"}
  ],
  "route": {"final":"proxy","auto_detect_interface":true}
}
```
- TUIC outbound：`{"type":"tuic","server":...,"server_port":...,"uuid":"...","password":"...","congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"server_name":...,"alpn":["h3"]}}`
- Hysteria2 分享链接 `hysteria2://pass@host:port/?sni=&obfs=salamander&obfs-password=&insecure=1#name`，TUIC `tuic://uuid:pass@host:port/?sni=&congestion_control=&alpn=h3#name`，需在 Protocols.kt 新增解析（目前只有 vless/trojan/vmess/ss）。

## 集成方案（不动 MainActivity 的前提下给主代理）
1. build-manual.sh：解压 libbox aar 到 build/libbox；kotlinc classpath 加 build/libbox/classes.jar；d8 输入加 libbox classes.jar，且 libv2ray classes.jar 先 `zip -d 'go/*'`（或预剥一份存 deps）；打包只 cp jni/arm64-v8a/libbox.so（+按需 v7a）。
2. 新增 SingBoxService : VpnService（android:process=":singbox"，XrayService 加 android:process=":xray"），实现 PlatformInterface+CommandServerHandler，流程如上；状态回写 SharedPreferences 方式与 XrayService 一致（跨进程注意 MODE_MULTI_PROCESS 或改用文件/广播）。
3. 路由分流：节点协议为 hysteria2/tuic（及可选 shadowtls/anytls/naive）走 SingBoxService，其余走现有 Xray/WG；同一时刻只启一个 VpnService。
4. 许可证：sing-box 为 GPL-3.0-or-later，lx fork 同；若对外发布 APK 需提供对应源码/构建脚本与第三方声明。个人自用无碍。

## 自编译官方版评估（未执行）
- 本机无 Go、无 NDK；JDK17 已有。需下载：Go 1.26（go.mod 要求 go 1.26.0，tarball 约 75MB）+ NDK r28c zip 722MB（解压约 2.5GB）+ sing-box 源码与 Go 依赖（数百 MB）。磁盘可用 126G，够。
- 官方构建：`make lib_install`（sagernet/gomobile v0.1.13）+ `make lib_android`，tags=with_gvisor,with_quic,with_wireguard,with_utls,with_naive_outbound,with_clash_api,with_usbip,with_openvpn,with_openconnect,with_tailscale(+ts_omit_*),badlinkname,tfogo_checklinkname0,with_low_memory，产 libbox.aar(API24)+libbox-legacy.aar(API21)。
- 卡点：内存 available 仅约 166–357MB、swap 剩约 680MB，gomobile bind（尤其 with_quic/gvisor/tailscale/naive）单架构峰值通常 >1–2GB，大概率 OOM/swap  thrash 并拖垮其他任务，故本轮未尝试。内存宽裕时可裁剪 tags（去掉 naive/tailscale/clash_api/usbip/openvpn/openconnect，只留 with_gvisor,with_quic,with_wireguard,with_utls,with_low_memory,badlinkname,tfogo_checklinkname0）只编 arm64，.so 可望降到约 35–45MB，APK 增量约 +15MB，且来源纯官方——这是长期推荐路线。
- 另一官方路线（未做）：从官方 SFA APK 提取 libbox.so + 用 dex2jar 把 classes.dex 转 jar 后只留 io/nekohasekai/libbox/* 与 go/*，拼成 aar。来源官方但 dex 经 R8 优化、类可能被裁剪，且每架构要下 35MB APK，性价比低于现成 fork aar。

## 未验证
- 未真机运行：分进程+共用 libbox 版 go.Seq 后 libv2ray 是否完全正常、openTun 回调时序、Hysteria2/TUIC 真实节点连通性，都需集成后真机实测。
