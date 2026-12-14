# 清风 VPN v2.1 测试报告（2026-12-14 全量测试）

## 测试方式（诚实标注）
- ❌ 无真机、无模拟器（本机无 KVM、可用内存约 500MB，模拟器软件渲染大概率 OOM，未强装）
- ✅ 按键全量静态审计：5 页全部按钮/开关/输入框逐个核对绑定与逻辑（下表）
- ✅ 单元测试 21 项全过（真实运行 JUnit）
- ✅ 全量编译打包：Kotlin 零错误（1 个通知 API 弃用警告），APK 78MB 签名验证通过
- 截图为按真实界面绘制的 UI 预览图，非真机截图

## 本轮新增
| 功能 | 状态 |
|---|---|
| Surge 风 UI | 浅蓝紫渐变底、白大圆角卡、黑粗字、蓝下载/橙上传、活动流量柱状图（60 秒采样）、运行状态卡（绿点+时长+圆形电源）、网络卡（出站模式、设备—互联网延迟线、本地 IP/网关）、底部悬浮导航 首页/配置/代理/导入/更多 |
| sing-box 内核 | libbox 1.14.9（Leadaxe/sing-box-lx 开源 fork，基于官方，GPL-3.0，SHA256 与发布方一致）；Hysteria2/TUIC 链接+Clash 解析、配置生成、SingBoxService 独立进程 :singbox；Xray 独立进程 :xray；剥 libv2ray go/Seq 解决 gomobile 冲突，d8 打包成功；libbox.so 只带 arm64 |
| DNS | 预设/自定义 DNS、DoH、DoT、分流 DNS（国内域名走 223.5.5.5、国外走加密/代理 DNS）、本地 hosts 映射增删；Xray/sing-box 配置真生效，WireGuard 设置普通 DNS |
| 策略组 | 内置手动选择/延迟优选/故障转移/负载均衡 + 自定义组新建/删除/测成员；Clash proxy-groups 订阅解析导入；规则可指向策略组（Xray 多出站真生效）；代理页按组展示切换；连接按组解析节点、故障组内自动转移 |

## 按键审计清单（逐页）
### 首页
| 按键 | 逻辑 | 结果 |
|---|---|---|
| 圆形电源 | 未连→授权+连接；已连→断开；连接中忽略防连点；直连模式提示不加密 | ✅ |
| 出站模式 ⌄ | 弹窗选规则/全局/直连，连接中切换自动重连 | ✅（修：重连先停全部核心） |
| 网络刷新 ⟳ | 测当前节点延迟并刷新 | ✅ 新增 |
| 当前节点卡 | 跳代理页 | ✅ |
| 底部导航 5 项 | 首页/配置/代理/导入/更多切换 | ✅ |

### 配置页
| 按键 | 逻辑 | 结果 |
|---|---|---|
| 出站模式 3 行 | 选中浅蓝+✓，点选切换 | ✅ |
| 代理/规则小按钮 | 跳代理页/提示规则位置 | ✅ |
| DNS 服务器 | 预设/自定义/DoH/DoT/分流开关，输入校验 | ✅ 新增 |
| 本地 DNS 映射 | 增删 hosts，格式校验 | ✅ 新增 |
| 规则测试输入+按钮 | 域名/IP 判定直连/代理/拒绝+原因 | ✅ |
| 规则删除 🗑 | 二次确认后删除 | ✅（修：原一点就删且触控区小） |
| 添加规则 | 类型/内容/动作/指向策略组，内容校验 | ✅（修：原非法 CIDR 可进 Xray 配置） |

### 代理页
| 按键 | 逻辑 | 结果 |
|---|---|---|
| 策略组卡 | 点选组（连接中禁止）、长按测成员/删组 | ✅ 新增 |
| 新建组 | 组名/类型/成员多选，校验重名 | ✅ 新增 |
| 批量测延迟/选最快 | 并发测、选最快（测速中禁用选最快） | ✅（修） |
| 下载测速 | 连接后测，按钮显示测速中 | ✅（修） |
| 按延迟排序/更新订阅 | 排序持久化/拉订阅 | ✅ |
| 分组筛选 chip | 全部/收藏/各分组 | ✅ |
| 节点卡点选/长按菜单 | 选节点；收藏/备注/分组/单测/删除 | ✅（修：删选中节点清 selectedId、测速中禁删） |

### 导入页
| 按键 | 逻辑 | 结果 |
|---|---|---|
| 粘贴配置导入 | WG/链接/Clash/混合，去重，带策略组 | ✅（修：重复导入、混合导入丢链接） |
| 订阅保存并导入 | 超时+UA、失败不更新时间戳、自动更新不跳页 | ✅（修） |
| 二维码图片导入 | 大图先缩放防 OOM，识别链接/配置 | ✅（修） |
| 导出备份 | WG 配置+Xray/sing-box 原始链接，可再导入 | ✅（修：原机场节点导出 JSON 无法恢复） |
| 输入框草稿 | 切页/刷新不丢输入 | ✅（修） |

### 更多（设置）页
| 按键 | 逻辑 | 结果 |
|---|---|---|
| 7 个开关（深色/IPv6/局域网/Kill Switch/故障切换/开机自启等） | 整行可点切换+持久化 | ✅（修：原只有开关本体可点） |
| DNS/分应用/订阅自动更新/WiFi·移动模式/流量图表/历史/日志/磁贴说明/隐私 | 弹窗或跳转，日志筛选、历史清空 | ✅ |

## 单元测试 21 项（全过）
原 14 项 + 新增 7 项：Hysteria2/TUIC 解析+sing-box 配置、Clash 策略组+flow 式节点解析、策略组四种解析逻辑、规则指向组序列化+校验、Xray 分流 DNS/hosts/组出站、混合导入与备份往返、sing-box DoT/hosts/分流。

## 本轮修复的功能问题
1. 首页每秒全量重绘导致滚动重置/按键可能点空 → 活动卡原地更新+保留滚动位置
2. 进程重建后连接状态丢失（磁贴/通知栏切换失效）→ 恢复状态+连接时长
3. 连接中切模式重连不停 Xray 核心 → 停全部核心再连
4. Kill Switch 对 WireGuard 断开不重连 → 补重连（手动断开不触发）
5. 备份导出机场节点无法恢复 → 导出原始链接；混合导入丢链接、WG 块吞链接行 → 修
6. 重复导入节点翻倍 → 去重；订阅自动更新跳页/失败仍记时间 → 修
7. 规则非法输入进核心配置 → 校验；规则删除无确认 → 二次确认
8. 设置开关只有本体可点 → 整行可点；输入草稿切页丢失 → 保留
9. 流量跨天统计算错 → 修；WG 隧道未启动也报连接成功 → 修
10. Xray 连接失败不故障转移 → 补（组内转移）

## 未测（需真机）
- ❌ 真实节点连接：WireGuard/VLESS/VMess/Trojan/SS/Hysteria2/TUIC 全部需用户手机+自己的节点
- ❌ sing-box/Xray 分进程共存真运行、openTun 时序、规则/DNS 分流真效果
- ❌ 订阅真拉取、二维码真识别、磁贴/小组件/通知栏真点击、开机自启（安卓后台启动限制可能不生效）
- ❌ arm64 以外架构的 sing-box（libbox.so 只带 arm64；WireGuard/Xray 四架构齐全）
- Xray/sing-box 实时速率核心不回传，活动图对这两类节点显示 0（界面已标注）

## https订阅导入实测（2026-12-14）
- 公开免费源 https://leidahub.top/clash.yaml 与 https://leidahub.top/v2ray.txt：https拉取均HTTP 200（127850B / 165240B，UA QingFengVPN/2.0）。
- 用App解析代码（ConfigParser.parseAll）实测：修复前 Clash 498/500、base64 495/500；发现hysteria2链接端口后带斜杠解析失败3个、AnyTLS不支持2个。
- 修复：hostPort容忍尾斜杠；新增AnyTLS链接/Clash类型/sing-box出站/连接路由。修复后两格式均500/500（ss195/vmess191/hy2 80/vless32/anytls2），Clash策略组20个（select1/url-test19，成员1516），无空名/坏端点/重名，无崩溃。
- 单元测试22项全过（新增hy2斜杠+AnyTLS用例），APK重编签名验证通过。
- 注：本机Java直连被测试环境出口代理拦截，https拉取用curl同UA验证、解析用App代码验证；真机App内拉取未测。

## v2.2 UI精致化（2026-12-14）
- 设计令牌：8pt栅格、字阶34/24/17/15/13/11、圆角24/16统一、发丝线、柔和阴影、数字等宽(tnum)
- 图标：全套自绘线性图标(1.8线宽圆头)替代emoji/字形，含底部导航/电源/刷新/功能入口；新增App图标(清风流线+蓝渐变+自适应图标，此前无图标)
- 配色：主色#007AFF、下载#2E90FA、上传#F79009、成功#12B76A、危险#F04438、文字三级灰，低饱和色块，深浅模式同体系
- 按压态水波纹、选中态浅蓝底+蓝字、空状态、开关克制绿
- 编译零错误、签名验证、单元测试22项全过；截图为UI预览图（无真机）

## v2.3 字体 Surge 化（2026-12-14）
- Surge 用 iOS SF Pro，授权不允许打包进安卓；改用 OFL 免费的 Inter 4.1 可变字体（assets/fonts/InterVariable.ttf，860KB，含 LICENSE）近似同观感
- wght 轴字重分级：大标题 700 / 标签·按钮·chip·导航选中 600 / 正文 400；opsz 轴光学尺寸随字号切换（同 SF Display/Text）
- SF 式字距（大字收紧 -0.022~-0.01、小字放宽）+ 行高分级（标题 1.12 / 正文 1.32）+ 数字等宽 tnum
- 中文无字形自动回退系统字体（同 iOS 回退苹方）；字体加载失败回退系统字体不崩；全 App 文本统一（tv/chip/按钮/输入框/弹窗输入/流量图画布字）
- 验证：APK 内确认 assets/fonts/InterVariable.ttf 已打包；编译零错误（1 弃用警告）；单元测试 22 项全过；APK 78MB 签名通过。截图 01 首页重绘 + 06 字体展示（UI 预览图，非真机）

## v2.4 字体柔和化 + 全按钮功能测试（2026-12-14）
字体：字重整体降一档（大标题700→600、标签/按钮/chip/导航600→500、正文400）；字号收小（34→28、28→24、27→23、24→21、20→18、17→16、16→15、15→14、14→13、13→12.5、11下限不缩）；字距放宽（大字-0.022→-0.012）、行高舒展（正文1.32→1.42、标题1.12→1.18）；墨色#101828→#1D2939柔和；chip/按钮/输入框/弹窗输入/流量图字/小组件同步。截图01首页+06字体重绘、07改前改后对比（UI预览图，非真机）。

全按钮逐项审计（逻辑审计+静态检查30项+单元测试22项全过；无真机/模拟器，真实点击与连接需用户手机）：
- 底部导航5（首页/配置/代理/导入/更多）：切页✅（修：点当前页改为滚回顶部，不再整页重建）
- 首页：电源连接/断开✅（修：连接中重复点电源/磁贴/通知栏不再重复连接，有提示）；出站模式文字✅（修：整列可点）；刷新测延迟✅（修：防重复点+结果提示）；当前节点卡跳代理页✅；IPv4/IPv6为状态标签非按钮
- 代理页：批量测延迟✅（修：测速中重复点有提示）；选最快✅；下载测速✅（修：测速中提示）；按延迟排序✅；更新订阅✅（修：防重复拉取）；策略组卡点选/长按测成员·删组✅；新建组（组名校验/选成员）✅；分组筛选chip✅；节点卡点选/长按收藏·备注·分组·单测·删除✅（修：下载测速中禁删防速度记错节点）；空状态卡✅（修：可点跳导入，原为死卡）
- 配置页：出站模式三行✅（修：点当前模式有提示）；代理chip跳页✅；规则chip✅（修：真滚动到规则区，原只弹提示）；DNS服务器chip→弹窗9项（预设/自定义/DoH/DoT/分流开关，输入校验）✅；本地DNS映射chip→添加/删除（格式校验）✅；规则测试输入+测试按钮✅；规则删除二次确认✅；添加规则（类型/内容校验/动作/策略组）✅；空规则卡✅（修：可点直接添加）
- 导入页：粘贴配置导入✅；订阅保存并导入（URL校验）✅；二维码图片导入✅（修：采样解码防大图OOM）；导出备份复制✅（修：剪贴板不可用不再假报成功）；两个输入框草稿保留✅
- 更多页：6个开关（深色/IPv6/局域网/Kill Switch/故障切换/开机自启，整行+开关本体）✅；9个入口行（DNS/分应用/订阅自动更新/WiFi·移动模式/流量图表/连接历史/日志筛选/快捷说明/隐私）✅（修：分应用读不到列表不崩有提示）
- 系统入口：通知栏断开、快捷磁贴、小组件点按、开机自启✅（逻辑审计，真机未测）
- 弹窗按钮：全部确定/取消/删除/清空/知道了逐项核对有handler✅；Spinner下拉（组类型/规则类型/动作/策略组）✅
验证：编译零错误（1弃用警告）、APK 78MB签名通过、单元测试22项全过、静态审计30项全过。

## 2026-12-14 真机安装失败修复（resources.arsc 压缩）
- 根因：手动打包 `zip -qr` 把 resources.arsc 一并压缩；targetSdk 34 在 Android 11+ 上拒绝压缩的 resources.arsc（INSTALL_PARSE_FAILED_RESOURCES_ARSC_COMPRESSED，表现为“安装包异常”），版本号正常也装不上。
- 修复：build-manual.sh 改为 resources.arsc 以 stored（不压缩）方式先入包，其余文件压缩；zipalign -f -p 4；构建后自动断言 resources.arsc compress_type==0。
- v1 签名：META-INF/DEBUG.SF/RSA/MANIFEST.MF 一直存在；apksigner 默认按 minSdk 26 验证时跳过 v1 显示 false，按 --min-sdk-version 23 验证 v1/v2/v3 全 true。
- 全量体检：签名 v1/v2/v3 true（min23 口径）；zipalign -c -p 4 通过；无重复文件（46 条目）；dex 035 单 dex 方法数 19273；arm64/x86_64 库 ELF LOAD 对齐 0x4000（16KB），32 位库 0x1000；specialUse 三个 VpnService 均带 PROPERTY_SPECIAL_USE_FGS_SUBTYPE=vpn；extractNativeLibs=true 与压缩 .so 配套合法；包名 com.jianbin.vpn、versionCode 24/versionName 2.4、minSdk 26/targetSdk 34；图标全密度+adaptive；启动 MainActivity exported。
- 已知限制（非安装问题）：libbox.so 仅 arm64，armeabi-v7a/x86_64 无 sing-box 核心、x86 无 libgojni，非 arm64 机型对应协议不可用。
- 新包 sha256 62c009d0af4d4c37c3aabc096042e98c53513a9c1394eb6fd93a4aeb6a6e0261，81600933 字节。真机安装仍待用户验证。

## v2.5 真机连接失败修复（2026-12-14）
- 根因：Xray(libv2ray)与 sing-box(libbox)同为 gomobile，共用 go.Seq 类。打包时剥掉 libv2ray 的 go/*、只留 libbox 版，go.Seq 静态初始化只 loadLibrary("box")，Xray 的 libgojni.so 永不加载，Libv2ray JNI 未注册抛 UnsatisfiedLinkError（Error 非 Exception，旧代码 catch(Exception) 漏掉且不写错误），主界面只显示“核心未启动”。分进程救不了：dex 里只有一份 go.Seq。
- 修复：移除 Xray 核心，全部机场协议（VLESS/VMess/Trojan/SS/HY2/TUIC/AnyTLS）统一 sing-box 单核心；补 ws/grpc/http/httpupgrade 传输层、TLS/Reality/ALPN/insecure、Clash flow 嵌套与缩进解析；DNS 加 default_domain_resolver 与出站 domain_resolver；规则集改为本地打包 .srs（不依赖启动时下载）；TUN 双栈地址；getInterfaces 真枚举；前台服务通知+断开；状态/日志改文件跨进程（旧 SharedPreferences 跨进程读不到新值也是误报来源之一）；catch Throwable；主界面轮询状态文件最长 15 秒；日志落盘+导出（分享/复制）。
- 冒烟抓到并修复：dns-direct detour 到空 direct 出站导致 sing-box 启动 FATAL，已去掉 detour。
- 实证：单测 27/27 PASS；sing-box 1.12.12 官方二进制 check 全协议×规则/全局 16 份生成配置全 OK；本地实际启动核心成功、入站连接路由到 vless 出站（假节点 DNS 失败为预期）；APK v2.5(25) 35MB，签名 v1/v2/v3、zipalign、resources.arsc stored、包内无 libgojni 断言全过。真机连接仍需用户手机验证，失败时导出日志定位。

## v2.6 核心功能逐项检查（2026-12-14，用户要求一项一项查）
逐项结论（实证：单测 35/35、sing-box 1.12.12 官方二进制 check 18/18 份生成配置、本地实启核心路由到 vless 出站、APK 签名/zipalign/resources.arsc stored/无 libgojni 断言全过）：
1. sing-box 核心启动：修启动/停止竞态（generation 计数，断开后旧启动线程放弃、启动途中被断开立即关隧道）、CommandServer 只 start 一次、ACTION_STOP 后 stopSelf。原缺陷：断开后核心可能自己起来、切模式新配置被“正在启动”忽略、二次连接重复 start。
2. 默认接口监控：原 startDefaultInterfaceMonitor 空实现、getInterfaces flags=0/类型全 Other/无网关 DNS。已按官方 SFA 做法实现 NetworkCallback 通知默认接口，getInterfaces 补 IFF 标志、WiFi/移动/以太网类型、网关、DNS、计费标记。WiFi↔移动切换不断流靠它，真机待验。
3. WireGuard：GoBackend 真隧道、AllowedIPs 补集分流、DNS/分应用/IPv6 改写单测覆盖；延迟测速原用 TCP connect 测 UDP 端口永远超时，已改明确跳过并显示 UDP。
4. 各协议配置：VLESS(reality/ws/grpc/httpupgrade/quic)/VMess/Trojan/SS/HY2(端口跳跃 ports、up/down 带宽)/TUIC(zero_rtt)/AnyTLS 配置 check 全过；xhttp/kcp sing-box 不支持，原静默直连 TCP 必挂，已改连接前明确报错；Clash ws-opts headers 在 path 前丢 path 已修（section 栈）；alter-id 兼容。
5. TUN：双栈地址、路由/DNS 从核心 options 建、分应用排除、本机包排除；规则集按大小刷新（App 更新后不一直用旧 .srs）。
6. DNS：分流/DoH/DoT(带端口)/hosts/自定义；dns-direct 原硬编码 223.5.5.5 不理用户选择，已改用用户 plain DNS；hijack-dns+sniff 配置 check 过。
7. 规则分流：自定义规则/拒绝/指向组、geosite-cn/geoip-cn 本地规则集、局域网绕过开关真生效（原 sing-box 无视开关）；GLOBAL 模式原仍应用自定义直连规则与界面承诺矛盾，已改全局不看自定义规则。
8. 策略组：四种解析单测；嵌套组（节点选择→自动选择→节点）原解析为空已展开；订阅组与内置组同名原被吞已改订阅组优先。
9. 测速：批量延迟并发、选最快、下载测速；下载速度原记到选中节点而非实际连接节点（策略组时记错），已改记实际连接节点；killswitch/流量统计同改。
10. 订阅更新：原不查 HTTP 状态码、下线节点残留、改名节点重复。已改状态码检查、旧订阅节点全量替换并保留同名收藏/备注/延迟/速度、手动节点不动；自动更新仍只在打开 App 时检查（非后台定时，界面文案未改夸大）。
11. 日志导出：文件跨进程、导出复制+分享、筛选/清空；并发写改单次 append 防交错。
12. 通知：前台服务通知（specialUse）+断开按钮；主通知断开原用 toggle 状态不同步会变成连接，已改 disconnect；磁贴状态主动刷新（requestListeningState）。
13. 磁贴/小组件：状态读 connectedFlag、点按切换、同步更新；开机自启带 toggle 尝试连接，文案诚实标注部分系统拦截后台启动。
14. 备份：重大缺陷——Clash 订阅导入的节点 raw 为空，原导出 JSON 恢复 0 个。已实现全协议由字段生成分享链接，7 协议往返单测全过；备份头带规则+策略组（base64），粘贴/扫码导入自动恢复。DNS/订阅链接/设置不在备份内。
15. 非 arm64 设备：libbox 只带 arm64（控制体积），原连接才抛 native 错误，已改连接前明确提示（WireGuard 四架构可用）。
未验证：真机真实节点连接、WiFi↔移动切换、磁贴/小组件/通知真点击、开机自启真效果，仍需用户安卓手机装 v2.6 实测；失败导出日志定位。
新包 v2.6(26) 35MB sha256 a38a6f9b582c78797a9b694340b006d9703ba0a157bcbea1d32ba4803b3295c0。

## v2.7 真机连接超时修复（2026-12-14，v2.6 真机日志）
- 现象：订阅导入 38 节点正常，点连接后日志停在“sing-box版本 1.14.9-lx.56，校验配置…”15 秒超时；第二次尝试同样停在同一行。
- 定位：v2.6 在“校验配置…”之后无任何中间日志，checkConfig / CommandServer.start / startOrReloadService / openTun 任一步卡死或 native 崩溃都只报“未回报”。关键证据：第二次尝试仍能打印版本行，说明启动线程没卡在 coreLock 内（setup 在锁内、版本行在锁后），卡点在锁外的 Libbox.checkConfig 本身（它实例化 box，含 TUN/规则集/DNS 组件），或 checkConfig native 崩溃导致 :singbox 进程重启（两种情形日志表现相同）。
- 修复：
  1. 不再调用 checkConfig，改 parseConfig 只做解析校验（失败只记日志不阻断）；实例化校验由 startOrReloadService 完成并抛错落日志。
  2. 每步落日志+状态文件 step：解压规则集→setup→parseConfig→创建CommandServer→start→startOrReloadService→openTun 进入/establish/fd→getInterfaces 数量→核心回报。超时提示带最后步骤。
  3. startOrReloadService/closeService 不再持 coreLock（核心回调 platform 与 stopCore 可能互相等死）；竞态仍由 generation 把关。
  4. startDefaultInterfaceMonitor 内的 updateDefaultInterface 改异步线程通知，避免 Go 同步回调里再同步调回 Go 死锁。
  5. 启动看门狗：8 秒未回报把启动线程栈（含 native 方法标记）打进日志。
  6. 状态文件 tmp 名带 pid+线程，消除主进程/:singbox 进程共用 tmp 互相覆盖丢状态。
  7. 主界面等待超时 15 秒→45 秒。
- 实证：单测 35/35 PASS；APK v2.7(27) 35MB，签名 v1/v2/v3、zipalign、resources.arsc stored、无 libgojni 断言全过，sha256 54bd9a517662474974c5628f46d784cd868e50a50822fb5dbe4578ab612ec2de。
- 未验证：真机真实节点连接仍需用户装 v2.7 实测；若仍超时，日志将显示停在哪一步+线程栈，导出即可定位。

## v2.8 专业深度检查（2026-12-14，用户要求一项一项查）
方法：三路并行——静态分析全部9个kt文件、对照官方SFA平台接口（VPNService/BoxService/PlatformInterfaceWrapper/DefaultNetworkMonitor+核心service.go）、配置矩阵303份（7协议×6传输×3安全+模式×DNS+边界）用sing-box 1.12.12官方二进制逐份check。
矩阵结果：修复前284/303过、19失败；修复后287过+3份生成期前置拒绝（DoH http/裸域名、plain DNS填域名），剩余13失败全是故意脏数据（空/坏pbk、坏指纹、坏scy/method/obfs/cc/flow、ss2022明文、tuic空uuid、quic无TLS、规则集目录不存在），现已全部由连接前校验unsupportedReason拦截并给出中文原因，不再进核心才死。
致命问题（最可能解释真机连不上/卡死）：
1. getInterfaces地址没带前缀，核心netip.MustParsePrefix会panic。已改interfaceAddresses拼地址/前缀。
2. openTun用detachFd，断开后TUN关不掉（断网黑洞/VPN图标不消失）。已改返回fd.fd、停止关PFD、reload关旧。
3. CommandServer静态复用绑死第一个Service实例，销毁重建后openTun/protect用旧实例。已改随实例创建、停止closeService+close。
平台层其余修复：setMetered(false)、删setBlocking(false)、路由按族补默认、route_exclude_address实现（API33 excludeRoute/以下RouteRange）、DNS尊重dnsMode删1.1.1.1兜底、include/exclude package合并、protect失败记日志、监控去重+setUnderlyingNetworks、findConnectionOwner真实现、getSystemProxyStatus返回空对象、前台化失败中止启动、启动/停止单线程串行化、规则集原子解压、跨进程日志文件锁。
假成功修复：sing-box核心启动后经本地SOCKS入口（mixed-in 127.0.0.1:18080）做generate_204出站探测，通了才报已连接、不通自动故障转移；WireGuard验证握手（6秒未握手明确提示）；断开回读真实状态确认才报已断开；连接中可取消；ticker无条件对账核心死亡；connectedNodeId持久化恢复、界面/通知显示实际连接节点；开机connect-only不再toggle；Intent extra消费防重建重复执行；PendingIntent唯一requestCode+action；下载测速经SOCKS（sing-box）/绑VPN网络（WG）真走代理并校验状态码/字节数/绑定节点（旧版App被排除在TUN外，测的是直连假测速）。
配置/解析修复：vmess+reality不再丢TLS裸连、DIRECT模式final=direct、hy2单端口段补范围、DoH带端口拆server_port+tls.server_name、DoT server_name、plain DNS域名拒绝、hosts坏IP过滤、REJECT优先于策略组、IPv6 CIDR补/128、未知传输层白名单拒绝、SS plugin识别并明确不支持、备份链接WS Host遮蔽bug（host变量用了服务器地址）、vmess insecure导出、节点校验（UUID/端口/flow/指纹/ss2022密钥等）。
其他：订阅更新5MB上限+关闭连接+HTTP警告+选中/已连接节点身份迁移、批内去重、节点存储逐条容错+损坏备份、批量测延迟finally计数+快照、规则说明文案与实际一致、Kill Switch改名断线自动重连（诚实标注非阻断型）、订阅自动更新文案诚实、磁贴/小组件资源ID校验、QR Bitmap回收、日志导出剪贴板空检。
实证：单测43/43 PASS（新增V28Test 8项）；配置矩阵如上；APK v2.8(28) 35MB签名v1/v2/v3、zipalign、resources.arsc stored、无libgojni、42条目无重复，sha256 4289939d531c34aa138b02c1ea17926b26bbe3771b87eddc294ee28825eb4aad。
未验证：真机真实节点连接（等用户装v2.8实测）、出站探测在真机的通过率（gstatic/cloudflare被节点拦截时会误判，已双目标兜底）、WiFi↔移动切换、磁贴/小组件/通知真点击、开机自启真效果。失败时导出日志（现含每步步骤）。

## v2.9 残留13项修复（2026-12-14）
1. 故障转移统一 failoverOrStop：先停旧核心并 waitStopped 确认再连下一个，未确认中止并恢复对账（WG/sing-box 全部失败分支，含脏节点/配置错误/超时/出站不通）。
2. WG 取消竞态：attemptId volatile+wgLock 原子拉起、wgUpAllowedAttempt 把关迟到 UP 回调；未握手不置 connected 走故障转移；握手新鲜度（晚于上一轮且不早于本轮开始-2s）。
3. 断开未确认清 connected/connectedNodeId 并恢复 ticker 对账（仍运行恢复已连接显示）；重连未确认停止中止不叠加；ticker 按协议对账（WG 隧道/sing-box 心跳），manualDisconnect 不再阻断对账；进程重建按协议恢复。
4. WG 下载测速无 VPN 网络/隧道未 UP 直接报错，绝不直连兜底；sing-box 核心未运行同样报错；测速中途断开结果作废。
5. security/network/fp/method 等大小写归一（链接/Clash/VMess/存储恢复），security 白名单校验，未知值拒绝明文降级。
6. fp=none/unsafe/空不生成 utls，指纹小写输出，Reality 空/none/unsafe 指纹拦截，pbk 32字节/shortId 格式校验。
7. 直连模式 DNS 走 direct：final=dns-direct（无加密DNS时），remote 不 detour proxy。
8. Clash SS plugin/plugin-opts 拦截；encryption 非 none 拦截；pinSHA256 支持（链接/Clash fingerprint，hex/base64，生成 certificate_public_key_sha256）。
9. 脏节点拦截扩至 18+ 项（未知协议/回环服务器/全零UUID/TUIC空密码/path/SNI/Host/ALPN/alterId/HY2 obfs密码/带宽/端口跳跃/TUIC udp模式/Reality+insecure 等），Clash 不支持协议保留占位明确报错不静默丢。
10. DNS 输入校验 DnsValidate：普通DNS IP列表（v4/v6，拒域名/前导零/组播）、DoH（https/主机/端口/userinfo）、DoT、hosts 域名+IP；对话框/存储使用/配置生成/WG配置写入四层校验，防换行注入。
11. 备份导入规则 validate（ProxyRule.parse 内置校验，脏规则过滤，*.归一，IPv6 CIDR），规则/策略组序列化转义（|/逗号），组 testUrl 白名单，备份头 base64 兼容 urlsafe/缺padding。
12. 版本号同步 v2.9(29)：gradle/manifest/build-manual/UA/设置页/README。
13. CommandServer 每次启动全新实例、半坏立即丢弃不复用；状态 session 带实例身份，旧实例 onDestroy 停止不覆盖新实例 running；停止指令走前台服务通道。
其他逐行修复：Clash 通用嵌套段不污染顶层、flow 引号内逗号、-type 首字段节点、proxy-groups flow 式、SS 明文 userinfo、备份链接保留 plugin/encryption/pin/Reality 字段（VMess Reality 往返）、规则 decide IPv6、WG ExcludedApplications 合并+包名校验、通知/磁贴/小组件 SINGLE_TOP、核心心跳存活判断（isAlive 35s）。
实证：单测 63/63 PASS（新增 V29FixTest 16项+V29Test 心跳4项）；配置矩阵 22050 组（7协议×7传输×6security×5fp×3模式×5DNS）built 10890/校验拒绝 11160/不变量失败 0；APK v2.9(29) 35MB 签名 v1/v2/v3、zipalign、resources.arsc stored、无 libgojni、42条目无重复，sha256 2c133026e7c4360766cd954c6bf480a63e3cdcca1b04680742533526bf7fc6f8。
未验证：真机真实节点连接（等用户装 v2.9 实测）、故障转移/断开对账真机时序、WG 握手新鲜度真机表现。失败时导出日志。

## v3.0 TUN流量/DNS修复（2026-12-14）
真机 v2.9：核心启动、TUN建立、SOCKS出站探测通过、显示已连接，但上不了网。
对照官方文档/SFA：strict_route=false 时 Android DNS 劫持不生效（文档明示
strict_route 使 DNS hijacking 在 Android 上工作）；mtu 1500 非 Android 默认 9000；
未显式 dns_mode；远程 DNS 走 UDP detour 依赖节点 UDP 中继。
修复：strict_route=true、dns_mode=hijack、mtu=9000、stack=mixed（官方默认）、
远程 DNS 改 TCP detour proxy、openTun DNS 为空时兜底 172.19.0.2 并落日志
（mode/servers/mtu）。sniff+hijack-dns 路由规则原已正确，保留。
实证：单测 65/65 PASS（新增 V30Test 2项）、detekt OK、密钥扫描干净；
APK v3.0(30) 35MB 签名v1/v2/v3、zipalign、resources.arsc stored、无libgojni，
sha256 d32a6405bd172050b3f7e4eb3d0ec4d2f4c1c43e97ea151e24634d777d2ed9b6。
未验证：真机装 v3.0 后实际浏览；仍不行看日志 openTun DNS 行。

## v3.1 多路审核全修（2026-12-14，含 apikey-review-v30 成立项）
1. mixed 入口认证：每会话随机用户名/密码写入 mixed users，探测/下载测速改手工 SOCKS5 带认证握手（不用全局 Authenticator）；入口未要求认证时探测报错不裸连。单测验握手字节/认证拒绝。
2. 重连/断开竞态：toggle/doConnect/setMode 查 disconnecting；disconnect/reconnect/failover 回调先验 attemptId 再清标记/改状态；poll 只认本 clientSession 的 CoreState（服务 session 带标识），旧心跳不冒充。
3. 停止顺序：先关 tunFd 再 closeService，停心跳+看门狗；启动卡 native 超12秒点断开直接杀核心进程，不排队等45秒。
4. 导出操控：MainActivity 控制动作须 action 对应+本机随机令牌（私有 prefs，磁贴/小组件/通知/开机自启的 PendingIntent/内部启动才带）；BootReceiver 只认 BOOT_COMPLETED。
5. DefaultNetworkMonitor：notify 串行锁、去重标记通知成功后才写、用回调 network（onLost 才重查）；注册失败有界重试3次。
6. getInterfaces 对齐官方：allNetworks 枚举、跳 VPN 网络、IFF_UP|IFF_RUNNING、单接口容错跳过、成功不写日志。
7. CommandServer 丢弃时 go.Seq.destroyRef(refnum) 释放 Go 引用（GC 后重复 destroy 为空操作，待真机观察）。
8. 看门狗从实际执行起算（排队不计45秒）；启动失败 stopSelfResult(startId)。
9. plainDns 多个全生效：sing-box 无 DNS fallback/group 类型，按角色分配——第1直连、第2远程(经代理TCP)、末个引导解析，预设双DNS都进活路径；4个以上中间地址仍不用（标注）。引导解析单独 dns-bootstrap：国内阿里走加密 DoH（IP字面量，无明文UDP泄漏节点域名），国外 plain 仍 UDP 但只解析节点/DoH主机名、业务域名经代理（标注：国外引导未加密，换可用性）。
10. 版本号同步 v3.1(31)：gradle/manifest/build-manual/UA/设置页/README。
11. Trojan quic 隐含 TLS 不再误拦；ALPN 正则放行 http/1.1。
12. 磁贴/小组件 sing-box 状态查核心心跳新鲜度（WireGuard 无心跳文件仍看 flag+协议，标注）。
13. HttpURLConnection finally 关连接（测速WG/订阅）；测速总时长30秒上限、订阅60秒上限。
14. CoreLog 异步队列落盘（满丢弃计数），核心回调线程不再堵文件锁；read 同锁+轮转有界尾读。
其余中低项：心跳查 CommandServer/TUN 健康不续假 running；规则集只在配置引用时提取；stopCoreLocked 带 session 校验 owner；CoreState 跨进程文件锁；probe 只认204；过期 CommandServer 立即丢弃；无配置/前台失败不覆盖活状态；allowed 全失败/本App排除失败拒绝建TUN；规则 DIRECT 动作权威不被 group 覆盖、组不可用界面 toast 明示；IP节点无SNI 连接前告警；REJECT 域名 DNS 层 reject 不外查；自定义直连域名用直连DNS。
实证：单测 75/75 PASS（新增 V31Test 10项）；detekt 无 baseline 外新问题；sing-box 1.12.12 官方二进制 check 5份生成配置（规则/全局/DoH/直连/Trojan-quic，剥 fork 专有 dns_mode 后）全 OK，mixed users/dns-bootstrap/ DNS reject 字段均合法；APK 签名/zipalign/resources.arsc stored 见打包输出。
未修/待证：MTU9000、IPv6、HY2/TUIC/AnyTLS 字段 schema 需真机；split=false 时 geosite-cn 仍远程DNS（自定义直连域名已收敛）；真机真实节点连接、磁贴/通知真点击、destroyRef 长跑表现待用户手机验证。

## v3.2 同类产品对照修复（2026-12-14，SFA/Clash Meta/NekoBox/Hiddify/YueLink）
对照差距与残留问题修复：
1. 订阅身份：NodeConfig加source字段（subscription/manual）独立于展示分组，订阅更新按source替换，改组名不再误删/残留；旧数据按group=订阅兜底迁移。
2. 策略组空成员：自定义组空成员=空池（不再静默变全部节点），只有内置组空=全部；V21Test同步。
3. sing-box流量恒0：改TrafficStats UID差分统计（含:singbox进程，近似标注）；今日流量读取校验日期，跨天不再显示昨日。
4. 选最快过滤unsupported节点（xhttp/plugin等连不上节点不再被选中）。
5. 订阅流量头：捕获subscription-userinfo存prefs（展示待多订阅轮）。
6. YueLink对照：设置加电池白名单入口（REQUEST_IGNORE_BATTERY_OPTIMIZATIONS），防国产ROM后台被清；YueLink登录同步/自动模式为机场账号体系，清风为自备节点不适用。
未做（差距记录）：多订阅Profile、真实URL测速、热切换selector、Clash rules导入、文件备份、分应用双模式、连接日志、xhttp。
实证：单测77/77 PASS（新增V32Test 2项）、detekt无新问题、密钥扫描干净；APK v3.2(32) 35MB签名/zipalign/arsc/无libgojni全过，sha256 5d6403b1…c5a7e。
未验证：真机真实节点上网、TrafficStats流量真机数值、电池白名单跳转。
v3.2追加三路审查P1修复：停止/销毁/收回不取消看门狗（启动卡native时45秒杀进程恢复，防TUN永久黑洞）；CoreState字段转义全部控制字符防\r注入假running；出站探测TLS主机名校验防中间人伪造204。

## v3.3 真机仍没网修复（2026-12-14，v3.2日志：DNS hijack正常、流量54/183KB/s）
现象：核心/TUN/DNS下发(172.19.0.2+fdfe::2)/SOCKS出站探测全通，显示已连接，
有流量但上不了网，上传远大于下载。探针走SOCKS域名+prefer_ipv4拨IPv4，
与TUN路径差异在：App DNS劫持、AAAA/IPv6、TUN stack/MTU。
修复（对照SFA/官方文档+同类客户端）：
1. IPv6黑洞：节点多为IPv4出口，AAAA被TUN抓入后代理拨v6长挂起、App不回落。
   默认（IPv6开关关）DNS strategy=ipv4_only不下发AAAA + route ip_version=6
   reject快速拒绝；TUN仍双栈抓v6防泄漏。开关开恢复prefer_ipv4双栈。
   IPv6开关此前未传入sing-box配置生成，现已接线，文案同步。
2. stack mixed(system TCP+gvisor UDP)改gvisor+endpoint_independent_nat
   （system TCP栈NAT回程在部分ROM异常，gvisor兼容性最好）。
3. MTU 9000改1500（巨帧在部分机型/节点路径黑洞）。
4. 53端口兜底hijack-dns规则（写死解析器的DNS不靠sniff识别）；
   dns reverse_mapping=true；直连DNS UDP改TCP（绑接口/运营商拦UDP时CN域名全灭）。
实证：单测79/79 PASS（新增V33Test 2项，V30Test同步mtu/stack），detekt无新问题，
密钥扫描干净；APK v3.3(33) 35MB签名v1/v2/v3、zipalign、resources.arsc stored、
无libgojni，sha256 20b264733c704157317d808dbf2684c7eb999f5722c95e5454beeb89f16b07c7。
未验证：真机装v3.3实际浏览（规则/全局各试，国内站+国外站）；仍不行导出日志。

## v3.4 全细节修复（2026-12-14，含 apikey-review-v33 成立项 + 同类产品差距）
1. mixed 强制 proxy：mixed-in 入站规则置于自定义/国内规则之前强制 outbound=proxy（直连模式 direct），探测/测速不被直连规则骗成假通；无凭据不生成 mixed 入口（绝不匿名开放）；核心日志 level warn 降噪。
2. 看门狗/代次：停止/丢弃 native 关闭加 12 秒停止看门狗（closeService/close 卡死杀 :singbox 自恢复）；启动看门狗与停止看门狗以「未完成」判卡死（completedGen/stoppingGen 完成即清），generation 已推进（新请求排队跑不到）仍杀进程恢复，onDestroy 不取消看门狗；CoreState 条件写 writeIfSession（锁内比对 session，旧会话不覆盖新会话）+ 进程内锁先行、文件锁失败中止不无锁兜底；starting/stopping 不算已停止（waitStopped 不误判）；孤儿核心对账恢复已连接显示。
3. stopService 兜底：前台通道停止失败改 stopService；停止指令前台化失败仍执行停止+stopSelf；前台化/无配置失败不误杀已有更新请求/存活会话。
4. 订阅保护：多订阅（每行一条，source 按 URL 哈希独立替换不互相冲，旧 source=subscription 归第一条）；连接中禁更新订阅、拉取期间连上则取消替换；明文 http 手动更新弹确认、自动更新跳过 http；subscription-userinfo 按订阅存并在导入页展示已用/总量/到期。
5. connecting 禁切：连接中禁切模式/策略组/节点/删组/删节点/选最快；manualDisconnect：断开进行中再点断开/切换只记录断开意图不自动重连；断线重连退避 1/2/4…上限 60 秒，自动重连不弹 VPN 授权框，成功清计数。
6. 运行期探活：60 秒一次，sing-box 经 mixed 入口探测连续 2 次失败故障转移，WireGuard 看握手年龄（>180 秒判死）；WG 磁贴状态结合主进程心跳；ticker 非首页降频 5 秒、流量 10 秒攒批落盘。
7. 导入确认：备份头规则/组、Clash rules 覆盖现有规则/组前弹确认（明示条数/不支持条数/MATCH 目标），取消只导入节点；连接中只导入节点跳过覆盖；粘贴/扫码解析移后台线程。
8. 日志脱敏/sensitive：CoreLog 落盘前脱敏公网 IP 与域名（私网保留）、单条截断 2000、尾读有界 256KB；备份/日志剪贴板标 IS_SENSITIVE（API33+）。
9. ControlAuth 文件令牌：令牌存私有文件+跨进程文件锁（多进程并发首创不生成双令牌），旧 prefs 令牌迁移保留已发 PendingIntent 不失效。
10. Always-on 明示：设置页与 README 明示不要开「始终开启VPN+阻止无VPN连接」（核心卡死系统阻断全部流量且 App 无法自恢复）；开机自启不可靠文案同步。
11. Clash rules 子集：DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/IP-CIDR6/GEOIP,CN/GEOSITE,CN/MATCH 导入（GEOIP/GEOSITE 新 RuleType，核心走 geoip-cn/geosite-cn 规则集），不支持条数明示不静默丢，DOMAIN 精确域名按后缀近似并明示，规则测试标注近似判定。
12. xhttp：核心 libbox.so 实证含 with_xhttp build tag，xhttp/splithttp 传输生成（path/host/mode 校验），xhttp extra 高级参数明确拦截。
13. 分应用 include：双模式（不走VPN排除/只走VPN包含），sing-box allowed 列表与 WireGuard IncludedApplications 双通，include 空选连接前拦截、过滤后为空拒绝建 TUN 防退化全应用，include 模式不带旧排除集。
14. VMess security/dec+/extraUnsupported：未知 security/tls 标记不支持拒绝明文降级（auto 加密写法放行）、aid 非数字报错、未知 type 拦截；dec() 改 URI 百分号解码字面 + 保留，凭据以最后一个 @ 分隔，queryMap 键解码/重复键首个生效/无 = 键保留；导出保留 extraUnsupported（raw 节点加 #QINGFENG-UNSUPPORTED 标记行、生成链接带 qingfeng-unsupported 参数、VMess 带字段），导入恢复仍明确报错不变可连；语义字段映射或拦截一批：HY2 mport/逗号端口段/hop-interval、AnyTLS padding-scheme、TUIC disable-sni、VLESS packet-encoding、SS udp-over-tcp、Clash udp:false、ip-version→domain_strategy、WS ?ed= 早期数据、grpc serviceName 前导斜杠；生成层 require extraUnsupported 为空防御纵深。
15. DNS 一致性：DNS 规则按自定义规则原顺序逐条生成（PROXY/分组→dns-remote 终止匹配、DIRECT 补 keyword、REJECT 先拒），与数据路由首匹配一致不泄漏查询；IPv6 reject 前移到自定义/私网规则之前；DoH 拒 fragment/query、IP 字面量（含 IPv6）DoH/DoT 可用、pin 冒号十六进制归一；混合订阅 Clash+链接行都取；延迟新鲜度 10 分钟过期不参与优选、UDP 节点连接耗时回填、策略组同名节点 name@endpoint 区分（名含 @ 精确优先）、FALLBACK 用最快可达。
16. 版本号单点 AppVersion（CoreRuntime）：gradle/build-manual/UA/设置页/README 全读它，CI 校验一致，manifest 去硬编码版本。
实证：单测 94/94 PASS（新增 V34Test 15 项，V21/V26/V28/V31 同步新语义）、detekt 无 baseline 外新问题、密钥扫描干净、版本号 v3.4 一致；APK v3.4(34) 35MB 签名 v1/v2/v3、zipalign、resources.arsc stored、无 libgojni、tunnel so 4 ABI×3 齐全、42 条目无重复，sha256 014fdcd1b2ff4684ff115b32912fa09d629f0a39ac2293bff06ea85150e1e72d。v3.3 不变量保留：DNS ipv4_only（IPv6 关）/gvisor+endpoint_independent_nat/MTU1500/strict_route/dns hijack+53 兜底/reverse_mapping。
未验证：真机装 v3.4 实际浏览（规则/全局、国内+国外站）仍是首要验证；xhttp 传输真机节点连接、Clash rules 导入后分流效果、分应用 include 真机、运行期探活故障转移、停止看门狗真卡死恢复、多订阅真拉取均待真机；无 sing-box 官方二进制做生成配置 check（xhttp 仅 libbox build tag 实证+单测 JSON 断言）。
