# 清风VPN v3.0 apikey GPT审查报告（2026-12-14）

方法：`~/workspace/scripts/apikey-draft.py free`（model=gpt-5.6-sol）分段送审，提示词要求逐条位置/证据/改法、不夸奖：
- 段1 服务生命周期/TUN：SingBoxService.kt 全文+CoreRuntime.kt 全文（usage 31510 tokens）
- 段2 DNS/配置生成：Protocols.kt:830-1053（5285 tokens；GPT首轮回"未发现可确认缺陷"，遂加清单深挖轮 2b，8606 tokens）
- 段3 连接/断开/探测：MainActivity.kt:860-1290（7460 tokens）
- 段1b 清单深挖轮：SingBoxService+CoreRuntime 假设A-O逐项判定（14228 tokens）
合计 usage ≈67089 tokens。未改任何代码。下文先给核实后成立清单，再给不成立/待证判定，附录为GPT原文。

## 成立问题清单（已逐条对照代码核实）

### P1
1. **断开进行中可叠加新连接，旧断开线程误杀新连接**（段3#1成立）
   位置：MainActivity.kt:877 toggle() 只查 connecting/connected，不查 disconnecting；987 disconnect() 后台线程 stopAllCores()+waitStopped()，回调无 attemptId 校验无条件清 connected/写 CoreState false。
   触发：点断开后6秒等待窗内再点连接→新连接启动，随后旧线程的 ACTION_STOP 停掉新核心，或旧回调清掉新连接状态。doConnect 本身也不查 disconnecting（onActivityResult 授权回调同样直达）。
   改法：disconnecting 期间 toggle/doConnect 拒绝或排队；disconnect 保存操作ID，回调仅ID匹配时改状态。
2. **连接轮询不校验 session，旧核心心跳可冒充新连接成功**（核实段1b-O 时衍生发现，GPT未直接指出）
   位置：MainActivity.kt:1209-1213 poll() 只判 `st.ts>=startTs && st.running`，不比对 CoreState.session；probeProxy 经固定端口18080。
   触发：旧核心仍活（断开未确认/进程重启后状态恢复不一致）时连新节点→旧心跳 running=true 立即命中→经旧核心 SOCKS 探测通过→界面报新节点已连接，新节点实际可能不通。
   改法：启动时生成 attempt/session 标识传入服务，poll 只认本 session 的 running；或连接前确认旧核心已停（与第1条同修）。
3. **native 启动卡死时断开最长排队45秒**（段1b-K成立，条件性）
   位置：SingBoxService.kt:404-415 ACTION_STOP 入 coreExecutor 串行队列；437-450 看门狗45秒杀进程。
   触发：启动卡在 startOrReloadService 且 TUN 已建时点断开→停止任务排队，TUN/前台通知残留、流量黑洞，直到看门狗杀 :singbox 进程。
   改法：停止请求发现启动已超阈值未完成时直接杀核心进程，不等45秒。

### P2
4. **notifyDefaultInterface 并发乱序**（段1b-B成立）：SingBoxService.kt:276-292 回调线程与临时 Thread 并发调用，335-371 lastNotifiedInterface 读写无同步，旧网络通知可后写覆盖新网络。改法：串行化到单线程执行器，通知前复核仍是当前默认网络。
5. **心跳不查核心健康，假 running**（段1b-D成立）：SingBoxService.kt:540-544 心跳只看 generation 就续写 running=true；核心内部失效但进程活着时界面持续显示已连接。改法：续写前查可验证健康信号（如 CommandServer/TUN 状态），无信号则缩短新鲜度窗口并靠探测对账。
6. **网络回调注册失败后本轮连接内无重试**（段1#2成立）：SingBoxService.kt:289-292 注册抛错只主动通知一次，之后换网核心收不到默认接口变更（下轮连接 startDefaultInterfaceMonitor 会重试）。改法：有界重试注册，失败持续落日志/上报。
7. **mixed 入口18080无认证，同机其他App可绕分应用排除**（段2b-C成立）：Protocols.kt:963-964 listen 127.0.0.1 无 users 认证；被排除的App主动连该 SOCKS 即可走代理（规则模式仍受路由规则约束）。改法：每会话随机凭据+probe 带凭据，或探测后关闭入口。
8. **引导DNS明文UDP直连**（段2b-A成立，范围修正）：Protocols.kt:863-864 dns-direct 无 detour UDP（默认223.5.5.5或用户 plainFirst），969 default_domain_resolver、1013 outbound domain_resolver、880/892 DoH/DoT domain_resolver 全指向它。全局模式下节点域名/DoH主机名仍明文UDP解析：泄漏节点域名、被污染/阻断则连不上；用户选Cloudflare/Google预设时 dns-direct=1.1.1.1/8.8.8.8 UDP直连在国内易被劫持。业务域名不走此路（final=dns-remote经代理），非全量泄漏。改法：引导解析单独建模并在UI明示；优先用IP节点或加密引导。
9. **多DNS只有第一个生效**（段2b-其他3成立）：Protocols.kt:852 plainFirst 只取逗号列表首个；MainActivity dnsValue 预设 "1.1.1.1, 1.0.0.1" 第二个永不进配置，无备用效果。改法：生成多个DNS server或UI只许填一个。
10. **规则"直连+指向策略组"时组覆盖直连**（段2b-其他2成立）：Protocols.kt:920-924 先判 group 后判 DIRECT；MainActivity:1800-1813 动作与组两个 spinner 独立可选。REJECT+组则是拒绝优先，语义不一致。改法：动作权威，DIRECT/REJECT 时忽略并清理 group。
11. **规则组出站解析失败回退主节点**（段2b-H部分成立）：Protocols.kt:920-924 组不在 groupOutbounds 时静默走 proxy；MainActivity:1170-1180 有日志提示"按普通动作走"，但界面无提示，用户以为走指定组。改法：连接前界面明示或报错。
12. **SNI缺失且server为IP时TLS校验必失败，导入不拦截**（段2b-E有条件成立）：Protocols.kt:979 server_name=sni.ifEmpty{server}；unsupportedReason 不要求 trojan/hy2/tuic/anytls/reality 填 sni。server为域名时回退正确；IP+域名证书、Reality dest不含该名时握手失败且报错不指向SNI。改法：导入/连接前对IP节点无SNI告警。
13. **extractRuleSets无条件执行**（段1b-E成立）：SingBoxService.kt:467-468 每启动必跑，548-560 asset缺失抛错→全局模式（不用规则集）也启动失败；每启动全量读+哈希约97KB（小，性能可忽略）。改法：按配置是否引用规则集决定提取，缺失区分必需/可选。
14. **stopCoreLocked 带session时无条件写状态**（段1b-J有条件成立）：SingBoxService.kt:610-613 session!=null 跳过owner校验；旧服务实例启动失败终态可覆盖新实例 running=true（新实例心跳10秒内自愈，窗口内 ticker 可能误判断开）。改法：带session也校验当前owner。
15. **CoreState跨进程写无锁**（段1b-O成立）：CoreRuntime.kt:78-96 @Synchronized 只锁进程内，主进程与:singbox 并发写靠rename last-writer-wins；与第1/2条同源。改法：状态单写者（只服务进程写，主进程改发Intent）或跨进程文件锁。
16. **probeProxy 以3xx判成功**（段3#2弱成立，降级）：MainActivity.kt:1261-1272 code in 200..399；https端点3xx仍证明出站通，风险仅 http 兜底端点被出口门户302假阳性。改法：generate_204 只认204。

### P3/部分成立
17. 过期启动 srv.start() 后 return 不丢弃 CommandServer（段1b-H）：SingBoxService.kt:497-502，靠下一轮启动495行或排队停止任务清理，残留窗口小。
18. 无config/前台化失败无条件写 running=false 覆盖现有状态（段1b-F）：SingBoxService.kt:421-431；服务 exported=false 且Main只发带config/ACTION_STOP，触发面窄。
19. allowed列表全添加失败退化全应用VPN（段1b-M）：SingBoxService.kt:161-164 只记日志；当前配置不生成 include_package，此分支不可达，属防御性缺口。
20. CoreLog.read()无锁可能读到轮转中不完整日志（段1b-I部分）：CoreRuntime.kt:44-49；轮转全量readLines有512KB上限，内存指控不成立。
21. REJECT域名DNS仍外查（段2b-D部分）：Protocols.kt:915-916 hijack-dns 在自定义规则前，dns rules未同步REJECT，拒绝域名仍向dns-remote（经代理）暴露查询。
22. split=false 时国内DNS经代理、连接直连，CDN解析不一致（段2b-I）：Protocols.kt:911-912,949-950,935-936；UI已明示分流DNS开关，属设计取舍，慢/境外CDN为条件后果。

## 不成立（对照代码驳回）
- 段1#1 硬编码DNS 172.19.0.2：Protocols.kt:954 TUN地址固定172.19.0.1/30，.2为同/30对端，与自家配置生成一致，非地址不匹配。仅地址改动时需同步，属脆弱点非现行bug。
- 段1#3 空接口通知致持续无网：无网络时通知空接口是正确语义，网络恢复由已注册回调 onAvailable 重新通知；需与注册失败叠加才成立（已并入第6条）。
- 段1#4/段1b-N 排除列表添加失败被吞：addDisallowedApplication 失败主因是包已卸载（排除列表残留），中止建隧道反而让残留排除项卡死连接；本App包名不会NameNotFound。GPT改法有害，不采。
- 段1b-C tunFd并发双关：stopCoreLocked 只在 coreExecutor 跑，openTun 发生在 executor 阻塞于 native 启动期间，停止任务无法与之并发；onDestroy/onRevoke 均排队executor。实际并发路径不存在。
- 段1b-G completedGen看门狗失真：任务FIFO串行，高代次不可能先于低代次完成；B排队时看门狗杀进程是既定硬超时设计。
- 段2b-B 同IP即泄漏：路径不同（直连UDP vs代理TCP），GPT自判不成立。
- 段2b-D lanBypass覆盖自定义规则/全局泄漏：自定义规则在lanBypass之前不被覆盖；局域网绕过是UI明示开关（MainActivity:1980默认开），非缺陷。
- 段2b-J hosts子域名不命中：hosts为精确映射，GPT自判不成立。
- 段2b-L DIRECT模式实际走代理：final=direct、dnsDetour=null，出站存在不等于被选中；且Main在DIRECT模式根本不启动核心。
- 段2b-其他1 不支持传输静默降级：MainActivity:1163 连接前 unsupportedReason 已拦截xhttp/kcp/未知传输，组出站1178同样拦截，transport else分支当前不可达。
- 段2b-其他4 hosts非法静默丢弃：添加时校验（MainActivity:1699）+hostMappings过滤（1681-1686）双重把关，build内filter为冗余防御。

## 待证（代码无法判定，需真机/核心版本证据）
- 段1b-A getInterfaces含TUN接口致核心选VPN接口回环：SingBoxService.kt:208-247未过滤TRANSPORT_VPN；核心是否据此选默认出站取决于libbox实现，需对照官方SFA或真机日志。
- 段1b-L serviceStop与ACTION_STOP双路径对账：主进程ticker已对账CoreState，暂无不一致证据。
- 段2b-F MTU9000黑洞、G IPv6泄漏、K HY2 server_ports/TUIC zero_rtt/AnyTLS uTLS字段schema：需固定libbox版本逐协议真机校验，字段外观不构成证据。

## 附录：GPT原文

### 段1（生命周期/TUN）
 【严重级 P1】【位置 SingBoxService.kt:141-142 openTun】【证据】`if (dnsList.isEmpty() && dnsMode != Libbox.DNSModeDisabled) { builder.addDnsServer("172.19.0.2") }`【触发场景】核心 DNS 模式启用但未提供 DNS 地址时，系统把 DNS 发往硬编码的 `172.19.0.2`。TUN 地址由 `options.inet4Address` 决定，代码没有保证网关就是该地址；地址不匹配时 DNS 解析失败，表现为 VPN 已连但无法访问域名。【改法】不要硬编码网关。确认 sing-box 对空 DNS 列表的预期行为；若必须提供地址，应从实际 TUN 配置推导并验证可达。

【严重级 P1】【位置 SingBoxService.kt:289-292 startDefaultInterfaceMonitor】【证据】`onFailure { networkCallback = null ... Thread { notifyDefaultInterface() }.start() }`【触发场景】网络回调注册失败后只主动通知一次；之后发生换网时核心收不到默认接口变更，仍通过旧接口拨号，导致连接中断或无网。【改法】注册失败时安排有界重试，或用其他可靠机制持续监控网络变化；不能将一次通知当作监控已启动。

【严重级 P1】【位置 SingBoxService.kt:351-357 notifyDefaultInterface】【证据】`if (name.isNullOrEmpty() || net == null) { ... l.updateDefaultInterface("", -1, false, false) }`【触发场景】系统暂时没有可用默认网络时，将空接口通知核心；之后若网络回调因注册失败、丢失或系统未再次触发，核心会持续使用空接口状态，导致无法联网。【改法】保留并重试获取默认接口，确认核心对空接口通知的语义；网络恢复时应确保重新通知。

【严重级 P2】【位置 SingBoxService.kt:162-168 openTun】【证据】`runCatching { builder.addAllowedApplication(pkg) }.onFailure { ... }` 和 `runCatching { builder.addDisallowedApplication(pkg) }.onFailure { ... }`【触发场景】包名无效、应用卸载或系统拒绝添加时异常被吞掉，VPN 仍建立。允许列表模式可能实际少代理应用；排除列表模式可能把本应绕过的应用纳入 VPN，形成流量绕过或错误代理。【改法】分应用规则添加失败时中止建隧道并报告错误；不要以不完整规则继续连接。

### 段2首轮（DNS/配置）
未发现可确认的真实缺陷。未将依赖 libbox 语义但无法从代码证实的疑点列为问题。

### 段3（连接/断开/探测）
 【严重级 P1】【位置 MainActivity.kt:877-880 toggle；987-1000 disconnect】【证据 原代码片段】`toggle()` 只检查 `connecting`、`connected`，不检查 `disconnecting`；断开线程稍后无条件执行 `stopAllCores()`，回调也无 attemptId 校验。【触发场景】用户断开后、`waitStopped()` 尚未结束时再次点击连接：新连接可能启动，随后旧断开线程停止新核心并将其状态清为断开。【改法】`disconnecting` 期间拒绝连接操作；断开开始时保存操作 ID，回调仅在 ID 仍匹配时更新状态。确保旧停止操作不会作用于新连接。

【严重级 P2】【位置 MainActivity.kt:1261-1275 probeProxy】【证据 原代码片段】`code in 200..399` 将重定向响应也判为探测成功。【触发场景】出口返回 HTTP 3xx（例如需要登录或被门户拦截）时，探测返回 `true`，界面显示已连接，但用户访问目标服务仍可能不可用。【改法】只接受预期的成功响应（例如 204；按探测端点分别校验响应），不要把任意 3xx 当作出站可用。

### 段1b清单深挖
 以下按给出的行号审查。**[待证]**表示代码能证明存在条件或竞态，但其对 libbox 内部行为的影响无法仅凭这段代码确认。

### 假设逐项判定

**A. 成立（风险成立；核心是否因此回环[待证]）**  
- **位置/证据：** `getInterfaces()` 第 224–247 行只过滤 `!ni.isUp || ni.isLoopback`，没有排除 VPN/TUN；第 208–222 行还将 `allNetworks` 中的接口信息写入 `netInfo`，未过滤 VPN 网络。  
- **触发场景：** TUN 接口已启用并被系统列出时，它可能进入返回列表；核心若将其选作默认出站接口，可能导致回环。  
- **改法：** 依据 `TRANSPORT_VPN` 或可靠的 TUN 接口标识排除 VPN 接口；并验证 libbox 的接口选择策略。**是否会选中并形成回环[待证]。**

**B. 成立**  
- **位置/证据：** 第 276–280 行网络回调可调用 `notifyDefaultInterface()`；第 288、292 行另起临时线程调用；第 335–371 行读写 `lastNotifiedInterface`，没有同步或原子保护。  
- **触发场景：** 两次通知并发时，较旧网络的调用可能较晚写入缓存并通知 listener，覆盖较新网络的通知。  
- **改法：** 将网络状态采集、去重和通知串行化到单线程执行器；通知前校验网络仍为当前默认网络。

**C. 成立（并发访问成立；双重关闭的实际结果[待证]）**  
- **位置/证据：** 第 62–178 行 `openTun()` 可由平台回调执行并读写 `tunFd`；第 459 行说明启动任务在 `coreExecutor` 上运行；第 599–605 行停止任务关闭并清空同一 `tunFd`。`tunFd` 本身无同步保护。  
- **触发场景：** 若 `openTun()` 回调与停止任务并发，停止可在新 fd 赋值前后关闭旧 fd 或新 fd。是否发生“fd 复用误关”取决于回调时序与底层 fd 生命周期。  
- **改法：** 对建立、替换、关闭 TUN 使用同一把锁或串行化机制；确认 libbox 回调是否保证与服务停止串行。

**D. 成立**  
- **位置/证据：** 第 540–544 行心跳循环仅检查 `heartbeatGen` 和 `generation`，随后直接写 `running=true`；没有检查 CommandServer、TUN 或核心健康状态。  
- **触发场景：** 核心内部已失效但 Android 进程和心跳线程仍存活时，心跳持续刷新“运行中”状态。  
- **改法：** 用可验证的核心健康信号决定是否续写 running；若没有可靠信号，避免将心跳新鲜度等同于核心存活。

**E. 成立**  
- **位置/证据：** 第 467–468 行每次启动都调用 `extractRuleSets()`；第 548–560 行每次都读取两个 asset 并计算哈希；第 554 行 `assets.open()` 失败会抛异常，且该异常进入第 515–529 行启动失败处理。  
- **触发场景：** asset 缺失或读取失败时，即使当前配置不使用规则集，启动仍会失败。  
- **改法：** 按配置是否引用规则集决定是否提取；asset 缺失时明确区分必需与可选规则集，并缓存或避免重复计算哈希。

**F. 成立（状态误写成立；是否停止现有服务受 `stopSelfResult` 约束）**  
- **位置/证据：** 第 421–425 行前台化失败时无条件写入 `running=false`；第 427–431 行无配置时同样写入 false。写入前没有校验现有 session。  
- **触发场景：** 已有连接时收到无配置或前台化失败的启动请求，状态可能被覆盖成失败；`stopSelfResult(startId)` 是否停止 Service，还取决于是否已有更新的 startId。  
- **改法：** 先校验请求与当前 session/代次；失败状态仅写入本请求拥有的 session，避免覆盖现有连接状态。

**G. 成立**  
- **位置/证据：** 第 43 行 `completedGen` 是共享的单个最大完成代次；第 445 行看门狗用 `completedGen < myGen` 判断超时；第 531 行任一任务完成都会执行 `completedGen = myGen`。  
- **触发场景：** A 卡在 native 调用、B 已排队时，B 的看门狗仍可能因 `completedGen < B` 杀进程；反过来，若 B 在队列中而更高代次先被标记完成，较低代次的值也可能使其他代次的检测失真。  
- **改法：** 用按代次记录的完成状态；看门狗在判定时同时确认该代次仍是当前代次，且启动任务已实际开始。

**H. 成立**  
- **位置/证据：** 第 497–500 行先创建并启动 `srv`，再检查 generation；过期分支第 501–502 行直接返回，没有关闭或丢弃 `srv`。  
- **触发场景：** 代次在 `srv.start()` 期间变化，旧 CommandServer 已启动但残留；下一轮只能在第 495 行尝试清理它。  
- **改法：** 过期返回前调用 `discardServerLocked()`，并按需要清理该次启动建立的 TUN。

**I. 成立**  
- **位置/证据：** 第 26–38 行写日志时尝试加文件锁；第 44–49 行 `read()` 直接 `readLines()`，不加锁；第 31 行轮转也用 `readLines()` 全量读取。  
- **触发场景：** 读取与写入/轮转同时发生时，读者可能看到不完整内容；文件异常膨胀时，轮转会把全文件读入内存。  
- **改法：** `read()` 也使用同一文件锁；轮转改为有界读取尾部，避免全量装入内存。

**J. 成立**  
- **位置/证据：** 第 610–613 行条件以 `session != null` 作为直接写状态的充分条件；旧实例调用带 session 的 `stopCoreLocked(error, session)` 时不会检查当前状态是否已属于新实例。  
- **触发场景：** 旧实例的错误终态写入发生在新实例写入 `running=true` 之后，会覆盖新状态。  
- **改法：** 即使传入 session，也先确认当前状态 owner 与待写 session 匹配；不能仅凭“有 session”跳过 owner 校验。

**K. 成立（条件性成立）**  
- **位置/证据：** 第 404–415 行 `ACTION_STOP` 先前台化，再把停止任务提交给单线程 `coreExecutor`；第 437–450 行 native 启动超过 45 秒才由看门狗杀进程。  
- **触发场景：** 队列前面的启动卡在不可中断的 native 调用时，停止任务会排队等待；停止通知和 TUN 清理不能及时执行，直到任务返回或看门狗杀进程。  
- **改法：** 为停止设置独立的超时恢复路径；native 调用卡死时确保能及时终止核心进程，而不是仅依赖队列尾部任务。

**L. 待证**  
- **位置/证据：** `handler.serviceStop()` 第 380–390 行递增 generation；`ACTION_STOP` 第 404–415 行也递增 generation。代码能证明两条停止路径都会使旧代次失效，但没有主进程 ticker/断开对账代码。  
- **触发场景：** 核心请求停止与用户停止请求先后到达时，代次会多次变化；是否造成主进程状态或断开流程不一致，不能由本段代码判定。  
- **改法：** 补充主进程对账代码后确认；统一停止请求的状态机和代次归属，并测试两条停止路径并发时的状态收敛。

### 其他真实缺陷

**M. 成立：允许列表添加失败被吞掉，可能让配置退化为全应用 VPN**  
- **位置/证据：** 第 154–160 行检查过滤后的 `allowed` 非空；但第 161–164 行对每个 `addAllowedApplication()` 的异常只记录日志并继续。  
- **触发场景：** 所有允许应用添加都失败时，没有任何 allowed application，Builder 可能建立不受预期分应用限制的 VPN；该退化行为需以 Android Builder 语义验证，但异常被吞后继续建 TUN 是确定的。  
- **改法：** 至少一个允许应用添加失败就拒绝建立，或确认最终实际允许集合非空。

**N. 成立：排除列表添加失败被吞掉，应用可能未被排除**  
- **位置/证据：** 第 165–169 行对 `addDisallowedApplication()` 失败只记日志、不终止启动。  
- **触发场景：** 本 App 或用户指定排除应用添加失败时，VPN 仍继续建立，实际分应用行为与预期不符。  
- **改法：** 对关键排除项失败采取失败关闭策略；至少确保本 App 被排除，否则不要启动。

**O. 成立：CoreState 的同步不是跨进程同步**  
- **位置/证据：** 第 78 行 `@Synchronized` 只保护当前进程内调用；第 83–96 行不同进程仍会各自写临时文件并 rename 到同一目标文件。  
- **触发场景：** 主进程与 `:singbox` 并发写状态时，最后完成 rename 的写入覆盖另一方状态；原子 rename 只能避免读到半文件，不能避免写入竞争。  
- **改法：** 使用跨进程锁保护读改写，或让状态仅由一个进程拥有，其他进程通过 IPC/消息请求更新。**这些进程间写入是否在当前调用路径实际并发，需结合主进程代码确认。**

### 段2b清单深挖
以下只依据给出的 **Protocols.kt:830–1053**。未提供实际 libbox/sing-box 版本、`normalized()`、VPN 生命周期及 Android 路由配置；涉及这些语义的结论标 **[待证]**。生成了某字段，不等于已证明核心按预期执行。

## A. dns-direct 明文解析及全局模式泄漏

**判定：配置事实成立；泄漏范围、污染后果有条件成立；DoH/DoT 引导解析路径[待证]。**

- **位置与证据**
  - **863–864**：`"type", "udp"`、`"tag", "dns-direct"`、`plainFirst ?: "223.5.5.5"`，没有设置 `detour`。
  - **969**：`"default_domain_resolver", "dns-direct"`。
  - **1013**：节点出站统一设置 `"domain_resolver", "dns-direct"`。
  - **880、892**：DoH/DoT 设置 `"domain_resolver", "dns-direct"`。
- **触发场景**
  - 节点 `server` 为域名、需要解析且未命中缓存时，配置明确要求使用 `dns-direct`；若该 UDP DNS 受阻或被污染，可导致节点连接失败。
  - 全局模式没有改变这些设置，所以“全局代理”并不代表节点引导 DNS 加密或经代理。
  - **[待证]** DoH/DoT 已配置 `detour="proxy"` 时，目标域名究竟由该 DNS transport 的 `domain_resolver` 解析，还是由被选中的出站处理，需核对实际核心版本；不能仅凭字段断言一定发出 UDP 查询。
- **改法**
  - 将“节点引导 DNS”和“业务 DNS”单独建模，明确明文例外；需要隐私保护时使用可独立连接的加密引导 DNS，避免依赖代理自身形成解析环。
  - 用冷缓存抓包核验节点域名、DoH/DoT 域名各自路径，不要把全部业务域名都归入此结论。

## B. plainDns 让直连与远程 DNS 使用同一 IP

**判定：同 IP 成立；据此认定语义混乱或国外查询泄漏，不成立。**

- **位置与证据**
  - **864**：`dns-direct.server = plainFirst`。
  - **896–898**：未设置 DoH/DoT 时，`dns-remote` 为 TCP，同样使用 `plainFirst`，非 DIRECT 模式设置代理 detour。
  - **911–912**：split 时 `geosite-cn → dns-direct`。
- **触发场景**
  - RULE、`split=true`、设置 `plainDns` 且没有 DoH/DoT：国内查询直连 UDP，其他查询经代理使用 TCP，目标 DNS IP 相同。
- **不成立原因（一句话）**
  - DNS 服务器地址相同不代表网络路径相同，代理内的 TCP 查询不能仅因目标同 IP 就认定为直连泄漏。
- **改法**
  - 分开提供“直连 DNS”和“代理 DNS”设置；明确同一解析服务仍可关联查询，且用户 DNS 必须支持 TCP，否则远程解析可能失败。

## C. mixed 无认证绕过分应用排除、断开残留

**判定：无认证及可作为分应用旁路成立；断开后残留[待证]。**

- **位置与证据**
  - **963–964**：`type=mixed`、`listen=127.0.0.1`、`listen_port=18080`，未生成认证配置。
  - **967**：非 DIRECT 模式的最终出站为 `"proxy"`。
- **触发场景**
  - 同设备其他 App 能访问该 loopback TCP 端口，主动使用 HTTP/SOCKS 代理；被 VPN 分应用排除不等于禁止访问本地代理。
  - GLOBAL 下可借此走代理；RULE 下仍受路由规则约束，不是所有请求必然代理。
  - **[待证]** VPN 断开是否残留监听，取决于服务是否关闭核心，这段代码无法证明。
- **改法**
  - 不需要时禁用 mixed；需要时使用当前核心支持的认证方式及每会话随机凭据，不要把 loopback 当作 App 身份隔离。
  - 补测 disconnect、异常退出、重连时端口是否释放。

## D. hijack、自定义规则、lanBypass 顺序

**判定：顺序成立；“DNS 必先解析”和“lanBypass 覆盖自定义规则”不成立；全局私网直连成立。**

- **位置与证据**
  - **915–916**：`sniff → protocol=dns/action=hijack-dns`。
  - **917–932**：随后生成自定义规则，仅 RULE 模式。
  - **933**：`if (lanBypass) ... ip_is_private=true → direct`，没有模式限制。
  - **935–936**：最后是 CN 规则。
- **触发场景**
  - App 发出可被识别的 DNS 请求时，先交给内部 DNS；**907–913** 的 DNS 规则没有同步自定义 REJECT/DIRECT 策略，所以被拒绝域名仍可能先向 DNS 服务暴露。
  - 这不代表每个被拒连接都先解析：缓存、直接携带域名的代理请求等场景不同。
  - GLOBAL 且 `lanBypass=true` 时，匹配私网地址的连接直连；是否违背“全局”取决于产品是否明确保留 LAN 例外。
- **不成立原因（一句话）**
  - 在常规首个终结规则生效的语义下，自定义路由位于 LAN 规则之前，已匹配的自定义规则不会再被后面的 LAN 规则覆盖。
- **改法**
  - 如要求拒绝域名不外查，应在 DNS 层同步阻断策略。
  - 明确“全局含 LAN 例外”的 UI 语义，或在 GLOBAL 下禁用该例外。
  - 未命中自定义规则后才落入 LAN 规则，不要误报为覆盖。

## E. 缺省 SNI 导致 TLS / Reality 失败

**判定：有条件成立，不是所有缺省 SNI 都失败。**

- **位置与证据**
  - **979–980**：`server_name = n.sni.ifEmpty { n.server }`、`insecure=n.insecure`。
  - **989–990**：Reality 参数。
  - **1028、1040、1047、1049**：这些协议共用 `tls()`。
- **触发场景**
  - `server` 为 IP、证书只有域名 SAN、`insecure=false`：按 IP 校验证书会失败。
  - `server` 为域名但并非证书覆盖名称，也会失败；若证书覆盖该域名，或包含对应 IP SAN，则不能断言失败。
  - Reality 回退的名称若不被服务端接受，握手可能失败；服务端允许名称不可由本段代码确定。
- **改法**
  - 导入和编辑时提示 IP 节点填写正确 SNI；Reality 缺少所需名称时阻止保存或明确告警。
  - 不要通过自动开启 `insecure` 修复。

## F. MTU=9000 导致黑洞

**判定：[待证]；固定高 MTU 是兼容性风险，不足以证明故障。**

- **位置与证据**
  - **843**：`TUN_MTU = 9000`。
  - **955**：`.put("mtu", TUN_MTU)`。
- **触发场景**
  - TUN 大包在具体协议/网络路径上未正确分段或处理 PMTU，且 ICMP Packet Too Big 等反馈失效时，可能出现小请求正常、大传输卡住。
  - TUN MTU 不等于外层链路直接发送同尺寸数据包；还取决于 mixed 栈、代理协议和核心实现。
- **改法**
  - MTU 可配置，提供较低值作排障；用 TCP/UDP、IPv4/IPv6、大传输和丢弃 ICMP 的网络分别复现后决定默认值。

## G. prefer_ipv4 + IPv6 TUN + strict_route

**判定：不能推出 IPv6 泄漏；v6-only 不可达[待证]。**

- **位置与证据**
  - **951**：`strategy="prefer_ipv4"`。
  - **954**：配置 IPv6 TUN 地址。
  - **960**：`strict_route=true`。
- **触发场景**
  - IPv6 是否捕获、是否绕过 VPN，取决于 Android 建立的实际路由、排除配置及核心实现。
  - IPv6-only 目标是否可达，还取决于 AAAA 处理、代理 IPv6 能力及出口网络。
- **不成立原因（一句话）**
  - “优先 IPv4”不等于“只允许 IPv4”，配置 IPv6 地址也不等于存在绕过 VPN 的 IPv6 路径。
- **改法**
  - 明确 IPv6 支持/阻断策略，测试 AAAA-only、IPv6 字面量、双栈及 DNS 实际出口；不能仅改 DNS strategy 当作防泄漏修复。

## H. 不存在的规则组静默回退 proxy

**判定：成立，但 DIRECT/REJECT 有例外。**

- **位置与证据**
  - **920–924**：REJECT 优先；组名存在才使用 `group:*`；否则 DIRECT 走 direct，其余走 proxy。
- **触发场景**
  - 非 DIRECT/REJECT 规则带非空组名，但该组不在 `groupOutbounds`，生成时静默改走主节点。
- **改法**
  - 非空组名不存在时返回明确配置错误，包含规则与组名；不要静默改变出站策略。

## I. split=false 时国内 DNS 经代理、连接直连

**判定：路径不一致成立；性能/可达性后果有条件成立。**

- **位置与证据**
  - **911–912**：只有 `split=true` 才生成国内 DNS 分流。
  - **949–950**：RULE 下 DNS final 为 `dns-remote`。
  - **935–936**：国内域名/IP 路由仍直连。
- **触发场景**
  - RULE、`split=false`，域名匹配 `geosite-cn` 且没有更早自定义规则：DNS 经代理，连接直连；远端 DNS 可能返回不适合直连出口的 CDN 地址。
- **改法**
  - 明确告知关闭 DNS 分流不会关闭路由分流；提供与直连路由一致的 DNS 策略。
  - 不应把“境外 CDN、慢、不可达”当作必然结果。

## J. hosts 不匹配子域名

**判定：精确匹配成立；作为标准 hosts 缺陷不成立。**

- **位置与证据**
  - **904–905**：按 hosts 键生成 `predefined`。
  - **908–909**：DNS 规则使用 `domain`，不是 `domain_suffix`。
- **触发场景**
  - 配置 `example.com` 后查询 `a.example.com`，不会因父域名 hosts 项自动命中。
- **不成立原因（一句话）**
  - hosts 本来就是主机名到地址的精确映射，不承诺递归覆盖子域名。
- **改法**
  - UI 明示精确匹配；如需通配，应设计独立功能并核对核心支持，不能仅把外层规则改成 `domain_suffix` 就保证内部 hosts 返回映射。

## K. HY2 端口范围、TUIC 0-RTT、AnyTLS uTLS schema

**判定：整体[待证]；不能根据字段外观认定启动失败。**

- **位置与证据**
  - **1036–1037**：端口范围归一为 `"443:8443"` 等字符串数组。
  - **1046**：字段为 `"zero_rtt_handshake"`，并非 `"zero_rtt"`。
  - **984–985、1049**：AnyTLS 可能携带通用 TLS 中的 `utls`。
- **触发场景**
  - 实际核心版本不支持相应字段、协议或字段组合，才可能出现解析错误、启动错误或运行时失败。
  - 冒号端口范围本身不能作为 schema 错误证据；uTLS 在 QUIC 类协议上的适用性也需单独核对。
- **改法**
  - 固定实际核心版本，逐协议用真实核心做配置校验和启动测试；分别测字段缺省与开启。
  - 不臆造 libbox 校验接口，也不把未知字段一概描述成必然启动失败。

## L. DIRECT 仍生成 proxy，是否实际走代理

**判定：生成冗余代理成立；因此实际走代理不成立；DNS 明文取决于配置。**

- **位置与证据**
  - **943–944**：始终构建主节点及组出站。
  - **861**：DIRECT 下 `dnsDetour=null`。
  - **917、934**：不生成自定义和 CN 路由。
  - **967**：最终出站为 direct。
  - **949–950**：无 DoH/DoT 时 DNS final 为 dns-direct，否则 dns-remote。
- **触发场景**
  - DIRECT 下正常连接没有由本段生成的规则导向 proxy；配置了 DoH/DoT 时，是加密 DNS 直接连接，并不因无 detour 就变成明文。
  - 未配置加密 DNS 时使用明文 UDP，这是当前直接模式策略。
- **不成立原因（一句话）**
  - 出站存在不等于被选中，DIRECT 的最终路由与 DNS detour 均没有指向 proxy。
- **改法**
  - DIRECT 不生成无用代理和组出站，减少无关配置导致核心校验失败的风险；单独说明直接模式 DNS 隐私策略。

---

## 其他缺陷

### 1. 不支持的传输静默降级为无 transport

**判定：成立；具体可受影响输入范围需核对 `normalized()`。**

- **位置与证据**：**1006**：`else -> null // tcp / xhttp 等...直连 TCP`；**1019、1025、1029** 仅非空时添加 transport。
- **触发场景**：不支持的 `xhttp` 或拼错的 network 保留到此处，节点需要该传输却生成无 transport 的配置，连接失败且错误原因被隐藏。
- **改法**：明确白名单；只有合法的原生 TCP 可返回 null，不支持的传输应报错。

### 2. 有效组名会覆盖 DIRECT 动作

**判定：成立；是否符合产品设计需确认。**

- **位置与证据**：**920–924**：REJECT 后先判断组名，DIRECT 只在最后分支判断。
- **触发场景**：规则动作改为 DIRECT，但残留有效 `group`，实际生成 `outbound="group:..."`，不是 direct。
- **改法**：若动作是权威语义，应先处理 DIRECT/REJECT；只在“代理/指定组”动作下读取 group，并清理冲突状态。

### 3. 多个普通 DNS 只有第一个生效

**判定：成立。**

- **位置与证据**：**852**：`split(",")?.firstOrNull()`；**864、897** 只使用 `plainFirst`。
- **触发场景**：用户填写多个有效 DNS，首个不可用时，后续地址没有进入生成配置，不具备任何备用效果。
- **改法**：若仅支持一个，禁止列表输入；若支持多个，应明确实现选择或故障处理策略，不能暗示列表天然提供回退。

### 4. 非法 hosts 被静默丢弃

**判定：成立。**

- **位置与证据**：**901**：`dnsOpt.hosts.filter { ... == null }`，没有报错或返回被丢弃项。
- **触发场景**：hosts 配置不合法时，构建仍成功，该域名转向普通 DNS；用户以为已固定解析地址，实际没有生效。
- **改法**：构建前返回逐项错误；若允许部分成功，必须明确展示未生效项，不能静默过滤。

