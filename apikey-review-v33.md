# 清风VPN v3.3 apikey GPT审查报告（2026-12-14）

方法：`~/workspace/scripts/apikey-draft.py free`（model=gpt-5.6-sol）分批送审，VPN专家对抗式提示词（只找残留问题、逐条位置/证据/触发/改法/置信度）：
- 段1 服务生命周期/TUN/状态：SingBoxService.kt 全文 + CoreRuntime.kt 全文（usage 16608 tokens，回4条）
- 段2 协议解析/校验：Protocols.kt:1-746（13811 tokens，回1条，偏浅）
- 段2b 解析深挖：Protocols.kt:1-854 + A–O 假设清单逐项判定（56674 tokens）
- 段3 序列化/配置生成：Protocols.kt:748-1131（9811 tokens，回5条）
合计 usage ≈96904 tokens。未改任何代码。

脱敏：送审前扫描三文件，无硬编码节点凭据/密钥（只有 password/uuid 等字段名、公共 DNS 与规则集 URL）；发送时另做兜底替换（带凭据 URL 形态、UUID 形态 → 占位符）。注意：段2b/段3 代码里 `"vless://$uuid@..."` 这类模板被兜底替换成 `<redacted>@`，GPT 把它误报为「导出链接硬编码占位符」，已在下文判不成立。

下文每条标注我的核实判定（对照当前代码 + MainActivity 调用方 + TEST-REPORT 实证），附录为 GPT 原文。

## 成立问题清单（已逐条对照代码核实）

### P1
1. **正常停止进入 native 后卡死无看门狗**（段1#2成立）
   位置：SingBoxService.kt:364-378 discardServerLocked 同步 closeService()/close()；启动看门狗在 startCoreLocked finally（630-633）随代次完成取消；ACTION_STOP 的卡死杀进程（475-488）只覆盖「启动执行中未完成」（executingGen 只在 startCoreLocked 设置，停止任务不设）。
   触发：核心正常运行后断开，closeService/close 任一 native 调用不返回。
   后果：coreExecutor 永久阻塞，后续连接/停止/onDestroy 清理全排队；stopForeground 在阻塞点之后，前台通知残留。缓解因素：stopCoreLocked 先关 TUN fd（714-720）再关核心，流量黑洞风险低于启动卡死；但重连通道死透，只能杀进程/强停 App。
   改法：停止/丢弃路径加操作级超时看门狗（独立线程盯停止任务完成标记，超时杀 :singbox 进程），与启动看门狗同构。

### P2
2. **代次检查与状态写入不原子，旧会话可短暂覆盖新会话状态**（段1#1成立，严重度下调：GPT 标 P1，实测影响面更小）
   位置：SingBoxService.kt:606-612（查 generation 后写 running）、643-655 心跳、725-733 stopCoreLocked 先 read owner 再 write；CoreRuntime.kt:178-200 write 只串行化落盘不验代次。
   核实：竞态窗口真实存在（主线程 onStartCommand 增代次写 starting 与 executor/心跳线程写状态之间无共同锁）。但主进程 poll（MainActivity.kt:1276-1279）严格校验 session 后缀，旧 running 冒充不了新连接成功；新启动任务排在 executor 队列随后会重写自己状态。实际后果限于：ticker/磁贴等只看 isAlive 的地方（MainActivity.kt:165/184/267/986）短暂误显已连接、poll 短暂读不到本 session 状态。窗口为毫秒级且自愈。
   改法：条件写进 CoreState 文件锁内（锁内比对 session/owner 再写），或代次变更与状态发布共用进程内锁。
3. **DNS 自定义规则重排，解析出口与首匹配路由不一致**（段3#2成立）
   位置：Protocols.kt:955-974 DNS 规则先全 REJECT、再全 DIRECT 后缀、再 geosite-cn；982-998 数据路由按 custom 原顺序。DNS 无 PROXY/分组规则，且 DIRECT 只收 DOMAIN_SUFFIX 不收 DOMAIN_KEYWORD。
   触发：①PROXY example.com 在 DIRECT example.com 之前 → 数据走代理、DNS 却命中 dns-direct 明文 TCP/53 直连解析（查询暴露给直连解析器）；②DIRECT 在 REJECT 之前 → 数据允许、DNS 先拒，域名解析不了；③split=true 且自定义 PROXY 域名命中 geosite-cn → DNS 走直连。
   改法：按 custom 原顺序逐条生成 DNS 决策，PROXY/分组生成终止匹配的 dns-remote 规则，DIRECT 补 keyword。
4. **VMess 未知 security/tls 值静默降为明文**（段2#1/段2b-C成立）
   位置：Protocols.kt:345-358 secField 只认 tls/reality/none，tlsField 只认 tls/reality，其余落空字符串；unsupportedReason（64行）允许 vmess 空 security。
   触发：VMess JSON security=xtls（或拼写变体）且 tls 字段非 tls/reality。
   后果：本应拒绝的不支持安全模式变成无 TLS 节点裸连（VMess 本身有加密，非全明文，但与节点声明的安全层不符且无任何提示）。注：security=auto 是部分生成器表加密方式的写法，现行回退对它恰好正确，改法需白名单区分 auto 与真未知值。
   改法：非空未知 security/tls 值写 extraUnsupported 明确拦截；aid 非数字静默变 0（350行）一并改解析报错（P3）。
5. **dec() 用 URLDecoder，字面 + 被解成空格**（段2b-B成立）
   位置：Protocols.kt:280 dec()、396-399 queryMap。
   触发：链接密码/path/serviceName 含未编码 +（机场生成器常见不编码 +）。
   后果：凭据/path 被改坏，表现为认证失败/WS 404，报错不指向解析。queryMap 重复键后覆盖、无 = 键丢弃、键名不解码（段2b清单外3）同属此项，危害小。
   改法：换 URI 百分号解码（+ 保持字面），重复键明确策略。
6. **导出链接丢 extraUnsupported，不支持节点导出再导入变「可连」**（段2b-K/清单外2成立）
   位置：Protocols.kt:780-785 exportText 优先 raw，Clash 导入节点 raw 为空走 toLink（787-847），extraUnsupported 及 dialer-proxy/smux/ech 等语义不进链接。
   后果：带链式代理/多路复用的 Clash 节点备份导出再导入后，不再报不支持，直接裸连节点服务器（绕过原链式语义，可能连不上或出口与预期不符，无提示）。
   改法：extraUnsupported 非空时拒绝生成分享链接或导出时明示；备份格式保留原始 YAML 块。
7. **Clash/链接语义字段静默忽略一批**（段2b-D/I部分成立，挑真影响连接的）
   位置：Protocols.kt:489-527 Clash 映射、401-450 链接解析均无以下字段映射或拦截：HY2 hop-interval、链接 mport（端口跳跃范围别名，只认 ports）；AnyTLS padding-scheme；TUIC disable-sni；VLESS packet-encoding=xudp；SS 链接 udp-over-tcp（Clash 路径已拦截，链接路径没有）；Clash udp:false、ip-version。
   后果：节点能导入能连，但跳跃间隔/填充方案/UDP 语义与服务端不一致时连不上或 UDP 异常，无提示。tfo/mptcp/interface-name/routing-mark 属性能/桌面字段，忽略无碍，不计。
   改法：能映射的映射（mport→serverPorts、packet-encoding→outbound packet_encoding 等），不能的写 extraUnsupported。
8. **IPv6 关闭的 reject 规则排在自定义/私网规则之后**（段3#1成立，严重度下调至 P2/P3 之间）
   位置：Protocols.kt:982-1004 自定义规则、999 lanBypass ip_is_private 直连都在 1004 ip_version=6 reject 之前，首匹配即终止。
   核实：机制属实。但 ipv6=false 时 DNS ipv4_only 不下发 AAAA，域名类自定义规则实际拿不到 v6 目标；真能命中的是用户自填的 v6 IP_CIDR 规则（显式意图）和私网 v6 直连（局域网语义可接受）。不构成物理网络泄漏（TUN 双栈仍抓 v6）。
   改法：reject 前移到自定义规则之前，或明示私网/自定义 v6 例外语义，二选一写清。

### P3
9. **默认网络回调注册/关闭竞态可遗留注册**（段1#3成立，窗口窄）
   位置：SingBoxService.kt:314-345 registerNetworkCallback 注册成功后才赋值 networkCallback，355-360 close 先清 listener 再读字段注销，无共同生命周期锁；重试在额外线程。
   后果：极窄窗口下已注册回调失去 owner 残留；下一轮因 networkCallback!=null 跳过注册，但旧回调 notifyDefaultInterface 读的是当前 interfaceListener，功能上仍可用，故危害限于泄漏一个回调。改法：注册后复核 owner，过期立即注销不发布。
10. **CoreState 文件锁同进程重叠时失效**（段1#4成立，实际危害低）
    位置：CoreRuntime.kt:165-174 withFileLock 吞 OverlappingFileLockException 后继续执行；write 有 @Synchronized、read 没有，同 JVM 内 read 持锁时 write 加锁必抛重叠异常。
    核实：机制属实。缓解：tmp 名带 pid+线程、rename 原子，读者不会读到半文件；失效的只是互斥保证，与第2条同源。改法：read/write 共用进程内锁再取文件锁，取锁失败中止不兜底执行。CoreLog 同型（writeLine @Synchronized、read 无）一并。
11. **混合订阅只取 Clash 丢链接行**（段2b-F部分成立）：Protocols.kt:739-745 parseClashYaml 非空即返回。真实订阅单一格式，混合粘贴才触发。base64 换行/url-safe/缺 padding 已处理（281-285 MimeDecoder+补位），该子项不成立。
12. **手写 YAML 子集边界**（段2b-M部分成立）：下一节点以非 name/type/server/port/uuid/password/cipher 字段开头（如 - udp: true）会被并入上一节点、后续 name 覆盖（611-633 isNodeStart 白名单）；转义引号、带引号顶层键不识别。机场 Clash 普遍 - name 开头，触发面窄。
13. **DnsValidate 边界**（段2b-H部分成立）：plain DNS 允许 127.x/私网（223-232，用户显式填本地解析器可能是意图，但 dns-direct 直连 127 解析器在 TUN 下行为未验证）；DoH 不拒 fragment，build 拼 path 会带上 # 片段（234-244、925）。::ffff:1.2.3.4 通过 isIpv6 是合法 IPv4-mapped 形式，不计缺陷；1::2::3、尾单冒号已正确拒绝。
14. **unsupportedReason 组合漏检**（段2b-L部分成立）：flow+vmess 时 outbound 直接丢 flow（1099-1104 vmess 分支不写 flow），属无效输入静默丢弃；其余 alpn 非 h3、serverPorts 不含主端口、insecure+pin 并存（pin 在 insecure 下 sing-box 仍校验公钥指纹，非绕过）、alterId/带宽超大（leadingInt 溢出回 0）均无实证危害，不计。

## 不成立（对照代码/实证驳回）
- 段3#3 endpoint_independent_nat 已移除字段致配置拒载：不成立。实际核心为 libbox 1.14.9-lx fork（SINGBOX-LIBBOX-REPORT.md）；TEST-REPORT 记录 sing-box 1.12.12 官方二进制 check 生成配置全 OK（只剥 fork 专有 dns_mode，未剥此字段）；v3.3 真机日志核心/TUN/DNS/SOCKS 探测全通，配置已被核心加载。GPT 的「1.12 移除」前提与实证矛盾。
- 段3#4 生成层静默丢不支持传输/插件/encryption：当前发布路径不可达。MainActivity.kt:1215 连接前 unsupportedReason 拦截，组出站 1231 同样过滤。仅属防御纵深（build 内加 require），非现行缺陷。
- 段3#5 mixed 入口可无认证开放：当前发布路径不成立。MainActivity.kt:1240-1247 每会话随机 mixedUser/mixedPassword 并传入 build；只有单测省略参数。build 内 require 非空是防御纵深建议。
- 段2b清单外1「导出链接硬编码 <redacted>」：不成立，是送审脱敏兜底替换的占位符。真实代码 Protocols.kt:801/807/827/830/837/843 写 uuid/enc(password)/ui 凭据，SS ui 有实际使用。
- 段2b-A 凭据含未编码 @/# 截断：基本不成立。未编码保留字符是非法 URI，合规生成器必须百分号编码，编码后 dec() 正确还原；且 GPT 称 TUIC 密码冒号被截断有误——427 行 substringAfter(":") 保留首冒号后全部内容。仅非合规输入解析失败，属可接受。
- 段2b-J SS legacy 密码含 @ / plugin 拆坏：条件性且危害不成立。legacy 格式内 @ 本就是分隔符；plugin 值即使被 queryMap 拆坏，plugin 非空即被 unsupportedReason 拦截，不会裸连。
- 段2b-E reality-opts 与 tls:false 冲突 / fingerprint 当 pin：不成立。reality 本身即 TLS 层，优先判 reality 合理；Clash fingerprint 即证书指纹，normalizePinSha256 认 64 位十六进制/32 字节 base64，格式不对连接前明确报错，非静默。
- 段2b-G normalized 大小写/trim：不成立。DNS 名大小写不敏感，path 未转小写，server 去方括号是 IPv6 字面量正确归一。IDN 域名 SNI 会被 isHostname 明确拒绝（报错可见），非静默。
- 段2b-N boolVal/leadingInt：不成立。TRUE 已识别（287-288 trim+lowercase）；up=100Mbps 解析 100 是容错；down=0 在 outbound 以 >0 才下发（1113-1114），即未设置语义正确。
- 段2b-O raw/toJson 含凭据：本文件内无日志泄漏路径；exportText 是用户主动备份导出，含凭据是其功能。存储加密与否在调用方，不在本批范围，不计缺陷。

## 待证（代码无法判定）
- TUN fd dup 副本所有权：Java 侧路径无新问题，核心是否 dup/谁关副本需 native 证据（段1 同判）。
- 第1条 closeService 卡死概率：无真机复现记录，属防御性缺口而非已发生故障。

## 附录：GPT原文

### 段1（SingBoxService+CoreRuntime，usage 16608）

本批确认 4 项残留问题。未提供 native 实现、配置生成器及调用方，相关边界不作确定性推断。

### 1. P1：代次检查与状态写入不原子，旧会话仍可覆盖新会话

- **文件:行号**：`SingBoxService.kt:606–612、643–655、725–733`；`CoreRuntime.kt:178–200`
- **证据**：
  ```kotlin
  if (generation.get() != myGen) return
  ...
  CoreState.write(this, true, ..., session = sessionId(myGen, clientSession))
  ```
  心跳同样先检查 `generation`，随后单独写文件。`stopCoreLocked()` 的 owner 检查也是先 `read()`、再 `write()`，不是原子条件更新。`CoreState.write()` 只串行化落盘，不验证写入者是否仍是当前代次。
- **具体触发条件**：
  1. A 启动通过第 606 行检查。
  2. 主线程收到 B，增加代次，并在第 522 行写入 B 的 `starting`。
  3. A 随后执行第 612 行，将状态覆盖为 A 的 `running=true`。
  
  心跳线程通过第 645 行检查后被抢占，也可产生同类覆盖。
- **后果**：新会话的 `starting`、成功或终态可能被旧会话覆盖。即使主进程严格校验 session，也会暂时读不到当前会话状态；是否进一步误判连接成功，取决于未提供的轮询逻辑。
- **改法**：建立原子的“发布当前代次＋条件写状态”操作。进程内用同一把锁保护代次变更、状态发布及条件检查；跨进程需要在 `CoreState` 同一文件锁内完成 owner/session 比较与写入。心跳、启动终态、看门狗终态及停止终态统一走此接口，不能在锁外检查后无条件写。
- **置信度**：高。

### 2. P1：正常停止进入 native 后卡死，没有任何有效看门狗

- **文件:行号**：`SingBoxService.kt:364–370、475–498、630–633、714–720、740–755`
- **证据**：
  - 停止最终同步执行：
    ```kotlin
    srv.closeService()
    srv.close()
    ```
  - 启动完成后，第 631–633 行将该代次标记完成并取消启动看门狗。
  - 第 480–482 行的停止硬恢复只覆盖“启动仍在执行且未完成”，不覆盖停止本身。
- **具体触发条件**：核心已正常启动后断开，`closeService()` 或 `close()` 任一个 native 调用不返回。
- **后果**：唯一的 `coreExecutor` 永久阻塞；停止操作无法完成，后续重连全部排队，`onDestroy()` 的清理也无法执行。停止终态与移除前台通知均在阻塞点之后。若 native 持有 TUN 的 dup 副本，关闭 Java 原始 fd 也不能保证立即撤销 VPN；这一点取决于未提供的 native 实现。
- **改法**：对所有 native 关闭路径设置独立的操作级超时，包括正常停止、重启前丢弃及失败清理。超时后检查该操作仍未完成，再终止 `:singbox` 进程；不能用“启动代次已完成”作为关闭操作的健康判断。
- **置信度**：高；TUN 副本继续存活的后果为条件性。

### 3. P2：默认网络回调的注册与关闭存在竞态，可遗留注册并阻断后续注册

- **文件:行号**：`SingBoxService.kt:314–345、355–360`
- **证据**：
  ```kotlin
  if (interfaceListener === l) {
      ...
      cm.registerDefaultNetworkCallback(cb)
      networkCallback = cb
  }
  ```
  关闭则先清空 listener，再读取 `networkCallback` 注销；注册和关闭之间没有共同的生命周期锁。注册重试运行在额外线程。
- **具体触发条件**：
  1. 重试线程通过第 315 行身份检查，注册成功，但尚未执行第 330 行。
  2. 核心关闭监控：清空 `interfaceListener`；此时 `networkCallback == null`，注销直接返回。
  3. 重试线程执行第 330 行，发布一个已经失去 owner 的已注册回调。
- **后果**：关闭后仍残留系统回调。下一轮启动看到 `networkCallback != null`，会跳过自己的注册，继续依赖旧回调；再次交错注册时还可能产生不能通过当前字段找回的回调泄漏。
- **改法**：为注册/关闭增加 monitor generation，并串行化生命周期操作。注册返回后再次检查 owner/generation；若已经过期，立即注销刚注册的 `cb`，不得发布到字段。关闭时原子取走当前注册记录。
- **置信度**：高。

### 4. P2：状态文件锁获取失败后继续执行，正常的同进程并发即可使跨进程锁失效

- **文件:行号**：`CoreRuntime.kt:165–174、178–183、203–217`
- **证据**：
  ```kotlin
  lock = runCatching { raf.channel.lock() }.getOrNull()
  return block()
  ```
  `write()` 有 `@Synchronized`，`read()` 没有。同一 JVM 中不同 channel 对重叠区域加锁会抛 `OverlappingFileLockException`，而不是等待；这里吞掉异常后仍执行读写。
- **具体触发条件**：例如看门狗正在 `CoreState.read()` 并持有文件锁，同时主线程或心跳调用 `write()`。后者获取锁失败后仍开始无锁写入。若此时另一进程也访问状态文件，该写入已不受跨进程互斥保护。
- **后果**：文件锁不能兑现其串行化保证，跨进程写入可以与“无锁兜底写入”重叠；owner 条件更新即使后续搬入此 helper，也仍可能失效。原子 rename 只能避免常规路径的半文件读取，不能补足互斥。
- **改法**：`read()`、`write()` 及未来的条件更新共用一把进程内锁，再获取跨进程文件锁；文件锁失败必须中止操作并返回错误，不得继续执行 `block()`。
- **置信度**：高。

### 其余重点方向

- **TUN fd 所有权与泄漏**：已查 Java 路径，未发现可独立证实的新问题；“核心是否 dup、由谁关闭副本”缺少 native 代码，不能依据注释确认。
- **DNS 泄漏/劫持、IPv6 泄漏**：已查本文件 Builder 路径，未发现可证实的新泄漏；DNS 入站劫持是否完整需配置配合验证。
- **路由/分应用退化、protect 回环**：已查，给定代码内未发现新的可证实问题。
- **配置 schema、协议静默降级、节点凭据处理、TLS/Reality 校验绕过**：未提供配置生成与协议解析代码，本批无法核验。

### 段2（Protocols:1-746，usage 13811）

- **P1｜Protocols.kt:353–358**
  - **证据：** VMess 的 `security` 只有在值为 `tls`、`reality`、`none` 时才保留；其他值会继续检查 `tls`，若它也不是 `tls`/`reality`，最终被转成空字符串。`unsupportedReason()`（64 行）允许 VMess 的空 `security`。
  - **触发条件：** VMess JSON 含不支持的 `security` 值（例如 `xtls`），且 `tls` 字段未明确为 `tls` 或 `reality`。
  - **后果：** 不支持的安全模式被静默解析成无 TLS 节点，可能生成明文连接，而不是拒绝配置。
  - **改法：** 对非空 `security`、`tls` 字段做取值白名单校验；未知值写入 `extraUnsupported`，或令解析失败并给出明确错误。
  - **置信度：高**

查过并发代次、TUN fd 所有权、DNS/IPv6、路由与分应用、protect 回环、接口监控、native 停止/卡死及连接状态：本批未提供相关实现，无法审查。配置生成及 sing-box schema、凭据落盘与 TLS 校验的最终行为也依赖未提供的调用方/生成器，本批未确认其他缺陷。

### 段2b（解析深挖A-O，usage 56674）

以下仅依据给出的 `Protocols.kt:1-854`。未给出配置生成、调用方及 `ConfigParser.endpointHostPort` 实现之处，标为**条件性**，不推断其实际行为。行号均指本次代码。

### A–C

**A. 条件性** — VLESS/Trojan、HY2、AnyTLS 的 `@` 凭据会被截断；`#` 会被当作 fragment 起点，但不一定直接截断前面的凭据。  
- **证据：** VLESS/Trojan 311–317；HY2 403–409；AnyTLS 439–445 使用 `substringBefore("#")`、`substringBefore("@")`。TUIC 420–427 对 `@` 同样如此，但没有对 `#` 先截取。
- **触发：** 这些位置包含未百分号编码的保留字符。URI 中它们本就具有分隔含义；上游若把字面字符放入凭据而未编码，就会误解析或截断。TUIC 密码中冒号也会被 `substringAfter(":")` 截断。
- **后果：** 凭据错误、host/fragment 边界错位，可能解析失败或得到错误节点。
- **改法：** 先用 URI/authority 规则分离结构，再对各字段独立解码；解析器须明确拒绝不合规的未编码分隔符。不能简单把 `substringBefore` 改为保留 `@`，否则无法区分用户信息和主机。

**B. 成立。**  
- **证据：** `dec()` 在 280 行直接调用 `URLDecoder.decode`；`queryMap()` 在 396–399 行只收集带 `=` 的项，并以 `toMap()` 建表。
- **触发：** 查询值或凭据里有未编码的 `+`；query 有重复键或无等号键。
- **后果：** 字面 `+` 转为空格；重复键通常由后值覆盖前值；无 `=` 的键被丢弃。path、serviceName 等通过该路径读取时也受影响。
- **改法：** URI 百分号解码器替代表单解码器，或先把未转义 `+` 保护后解码；明确重复键策略并对无等号参数报错或保留。

**C. 条件性。**  
- **证据：** VMess `security` 仅接受 `tls/reality/none`；否则依据 `tls` 字段回退，最终可能为空，见 345–358 行。端口用 `toInt()`，aid 用 `toIntOrNull() ?: 0`，见 349–350 行。
- **触发：** 未知 `security`，且 `tls` 不是 `tls/reality`；或者 `aid` 异常。
- **后果：** 未知 security 静默归为空，后续是否拒绝明文取决于 `unsupportedReason()` 是否被调用（63–70 行）。非法/溢出端口使 `parseVmess` 捕获异常并返回 null；非法 aid 静默变成 0，负 aid 才会在校验时拦截（122 行）。
- **改法：** 未知 security 显式标记 unsupported；aid 非数字、负数、溢出均报解析错误，不回落 0。调用方是否执行校验：**未给出**。

### D–F

**D. 成立。**  
- **证据：** Clash 节点只映射列出的字段，见 489–527 行；其中没有 `udp/tfo/mptcp/ip-version/interface-name/routing-mark`、AnyTLS `padding-scheme`、HY2 `hop-interval` 等字段映射或 unsupported 检查。
- **触发：** 导入包含这些语义字段的 YAML。
- **后果：** 对应字段被忽略，生成配置可能与机场语义不一致；实际是否导致连接问题取决于核心和配置生成代码。
- **改法：** 支持的字段显式映射；不支持但影响行为的字段放进 `extraUnsupported`，不得静默丢弃。

**E. 条件性。**  
- **证据：** 只要存在 `reality-opts.public-key` 键就选 `reality`，优先于 `tls: false`，见 495–500 行；`skip-cert-verify` 映射到 `insecure`，见 515 行；Reality 与 insecure 同时存在会被校验拒绝，见 92–105 行。Clash 的 `fingerprint` 被当作 `pinSha256`，见 525–526 行。
- **触发：** `reality-opts.public-key` 存在但空值或 Reality 配置不完整；或者 Reality 与跳过证书校验并存；或者 `fingerprint` 是非 32 字节证书指纹。
- **后果：** 前者仍判为 Reality，随后公钥校验可能拒绝；第二种明确拒绝；第三种被当作证书 pin 并可能因格式校验拒绝。是否适合把 Clash 的 `fingerprint` 当 pin，取决于该字段在输入配置中的实际定义。
- **改法：** Reality 判定应校验非空公钥及相关字段；冲突给出明确原因；根据 Clash 规范区分 TLS 指纹、证书指纹与 uTLS `client-fingerprint`，不要仅凭字段名混用。短指纹是否为有效输入格式：**需调用方/上游格式确认**。

**F. 条件性。**  
- **证据：** Clash 解析结果非空即直接返回，见 739–745 行；base64 仅在原文不含 `://` 时尝试解码，`b64()` 用 MIME decoder 并补 padding、替换 URL-safe 字符，见 281–285 行；Clash 空结果才回落链接行解析。
- **触发：** 同一文本既有至少一个 Clash 节点又有链接行；或者 base64 解码成功但结果没有可解析链接；或者输入混合换行/URL-safe/缺 padding。
- **后果：** 混合订阅里的链接被丢弃；解码结果判断只检查是否含 `://`，可能把无效正文交给逐行解析；MIME decoder 对空白的容忍不等于所有订阅包装格式都能处理。
- **改法：** YAML 与链接解析结果合并、去重；对 base64 解码后结果做格式校验；覆盖换行、URL-safe、无 padding 的测试。

### G–I

**G. 条件性。**  
- **证据：** `normalized()` 对 name/server/SNI/host/path 分别 trim，server 去方括号，SNI/host 转小写，见 24–35 行。
- **触发：** 输入有首尾空白、括号形式 IPv6、大小写敏感 path，或 IDN 名称。
- **后果：** name 首尾空白丢失；server 括号被去掉；SNI/host 大小写被规范化；path 仅 trim、不转小写。DNS 主机名通常大小写不敏感，但 IDN 是否需规范化、后续是否要求保留原始值取决于调用方。
- **改法：** server 先按 IP/域名类型规范化；IDN 用明确的 IDNA 规则；只对 DNS 名称做小写，不改变 path；展示名与连接字段分开保存。

**H. 条件性。**  
- **证据：** IPv6 校验见 190–210 行；普通 DNS 仅拒绝少数地址和 IPv4 组播，见 223–232 行；DoH 检查 userinfo，但没有显式拒绝 query/fragment，见 234–244 行；DoT 端口解析依赖 `ConfigParser.endpointHostPort`，见 246–255 行。
- **触发与后果：**
  - `::ffff:1.2.3.4` 可按 6 个十六进制组加 2 个 IPv4 组计数而通过；是否符合预期取决于是否接受 IPv4-mapped IPv6。
  - `1::2::3` 因 `split("::")` 超过两段而拒绝。
  - 单冒号结尾如 `1:2:3:4:5:6:7:` 会因空组拒绝。
  - 普通 DNS 的 `127.x`、私网、链路本地未拦截；如业务禁止这些范围则是缺陷。
  - DoH query/fragment 没有被拒绝，URI 可通过其余检查；是否允许由产品要求决定。
  - IPv6 DoT 带端口是否误判，取决于未提供的 `endpointHostPort` 实现。
- **改法：** IPv6 用标准库地址解析器或完整 RFC 校验；按需求拒绝特殊用途 DNS 地址；DoH 明确规定 path/query/fragment；补齐 `endpointHostPort` 实现后审查 IPv6 bracket 端口行为。

**I. 条件性。**  
- **证据：** 链接参数按显式键读取，例如 TLS 校验键见 330、361、412、431、448 行，HY2 `ports` 见 414 行；未见 `hop-interval/mport/disable-sni/packet-encoding/xudp` 映射。SS `udp-over-tcp` 在链接解析中没有检查；Clash 路径另有拦截，见 485–486 行。
- **触发：** 上游使用未识别别名，或用不同协议的参数名表达同一语义。
- **后果：** 参数被忽略；是否静默使用默认值及其影响取决于后续生成器。不能仅凭参数名断定每个别名都应支持。
- **改法：** 按各分享链接规范列别名清单；支持并归一到同一字段，无法支持的语义写入 `extraUnsupported`；不要对所有协议全局复用含义不同的键。

### J–L

**J. 条件性。**  
- **证据：** SS legacy 格式先 base64 解码，再按 `@` 切用户信息/地址，见 386–390 行；SIP002 明文用户信息按首个冒号切 method/password，见 375–384 行；plugin query 用同一 `queryMap()`，见 374、396–399 行。
- **触发：** legacy 凭据含 `@`，或 SIP002 密码含冒号/未编码 `@`；plugin 参数值含未编码 `&`、`=`、`+` 或需保留分号。
- **后果：** legacy 内部 `@` 会被当作凭据/地址分隔；SIP002 密码里的冒号虽保留在 `substringAfter` 结果中，但未编码 `@` 会提前结束用户信息；plugin 值可能因 query 分隔规则被拆分或 `+` 变空格。分号是否有问题取决于实际插件语法及编码形式。
- **改法：** 依据 SS URI 语法解析 authority 和 userinfo；要求对保留字符百分号编码；plugin 子参数按对应规范单独解析，不能把外层 query parser 当作 plugin 语法解析器。

**K. 不成立（部分成立）。**  
- **证据：** `toLink()` 对 VLESS/Trojan/VMess/HY2/TUIC/AnyTLS 写回多数字段，见 800–846 行；`extraUnsupported` 没有写入任何链接，SS 分支只输出插件并未使用第 825–826 行算出的 `ui`，实际凭据也被脱敏为 `<redacted>`，见 824–829 行。
- **触发与后果：** `extraUnsupported` 确实不会写入链接；SS plugin 仅在字段可用时写回，但凭据被脱敏；其余所列字段中，拥塞、zeroRtt、serverPorts、pin、insecure 有对应输出，不支持“这些都丢失”的判断。VMess Reality 的 `security/publicKey/shortId` 有输出，但 `tls` 字段只对普通 TLS 写 `tls`，是否可恢复 Reality 要看解析器/生成器行为。
- **改法：** SS 输出必须正确生成 SIP002 凭据并纳入插件；unsupported 节点导出不能变成看似可连的普通节点，建议拒绝导出分享链接或保留显式 unsupported 元数据。对 VMess Reality 往返做解析测试。

**L. 条件性。**  
- **证据：** `unsupportedReason()` 已校验协议、security、ALPN 格式、负 alterId、HY2 端口范围等，见 38–164 行；未见 ALPN 协议白名单、TUIC/AnyTLS 的特定 ALPN 检查、serverPorts 是否包含主端口、带宽上限、alterId 上限或 flow 与 VMess 的专门组合检查。
- **触发与后果：** 
  - hy2 ALPN 非 `h3`、TUIC/AnyTLS 特定 ALPN：目前只做通用格式校验（119–121 行）；是否不支持取决于 sing-box 版本与协议要求。
  - serverPorts 不含主端口：只检查每段范围格式（143–156 行）。
  - up/down 超大：只拒绝负数（142 行）。
  - alterId 超大：只拒绝负数（122 行）；VMess 另有加密方式检查。
  - flow+vmess：flow 仅限制 transport/security/具体 flow，见 84–86、107 行，没有限制协议类型。
  - security=reality 与 vmess/trojan 组合：白名单允许这两协议使用 Reality，见 63–70、92–105 行；是否核心支持要看配置生成。
  - insecure+pin：只拦 Reality+insecure，未拦其他协议同时设置 pin 与 insecure，见 92–113 行。
- **改法：** 按目标 sing-box 版本定义协议能力矩阵；添加范围和字段组合校验。核心版本/生成代码未提供，以上能力判定均为条件性。

### M–O

**M. 条件性。**  
- **证据：** flow YAML 解析对引号内逗号/冒号做保护，见 535–575 行；块式 key 只匹配 `[\w-]+`，见 611–633 行；顶层段结束只识别 ASCII 字母或连字符 key，见 601 行；ALPN 列表子项依赖 section 栈，见 622–628 行。
- **触发与后果：**
  - flow 密码、节点名中的逗号/冒号/引号：引号内分隔符有保护，但转义引号未处理，复杂 YAML 引号/转义可能解析错。
  - 块式节点名含冒号：若正确引用，`unquote` 可保留；冒号前无引号或不符合 YAML 形式可能被错误切分。
  - ALPN 子列表与下一节点：当下一项识别为节点起始字段时会 flush；若下一节点以未列入 `isNodeStart` 的字段开头，可能并入当前节点。
  - 顶层带引号键、数字键：正则无法识别这些段结束标记，可能继续把后续顶层内容当作 proxies 子内容。
- **改法：** 使用 YAML 库解析，而非手写子集；若暂时保留，处理转义引号、引号 key、任意合法顶层 key，并补充多节点 ALPN 测试。

**N. 条件性。**  
- **证据：** `boolVal()` 会 trim 并转小写，`TRUE` 已识别，见 287–288 行；`leadingInt()` 只取前导数字或负号，见 289–290 行；HY2 只拒绝负带宽，见 142 行。
- **触发与后果：** `up=100Mbps` 会解析为 100；`up=-5` 解析为 -5 并在 HY2 校验拒绝；`down=0` 通过且被保留为 0。单位是否允许取决于分享链接规范；零值语义取决于配置生成器，代码未提供。
- **改法：** 按明确格式完整解析（数字及可选单位），拒绝残余非法字符；明确 0 是“未设置”还是字面零带宽。

**O. 条件性。**  
- **证据：** `toJson()` 明文写入 password、uuid、obfsPassword 和 raw，见 751–761 行；解析器把原始链接存入 `raw`，见 328、360、384、392、412、431、448 行；`exportText()` 优先返回 `raw`，见 779–784 行。
- **触发与后果：** 调用方持久化或导出 `toJson()`/`exportText()` 结果时，原始链接及凭据会落入存储或导出文件。代码本身未见日志调用，不能据此判定日志泄漏；脱敏展示不改变此处数据保存行为。
- **改法：** 默认不把 `raw` 和秘密字段写入可分享/日志对象；区分加密备份与脱敏导出；日志使用专用脱敏格式。存储加密、日志调用及导出入口未提供，实际暴露范围未知。

### 清单外真缺陷

**1. 确认：导出的分享链接使用硬编码 `<redacted>`，无法凭链接恢复真实凭据。**  
- **证据：** VLESS/Trojan 801、807；SS 827；HY2 830；TUIC 837；AnyTLS 843 均直接输出 `<redacted>`。`toLink()` 没有把 UUID/password 写入 URI。
- **触发：** 对 Clash 导入节点等没有可用原始链接的节点调用 `toLink()`/`exportText()`。
- **后果：** 导出的链接不能作为真实节点分享链接使用；SS 还额外计算了 `ui` 却未写入链接，见 824–829 行。
- **改法：** 按各协议 URI 规范编码真实凭据；若设计上禁止导出秘密，明确拒绝生成可导入链接，不要输出看似有效的占位链接。

**2. 确认：`extraUnsupported` 在 JSON 往返中保留，但 `toLink()` 不保留，导出可能丢失不支持状态。**  
- **证据：** `toJson()`/`proxyNodeFromJson()` 保存和恢复 `extraUnsupported`，见 760–761、774–775 行；各 `toLink()` 分支均未输出该字段，见 800–847 行。
- **触发：** Clash 节点含已识别的 unsupported 语义，且调用方用 `toLink()` 备份。
- **后果：** 导入生成的新节点可能不再带原 unsupported 标记；是否真的变得可连取决于生成配置逻辑。
- **改法：** unsupported 节点禁止生成普通分享链接，或在备份格式中保留原始配置与 unsupported 原因。

**3. 条件性：`queryMap()` 解析键名时不做百分号解码，也不会统一连字符/下划线别名。**  
- **证据：** 396–399 行先对原始键做 `trim().lowercase()`，只对值调用 `dec()`。
- **触发：** 键名百分号编码，或输入使用另一种分隔形式。
- **后果：** 看似相同的参数键无法命中读取逻辑，语义静默丢失。
- **改法：** 按 URI 规则解码键名后再归一化，并在各协议内明确别名映射；必要时重复键直接报错。

### 段3（Protocols:748-1131，usage 9811）

本批发现 **2 项可直接确认的问题、3 项条件性问题**。未将脱敏后的 `<redacted>` 当作代码缺陷。

### 1. P2｜关闭 IPv6 的拒绝规则可被前置路由绕过

- **文件:行号**：`Protocols.kt:982-1004`
- **证据**：自定义路由先加入（982–998），随后加入私网直连（999），最后才加入 `ip_version=6 → reject`（1004）。路由首条匹配后，不再执行后面的拒绝。
- **触发条件**：
  - `ipv6=false`，RULE 模式中存在匹配 IPv6 目标的自定义 DIRECT/PROXY 规则；或
  - `lanBypass=true`，目标 IPv6 地址被 `ip_is_private` 命中。
- **后果**：关闭 IPv6 并不保证拒绝 IPv6：匹配流量仍会直连或交给代理。代理 IPv6 不通时，仍可能出现注释所述的长时间等待；直连规则则绕过该 IPv6 开关。**仅凭本批不能断言 Android 物理网络泄漏。**
- **改法**：将 IPv6 reject 放在自定义规则、私网规则之前；若有意保留局域网 IPv6 例外，应明确限定例外并修改开关语义。
- **置信度**：高。

### 2. P2｜DNS 自定义规则重排，导致解析出口与首匹配路由不一致

- **文件:行号**：`Protocols.kt:955-974、982-998`
- **证据**：
  - DNS 先收集全部 REJECT，再收集全部 DIRECT 后缀，最后匹配 `geosite-cn`；
  - 数据路由则按 `custom` 原顺序处理，并支持 PROXY/分组；
  - DNS 没有为自定义 PROXY/分组生成优先匹配规则。
- **具体触发条件**：
  1. 自定义规则依次为 `PROXY example.com`、`DIRECT example.com`：数据首匹配走代理，DNS 却命中 DIRECT，经明文 TCP/53 直连解析。
  2. 自定义规则依次为 `DIRECT example.com`、`REJECT example.com`：数据路由允许直连，DNS 却提前拒绝。
  3. `split=true`，自定义 PROXY 域名同时命中 `geosite-cn`：DNS 仍走 `dns-direct`。
- **后果**：显式代理域名可能向直连解析器暴露查询；部分本应允许的域名无法解析。无需假设外部调用方即可复现前两种配置。
- **改法**：按 `custom` 原顺序生成相应 DNS 决策；PROXY/分组规则也必须生成能够终止匹配的远程 DNS 规则。无法在 DNS 查询阶段判断的 IP_CIDR 规则单独处理，不应通过重排其余规则近似。
- **置信度**：高。

### 3. P1（条件性）｜TUN 配置仍输出已移除字段，可能导致整个核心配置拒载

- **文件:行号**：`Protocols.kt:895、950、1034`
- **证据**：配置使用新版类型化 DNS server，同时无条件输出：
  ```kotlin
  .put("endpoint_independent_nat", true)
  ```
  上游 sing-box 的该 TUN 字段在 **1.12.0 已移除**；类型化 DNS server 则属于 1.12 起的新格式。
- **触发条件**：实际 libbox 使用上游 1.12+ schema，且没有私有兼容补丁。**本批未提供核心版本或补丁，故只能条件性认定。**
- **后果**：配置解析因未知/已移除字段失败，VPN 无法启动；不是单个 NAT 选项失效。
- **改法**：针对实际打包核心移除该字段；用同一版本 libbox 对 `build()` 输出执行配置检查。不要仅通过应用版本号推断核心兼容性。
- **置信度**：中；上游字段兼容性明确，实际核心版本未知。

### 4. P2（条件性）｜不支持的传输与协议扩展在生成层被静默丢弃

- **文件:行号**：`Protocols.kt:1083-1084、1093-1109`
- **证据**：
  - 未识别的 `network` 返回 `null`，调用方随后不输出 `transport`；
  - Shadowsocks 仅输出 `method/password`，不读取 `plugin`；
  - VLESS 不读取 `encryption`；整个生成路径不检查 `extraUnsupported`。
- **触发条件**：携带 `xhttp`、SS 插件、非默认 VLESS encryption 等配置的节点能够到达此处，且未给出的 `normalized()` 或调用方没有提前拒绝。
- **后果**：用户输入的连接语义被改成裸 TCP/无插件/默认协议参数；通常表现为无法连接，但配置本身可能仍能成功加载，无法从配置加载成功判断节点参数受支持。**不据此推断凭据泄漏或自动降级后连接成功。**
- **改法**：在生成入口建立协议与选项白名单，对无法表达的传输、插件及扩展参数直接抛出具体错误；不能仅靠 `else -> null`。
- **置信度**：中；丢弃逻辑确定，是否可达取决于未提供的校验路径。

### 5. P2（条件性）｜mixed 入口可因省略参数而无认证开放

- **文件:行号**：`Protocols.kt:870-871、1038-1042`
- **证据**：`mixedPassword` 默认值为空，且只有非空才输出 `users`：
  ```kotlin
  if (mixedPassword.isNotEmpty()) put("users", ...)
  ```
- **触发条件**：任何实际调用省略密码或传入空串。调用方不在本批，不能认定当前发布路径一定触发。
- **后果**：本机其他 App 可连接 `127.0.0.1:18080`，借用 VPN 代理出口，绕过分应用排除策略。
- **改法**：既然该入口必须认证，删除密码默认值，并在 `build()` 内 `require(mixedPassword.isNotEmpty())`；不需要 mixed 时应不生成入口，而非生成匿名入口。
- **置信度**：中；匿名配置生成确定，实际调用参数未知。

**其余方向：**
- 并发代次、CoreState 覆盖、TUN fd 所有权、protect、默认接口监控、native 停止/卡死、假已连接：本批没有实现代码，无法核查，不能写作“查过无发现”。
- TLS/Reality：检查了本批生成路径，未发现可独立证实的额外校验绕过；`normalized()`、pin 校验及前置校验未提供，不能据此下完整安全结论。
- 凭据序列化/链接导出：未发现本批内可确认的问题；不将脱敏占位符作为证据。
