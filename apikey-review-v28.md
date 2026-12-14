 以下按严重性审查。**没有提供 `Protocols`、实际生成的 JSON 和 libbox 版本，因此配置生成部分不能下确定结论。**下面先审查已给出的代码；位置用函数名和代码片段标识。

## P0：会导致停不下来、重连被误杀

### 1．旧停止任务会停止新连接，`generation` 没有保护停止路径

**位置**

`onStartCommand(ACTION_STOP)`、`handler.serviceStop()`：

```kotlin
generation.incrementAndGet()
coreExecutor.execute { stopCoreLocked(); stopSelf() }
```

**证据**

快速执行“连接 A → 断开 → 连接 B”：

1. B 已在主线程调用 `startForegroundNotification()`，并入队启动。
2. 旧断开任务执行，移除 B 刚建立的前台通知，并调用无条件 `stopSelf()`。
3. B 即使随后启动成功，服务仍可能进入 `onDestroy()`，再次关闭核心。

`generation` 只保护部分启动逻辑，停止任务完全不检查代次。无参数 `stopSelf()` 也不区分旧、新启动请求。

**改法**

- 停止请求也捕获代次，旧请求不能覆盖新请求的状态、通知和服务生命周期。
- Intent 路径使用 `stopSelfResult(startId)`，避免旧请求停止后来的启动。
- **前台通知移除也必须检查代次**，只换 `stopSelfResult()` 不够。
- 把“关闭上一核心”和“终止当前服务”分开，前者用于串行清理，后者必须确认没有更新请求。

---

### 2．native 启动卡住后，断开、销毁全部堵在同一队列

**位置**

```kotlin
srv.startOrReloadService(config, OverrideOptions())
```

以及全部停止路径：

```kotlin
coreExecutor.execute { stopCoreLocked(); ... }
```

**证据**

只要 `setup()`、`parseConfig()`、`startOrReloadService()` 或核心关闭过程不返回，唯一工作线程就被占住。用户断开、系统撤销权限和 `onDestroy()` 的清理都只能排队。

所谓看门狗只写日志：

```kotlin
Thread.sleep(8000)
...
CoreLog.add(...)
```

没有取消、清理或进程恢复。`onDestroy()` **不代表进程必然马上死亡**，代码注释的假设不成立。

**改法**

- 增加独立于 `coreExecutor` 的启动/停止硬超时机制。
- 超时先报告失败，再通过独立控制通道结束并重建专用 `:singbox` 进程。
- 不要把 `Future.cancel(true)`、协程超时当作中断 Go/native 调用的保证。
- 同时覆盖关闭超时，否则重连会永久排在旧核心关闭后面。

---

## P1：假成功、错误丢失、部分场景无法联网

### 3．启动异常刚写入，马上被清理函数覆盖

**位置**

`startCoreLocked()` 的异常分支：

```kotlin
CoreState.write(this, false, "...错误...")
stopCoreLocked()
```

`stopCoreLocked()`：

```kotlin
CoreState.write(this, false)
```

**证据**

错误被下一次写入清空；随后 `onDestroy()` 还可能再次覆盖。主进程轮询通常只能看到 `running=false, error=null`。

**改法**

清理资源与发布状态分离：

```kotlin
closeCoreResources()
publishState(running = false, error = error)
```

销毁时保留已有终态错误，只允许当前代次发布终态。

---

### 4．“核心启动成功”被错误标成“已连接”

**位置**

```kotlin
srv.startOrReloadService(config, OverrideOptions())
...
CoreState.write(this, true, step = "已连接")
```

**证据**

这个调用成功只能说明服务初始化完成，不能证明：

- 节点域名能够解析；
- TCP/QUIC 能连接；
- TLS、Reality 或协议鉴权通过；
- DNS 和业务流量确实经过代理。

大量出站连接是按需建立的。错误密码、不可达节点完全可能先显示“已连接”。

**改法**

区分状态：

```text
starting → core_started → verifying → connected / degraded / failed
```

连通性检测必须明确走本次核心的代理出站。**不能直接用普通 HTTP 请求验证**：当前默认排除了本 App，普通请求可能直连成功，继续制造假成功。

---

### 5．状态文件没有存活语义，进程异常退出后可一直残留 `true`

**位置**

`CoreState.State` 仅有：

```kotlin
running, error, ts, step
```

只有正常清理才写回 `false`。

**证据**

Go panic、native 崩溃或进程被系统杀死时，不保证执行 `catch` / `onDestroy()`。此前的 `running=true` 文件会保留。

此外，新启动在工作线程真正执行前，也没有立即发布新的 `starting` 状态。

**改法**

- 状态加入 `sessionId`、进程标识和心跳/租约。
- UI 将状态文件当作快照，而不是核心存活证明；结合 Binder 存活或心跳过期判断。
- 接受新启动请求时立即发布本会话的 `starting`，避免读取上一会话成功状态。

---

### 6．允许列表分支彻底忽略排除列表，并把自身放进 VPN

**位置**

`openTun()`：

```kotlin
if (includePkgs.isNotEmpty()) {
    (includePkgs + packageName).distinct().forEach {
        builder.addAllowedApplication(it)
    }
}
```

**证据**

虽然合并了 `excludePackage` 和 `excludedApps`，但允许列表分支没有使用它们。

同时，这个分支将自身加入 VPN，而 `notifyDefaultInterface()` 依赖相反假设：

```kotlin
// 本 App 被排除在 TUN 外，activeNetwork 是底层网络而非 tun
```

允许模式下，该假设不成立，可能把 VPN 接口报告为底层默认接口。

**改法**

- 明确定义允许/排除冲突策略，例如允许集合减去排除集合；非法组合则直接报错。
- 若依赖自身绕过 VPN，允许模式中也应移除 `packageName`，而不是添加。
- **过滤后允许集合为空不能直接不添加任何 allowed application**，否则可能退化成全应用 VPN；必须显式处理。
- 默认网络选择仍应检查 `TRANSPORT_VPN`，不能只靠包排除推断。

---

### 7．`protect(fd)` 失败只打印日志，核心继续使用可能回环的 socket

**位置**

```kotlin
override fun autoDetectInterfaceControl(fd: Int) {
    if (!protect(fd)) CoreLog.add("protect(fd) 失败，出站可能回环")
}
```

**证据**

当 App 自身进入 VPN，且该 socket 没有其他正确的底层网络绑定时，未保护的代理连接可能重新进入 TUN，表现为超时、流量异常或循环连接。

第 6 条的允许列表路径会放大这个问题。

**改法**

- `protect` 失败必须令本次拨号失败，不能当作成功继续。
- 核对当前绑定层是否将平台异常传播为 Go 错误；若不能传播，需要修正桥接或显式停止服务。
- 日志记录 fd、会话代次和当前默认网络，便于定位。

---

### 8．默认网络去重条件不足，会漏掉换网和地址变化

**位置**

`notifyDefaultInterface()`：

```kotlin
val key = "$name/$index/$expensive"
if (key == lastNotifiedInterface) return
...
setUnderlyingNetworks(arrayOf(net))
```

**证据**

不同的 Android `Network` 可能复用接口名、index 和计费属性；同一个网络也可能改变 IP、路由或 DNS。

这些变化触发回调后仍被直接跳过，甚至连 `setUnderlyingNetworks()` 都不执行，可能继续关联已经失效的底层网络。

无网络分支也没有清除旧 underlying network。

**改法**

- 跟踪 `Network` 身份，而非只看接口名。
- 底层网络关联更新与接口通知去重分开处理。
- 对 LinkProperties 变化单独处理；不要全部压缩成当前三字段 key。
- 断网时按 Android API 语义清除旧关联，明确处理“跟随系统默认网络”和“没有底层网络”的区别。
- 使用回调携带的网络信息维护状态，减少立即重新查询得到旧状态的竞态。

---

### 9．网络回调注册失败后，留下“已经注册”的假状态

**位置**

`startDefaultInterfaceMonitor()`：

```kotlin
networkCallback = cb
cm.registerDefaultNetworkCallback(cb)
```

外层只记录异常。

**证据**

注册抛异常时，`networkCallback` 已经非空。后续再次启动监控：

```kotlin
if (networkCallback == null)
```

不成立，不再注册。首次主动通知也因为异常提前跳出而没有执行。

**改法**

- 注册成功后再发布 `networkCallback`。
- 失败时清空状态并向核心报告失败，不要静默维持“有监听器但没监控”的状态。
- 注册、注销和接口通知用同一个串行执行器管理，避免当前原生回调线程、临时 Thread、核心线程并发修改缓存。

---

### 10．空路由集合被无条件解释成默认全局路由

**位置**

`openTun()` 两个系统版本分支：

```kotlin
if (!added4) builder.addRoute("0.0.0.0", 0)
if (!added6) runCatching { builder.addRoute("::", 0) }
```

API < 33 对空 `RouteRange` 又回退到 `RouteAddress` / 默认路由。

**证据**

“集合为空”不能一律代表“应该代理该地址族全部流量”。它也可能来自：

- 未启用自动路由；
- 明确只配置另一地址族；
- 排除后的有效路由为空。

尤其旧系统上，补集为空后重新加默认路由，会把本应排除的流量抓回来。

**改法**

- 对照**当前 libbox 版本**的 `TunOptions` 契约处理路由，不能靠空列表猜测。
- 根据自动路由开关、地址族和最终有效路由决定 Builder 路由。
- API < 33 若 `RouteRange` 是核心计算的最终集合，就应按该契约直接使用，不能自行恢复被排除的范围。
- 配置必须全局接管时，在生成 JSON 时明确表达，而不是平台层偷偷兜底。

---

## P2：重连配置串用、规则更新失效

### 11．分应用配置不是启动请求快照，重连时可能串用

**位置**

主线程每次启动更新：

```kotlin
excludedApps = intent?.getStringArrayListExtra("excludedApps") ?: arrayListOf()
```

核心回调稍后读取：

```kotlin
excludePkgs.addAll(excludedApps)
```

**证据**

A 正在 native 启动时收到 B，B 立即替换全局列表。A 随后的 `openTun()` 可能使用 B 的排除列表。

`@Volatile` 只保证可见性，不保证列表与 config 属于同一个请求。

**改法**

把 `config`、排除列表、代次封装成不可变启动请求。平台回调只能读取当前核心请求的快照，主线程不能提前替换它。

---

### 12．规则文件只按长度判断，更新可能永远不生效

**位置**

`extractRuleSets()`：

```kotlin
if (out.exists() && out.length() > 0 &&
    (assetSize < 0 || out.length() == assetSize)) continue
```

**证据**

- asset 被压缩时，`openFd()` 可能失败，`assetSize=-1`，任何非空旧文件都永久跳过更新。
- 即使能读长度，同长度的新规则文件也不会替换。

可能表现为更新 App 后仍使用旧分流规则，或核心升级后加载旧格式规则失败。

**改法**

使用构建时生成的 SHA-256 或规则版本清单校验；不要把长度相同当作内容相同。

---

## 必须补证据，不能按注释认定正确的部分

### TUN fd 所有权

位置：

```kotlin
// 核心 dup 后用副本
return fd.fd
```

是否 `dup` 必须核对**当前 libbox 实现及 Android TUN 创建路径**。仅凭注释不能证明。

- 核心借用或复制 fd：保留 `ParcelFileDescriptor` 可能正确。
- 核心接管原 fd：服务再次关闭可能造成双重关闭，甚至误关复用后的 fd。

**不要未经验证直接改成 `detachFd()`，也不要认定当前方式必然正确。**需要给出 AAR 对应版本和源码路径。

## `Protocols` 配置生成：目前缺失，不能逐条定位

补充以下材料才能继续做“位置—证据—改法”的审查：

1. `Protocols` 完整代码及最终 JSON 拼装代码。
2. `Libbox.version()` 输出和 AAR 对应版本/提交。
3. 脱敏后的最终 JSON：至少一份失败节点配置，保留字段结构、tag 引用、DNS、route 和 transport。
4. 对应启动日志与实际报错。

重点应查：

- 节点域名解析是否形成 DNS/代理启动依赖环；
- DNS `detour`、默认解析器、出站 tag 是否真实存在；
- 字段是否适配该 libbox 版本，而非混用旧版 DNS/TUN schema；
- TLS、Reality、SNI、ALPN、uTLS、transport 是否按节点参数原样生成；
- 分流规则最终是否存在明确可达的默认出站；
- 配置校验失败是否被吞掉。

当前代码已经有一个相关入口问题：

```kotlin
runCatching { Libbox.parseConfig(config) }
    .onFailure { ...继续启动... }
```

**不要把所有解析异常都当作可忽略提示。**应按当前版本确认返回值和错误语义；确定的语法/结构错误应直接失败，平台依赖校验再交给实例化处理。否则配置生成错误只能在更深的启动阶段暴露。[usage tokens=51621 model=gpt-5.6-sol]

