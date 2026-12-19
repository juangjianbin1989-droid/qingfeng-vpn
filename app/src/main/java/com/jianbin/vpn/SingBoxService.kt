package com.jianbin.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import io.nekohasekai.libbox.*
import java.io.File
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * sing-box 核心 VPN 服务：全部机场协议单核心，独立进程 :singbox。
 * 平台接口对照官方 SFA（VPNService/BoxService/PlatformInterfaceWrapper/
 * DefaultNetworkMonitor）实现。v2.8 深度检查修复：
 * - getInterfaces 地址必须带前缀（核心 netip.MustParsePrefix，裸 IP 会 panic）
 * - openTun 返回 pfd.fd 不 detach（detach 后 close 是空操作，TUN 关不掉）
 * - CommandServer 随 Service 实例创建/关闭，不静态复用旧实例
 * - 启动/停止串行化到单线程执行器，过期代次不写状态、不关新服务
 * 状态/日志走文件（CoreState/CoreLog），主进程轮询；异常捕获 Throwable。
 */
class SingBoxService : VpnService() {
    @Volatile private var server: CommandServer? = null
    // 本实例身份：旧实例 onDestroy 的停止不能覆盖新实例已写入的 running 状态
    private val instanceId = "${android.os.Process.myPid()}-${System.identityHashCode(this)}-${System.currentTimeMillis()}"
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    /** 当前核心请求的不可变快照（分应用排除列表），只在 coreExecutor 上随请求切换，
     *  主线程不得提前替换，避免 A 启动途中 openTun 串用 B 的列表（apikey审查#11） */
    @Volatile private var requestExcludedApps: List<String> = emptyList()
    @Volatile private var requestIncludedApps: List<String> = emptyList()
    /** 停止/丢弃 native 关闭进行中的代次；超时看门狗据此杀进程自恢复 */
    @Volatile private var stoppingGen = -1
    private val generation = AtomicInteger(0)
    /** 已完成（成功或失败）的最新启动代次；看门狗据此判断 native 是否卡死 */
    @Volatile private var completedGen = 0
    @Volatile private var heartbeatGen = -1
    private val coreExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "singbox-core").apply { isDaemon = true }
    }
    @Volatile private var interfaceListener: InterfaceUpdateListener? = null
    @Volatile private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var lastNotifiedInterface: String? = null
    /** 默认接口通知串行化（审查#5）：回调线程与临时线程并发通知会乱序覆盖 */
    private val notifyLock = Any()
    /** 看门狗只盯正在执行的那一代；停止时置 -1 取消（审查#3/#8） */
    @Volatile private var watchdogGen = -1
    @Volatile private var executingGen = -1
    @Volatile private var executingSince = 0L

    private val platform = object : PlatformInterface {
        override fun autoDetectInterfaceControl(fd: Int) {
            // protect 失败还继续用该 socket，出站会回环进 TUN 表现为超时/循环；
            // 抛错让本次拨号失败（官方 SFA 同样抛 IOException）
            if (!protect(fd)) {
                CoreLog.add("protect(fd=$fd) 失败，拒绝该出站 socket 防回环")
                throw java.io.IOException("protect(fd) failed")
            }
        }
        override fun usePlatformAutoDetectInterfaceControl() = true
        override fun openTun(options: TunOptions?): Int {
            CoreLog.add("openTun 回调进入，准备建 TUN")
            if (prepare(this@SingBoxService) != null)
                throw IllegalStateException("VPN授权未授予或已被收回")
            val builder = Builder().setSession("清风VPN")
                .setMtu(options?.mtu?.takeIf { it > 0 } ?: 1500)
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            var addedAddr4 = false; var addedAddr6 = false
            fun addAddrs(it: RoutePrefixIterator?, is4: Boolean) {
                while (it != null && it.hasNext()) {
                    val p = it.next()
                    builder.addAddress(p.address(), p.prefix())
                    if (is4) addedAddr4 = true else addedAddr6 = true
                }
            }
            addAddrs(options?.inet4Address, true); addAddrs(options?.inet6Address, false)
            if (!addedAddr4 && !addedAddr6) throw IllegalStateException("TUN配置无地址，拒绝建立")
            // 路由按地址族分别处理：一族有路由不能掩盖另一族缺失（缺族会泄漏）
            if (Build.VERSION.SDK_INT >= 33) {
                var added4 = false; var added6 = false
                fun addRoutes(it: RoutePrefixIterator?, is4: Boolean) {
                    while (it != null && it.hasNext()) {
                        val p = it.next(); builder.addRoute(p.address(), p.prefix())
                        if (is4) added4 = true else added6 = true
                    }
                }
                addRoutes(options?.inet4RouteAddress, true)
                addRoutes(options?.inet6RouteAddress, false)
                // 配置为双栈 auto_route，某族路由为空才补默认；无该族地址时不补，
                // 避免把未启用的地址族流量也抓进来
                if (!added4 && addedAddr4) builder.addRoute("0.0.0.0", 0)
                if (!added6 && addedAddr6) runCatching { builder.addRoute("::", 0) }
                fun excludeRoutes(it: RoutePrefixIterator?) {
                    while (it != null && it.hasNext()) {
                        val p = it.next()
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(p.address()), p.prefix()))
                    }
                }
                excludeRoutes(options?.inet4RouteExcludeAddress)
                excludeRoutes(options?.inet6RouteExcludeAddress)
            } else {
                // API<33 无 excludeRoute：用核心预计算的 RouteRange（补集）；
                // 无排除段时 RouteRange 为空，退回 RouteAddress/默认路由
                var added4 = false; var added6 = false
                fun addRange(it: RoutePrefixIterator?, is4: Boolean) {
                    while (it != null && it.hasNext()) {
                        val p = it.next(); builder.addRoute(p.address(), p.prefix())
                        if (is4) added4 = true else added6 = true
                    }
                }
                addRange(options?.inet4RouteRange, true)
                addRange(options?.inet6RouteRange, false)
                if (!added4) {
                    var any = false
                    val it = options?.inet4RouteAddress
                    while (it != null && it.hasNext()) {
                        val p = it.next(); builder.addRoute(p.address(), p.prefix()); any = true
                    }
                    if (!any && addedAddr4) builder.addRoute("0.0.0.0", 0)
                }
                if (!added6) {
                    var any = false
                    val it = options?.inet6RouteAddress
                    while (it != null && it.hasNext()) {
                        val p = it.next(); builder.addRoute(p.address(), p.prefix()); any = true
                    }
                    if (!any && addedAddr6) runCatching { builder.addRoute("::", 0) }
                }
            }
            // DNS：尊重核心 dnsMode；不兜底 1.1.1.1（会绕过 sing-box DNS 模块泄漏）
            val dnsMode = runCatching { options?.dnsMode?.value }.getOrNull()
            val dnsList = mutableListOf<String>()
            if (dnsMode != Libbox.DNSModeDisabled) {
                val dns = options?.dnsServerAddress
                while (dns != null && dns.hasNext()) dnsList.add(dns.next())
                dnsList.forEach { builder.addDnsServer(it) }
            }
            // 兜底：核心没给 DNS 地址时系统 DNS 会绕过 TUN 解析失败，
            // 显式指向 TUN 网关劫持地址（address+1，与配置 172.19.0.1/30 对应）
            if (dnsList.isEmpty() && dnsMode != Libbox.DNSModeDisabled) {
                builder.addDnsServer("172.19.0.2"); dnsList.add("172.19.0.2(兜底)")
            }
            CoreLog.add("openTun DNS mode=$dnsMode servers=$dnsList mtu=${options?.mtu}")
            // 分应用：options 的 include/exclude 与 App 内排除列表合并；
            // include 非空走 allowed 分支（与 disallowed 不能共存）
            val includePkgs = mutableListOf<String>()
            val incIt = options?.includePackage
            while (incIt != null && incIt.hasNext()) includePkgs.add(incIt.next())
            // 分应用 include 模式（App 内选择）：只让选中的应用走 VPN
            includePkgs.addAll(requestIncludedApps)
            val excludePkgs = mutableSetOf<String>()
            val excIt = options?.excludePackage
            while (excIt != null && excIt.hasNext()) excludePkgs.add(excIt.next())
            excludePkgs.addAll(requestExcludedApps)
            if (includePkgs.isNotEmpty()) {
                // 允许集减排除集，且本 App 必须留在 TUN 外（出站 protect/默认接口
                // 判断都依赖此假设）；过滤后为空时一个 allowed 都不加会退化成
                // 全应用 VPN，必须显式报错拒绝建立
                val allowed = includePkgs.distinct().filter { it !in excludePkgs && it != packageName }
                if (allowed.isEmpty())
                    throw IllegalStateException("分应用允许列表过滤后为空，拒绝建立TUN（防退化全应用代理）")
                var allowedOk = 0
                allowed.forEach { pkg ->
                    runCatching { builder.addAllowedApplication(pkg) }
                        .onSuccess { allowedOk++ }
                        .onFailure { CoreLog.add("分应用允许 $pkg 失败：${it.message}") }
                }
                // 全部添加失败时一个 allowed 都没有会退化全应用 VPN，拒绝建立（审查P3#19）
                if (allowedOk == 0)
                    error("分应用允许列表全部添加失败，拒绝建立TUN（防退化全应用代理）")
            } else {
                (excludePkgs + packageName).forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                        .onFailure {
                            CoreLog.add("分应用排除 $pkg 失败：${it.message}")
                            // 本 App 必须在 TUN 外（出站/探测假设），失败拒绝建立防回环；
                            // 其他包多为已卸载残留，跳过不卡死连接
                            if (pkg == packageName)
                                error("本应用排除失败，拒绝建立TUN防回环")
                        }
                }
            }
            CoreLog.add("openTun 调用 establish()…")
            val fd = builder.establish() ?: throw IllegalStateException("TUN建立失败（VPN授权可能被收回）")
            // reload 时先关旧 TUN，避免泄漏；返回 fd 本身不 detach，
            // 核心 dup 后用副本，原 fd 由本服务在 stopCore 关闭
            runCatching { tunFd?.close() }
            tunFd = fd
            CoreLog.add("TUN已建立 fd=${fd.fd}")
            return fd.fd
        }
        override fun cancelNotification(id: String?, nid: Int) {}
        override fun checkPlatformShell() { throw Exception("unsupported") }
        override fun clearDNSCache() { CoreLog.add("核心请求清DNS缓存（系统无此接口，已忽略）") }
        override fun closeNeighborMonitor(l: NeighborUpdateListener?) {}
        override fun createBridge(o: BridgeOptions?): BridgeSession? = null
        override fun findConnectionOwner(p: Int, s: String?, sp: Int, d: String?, dp: Int): ConnectionOwner {
            val owner = ConnectionOwner()
            owner.userId = -1
            if (Build.VERSION.SDK_INT >= 29 && s != null && d != null) {
                runCatching {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val uid = cm?.getConnectionOwnerUid(p,
                        java.net.InetSocketAddress(s, sp), java.net.InetSocketAddress(d, dp)) ?: -1
                    owner.userId = uid
                    if (uid >= 0) {
                        val pkgs = packageManager.getPackagesForUid(uid)?.toList() ?: emptyList()
                        owner.setAndroidPackageNames(stringIterator(pkgs))
                        owner.processPath = pkgs.firstOrNull() ?: ""
                    }
                }.onFailure { CoreLog.add("findConnectionOwner 失败：${it.message}") }
            }
            return owner
        }
        override fun getInterfaces(): NetworkInterfaceIterator {
            // 对齐官方 SFA（审查#6）：以 allNetworks 为准枚举（带类型/网关/DNS/
            // 计费），跳过 VPN 网络防核心选 TUN 回环，单接口失败只跳过该接口，
            // 成功不每次写日志（核心会高频调用，日志刷屏且堵回调线程）。
            val list = mutableListOf<io.nekohasekai.libbox.NetworkInterface>()
            val seen = mutableSetOf<String>()
            fun addInterface(name: String, type: Int, gateways: List<String>,
                             dns: List<String>, metered: Boolean) {
                if (seen.add(name)) runCatching {
                    val ni = NetworkInterface.getByName(name)
                    if (ni != null && ni.isUp && !ni.isLoopback) {
                    val item = io.nekohasekai.libbox.NetworkInterface()
                    item.name = ni.name
                    item.index = ni.index
                    item.setMTU(runCatching { ni.mtu }.getOrDefault(1500))
                    // 地址必须带前缀长度：核心用 netip.MustParsePrefix 解析，
                    // 裸 IP 会让 Go 侧 panic（v2.7 真机卡死嫌疑之一）
                    val addrs = ni.interfaceAddresses?.mapNotNull { ia ->
                        ia.address?.hostAddress?.substringBefore("%")?.let { "$it/${ia.networkPrefixLength}" }
                    } ?: emptyList()
                    item.addresses = stringIterator(addrs)
                    // Linux IFF 标志：UP|RUNNING 为核心判可用接口的关键位
                    var flags = IFF_UP or IFF_RUNNING
                    if (runCatching { ni.supportsMulticast() }.getOrDefault(false)) flags = flags or 0x1000
                    if (runCatching { ni.isPointToPoint }.getOrDefault(false)) flags = flags or 0x10
                    else flags = flags or 0x2 // IFF_BROADCAST
                    item.flags = flags
                    item.type = type
                    item.setGateway(stringIterator(gateways))
                    item.setDNSServer(stringIterator(dns))
                    item.metered = metered
                    list.add(item)
                    }
                }.onFailure { CoreLog.add("枚举接口 $name 失败已跳过：${it.message}") }
            }
            runCatching {
                val cm = getSystemService(ConnectivityManager::class.java)
                val vpnNames = mutableSetOf<String>()
                cm?.allNetworks?.forEach { net ->
                    runCatching {
                        val caps = cm.getNetworkCapabilities(net)
                        val lp = cm.getLinkProperties(net) ?: return@runCatching
                        val name = lp.interfaceName ?: return@runCatching
                        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                            vpnNames.add(name); return@runCatching
                        }
                        val type = when {
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                            else -> Libbox.InterfaceTypeOther
                        }
                        val gateways = lp.routes.filter { it.isDefaultRoute && it.gateway != null }
                            .mapNotNull { it.gateway?.hostAddress?.substringBefore("%") }
                        val dns = lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore("%") }
                        val metered = caps?.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                        addInterface(name, type, gateways, dns, metered)
                    }.onFailure { CoreLog.add("枚举网络失败已跳过：${it.message}") }
                }
                if (list.isEmpty()) {
                    // allNetworks 无结果时兜底枚举系统接口（仍排除 loopback/VPN 名）
                    for (ni in NetworkInterface.getNetworkInterfaces()) {
                        if (ni.name in vpnNames) continue
                        addInterface(ni.name, Libbox.InterfaceTypeOther,
                            emptyList(), emptyList(), false)
                    }
                }
            }.onFailure { CoreLog.add("枚举网卡失败：${it.message}") }
            val iter = list.iterator()
            return object : NetworkInterfaceIterator {
                override fun hasNext() = iter.hasNext()
                override fun next(): io.nekohasekai.libbox.NetworkInterface? =
                    if (iter.hasNext()) iter.next() else null
            }
        }
        override fun includeAllNetworks() = false
        override fun localDNSTransport(): LocalDNSTransport? = null
        override fun lookupSFTPServer(): String? = null
        override fun lookupUser(u: String?): PlatformUser? = null
        override fun openShellSession(u: PlatformUser?, t: String?, c: StringIterator?, e: String?, r: Int, col: Int): ShellSession? = null
        override fun readSystemSSHHostKey(): String? = null
        override fun readWIFIState(): WIFIState? = null
        override fun registerMyInterface(n: String?) { CoreLog.add("核心TUN接口名：$n") }
        override fun sendNotification(n: io.nekohasekai.libbox.Notification?) {
            CoreLog.add("核心通知：${runCatching { n?.title }.getOrNull() ?: ""}")
        }
        override fun startDefaultInterfaceMonitor(l: InterfaceUpdateListener?) {
            interfaceListener = l
            synchronized(notifyLock) { lastNotifiedInterface = null }
            registerNetworkCallback(l, attempt = 0)
            Thread { notifyDefaultInterface() }.apply { isDaemon = true }.start()
        }
        /** 注册失败有界重试（审查P2#6）：只通知一次的话之后换网核心收不到变更 */
        private fun registerNetworkCallback(l: InterfaceUpdateListener?, attempt: Int) {
            if (interfaceListener === l) runCatching {
                val cm = getSystemService(ConnectivityManager::class.java)
                if (cm != null && networkCallback == null) {
                val cb = object : ConnectivityManager.NetworkCallback() {
                    // 用回调给的 network（审查#5）：再查 activeNetwork 有竞态，
                    // 旧回调可能读到新网络或反之；onLost 的网络已失效才重查
                    override fun onAvailable(network: Network) = notifyDefaultInterface(network)
                    override fun onLost(network: Network) = notifyDefaultInterface()
                    override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) =
                        notifyDefaultInterface(network, lp)
                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                        notifyDefaultInterface(network)
                }
                // 注册+发布与注销同锁串行；注册后复核 owner，
                // 已过期立即注销不发布（防遗留注册失去 owner）
                synchronized(notifyLock) {
                    if (networkCallback == null) {
                        cm.registerDefaultNetworkCallback(cb)
                        if (interfaceListener === l) networkCallback = cb
                        else runCatching { cm.unregisterNetworkCallback(cb) }
                    }
                }
                }
            }.onFailure {
                networkCallback = null
                CoreLog.add("默认接口监控注册失败（第${attempt + 1}次）：${it.message}")
                if (attempt < 3) Thread {
                    Thread.sleep(RETRY_BASE_MS * (attempt + 1))
                    registerNetworkCallback(l, attempt + 1)
                }.apply { isDaemon = true }.start()
                else CoreLog.add("默认接口监控注册多次失败，换网可能需重连")
            }
        }
        override fun closeDefaultInterfaceMonitor(l: InterfaceUpdateListener?) {
            if (interfaceListener !== l) return
            interfaceListener = null
            unregisterNetworkCallback()
        }
        override fun startNeighborMonitor(l: NeighborUpdateListener?) {}
        override fun tailscaleHostname(): String = ""
        override fun underAppStore() = false
        override fun underNetworkExtension() = false
        override fun usePlatformBridge() = false
        override fun usePlatformShell() = false
    }

    private fun unregisterNetworkCallback() {
        val cb = synchronized(notifyLock) {
            val c = networkCallback; networkCallback = null; c
        } ?: return
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }.onFailure { CoreLog.add("注销网络回调失败：${it.message}") }
    }

    /**
     * 停止卡 native 看门狗：closeService/close 超时未返回（stoppingGen
     * 未被完成路径清掉）时杀 :singbox 进程自恢复（TUN 随进程亡而撤销）。
     * 新请求排在单线程 executor 队列尾、永远跑不到，杀进程是唯一恢复，
     * 故不因 generation 已推进而放弃；停止正常完成会清 stoppingGen，
     * 不误杀已恢复的新会话。
     */
    private fun scheduleStopWatchdog(gen: Int) {
        stoppingGen = gen
        Thread {
            Thread.sleep(STOP_WATCHDOG_MS)
            if (stoppingGen == gen) {
                CoreLog.add("停止核心超时未返回，判定native卡死，终止核心进程自恢复")
                CoreState.write(this, false, "停止核心卡死，已终止核心进程，请重试",
                    step = "已停止", session = "$instanceId:stopped")
                CoreLog.flush(FLUSH_MS)
                android.os.Process.killProcess(android.os.Process.myPid())
            }
        }.apply { isDaemon = true; name = "singbox-stop-watchdog" }.start()
    }

    /** 丢弃 CommandServer：半坏实例绝不复用（start/startOrReload 失败后内部状态未知） */
    private fun discardServerLocked(reason: String) {
        val srv = server ?: return
        server = null
        val stopGen = generation.get()
        scheduleStopWatchdog(stopGen)
        runCatching { srv.closeService() }
            .onFailure { CoreLog.add("丢弃CommandServer($reason) closeService异常：${it.message}") }
        runCatching { srv.close() }
            .onFailure { CoreLog.add("丢弃CommandServer($reason) close异常：${it.message}") }
        // 释放 Go 侧引用（审查#7）：只 close 不 destroyRef 时 Go 对象等 GC
        // 队列回收，频繁重连累积；destroy 后 GC 再 destroy 同 refnum 为空操作
        runCatching { go.Seq.destroyRef(srv.refnum) }
            .onFailure { CoreLog.add("丢弃CommandServer($reason) destroyRef异常：${it.message}") }
        // 完成即清（不看 generation 是否已推进），否则新会话会被误杀
        if (stoppingGen == stopGen) stoppingGen = -1
    }

    private fun stringIterator(values: List<String>): StringIterator {
        val iter = values.iterator()
        return object : StringIterator {
            override fun hasNext() = iter.hasNext()
            override fun next(): String = if (iter.hasNext()) iter.next() else ""
            override fun len(): Int = values.size
        }
    }

    /**
     * 通知核心默认接口（审查#5）：全程持 notifyLock 串行化，回调给的 network
     * 优先（onLost/初始通知才重查 activeNetwork）；去重标记在通知成功后才写，
     * 通知抛错时下次回调能重试，不被去重吞掉。
     */
    @Suppress("CyclomaticComplexMethod")
    private fun notifyDefaultInterface(hint: Network? = null,
                                       hintLp: android.net.LinkProperties? = null) {
        synchronized(notifyLock) {
            val l = interfaceListener ?: return
            runCatching {
                val cm = getSystemService(ConnectivityManager::class.java)
                var net: Network? = hint?.takeIf { n ->
                    val c = cm?.getNetworkCapabilities(n)
                    c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
                if (net == null) {
                    // 本 App 被排除在 TUN 外，activeNetwork 一般是底层网络；但不只靠
                    // 此推断，显式跳过 VPN 网络，找第一个非 VPN 的可用网络
                    net = cm?.activeNetwork
                    if (net != null && cm.getNetworkCapabilities(net)
                            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                        net = cm.allNetworks.firstOrNull { n ->
                            val c = cm.getNetworkCapabilities(n)
                            c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        }
                    }
                }
                val lp = if (net != null && net == hint && hintLp != null) hintLp
                    else net?.let { cm?.getLinkProperties(it) }
                val name = lp?.interfaceName
                if (name.isNullOrEmpty() || net == null) {
                    if (lastNotifiedInterface != "") {
                        l.updateDefaultInterface("", -1, false, false)
                        lastNotifiedInterface = "" // 成功后才记去重
                    }
                    runCatching { setUnderlyingNetworks(null) } // 清旧关联，跟随系统默认
                } else {
                    val index = runCatching { NetworkInterface.getByName(name)?.index ?: -1 }
                        .getOrDefault(-1)
                    val caps = cm?.getNetworkCapabilities(net)
                    val expensive = caps?.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                    // key 含网络身份+地址+DNS：同名接口换网/改地址也要重新通知核心
                    val addrs = lp.linkAddresses.map { it.toString() }.sorted().joinToString(",")
                    val dns = lp.dnsServers.mapNotNull { it.hostAddress }.sorted().joinToString(",")
                    val key = "${net.networkHandle}/$name/$index/$expensive/$addrs/$dns"
                    if (key != lastNotifiedInterface) {
                        l.updateDefaultInterface(name, index, expensive, false)
                        lastNotifiedInterface = key // 成功后才记去重（审查#5）
                    }
                    // underlying 关联每次都更新，不被通知去重跳过（换网时接口名
                    // 可能相同但 Network 已变，旧关联会指向失效网络）
                    runCatching { setUnderlyingNetworks(arrayOf(net)) }
                }
            }.onFailure { CoreLog.add("通知默认接口失败：${it.message}") }
        }
    }

    private val handler = object : CommandServerHandler {
        override fun connectSSHAgent() = -1
        override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
        override fun serviceReload() { CoreLog.add("核心请求重载（无远程配置，忽略）") }
        override fun serviceStop() {
            val myGen = generation.incrementAndGet()
            coreExecutor.execute {
                // 旧停止任务不得误杀其后到达的新连接（apikey审查#1）：
                // 已有更新请求时跳过，新启动会 reload 核心、新停止会再停
                if (generation.get() != myGen) {
                    CoreLog.add("跳过过期停止请求（已有更新的连接/断开请求）")
                    return@execute
                }
                stopCoreLocked(); stopSelf()
            }
        }
        override fun setSystemProxyEnabled(b: Boolean) {}
        override fun triggerNativeCrash() {}
        override fun writeDebugMessage(m: String?) { if (!m.isNullOrBlank()) CoreLog.add("sing-box: $m") }
    }

    /** 老机兼容：32位用户空间（荣耀5X等）或 API<29，启动慢、内存紧 */
    private fun isLegacyDevice(): Boolean =
        Build.SUPPORTED_ABIS.none { it == "arm64-v8a" } ||
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun onCreate() {
        super.onCreate()
        CoreLog.init(this)
        CoreLog.add("核心进程启动：${Build.MANUFACTURER} ${Build.MODEL} " +
            "Android ${Build.VERSION.RELEASE}(API${Build.VERSION.SDK_INT}) " +
            "ABI=${Build.SUPPORTED_ABIS.joinToString(",")} 老机兼容=${isLegacyDevice()}")
    }

    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount")
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        CoreLog.init(this)
        if (intent?.action == ACTION_STOP) {
            val myGen = generation.incrementAndGet()
            // 不取消看门狗：启动卡native时停止任务排队，看门狗45秒杀进程是唯一恢复
            // 启动卡在 native 时停止任务排在串行队列尾，TUN 黑洞最长等看门狗
            // 45 秒（审查P1#3）：执行已超 12 秒未完成直接杀核心进程自恢复
            val execGen = executingGen
            if (execGen in 1 until myGen && completedGen < execGen &&
                System.currentTimeMillis() - executingSince > STUCK_STOP_MS) {
                CoreLog.add("停止时启动已卡${(System.currentTimeMillis() - executingSince) / 1000}秒，终止核心进程恢复")
                CoreState.write(this, false, step = "已停止", session = "$instanceId:stopped")
                CoreLog.flush(FLUSH_MS)
                android.os.Process.killProcess(android.os.Process.myPid())
            }
            // 主进程以 startForegroundService 发停止（后台 startService 会被拒绝），
            // 先前台化再停，避免 FGS 超时/停止指令丢失；前台化失败也要停：
            // 写状态 + stopSelf 兜底，不让服务以非前台形态残留
            val fgOk = startForegroundNotification()
            if (!fgOk) {
                CoreLog.add("停止指令前台化失败，仍执行停止并 stopSelf 兜底")
                CoreState.write(this, false, step = "stopping",
                    session = "$instanceId:stopping")
            }
            coreExecutor.execute {
                if (generation.get() != myGen) {
                    CoreLog.add("跳过过期停止请求（已有更新的连接/断开请求）")
                    return@execute
                }
                stopCoreLocked()
                if (fgOk) stopSelfResult(startId) else stopSelf()
            }
            return START_NOT_STICKY
        }
        val excludedSnapshot: List<String> =
            intent?.getStringArrayListExtra("excludedApps")?.toList() ?: emptyList()
        val includedSnapshot: List<String> =
            intent?.getStringArrayListExtra("includedApps")?.toList() ?: emptyList()
        val genBefore = generation.get()
        if (!startForegroundNotification()) {
            // 前台化失败继续起核心会被系统杀/FGS 超时崩溃，直接报错停本次启动；
            // 已有更新请求/旧会话存活时不误杀、不覆盖状态
            CoreLog.add("sing-box启动失败：前台服务启动失败")
            if (generation.get() == genBefore &&
                CoreState.read(this)?.isAlive() != true) {
                CoreState.write(this, false, "前台服务启动失败",
                    session = "$instanceId:fgfail")
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        val config = intent?.getStringExtra("config") ?: run {
            CoreLog.add("sing-box启动失败：无配置")
            if (generation.get() == genBefore &&
                CoreState.read(this)?.isAlive() != true) {
                CoreState.write(this, false, "无配置", session = "$instanceId:noconfig")
                runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        val myGen = generation.incrementAndGet()
        // 主进程本次连接的 session 标识（审查#2）：状态 session 带上它，
        // 主进程 poll 只认本 session，旧核心心跳不能冒充新连接成功
        val clientSession = intent?.getStringExtra("clientSession") ?: ""
        // 立即发布本会话 starting，避免主进程读到上一会话残留的 running=true
        CoreState.write(this, false, step = "starting", session = sessionId(myGen, clientSession))
        coreExecutor.execute {
            startCoreLocked(config, myGen, excludedSnapshot, includedSnapshot,
                clientSession, startId) }
        return START_NOT_STICKY
    }

    /** 只在 coreExecutor 单线程上跑：启动/停止串行，不互相覆盖 */
    private fun sessionId(gen: Int, clientSession: String = "") =
        "$instanceId:gen$gen" + if (clientSession.isEmpty()) "" else ":$clientSession"

    @Suppress("LongMethod", "CyclomaticComplexMethod", "ReturnCount",
        "LongParameterList", "MaxLineLength")
    private fun startCoreLocked(config: String, myGen: Int, excludedSnapshot: List<String>,
                                includedSnapshot: List<String>,
                                clientSession: String, startId: Int) {
        executingGen = myGen; executingSince = System.currentTimeMillis()
        // 看门狗从实际执行起算（审查#8）：排队等待不计入 45 秒，排队久不误杀；
        // 8 秒记步骤，45 秒 native 未返回判定卡死杀 :singbox 进程自恢复。
        // Future.cancel/中断对 Go native 调用无效，进程级恢复是唯一硬超时手段。
        watchdogGen = myGen
        Thread {
            Thread.sleep(8000)
            if (watchdogGen == myGen && completedGen < myGen) {
                CoreLog.add("启动已超8秒，当前停在步骤：${CoreState.read(this)?.step ?: "未知"}")
                // 老机首次加载 76MB 核心+解析配置远慢于新机，45秒会误杀（荣耀5X）
                Thread.sleep(if (isLegacyDevice()) LEGACY_WATCHDOG_REST_MS else WATCHDOG_REST_MS)
                // completedGen<myGen 即启动仍卡在 executor 上，新请求排队
                // 永远跑不到，杀进程是唯一恢复；启动正常完成会清 watchdogGen
                if (watchdogGen == myGen && completedGen < myGen) {
                    CoreLog.add("核心启动${if (isLegacyDevice()) LEGACY_START_TIMEOUT_SEC else START_TIMEOUT_SEC}秒未返回，判定native卡死，终止核心进程自恢复")
                    CoreState.write(this, false, "核心启动卡死，已终止核心进程，请重试",
                        session = sessionId(myGen, clientSession))
                    CoreLog.flush(FLUSH_MS)
                    android.os.Process.killProcess(android.os.Process.myPid())
                }
            }
        }.apply { isDaemon = true; name = "singbox-watchdog" }.start()
        requestExcludedApps = excludedSnapshot
        requestIncludedApps = includedSnapshot
        fun step(name: String) {
            CoreLog.add("启动步骤：$name")
            if (generation.get() == myGen)
                CoreState.writeIfSession(this, sessionId(myGen, clientSession),
                    false, step = name)
        }
        try {
            // 只在配置真引用规则集时提取（审查P2#13）：全局模式 asset 缺失不该启动失败
            if (config.contains("\"rule_set\"")) {
                step("解压规则集")
                extractRuleSets()
            }
            val opt = SetupOptions()
            opt.basePath = filesDir.absolutePath
            opt.workingPath = filesDir.absolutePath
            opt.tempPath = cacheDir.absolutePath
            opt.fixAndroidStack = true
            opt.logMaxLines = 1000
            // lx 核心自带 OOM killer：低内存老机（荣耀5X 2GB）启动期内存峰值
            // 会触发核心自杀，表现为一直连接中/核心进程消失；明确关掉，
            // 内存交给系统 LMK，老机兼容模式同理
            runCatching { opt.oomKillerDisabled = true }
                .onFailure { CoreLog.add("关核心OOM killer失败：${it.message}") }
            step("Libbox.setup")
            if (!setupDone) { Libbox.setup(opt); setupDone = true }
            else runCatching { Libbox.reloadSetupOptions(opt) }
            CoreLog.add("sing-box版本 ${runCatching { Libbox.version() }.getOrDefault("?")}")
            // 不调用 Libbox.checkConfig（v2.6 真机卡死点）；parseConfig 只做解析校验，
            // 实例化校验由 startOrReloadService 完成并抛错落日志
            step("解析配置(parseConfig)")
            // 解析错误是确定的配置错误，直接失败并把原因报给界面，
            // 不再吞掉继续启动、让错误在更深阶段以模糊形式暴露
            try {
                Libbox.parseConfig(config)
            } catch (t: Throwable) {
                throw IllegalStateException("配置解析失败：${t.message}", t)
            }
            if (generation.get() != myGen) {
                CoreLog.add("sing-box启动已取消（有更新的连接/断开请求）")
                return
            }
            // 每次启动都用全新 CommandServer：旧实例无论正常停止还是半坏都不复用，
            // 避免 start 失败后内部状态未知、下一轮复用继续卡死
            if (server != null) discardServerLocked("restart")
            step("创建CommandServer")
            val srv = Libbox.newCommandServer(handler, platform).also { server = it }
            step("CommandServer.start")
            srv.start()
            if (generation.get() != myGen) {
                // 过期启动的 CommandServer 立即丢弃不残留（审查P3#17）
                CoreLog.add("sing-box启动已取消（有更新的连接/断开请求）")
                runCatching { tunFd?.close() }; tunFd = null
                discardServerLocked("start-stale")
                return
            }
            step("startOrReloadService（建TUN/起出站）")
            srv.startOrReloadService(config, OverrideOptions())
            if (generation.get() != myGen) {
                // 启动途中被断开：串行队列里 stop 任务随后会关，这里不抢先关新服务
                CoreLog.add("sing-box启动完成但已被取消，等待停止任务")
                return
            }
            step("核心回报启动完成")
            CoreState.writeIfSession(this, sessionId(myGen, clientSession),
                true, step = "核心已启动")
            CoreLog.add("sing-box核心已启动")
            startHeartbeat(myGen, clientSession)
        } catch (t: Throwable) {
            CoreLog.add("sing-box启动失败：${t.javaClass.simpleName}: ${t.message}")
            if (generation.get() != myGen) {
                // 已被更新请求取代：半坏 CommandServer 立即丢弃不复用，
                // 状态由新请求负责写，这里不覆盖
                runCatching { tunFd?.close() }; tunFd = null
                discardServerLocked("start-failed-stale")
            }
            if (generation.get() == myGen) {
                // 清理与发布终态分离：stopCoreLocked 保留错误写入，
                // 否则错误刚写就被清理函数的 running=false 覆盖（apikey审查#3）
                stopCoreLocked(error = "${t.javaClass.simpleName}: ${t.message ?: "未知错误"}",
                    session = sessionId(myGen, clientSession))
                stopSelfResult(startId) // 只停本次启动，不误停更新的 start（审查#8）
            }
        } finally {
            if (completedGen < myGen) completedGen = myGen
            if (watchdogGen == myGen) watchdogGen = -1
            if (executingGen == myGen) executingGen = -1
        }
    }

    /** 运行期心跳：每 10 秒刷新状态 ts，主进程以 35 秒新鲜度判存活；
     *  核心进程崩溃/被杀后心跳停，残留 running=true 不再被当成已连接 */
    private fun startHeartbeat(gen: Int, clientSession: String) {
        heartbeatGen = gen
        Thread {
            var alive = true
            while (alive && heartbeatGen == gen && generation.get() == gen) {
                Thread.sleep(10000)
                if (heartbeatGen == gen && generation.get() == gen) {
                    // 心跳查核心健康（审查P2#5）：CommandServer/TUN 已不在就不再
                    // 续写假 running，写终态让界面对账断开
                    if (server == null || tunFd == null) {
                        CoreLog.add("心跳发现核心/TUN已不在，停止续写运行状态")
                        CoreState.writeIfSession(this, sessionId(gen, clientSession),
                            false, "核心已停止", step = "已停止")
                        alive = false
                    } else {
                        CoreState.writeIfSession(this, sessionId(gen, clientSession),
                            true, step = "核心已启动")
                    }
                }
            }
        }.apply { isDaemon = true; name = "singbox-heartbeat" }.start()
    }

    private fun extractRuleSets() {
        val dir = File(filesDir, "rulesets").apply { mkdirs() }
        for (name in listOf("geosite-cn.srs", "geoip-cn.srs")) {
            val out = File(dir, name)
            // 按内容哈希判断是否需更新：只比长度时同长度新规则永远不生效，
            // asset 被压缩读不到长度时旧文件也永久跳过（apikey审查#12）
            val assetBytes = assets.open("rulesets/$name").use { it.readBytes() }
            if (out.exists() && out.length() > 0 &&
                sha256(out.readBytes()) == sha256(assetBytes)) continue
            // 临时文件+原子 rename：写入中断不留截断的 .srs
            val tmp = File(dir, "$name.tmp")
            tmp.writeBytes(assetBytes)
            if (!tmp.renameTo(out)) { tmp.copyTo(out, overwrite = true); tmp.delete() }
            CoreLog.add("规则集已更新：$name（${assetBytes.size}字节）")
        }
    }

    private fun sha256(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun startForegroundNotification(): Boolean = runCatching {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("vpn", "VPN连接", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(
            this, 101, Intent(this, MainActivity::class.java).setAction(ControlAuth.ACTION_OPEN)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getActivity(
            this, 102, Intent(this, MainActivity::class.java).setAction(ControlAuth.ACTION_DISCONNECT)
                .putExtra("disconnect", true)
                .putExtra(ControlAuth.EXTRA_TOKEN, ControlAuth.token(this))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notif = Notification.Builder(this, "vpn")
            .setContentTitle("清风VPN 运行中")
            .setContentText("点按打开，按钮断开")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "断开", stop).build())
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1001, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1001, notif)
        }
        true
    }.onFailure { CoreLog.add("前台通知失败：${it.message}") }.getOrDefault(false)

    /** 只在 coreExecutor 单线程上跑（onDestroy/onRevoke 除外，那时进程将亡） */
    private fun stopCoreLocked(error: String? = null, session: String? = null) {
        heartbeatGen = -1
        val stopGen = generation.get()
        scheduleStopWatchdog(stopGen)
        // 停止顺序（审查#3）：先关 TUN 断流量黑洞，再 closeService 关核心；
        // 反过来核心先关、TUN 还在时流量进黑洞且 VPN 图标残留
        runCatching { tunFd?.close() }
        tunFd = null
        discardServerLocked("stop")
        interfaceListener = null
        unregisterNetworkCallback()
        // 状态对账（审查P2#14）：带 session 也校验 owner——当前状态已属更新
        // 会话/新实例时，旧终态不覆盖新 running；无 session 时只写本实例的
        val curSession = CoreState.read(this)?.session
        val mayWrite = when {
            curSession.isNullOrEmpty() -> true
            session != null -> curSession == session
            else -> curSession.startsWith("$instanceId:")
        }
        if (mayWrite) {
            if (session != null) CoreState.writeIfSession(this, session,
                false, error, step = "已停止")
            else CoreState.write(this, false, error, step = "已停止",
                session = "$instanceId:stopped")
        } else {
            CoreLog.add("停止状态未写入：当前状态已属更新会话，不覆盖")
        }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        if (stoppingGen == stopGen) stoppingGen = -1
    }

    override fun onDestroy() {
        heartbeatGen = -1
        // 不取消启动看门狗：启动卡 native 时停止任务排队跑不到，
        // 看门狗 45 秒杀进程是唯一恢复（v3.2 追加 P1，勿回归）
        generation.incrementAndGet()
        unregisterNetworkCallback()
        // 停止任务排在串行队列尾：已排队的启动先被 generation 作废/完成，再关核心；
        // stopCoreLocked 按 owner 写状态，不覆盖新实例
        runCatching { coreExecutor.execute { stopCoreLocked(); coreExecutor.shutdown() } }
            .onFailure { CoreLog.add("onDestroy停止任务提交失败：${it.message}") }
        super.onDestroy()
    }
    override fun onRevoke() {
        CoreLog.add("VPN授权被系统收回")
        val myGen = generation.incrementAndGet()
        coreExecutor.execute {
            stopCoreLocked(error = "VPN授权被系统收回")
            if (generation.get() == myGen) stopSelf()
        }
        super.onRevoke()
    }

    companion object {
        const val ACTION_STOP = "com.jianbin.vpn.SINGBOX_STOP"
        private const val IFF_UP = 0x1
        private const val IFF_RUNNING = 0x40
        private const val RETRY_BASE_MS = 2000L
        private const val STUCK_STOP_MS = 12_000L
        private const val STOP_WATCHDOG_MS = 12_000L
        private const val FLUSH_MS = 300L
        private const val WATCHDOG_REST_MS = 37_000L
        private const val LEGACY_WATCHDOG_REST_MS = 82_000L
        private const val START_TIMEOUT_SEC = 45
        private const val LEGACY_START_TIMEOUT_SEC = 90
        @Volatile private var setupDone = false
    }
}
