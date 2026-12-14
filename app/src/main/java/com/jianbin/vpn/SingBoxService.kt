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
    private var server: CommandServer? = null
    // 本实例身份：旧实例 onDestroy 的停止不能覆盖新实例已写入的 running 状态
    private val instanceId = "${android.os.Process.myPid()}-${System.identityHashCode(this)}-${System.currentTimeMillis()}"
    private var tunFd: ParcelFileDescriptor? = null
    /** 当前核心请求的不可变快照（分应用排除列表），只在 coreExecutor 上随请求切换，
     *  主线程不得提前替换，避免 A 启动途中 openTun 串用 B 的列表（apikey审查#11） */
    @Volatile private var requestExcludedApps: List<String> = emptyList()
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
                allowed.forEach { pkg ->
                    runCatching { builder.addAllowedApplication(pkg) }
                        .onFailure { CoreLog.add("分应用允许 $pkg 失败：${it.message}") }
                }
            } else {
                (excludePkgs + packageName).forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                        .onFailure { CoreLog.add("分应用排除 $pkg 失败：${it.message}") }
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
            val list = mutableListOf<io.nekohasekai.libbox.NetworkInterface>()
            runCatching {
                val cm = getSystemService(ConnectivityManager::class.java)
                val netInfo = mutableMapOf<String, Array<Any>>()
                cm?.allNetworks?.forEach { net ->
                    val lp = cm.getLinkProperties(net) ?: return@forEach
                    val name = lp.interfaceName ?: return@forEach
                    val caps = cm.getNetworkCapabilities(net)
                    val type = when {
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                        caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                        else -> Libbox.InterfaceTypeOther
                    }
                    val gateways = lp.routes.filter { it.isDefaultRoute && it.gateway != null }
                        .mapNotNull { it.gateway?.hostAddress?.substringBefore("%") }
                    val dns = lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore("%") }
                    val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                    netInfo[name] = arrayOf(type, gateways, dns, metered)
                }
                for (ni in NetworkInterface.getNetworkInterfaces()) {
                    if (!ni.isUp || ni.isLoopback) continue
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
                    var flags = 0x1 // IFF_UP
                    if (runCatching { ni.supportsMulticast() }.getOrDefault(false)) flags = flags or 0x1000
                    if (runCatching { ni.isPointToPoint }.getOrDefault(false)) flags = flags or 0x10 else flags = flags or 0x2
                    item.flags = flags
                    val info = netInfo[ni.name]
                    item.type = (info?.get(0) as? Int) ?: Libbox.InterfaceTypeOther
                    @Suppress("UNCHECKED_CAST")
                    item.setGateway(stringIterator((info?.get(1) as? List<String>) ?: emptyList()))
                    @Suppress("UNCHECKED_CAST")
                    item.setDNSServer(stringIterator((info?.get(2) as? List<String>) ?: emptyList()))
                    item.metered = (info?.get(3) as? Boolean) ?: false
                    list.add(item)
                }
            }.onFailure { CoreLog.add("枚举网卡失败：${it.message}") }
            CoreLog.add("getInterfaces 返回 ${list.size} 个接口")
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
            lastNotifiedInterface = null
            runCatching {
                val cm = getSystemService(ConnectivityManager::class.java) ?: return
                if (networkCallback == null) {
                    val cb = object : ConnectivityManager.NetworkCallback() {
                        override fun onAvailable(network: Network) = notifyDefaultInterface()
                        override fun onLost(network: Network) = notifyDefaultInterface()
                        override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) =
                            notifyDefaultInterface()
                        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                            notifyDefaultInterface()
                    }
                    // 注册成功后才发布；先赋值再注册若抛错会留下“已注册”假状态，
                    // 后续启动因非空永不再注册（apikey审查#9）
                    cm.registerDefaultNetworkCallback(cb)
                    networkCallback = cb
                }
                Thread { notifyDefaultInterface() }.apply { isDaemon = true }.start()
            }.onFailure {
                networkCallback = null
                CoreLog.add("默认接口监控启动失败：${it.message}（仍尝试主动通知一次）")
                Thread { notifyDefaultInterface() }.apply { isDaemon = true }.start()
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
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }.onFailure { CoreLog.add("注销网络回调失败：${it.message}") }
    }

    /** 丢弃 CommandServer：半坏实例绝不复用（start/startOrReload 失败后内部状态未知） */
    private fun discardServerLocked(reason: String) {
        val srv = server ?: return
        server = null
        runCatching { srv.closeService() }
            .onFailure { CoreLog.add("丢弃CommandServer($reason) closeService异常：${it.message}") }
        runCatching { srv.close() }
            .onFailure { CoreLog.add("丢弃CommandServer($reason) close异常：${it.message}") }
    }

    private fun stringIterator(values: List<String>): StringIterator {
        val iter = values.iterator()
        return object : StringIterator {
            override fun hasNext() = iter.hasNext()
            override fun next(): String = if (iter.hasNext()) iter.next() else ""
            override fun len(): Int = values.size
        }
    }

    private fun notifyDefaultInterface() {
        val l = interfaceListener ?: return
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            // 本 App 被排除在 TUN 外，activeNetwork 一般是底层网络；但不只靠此推断，
            // 显式跳过 VPN 网络，找第一个非 VPN 的可用网络
            var net = cm?.activeNetwork
            if (net != null && cm.getNetworkCapabilities(net)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
                net = cm.allNetworks.firstOrNull { n ->
                    val c = cm.getNetworkCapabilities(n)
                    c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
            }
            val lp = net?.let { cm.getLinkProperties(it) }
            val name = lp?.interfaceName
            if (name.isNullOrEmpty() || net == null) {
                runCatching { setUnderlyingNetworks(null) } // 清旧关联，跟随系统默认
                if (lastNotifiedInterface != "") {
                    lastNotifiedInterface = ""
                    l.updateDefaultInterface("", -1, false, false)
                }
            } else {
                // underlying 关联每次都更新，不被下面的通知去重跳过（换网时接口名
                // 可能相同但 Network 已变，旧关联会指向失效网络）
                runCatching { setUnderlyingNetworks(arrayOf(net)) }
                val index = runCatching { NetworkInterface.getByName(name)?.index ?: -1 }.getOrDefault(-1)
                val caps = cm.getNetworkCapabilities(net)
                val expensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                // key 含网络身份+地址+DNS：同名接口换网/改地址也要重新通知核心
                val addrs = lp.linkAddresses.map { it.toString() }.sorted().joinToString(",")
                val dns = lp.dnsServers.mapNotNull { it.hostAddress }.sorted().joinToString(",")
                val key = "${net.networkHandle}/$name/$index/$expensive/$addrs/$dns"
                if (key == lastNotifiedInterface) return // 去重，避免核心反复重置连接
                lastNotifiedInterface = key
                l.updateDefaultInterface(name, index, expensive, false)
            }
        }.onFailure { CoreLog.add("通知默认接口失败：${it.message}") }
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

    override fun onCreate() {
        super.onCreate()
        CoreLog.init(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        CoreLog.init(this)
        if (intent?.action == ACTION_STOP) {
            val myGen = generation.incrementAndGet()
            // 主进程以 startForegroundService 发停止（后台 startService 会被拒绝），
            // 先前台化再停，避免 FGS 超时/停止指令丢失
            startForegroundNotification()
            coreExecutor.execute {
                if (generation.get() != myGen) {
                    CoreLog.add("跳过过期停止请求（已有更新的连接/断开请求）")
                    return@execute
                }
                stopCoreLocked()
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        val excludedSnapshot: List<String> =
            intent?.getStringArrayListExtra("excludedApps")?.toList() ?: emptyList()
        if (!startForegroundNotification()) {
            // 前台化失败继续起核心会被系统杀/FGS 超时崩溃，直接报错停本次启动
            CoreLog.add("sing-box启动失败：前台服务启动失败")
            CoreState.write(this, false, "前台服务启动失败", session = "$instanceId:fgfail")
            stopSelfResult(startId); return START_NOT_STICKY
        }
        val config = intent?.getStringExtra("config") ?: run {
            CoreLog.add("sing-box启动失败：无配置")
            CoreState.write(this, false, "无配置", session = "$instanceId:noconfig")
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelfResult(startId); return START_NOT_STICKY
        }
        val myGen = generation.incrementAndGet()
        // 立即发布本会话 starting，避免主进程读到上一会话残留的 running=true
        CoreState.write(this, false, step = "starting", session = sessionId(myGen))
        coreExecutor.execute { startCoreLocked(config, myGen, excludedSnapshot) }
        // 看门狗：8 秒记步骤；45 秒 native 仍未返回则判定卡死，杀掉 :singbox
        // 专用进程自恢复（主进程不受影响，下次连接会重建核心进程）。
        // Future.cancel/中断对 Go native 调用无效，进程级恢复是唯一硬超时手段。
        Thread {
            Thread.sleep(8000)
            if (completedGen < myGen) {
                CoreLog.add("启动已超8秒，当前停在步骤：${CoreState.read(this)?.step ?: "未知"}")
                Thread.sleep(37000)
                if (completedGen < myGen) {
                    CoreLog.add("核心启动45秒未返回，判定native卡死，终止核心进程自恢复")
                    CoreState.write(this, false, "核心启动卡死，已终止核心进程，请重试",
                        session = sessionId(myGen))
                    android.os.Process.killProcess(android.os.Process.myPid())
                }
            }
        }.apply { isDaemon = true }.start()
        return START_NOT_STICKY
    }

    /** 只在 coreExecutor 单线程上跑：启动/停止串行，不互相覆盖 */
    private fun sessionId(gen: Int) = "$instanceId:gen$gen"

    private fun startCoreLocked(config: String, myGen: Int, excludedSnapshot: List<String>) {
        requestExcludedApps = excludedSnapshot
        fun step(name: String) {
            CoreLog.add("启动步骤：$name")
            if (generation.get() == myGen)
                CoreState.write(this, false, step = name, session = sessionId(myGen))
        }
        try {
            step("解压规则集")
            extractRuleSets()
            val opt = SetupOptions()
            opt.basePath = filesDir.absolutePath
            opt.workingPath = filesDir.absolutePath
            opt.tempPath = cacheDir.absolutePath
            opt.fixAndroidStack = true
            opt.logMaxLines = 1000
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
                CoreLog.add("sing-box启动已取消（有更新的连接/断开请求）")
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
            CoreState.write(this, true, step = "核心已启动", session = sessionId(myGen))
            CoreLog.add("sing-box核心已启动")
            startHeartbeat(myGen)
        } catch (t: Throwable) {
            CoreLog.add("sing-box启动失败：${t.javaClass.simpleName}: ${t.message}")
            if (generation.get() != myGen) {
                // 已被更新请求取代：半坏 CommandServer 立即丢弃不复用，
                // 状态由新请求负责写，这里不覆盖
                discardServerLocked("start-failed-stale")
                runCatching { tunFd?.close() }; tunFd = null
            }
            if (generation.get() == myGen) {
                // 清理与发布终态分离：stopCoreLocked 保留错误写入，
                // 否则错误刚写就被清理函数的 running=false 覆盖（apikey审查#3）
                stopCoreLocked(error = "${t.javaClass.simpleName}: ${t.message ?: "未知错误"}",
                    session = sessionId(myGen))
                stopSelf()
            }
        } finally {
            if (completedGen < myGen) completedGen = myGen
        }
    }

    /** 运行期心跳：每 10 秒刷新状态 ts，主进程以 35 秒新鲜度判存活；
     *  核心进程崩溃/被杀后心跳停，残留 running=true 不再被当成已连接 */
    private fun startHeartbeat(gen: Int) {
        heartbeatGen = gen
        Thread {
            while (heartbeatGen == gen && generation.get() == gen) {
                Thread.sleep(10000)
                if (heartbeatGen != gen || generation.get() != gen) break
                CoreState.write(this, true, step = "核心已启动", session = sessionId(gen))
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
            this, 101, Intent(this, MainActivity::class.java).setAction("com.jianbin.vpn.OPEN")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getActivity(
            this, 102, Intent(this, MainActivity::class.java).setAction("com.jianbin.vpn.DISCONNECT")
                .putExtra("disconnect", true)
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
        discardServerLocked("stop")
        interfaceListener = null
        unregisterNetworkCallback()
        runCatching { tunFd?.close() }
        tunFd = null
        // 状态对账：新实例已接管（session 属另一实例）时，旧实例 onDestroy 的
        // 停止不能覆盖新实例的 running=true；本实例的错误终态照常写入
        val cur = CoreState.read(this)
        val curSession = cur?.session
        if (session != null || curSession.isNullOrEmpty() ||
            curSession.startsWith("$instanceId:")) {
            CoreState.write(this, false, error, step = "已停止",
                session = session ?: "$instanceId:stopped")
        } else {
            CoreLog.add("旧服务实例停止：状态已被新实例接管，不覆盖")
        }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    override fun onDestroy() {
        generation.incrementAndGet()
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
        @Volatile private var setupDone = false
    }
}
