package com.portguard.app.model

object WellKnownPorts {
    private val map: Map<Int, WellKnownPortInfo> = listOf(
        WellKnownPortInfo(21, "FTP", "文件传输协议（明文）", RiskLevel.CAUTION),
        WellKnownPortInfo(22, "SSH", "安全远程终端登录", RiskLevel.CAUTION),
        WellKnownPortInfo(23, "Telnet", "明文远程终端协议，建议关闭", RiskLevel.HIGH),
        WellKnownPortInfo(25, "SMTP", "邮件发送服务", RiskLevel.SAFE),
        WellKnownPortInfo(53, "DNS", "域名解析服务", RiskLevel.SAFE),
        WellKnownPortInfo(67, "DHCP", "动态主机配置服务", RiskLevel.SAFE),
        WellKnownPortInfo(68, "DHCP", "动态主机配置客户端", RiskLevel.SAFE),
        WellKnownPortInfo(80, "HTTP", "超文本传输协议（明文网页）", RiskLevel.SAFE),
        WellKnownPortInfo(110, "POP3", "邮局协议", RiskLevel.SAFE),
        WellKnownPortInfo(123, "NTP", "网络时间同步", RiskLevel.SAFE),
        WellKnownPortInfo(135, "RPC", "远程过程调用端口", RiskLevel.HIGH),
        WellKnownPortInfo(139, "NetBIOS", "局域网共享会话", RiskLevel.HIGH),
        WellKnownPortInfo(143, "IMAP", "邮件接收协议", RiskLevel.SAFE),
        WellKnownPortInfo(443, "HTTPS", "加密网页与 API 通信", RiskLevel.SAFE),
        WellKnownPortInfo(445, "SMB", "文件共享协议，高风险端口", RiskLevel.HIGH),
        WellKnownPortInfo(853, "DoT", "加密 DNS (DNS over TLS)", RiskLevel.SAFE),
        WellKnownPortInfo(1080, "SOCKS", "SOCKS 代理端口", RiskLevel.CAUTION),
        WellKnownPortInfo(1900, "SSDP", "UPnP/DLNA 局域网设备发现", RiskLevel.CAUTION),
        WellKnownPortInfo(3306, "MySQL", "MySQL 数据库服务", RiskLevel.CAUTION),
        WellKnownPortInfo(3389, "RDP", "远程桌面协议", RiskLevel.HIGH),
        WellKnownPortInfo(5037, "ADB Server", "本地 Android 调试桥服务", RiskLevel.CAUTION),
        WellKnownPortInfo(5228, "FCM/GCM", "Google 推送通知长连接", RiskLevel.SAFE),
        WellKnownPortInfo(5353, "mDNS", "局域网多播域名发现", RiskLevel.SAFE),
        WellKnownPortInfo(5555, "ADB Wi-Fi", "无线 ADB 调试端口，未加密高风险", RiskLevel.HIGH),
        WellKnownPortInfo(5900, "VNC", "远程屏幕控制服务", RiskLevel.HIGH),
        WellKnownPortInfo(6379, "Redis", "Redis 内存数据库", RiskLevel.HIGH),
        WellKnownPortInfo(7890, "Proxy", "常见本地混合代理端口", RiskLevel.CAUTION),
        WellKnownPortInfo(7891, "SOCKS Proxy", "常见本地 SOCKS 代理端口", RiskLevel.CAUTION),
        WellKnownPortInfo(8080, "HTTP-Alt", "备用 Web 服务或 HTTP 代理", RiskLevel.CAUTION),
        WellKnownPortInfo(8443, "HTTPS-Alt", "备用加密 Web 服务", RiskLevel.SAFE),
        WellKnownPortInfo(8888, "Debug/Proxy", "抓包代理或调试服务端口", RiskLevel.CAUTION),
        WellKnownPortInfo(9000, "Dev Server", "常见本地开发调试服务", RiskLevel.CAUTION),
        WellKnownPortInfo(10808, "V2Ray/SOCKS", "常见代理客户端本地端口", RiskLevel.CAUTION),
        WellKnownPortInfo(10809, "V2Ray/HTTP", "常见代理客户端 HTTP 端口", RiskLevel.CAUTION)
    ).associateBy { it.port }

    val quickPresets: List<WellKnownPortInfo> = listOf(
        map.getValue(5555),
        map.getValue(22),
        map.getValue(23),
        map.getValue(80),
        map.getValue(443),
        map.getValue(53),
        map.getValue(445),
        map.getValue(7890),
        map.getValue(8080),
        map.getValue(1080)
    )

    fun lookup(port: Int): WellKnownPortInfo? = map[port]
}
