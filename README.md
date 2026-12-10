# 端口卫士 PortGuard (Android)

一款基于 **Kotlin + Jetpack Compose + Material 3** 开发的 Android 本机端口开放管理与使用详情监控软件，支持 **免 Root（本地 `VpnService`）+ Root（`iptables`/`ip6tables` + `ss`/`/proc/net`）** 混合双引擎。

## 核心功能

1. **实时端口监控与使用详情**
   - 展示端口列表：端口号、知名服务识别与高风险提醒（如 `5555 ADB Wi-Fi`、`23 Telnet`、`445 SMB`、`7890 Proxy` 等）、协议（`TCP/TCP6/UDP/UDP6`）、连接状态（`LISTEN` / `ESTABLISHED` / `ACTIVE` 等）、归属应用与包名、本地/远端地址、实时收发流量。
   - **端口使用详情弹窗**：点击任意端口查看完整网络四元组、PID/UID、进程名、Socket Inode、数据来源、收发字节数、包计数、规则命中情况，并支持一键复制详情或直接开放/关闭该端口。
   - 支持关键词搜索（端口、应用名、包名、IP、服务名）与多维筛选（全部 / 监听中 / 已建立 / 已关闭 / TCP / UDP / 高风险）。

2. **端口开放/关闭管理（双引擎）**
   - **一键快捷开关**：在端口列表或详情页直接切换端口「开放放行 / 关闭拦截」。
   - **自定义规则管理**：支持单端口或端口范围（如 `8000-8080`）、协议（TCP / UDP / 双向）、方向（入站 / 出站 / 双向）、按应用包名限定、备注与规则启用开关。
   - **全局策略切换**：支持「黑名单模式（默认开放）」与「白名单模式（默认关闭）」。
   - **规则备份恢复**：支持一键导出/导入 JSON 格式规则。

3. **双权限模式说明**
   - **免 Root 模式（`PortGuardVpnService`）**：通过 Android 原生 `VpnService` 在本机建立 TUN 防火墙，解析 IPv4/IPv6 + TCP/UDP 数据包，使用 `ConnectivityManager.getConnectionOwnerUid`（Android 10+）归属应用 UID；对放行流量使用受保护套接字转发，对拦截端口直接丢弃并回复 TCP RST，同时记录实时连接与拦截日志。
   - **Root 模式（`RootIptablesManager` + `RootPortInspector`）**：自动检测 `su` 权限，使用独立自定义链 `PORTGUARD_IN` / `PORTGUARD_OUT` 管理 `iptables`/`ip6tables` 规则（停止防护时自动卸载清理），并通过 `ss -tulnape` 与 `/proc/net/*` + `/proc/<pid>/fd` 获取全系统监听端口与进程 PID 详情。

4. **连接与拦截日志**
   - 持久化记录端口拦截（可选含放行）事件，支持按「全部 / 仅拦截 / 仅放行」筛选及一键清空。

## 项目结构

```text
app/src/main/java/com/portguard/app/
├── MainActivity.kt                  # 主界面入口、VPN/通知权限申请与底部导航
├── PortGuardApplication.kt          # 应用级依赖容器
├── model/
│   ├── PortModels.kt                # 端口详情、规则、协议、状态、日志等数据模型
│   └── WellKnownPorts.kt            # 常用端口服务与安全风险字典
├── data/local/
│   ├── AppDatabase.kt               # Room 本地数据库
│   ├── Entities.kt / Daos.kt        # 端口规则与连接日志表
│   └── PreferencesManager.kt        # DataStore 偏好设置
├── core/
│   ├── rules/RuleMatcher.kt         # 端口规则优先级匹配引擎
│   ├── scanner/
│   │   ├── ProcNetParser.kt         # /proc/net/{tcp,tcp6,udp,udp6} 与 ss 解析器
│   │   ├── RootShell.kt             # Root su 命令执行器
│   │   ├── RootPortInspector.kt     # Root/非Root 系统套接字扫描
│   │   ├── AppInfoResolver.kt       # UID -> 应用名称/包名/连接归属解析
│   │   ├── VpnSessionTracker.kt     # 免 Root VPN 活跃会话与流量统计表
│   │   └── PortSnapshotRepository.kt# 多源端口快照聚合与去重
│   └── firewall/
│       ├── PacketParser.kt          # IPv4/IPv6 + TCP/UDP 数据包解析与校验和构造
│       ├── VpnForwarder.kt          # 免 Root 受保护 UDP/TCP 套接字转发器
│       ├── PortGuardVpnService.kt   # Android VpnService 本地端口防火墙
│       ├── RootIptablesManager.kt   # Root iptables/ip6tables 规则管理器
│       └── FirewallController.kt    # 双引擎统一控制器
└── ui/
    ├── theme/Theme.kt               # Material 3 深色/浅色主题
    ├── viewmodel/PortGuardViewModel.kt
    ├── components/                  # 端口详情 BottomSheet、新增/编辑规则弹窗、格式化工具
    └── screens/                     # PortsScreen、RulesScreen、LogsScreen、SettingsScreen
```

## 编译与运行

1. 使用 **Android Studio Ladybug (2024.2+)** 或更高版本打开本项目根目录 `d:\proxyManager`。
2. 确保已安装 **JDK 17** 与 **Android SDK 35**（`compileSdk = 35`，`minSdk = 26`）。
3. 同步 Gradle 后直接点击 **Run** 安装到 Android 手机或模拟器（也可运行 `./gradlew testDebugUnitTest` 执行单元测试，或 `./gradlew assembleDebug` 打包 APK）。
