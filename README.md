# xRouter

xRouter 是一个基于 Rust 构建的智能 HTTP / SOCKS5 / Mixed / TPROXY 路由代理服务器，能够自动识别直连受阻或不可达的站点，并仅对需要转发的流量动态调度上游代理，同时支持自定义规则集分流与内置 Web 状态诊断面板。

当前版本：V1.3 (`1.3.10`)

## 核心功能

- **HTTP 监听模式** — 标准 HTTP 代理服务，支持 `/pac` 自动代理配置输出
- **SOCKS5 监听模式** — 原生 SOCKS5 服务器，支持 TCP `CONNECT` 与 UDP `UDP ASSOCIATE`（覆盖 QUIC/HTTP3 与 UDP 转发）、客户端认证、端口策略与连接异常自动重连调度
- **Mixed 监听模式** — 单端口自动识别 HTTP Proxy（含 `/pac`）与 SOCKS5
- **Linux TPROXY 透明代理模式** — 原生支持 Linux `IP_TRANSPARENT` TCP + UDP 透明代理（含共享上游 `UDP ASSOCIATE` 会话池），内置 TLS SNI / HTTP Host / QUIC Initial SNI 首包域名嗅探与 `SO_MARK` 防环路
- **SOCKS5 / HTTP CONNECT 上游代理** — 支持 SOCKS5 与轻量 HTTP CONNECT 上游节点（可选用户名/密码认证），支持多地址故障转移及按分流规则指定 `proxy` / `proxy1` / `proxy2`
- **自适应智能路由** — 自动学习网络可达性状态，动态在直连与上游代理间切换；支持错峰竞速连接（`raceDelay`）与动态超时校准
- **PAC 自动生成** — 确认可稳定直连的域名自动纳入 PAC 列表，提升直连访问效率
- **内置私网与本地直连捷径** — 内置私网 IP 及 `.local` / `.lan` 等本地域名直连捷径，公网直连/代理/屏蔽规则完全由 `config.json` 与 `*.sites` 控制
- **客户端认证** — 支持 IPv4/IPv6 CIDR 白名单与用户名/密码认证（Basic/Digest，同时覆盖 HTTP 与 SOCKS5）
- **自定义规则集引擎** — 支持本地或远程 sing-box JSON / SRS 二进制规则集（`direct` / `proxy` / `proxy1..N` / `block`），支持后台热更新与零停机切换
- **内置 Web 状态/诊断/路由面板** — 单二进制内嵌面板（无外部前端依赖），提供实时上下行流量、规则命中统计、健康指标、持久化故障摘要（`faults.json`）、只读路由诊断、实时事件观察与一键覆盖直连/代理/恢复学习状态

## 架构演进说明

本项目最初基于 [@cyfdecyf](https://github.com/cyfdecyf) 的 [cow](https://github.com/cyfdecyf/cow) 项目演化而来，经现代化裁剪后现已全量重构为 **xRouter V1.0（Rust 实现）**：

| 演进项 | 说明 |
|--------|------|
| **全量 Rust 重写** | 基于 Tokio 异步运行时与 Axum 构建，单二进制零运行时依赖 |
| **多协议全栈入站** | 统一支持 HTTP、SOCKS5（TCP+UDP）、Mixed 与 Linux TPROXY（TCP+UDP） |
| **上游协议聚焦** | 保留并增强 SOCKS5 与 HTTP CONNECT 上游节点、命名分流节点与连接池复用 |
| **现代规则集与嗅探** | 支持 sing-box JSON/SRS 规则集、TLS/HTTP/QUIC SNI 首包嗅探、TLS 劫持安全探测与重放 |
| **运维诊断工具链** | 内置 `xrouter check` 配置体检与 `xrouter doctor` 网络/权限/策略路由诊断子命令 |

## 快速开始

### 编译（Rust）

```bash
# 编译当前平台 release 二进制（产物位于 target/release/xrouter）
cargo build --release

# 运行单元测试与集成测试
cargo test
```

### 配置文件（推荐模块化 JSON）

Unix 系统默认按顺序查找 `~/.xrouter/config.json`，若不存在则回退 `~/.xrouter/rc`；Windows 同理优先查找程序同目录下的 `config.json` 再回退 `rc.txt`。程序同时支持标准 JSON 及带 `//`、`/* */` 注释与尾逗号的 JSONC，也完全向后兼容旧版 `rc` 格式。

```jsonc
{
  "inbounds": [
    { "type": "mixed", "listen": "127.0.0.1:7777" }
    // { "type": "tproxy", "listen": "0.0.0.0:7893" }
  ],
  "outbounds": {
    "default": ["socks5://127.0.0.1:1080"],
    "named": {
      // "proxy1": "http://user:pass@192.168.1.100:8080"
    }
  },
  "routing": {
    "quicPolicy": "allow",
    "alwaysProxy": false,
    "raceDelay": "500ms",
    "dialTimeout": "5s",
    "readTimeout": "5s",
    "ruleSets": [
      // { "name": "geosite-cn", "action": "direct", "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" }
    ]
  },
  "tproxy": { "mark": 255, "sniff": true, "sniffTimeout": "150ms" },
  "web": { "listen": "127.0.0.1:7778", "auth": "admin:yourpassword", "sessionTtl": "7d" }
}
```

完整 8 模块配置模板见 [doc/sample-config/config.json](doc/sample-config/config.json)。已有旧版 `rc` 可一键无损转换为 JSON：

```bash
xrouter migrate -c ~/.xrouter/rc -out ~/.xrouter/config.json
```

### 启动

```bash
./target/release/xrouter &
```

PAC 地址为 `http://<监听地址>/pac`，可直接填入系统或浏览器 PAC 设置。

### 命令行选项与诊断工具

```bash
xrouter -h                                 # 查看所有命令行选项
xrouter -debug                             # 开启调试日志
xrouter -c /path/to/config.json            # 指定配置文件路径（兼容 -rc / --config）
xrouter -version                           # 查看当前版本
xrouter check [-c ...] [-json]             # 离线校验配置、分流规则、本地 ruleSet 与命名代理完整性
xrouter doctor [-c ...] [-json]            # 检查权限/FD 上限、监听与 TPROXY 能力、SO_MARK、策略路由、DNS 与上游连通性
xrouter migrate [-c ...] [-out ...] [-force] # 将旧版 rc 配置转换为模块化 JSON
```

## 配置项说明

| 配置项 | 说明 | 示例 |
|--------|------|------|
| `listen` | 本地监听地址 | `listen = mixed://127.0.0.1:7777`、`tproxy://0.0.0.0:7893`、`http://...` 或 `socks5://...` |
| `tproxyMark` | Linux TPROXY 出站 socket 的 `SO_MARK` 标记（十进制或 `0xff`，用于绕过本机 `OUTPUT` 链防环路） | `tproxyMark = 255` |
| `tproxySniff` | TPROXY 是否对 TCP（TLS SNI / HTTP Host）和 UDP（QUIC Initial SNI）执行首包域名嗅探（默认 `true`） | `tproxySniff = true` |
| `routing.quicPolicy` / `quicPolicy` | UDP 入站 QUIC 策略（默认 `allow`） | `allow` / `block-proxy` / `block-all` |
| `tproxySniffTimeout` | TPROXY TCP 首包嗅探超时时间（默认 `150ms`） | `tproxySniffTimeout = 150ms` |
| `proxy` | SOCKS5 / HTTP CONNECT 上游代理 | `proxy = socks5://127.0.0.1:1080` 或 `proxy = http://user:pass@host:port` |
| `socksParent` | 同上，兼容旧配置写法 | `socksParent = 127.0.0.1:1080` |
| `alwaysProxy` | 所有流量均强制走默认上游代理 | `alwaysProxy = true` |
| `ruleSet` | 自定义分流规则集（`direct`/`proxy`/`proxyN`/`block`，支持本地或在线 JSON / SRS） | `ruleSet = block https://example.com/ads.srs` |
| `ruleUpdateInterval` | 在线规则集自动更新周期（`0` 关闭） | `ruleUpdateInterval = 24h` |
| `ruleCacheDir` | 在线规则集本地缓存目录 | `ruleCacheDir = ~/.xrouter/rules` |
| `userPasswd` | 客户端认证（同时适用于 HTTP 与 SOCKS5） | `userPasswd = user:pass` |
| `allowedClient` | 免认证的客户端 IP / CIDR 白名单 | `allowedClient = 127.0.0.1, 192.168.1.0/24, ::1` |
| `tunnelAllowedPort` | TCP 隧道允许的目标端口（HTTP CONNECT / SOCKS5 CONNECT） | `tunnelAllowedPort = 80, 443` |
| `udpAllowedPort` | SOCKS5 UDP 允许的目标端口（默认不限制，支持端口段与 `all`） | `udpAllowedPort = 53, 443, 10000-20000` |
| `dialTimeout` | 连接建立超时 | `dialTimeout = 5s` |
| `readTimeout` | 首包读取超时 | `readTimeout = 10s` |
| `raceDelay` | 错峰竞速延迟（`0` 关闭） | `raceDelay = 500ms` |
| `logFile` | 日志文件路径 | `logFile = /var/log/xrouter.log` |
| `detectSSLErr` | 检测直连异常 TLS 响应与证书告警（默认开启） | `detectSSLErr = true` |
| `estimateTarget` | 超时动态估算探测目标 | `estimateTarget = connect.rom.miui.com/generate_204` |
| `web.listen` / `webAddr` | 内置 Web 管理面板监听地址 | `"127.0.0.1:7778"` |
| `web.auth` / `webAuth` | Web 管理面板登录账号密码（同时支持面板会话登录与 Basic Auth） | `"admin:secret"` |
| `web.sessionTtl` / `webSessionTtl` | Web 面板登录会话有效期（支持 `d`/`h`/`m`/`s`，默认 `7d`） | `"7d"` |

### 远程部署（单二进制，无需容器）

Web 管理面板直接内嵌于单个 `xrouter` 可执行文件中，无需额外前端资源、数据库或 Docker：

1. **单文件直接启动**（适用于 Linux 服务器、NAS、软路由、macOS、Windows）：
   ```bash
   ./xrouter -c ~/.xrouter/config.json -web 0.0.0.0:7778 -webAuth admin:yourpassword
   ```
   浏览器打开 `http://<主机IP>:7778` 登录后默认 7 天免重新登录，可实时查看路由决策并一键调整站点规则。

2. **Linux systemd 一键安装部署**（使用 [install-service.sh](script/install-service.sh) 与 [xrouter.service](doc/systemd/xrouter.service)）：
   ```bash
   sudo ./script/install-service.sh --binary ./target/release/xrouter --proxy socks5://127.0.0.1:1080
   ```
   脚本会自动安装到 `/usr/local/bin/xrouter`，全新安装时初始化 `/etc/xrouter/config.json`（自动生成随机 `web.auth` 密码，默认 7 天登录有效期；若已有 `/etc/xrouter/rc` 则保留兼容）并注册开机自启 systemd 服务（含 `CAP_NET_ADMIN` 能力以支持 TPROXY）；修改规则后可执行 `sudo systemctl reload xrouter`（通过 `SIGHUP` 热重载，不中断现有连接）。

### Linux TPROXY 透明代理配合规则（nftables 示例）

在 `/etc/xrouter/rc` 中启用：

```ini
listen = tproxy://0.0.0.0:7893
tproxyMark = 255
```

1. 策略路由（将带 `fwmark 1` 的流量送入本地环回交由 xRouter 接收）：

```bash
ip rule add fwmark 1 table 100
ip route add local 0.0.0.0/0 dev lo table 100
```

2. `nftables` 分流规则（网关 `prerouting` + 可选本机 `output`）：

```nft
table inet xrouter_tproxy {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        meta l4proto { tcp, udp } meta mark set 1 tproxy to :7893 accept
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark 255 return
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        meta l4proto { tcp, udp } meta mark set 1 accept
    }
}
```

### TPROXY UDP 会话与统计

从 1.3.6 起，同一 UDP 流在同一代理路由上固定使用共享或独立的 SOCKS5 UDP 关联。嗅探到域名时使用独立关联，纯 IP 目标可共享。共享回包按 IP 和端口精确匹配。为避免迟到的回包发给新客户端，已释放的目标在原共享池中不再分配。目标冲突或共享池达到 256 个目标时，新流使用独立关联。上游控制连接断开后，后续数据包触发重建。并发较高时，独立关联可能增加 TCP 控制连接和 UDP 套接字用量。

面板分别显示规则屏蔽、端口拒绝及防环路、QUIC 策略拦截、异常丢包和回包失败。为兼容旧版，`runtime.udpDroppedPackets` 仍为 `udpRuleBlockedPackets`、`udpPolicyRejectedPackets`、`udpLimitRejected` 和 `udpErrorPackets` 的合计，不含 QUIC 策略拦截和回包发送失败。无法匹配的 TPROXY 回包计入 `udpDropsByReason.tproxyUnmatched`，属于异常丢包。

### 1.3.10 规则集更新与恢复

沿用现有配置。远程更新只接受 HTTP 200 完整响应，禁止 HTTPS 重定向到 HTTP。下载上限为 32 MiB，SRS 解压上限为 64 MiB。空规则集、没有可用匹配条件的规则集和损坏的 SRS 文件会被拒绝。要停用某个规则集，请从配置中移除并重启。

批次准备阶段超时会放弃整批候选文件。发布时每个规则集独立处理，失败项沿用旧规则，其他成功项仍可更新。启用缓存时，新内容须先写入缓存才能生效。首次加载若没有可用文件，该项显示加载失败。远程规则内容不变时复用已编译规则，保留 DNS 缓存。手动更新接口 `/api/rulesets/update` 返回失败数量 `failed`，并用 `ruleSets[].lastError` 标明原因。

远程规则缓存、站点统计和故障摘要在主文件缺失或校验失败时尝试读取同目录的 `.bak`，校验成功后修复主文件。手工编辑的本地规则不会自动恢复。写入采用同目录临时文件和单文件原子替换，Unix 下新文件权限为 `0600`，写入目标须为普通文件。请为临时文件和备份预留磁盘空间。故障摘要写入失败会在下一轮重试。

### 1.3.9 进程资源监控

启用 Web 面板后，xRouter 每 2 秒采集一次进程资源，多页面共享采样结果。外部监控请改读 `/api/status` 的 `runtime.resources`，旧版协程、堆内存和 GC 字段已删除。无需修改配置。

- `cpuPercent` 按单个逻辑核满载为 100% 计算，多核可超过 100%。首次采样的 CPU 和无法取得的指标返回 `null`，面板显示「—」。`sampleAgeMs` 超过 6000 时提示采样延迟。
- Linux 和 macOS 上，`rssBytes` 与 `peakRssBytes` 表示当前和峰值常驻内存。面板按 MiB 显示。Linux 从 `/proc/self/status` 读取内存和系统线程数。
- `openFds` 为已打开的文件描述符数，`fdLimit` 为软上限。使用率达到 80% 显示黄色，达到 90% 显示红色。
- `threads` 为系统线程数。每次读取状态时，`tokioWorkers` 和 `tokioTasks` 分别从 Tokio 获取工作线程数和存活任务数。

DNS 面板显示空闲连接数（`dns.idleConnections`）。复用率为 `reusedStreamResponses` 除以它与 `freshStreamResponses` 之和，只统计通过校验的 TCP、DoT 和 DoH 响应。

### 1.3.8 并发配额

配置文件顶层可添加 `limits`，与 `routing` 和 `dns` 同级。以下为默认值，每项可单独设置为 1 到 65535 的整数。旧版 rc 文件使用同名字段，例如 `maxTcpConnections = 4096`。修改后重启。

```json
{
  "limits": {
    "maxTcpConnections": 4096,
    "maxTcpConnectionsPerClient": 512,
    "maxPendingHandshakes": 256,
    "maxPendingHandshakesPerClient": 64,
    "maxUdpFlows": 512,
    "maxUdpFlowsPerClient": 256,
    "maxDnsQueries": 512
  }
}
```

- HTTP、Mixed、SOCKS5 和 TPROXY 共享 TCP 连接及握手配额。等待 Mixed 首字节、读取首次 HTTP 请求头、SOCKS5 协商和目标地址、TPROXY 首包嗅探都占用握手名额。握手完成后只占连接名额。达到上限时关闭新连接。
- TPROXY 的每条 UDP 流和 SOCKS5/Mixed 的每个 UDP ASSOCIATE 各占一个 UDP 名额。后者的 TCP 控制连接还占一个 TCP 名额。满额时拒绝新流，已有流继续转发，空闲回收后释放配额。
- 全局和单 IP 限制同时生效。按 xRouter 实际看到的来源 IP 计数，IPv4 及其 IPv6 映射形式共用配额。多个设备经过同一 NAT 或前置代理时可能共享一个 IP。
- `maxDnsQueries` 限制 DNS 监听端口的 UDP 和 TCP 前台并发查询总数。每 IP 每秒查询次数仍由 `dns.maxQueriesPerSecond` 控制。DNS TCP 连接上限 256，后台刷新上限 16。管理面板和上游连接不占代理入口配额。
- 面板显示当前用量、全局上限和拒绝原因。UDP 配额拒绝单独计入 `runtime.udpLimitRejected`，包括满额时丢弃的新流数据包及拒绝的 SOCKS5 关联请求。清空统计不会释放在用名额。

### UDP 入站 QUIC 策略

从 1.3.5 起，未配置时默认使用 `allow`，直连和代理路由都允许 QUIC。显式配置保持生效。`block-proxy` 拦截强制代理、命名代理和学习代理路由上的 QUIC，包括允许回退直连的代理路由。`block-all` 也会拦截直连 QUIC。已有屏蔽规则优先。修改后需重启。

程序通过带 CRYPTO 数据的 QUIC v1/v2 Initial 包识别流量，不限端口。关闭嗅探时按原目标 IP 分流。未识别到 Initial 的流量可能放行。策略静默丢包，单独计入 `runtime.quicBlockedPackets`。部分客户端需等待超时才回退 TCP，不支持回退的应用可能无法连接。SOCKS5 和 Mixed 的 UDP ASSOCIATE 按客户端提供的目标域名或 IP 分流，仅拦截识别出的 QUIC Initial 包。HTTP CONNECT 仅承载 TCP。内置 DNS 不受影响。旧字段 `tproxy.quicPolicy` 和 rc 的 `tproxyQuicPolicy` 仍可用，作用于所有上述 UDP 入口。

## 手动指定直连、代理与屏蔽规则（`.sites`）

配置文件所在目录下的 `direct.sites`、`proxy.sites` 与 `block.sites` 文件用于手动指定域名、IP 或 IPv4/IPv6 CIDR 网段（支持每 5 秒自动热重载及 Unix `SIGHUP` 信号立即重载）。

每行一个条目：

- 二级域名如 `example.com` 匹配 `*.example.com`
- `com.hk`、`edu.cn` 等双后缀域按主域名规则匹配
- 三级及以上子域名或单个 IP 做精确匹配，如 `sub.example.com`、`8.8.8.8`
- CIDR 网段支持 IPv4/IPv6，如 `10.20.0.0/16`、`203.0.113.0/24`、`2408:8000::/20`

## 路由工作原理

1. 客户端请求到达 xRouter
2. 依次检查手动名单（`block.sites`/`direct.sites`/`proxy.sites`）、自定义 `ruleSet`、内置私网 IP 与 `.local`/`.lan` 本地域名直连捷径、`alwaysProxy` 全局策略及历史学习统计（程序内不内置公网域名表）
3. 已知直连可达 → 直接连接目标服务器
4. 已知直连受阻 → 通过上游代理连接
5. 未知站点 → 优先直连探测（或按 `raceDelay` 进行错峰竞速），出现直连异常则切换至上游代理并记录临时状态
6. 多次直连成功 → 自动纳入 PAC 加速列表
7. 连续直连失败达到阈值 → 优先走上游代理（并定期低频探测直连是否恢复）

xRouter 将连接被重置、连接超时、首包读取超时、TLS 握手注入/异常告警识别为直连受阻信号。默认每 2 分钟对临时受阻域名允许复检直连，每 1 分钟动态校准网络超时阈值。

## 内置防泄漏分流 DNS（`dns` 模块）

在 `config.json` 中启用 `"dns"` 模块后，xRouter 可提供本地 **UDP + TCP 双协议** DNS 服务（支持 `127.0.0.1`、`0.0.0.0`、`::` 等监听地址与自定义端口）：

```json
"dns": {
  "enabled": true,
  "listen": "0.0.0.0",
  "port": 53,
  "protocols": ["udp", "tcp"],
  "timeout": "3s",
  "blockResponse": "nxdomain",
  "bootstrap": "223.5.5.5:53",
  "servers": {
    "direct": [
      { "address": "https://dns.alidns.com/dns-query", "detour": "direct", "strategy": "prefer_ipv4" }
    ],
    "proxy": [
      { "address": "https://dns.google/dns-query", "detour": "proxy", "strategy": "ipv4_only" },
      { "address": "tls://1.1.1.1:853", "sni": "cloudflare-dns.com", "detour": "proxy", "strategy": "ipv4_only" }
    ],
    "default": [
      { "address": "https://dns.alidns.com/dns-query", "detour": "direct", "strategy": "prefer_ipv4" }
    ]
  },
  "cache": {
    "enabled": true,
    "capacity": 4096,
    "minTtl": "10s",
    "maxTtl": "3600s",
    "negativeTtl": "60s",
    "serveStale": true
  }
}
```

- **多协议上游与独立 `detour` / 查询策略**：支持 `https://`（DoH）、`tls://`（DoT）、`tcp://`、`udp://`，支持指定 `sni` / `serverName`、`bootstrap` 解析、每条上游独立 `detour`（`"direct"`、`"proxy"`、命名代理如 `"proxy1"` 或 `"follow"` 跟随命中规则的命名代理），以及每条上游独立的 IP 协议查询策略 `strategy`（`"ipv4_only"`、`"ipv6_only"`、`"prefer_ipv4"`、`"prefer_ipv6"`，亦可在 `"dns"` 顶层设默认 `strategy`）。
- **严格防 DNS 泄漏**：与代理引擎共享 `direct` / `proxy` / `block` / `ruleSet` / 私网及本地直连 / `alwaysProxy` 规则判定。判定走代理的域名严格只查询 `servers.proxy` → `servers.default`，**绝不回退到 `servers.direct` 或系统 `/etc/resolv.conf`**，且自动剥离 EDNS Client Subnet（ECS），失败直接返回 `SERVFAIL`。
内置 DNS 在分流前校验 UDP 和 TCP 请求，仅接受单问题 IN 类标准查询，可带一条 EDNS(0) OPT 记录。格式错误、包含网址的查询及不支持的请求会被拒绝，UDP 静默丢弃，TCP 关闭连接。Web 面板和 `dns.rejectedQueries` 单独计数。合法的 `.lan` 和 DNS-SD 查询仍按规则处理。

对于直连和默认分组，所有以 `.lan` 结尾的查询（包括服务发现和搜索域补全）只发往所选分组中以本地或私网 IP 配置的直连 DNS。若需要解析 `printer.lan` 等主机名，请在 `servers.direct` 中配置能解析它们的局域网 DNS。没有符合条件的服务器时，立即返回 NOERROR 空答案（NODATA）。显式代理、屏蔽规则不受影响。

- **DNS 长连接复用**：DoH（HTTP/1.1 Keep-Alive）、DoT 和 TCP DNS 自动复用连接，减少 TCP / SOCKS5 / TLS 握手。按 DNS 地址、TLS 名称和实际出站路径隔离；每条连接同时处理一个查询。每个连接池键最多保留 8 条空闲连接，全局最多 64 条，空闲 30 秒后回收。复用连接失效时，普通 DNS 查询在原出站路径上新建连接重试一次；规则重载、网络重置或切换首选代理会清理相应连接池。无需增加配置。
- **高性能缓存**：内置 LRU + Singleflight 并发合并缓存，自动按剩余 TTL 递减改写响应包，支持正负缓存、`minTtl`/`maxTtl`/`negativeTtl` 与 `serveStale`，规则更新或 Web UI 纠偏后自动失效。

### 1.3.7 DNS 访问控制与缓存保护

`dns.allowedClients` 独立于代理入口的 `auth.allowedClients`。省略时仅允许回环地址、IPv4 私网、IPv6 ULA 和链路本地地址。显式列表支持单个 IP 和 CIDR，完全替换默认范围，空列表拒绝所有来源。使用公网 IPv6 前缀、运营商共享地址或 VPN 网段时，请按实际来源添加。若前面有 DNS 转发器，xRouter 看到的是转发器地址。

以下示例只允许本机和一个 IPv4 子网。把字段合并到现有 `dns` 对象中，保留现有上游和监听配置。修改后重启。

```json
{
  "allowedClients": ["127.0.0.1", "::1", "192.168.1.0/24"],
  "maxQueriesPerSecond": 300
}
```

每个来源 IP 的 UDP 和 TCP 查询共享每秒 300 次的默认限额。每个固定一秒窗口最多记录 4096 个来源，满额时拒绝新来源。`0` 关闭限速，白名单仍然生效。拒绝时丢弃 UDP 请求或关闭 TCP 连接。面板分别显示来源拒绝、限速、并发已满、无效上游响应与后台刷新情况。

所有上游校验事务 ID、响应标志、问题域名、类型、类别和记录边界。UDP 截断后沿原路由重试 TCP。SOCKS5 上游使用 IP 时核对封装来源 IP 和端口。使用域名时允许代理返回解析后的 IP，不额外发起本地解析。这些校验不提供 DNSSEC 验签。

带 EDNS 选项的查询不共享缓存或合并请求。TTL 为 0 或超过 16 KiB 的响应不写入缓存。启用 `serveStale` 后最多并发 16 个后台刷新，同一条目 5 秒内最多启动一次。跳过刷新时仍可返回有效期内的过期缓存。清空缓存或删除域名后，之前启动的查询无法重新写入。

## 技术栈

- **语言**：Rust（Edition 2021）
- **异步与网络**：Tokio、Axum 0.8、Reqwest 0.12、Socket2
- **协议支持**：HTTP/1.x Proxy、SOCKS5 (RFC 1928 TCP + UDP)、Mixed、Linux TPROXY
- **测试**：`cargo test`

## 限制

- 不提供 HTTP 响应缓存
- 不支持 HTTP pipelining

## 致谢

本项目基于 [@cyfdecyf](https://github.com/cyfdecyf) 的开源项目 [cow](https://github.com/cyfdecyf/cow) 演化并重构为 xRouter，在此向 `cow` 原作者及所有历史贡献者致以诚挚感谢。
