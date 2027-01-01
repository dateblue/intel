# R2.7.7 的 DNS、TUN 与路由

Linux 主路由表选取默认出口时，先剔除本实例接收流量的 TUN，再在其余有效路由中选择最低 metric。复用池按出站、已选对端、网络代次、接口及绑定地址、路由标记隔离。网络变化后新请求不会借用旧网络的连接。

Linux 旁路由上要接管发往网关本地地址的 DNS，请按 [LAN DNS 说明](LAN_DNS.md) 启用 auto_redirect。

全量 Linux TUN 旁路由的本机服务回复规则和支持范围见 [R2.6.2](R2.6.2.md)。

## DNS 连接与查询复用

可选 dns.timeout 控制每次上游交换的时限，支持整数毫秒或秒，最大 60 秒。省略或零值保留 10 秒默认上限。传输层的连接和重试仍可能提前结束。有效查询遇到上游失败时，本地监听器会发送 SERVFAIL。

TUN 客户端用 TCP 查询时，内核只响应有效的 EDNS TCP Keepalive 请求。当前本地超时是 5 秒。该选项不进入缓存或上游，UDP 不返回此选项。上游 TCP 和 DoT 连接使用各自收到的空闲提示。未通告时不额外设置 10 秒上限。

常规 A 和 AAAA 查询按上游和类型独立合并。并发请求还要匹配网络代次、是否带 EDNS 及相应的载荷上限。DNSSEC DO、ECS 和其他需要单独处理的选项不参与共享。命中 FakeIP 的 HTTPS 和 SVCB 仍返回成功空答案。

## 同一份配置怎样适应不同网络

保留模板的 `prefer_ipv6`、TUN 双栈地址及两个虚拟 DNS 地址。虚拟接口有 IPv6 地址并不能证明宽带提供 IPv6。Windows 和 Linux 分别读取 IPv4 和 IPv6 默认路由并核对可用源地址，启用 TUN 自动检测时监听网络事件。Android 对照系统底层默认网络的默认路由和源地址，必要时在对应网络上复核本地选源，应用自身的 UID 排除在 VPN 外。切换时刷新 DNS 缓存并重新建立上游连接。已建立的长连接可能中断，系统和应用也可能另有缓存。

| 物理出口 | 内核拨号解析 | 应用查询 |
|---|---|---|
| 确认只有 IPv4 | 自动和优先策略选择 IPv4 | 最终命中直连 dns_direct、正常且仅含公网 IPv6 地址的 AAAA 响应返回 NOERROR 空应答。A 查询继续正常工作 |
| 双栈 | prefer_ipv6 和 auto 先尝试 IPv6，prefer_ipv4 顺序相反。首选族无可用地址、建连失败或超时后才尝试另一族 | 按规则返回真实结果或 FakeIP |
| 确认只有 IPv6 | 自动和优先策略选择 IPv6 | 不全局屏蔽 A，保留 FakeIP 和代理使用域名的能力。没有内置 DNS64 或 NAT64 |
| 不能确认 | 沿用配置允许的协议族 | 不做直连 AAAA 抑制 |

- 抑制只作用于交给应用的最后一步。hosts、FakeIP、其他上游、内网或混合 IPv6 响应、DNSSEC DO 查询和带 AD 的应答不参与此转换。此保护不提供 DNSSEC 验证。专用模板使用 dns_direct 标签。简易模板缺少此标签时，以无 detour 的真实 final 作为直连目标。
- 显式 ipv4_only 或 ipv6_only 会限制全局查询类型。纯 IPv6 接入也保留虚拟 IPv4 TUN 地址。上游和节点必须有可达地址，单靠策略无法使纯 IPv6 网络访问仅提供 IPv4 的服务器。接口检测无法识别已分配公网 IPv6 地址但实际丢包的链路。
- 仅在 Windows 或 Linux 上用 SOCKS 而不启用 TUN 时，桌面网络变化监听不会启动。Android 的默认网络变化经 JNI 发送给 Rust。模拟网络状态验证了接收和刷新路径，实机事件还需验证。

节点的 domain_resolver.strategy 按出站标签保存。相同域名可以有不同地址偏好，仍须指向同一个真实 DNS 上游。显式单族策略不跨族尝试。详见 [R2.6.5](R2.6.5.md)。

## 有序 DNS

1. 按顺序查 hosts 和节点例外。预置地址用于加密上游的域名引导。模板给出五组静态地址，仅作为配置示例，使用前确认地址仍适用。节点解析器要求直连，避免用代理解析自己的服务器。
2. ads 命中返回 NXDOMAIN。direct 和 cn 使用真实 DNS。google、netflix 和 proxy 返回双栈 FakeIP。示例沿用 28.0.0.0/8、2001:db8::/32。前者属于公网空间，有真实目的地址重叠风险，部署前检查路由。TUN 地址池与 FakeIP 重叠将拒绝启动。
3. 未命中时 evaluate 查询 dns_direct。match_response 检查响应中的 IP，命中 privateip 或 cnip 才 respond。其余查询交给最后一条 FakeIP 规则。因此未知域名会先发给直连上游。要求永远不送往直连的域名应提前匹配代理规则。FakeIP 主要用于 A 和 AAAA。
4. 服务表里声明 dns_proxy、dns_netflix 并不会自动选中它们。模板中 Netflix 客户端先取 FakeIP，再由 route 选择 NETFLIX 组。若需要客户端直接查指定的加密上游，需在 FakeIP 规则之前把相应域名指向该真实服务器。
5. 可用真实上游类型为 UDP、TCP、TLS、HTTPS 的 /dns-query 和 QUIC。加密域名上游的 domain_resolver 可指向预定义 hosts。规则可匹配域名、后缀、关键词、查询类型、规则集及响应地址，支持逻辑组合、取反、按规则禁用缓存和重写 TTL。缓存按上游、域名和记录类型隔离。optimistic 为 true 时允许过期后 30 秒内短暂返回旧正向答案并限并发刷新。反向记录按 TTL 淘汰，上限一小时。共享 CDN IP 的反查可能对应最近解析的其他域名。

### 并发查询与网络切换

有序解析器仅合并可缓存、单问题、标准 IN 类、递归请求的普通 A 或 AAAA 查询。合并键区分网络代次、上游、域名和类型。无 OPT、空 OPT 和不同的 EDNS 载荷上限各自合并。带其他 EDNS 选项、DNSSEC 相关标志、附加记录或禁用缓存的请求不参与此次合并。不同请求分别取得自己的事务 ID 和问题原文。后台刷新只有在缓存条目仍为原条目时才可写回。网络切换时清除待合并表，旧任务完成后不能回填新网络的缓存或反向映射。已发出请求的原调用方仍可能收到其原结果。

## 路由与系统接管

- route.rules 按顺序匹配。常用条件包括域名、后缀、关键词、正则、目的和源 CIDR、私网、端口及范围、网络、IP 版本、可区分的入站、规则集和可取得的进程信息。逻辑条件支持 and、or、invert。进程元数据因平台而异。手机的[应用分流](ANDROID.md)在系统 VPN 入口按 UID 处理，在进入内核之前生效，JSON 中不增加应用包名匹配项。端口范围使用 1000:2000。包含逗号或圆括号的正则当前会被拒绝。
- route 和 reject 为终止动作。首条可选 sniff 支持 TCP 的 HTTP Host 和 TLS SNI，最多读取 16 KiB，默认 300 毫秒，保留原目的 IP 并回放首包。没有 QUIC 嗅探。resolve 可指定真实 DNS、策略及 route_only，按选出的一个地址匹配后续规则。route_only 为 true 时保留原域名，解析失败拒绝连接。域名不会仅因后续 IP 规则就自动做一次真实查询。
- TUN 的 hijack-dns 接管 TCP 和 UDP 端口 53，不能代替任意端口的协议识别。自定义 dns_address 要在对应子网中且不同于接口地址。Windows strict_route 依赖系统过滤功能。Linux 和 Android 使用各自的路由机制。Linux 旁路由仍须由系统把客户端流量引入 TUN，检查现有 DNS 转发及 IPv6 路由。Android 自定义 route_exclude_address 要求 Android 13 或更高版本。旧系统遇到此项会停止启动，避免漏执行排除规则。
- SRS 二进制 v1 至 v5 支持本地文件或直连 HTTPS 下载。启动要成功加载全部引用集，初始化等待上限 45 秒。下载源不能依赖尚未启动的代理。没有实测用户自己的远程 SRS 或全部复合规则语义。
- Linux 的独立 SB-XHTTP、TUIC 服务端仍使用系统解析和直接出口。本文面向客户端。加密配置、代理组、服务端入站等仍须按本项目支持范围迁移。

## 实机验收建议

先用另外的端口和测试配置。Windows 上以管理员权限单独启动 Rust TUN，避免同时开启两个 VPN。选择确定属于直连规则且有双栈记录的域名，保持同一份配置切换网络。以下命令只查本机虚拟 DNS，不会清缓存或修改系统。

~~~powershell
Resolve-DnsName mp.weixin.qq.com -Type A -Server 172.18.0.2 -DnsOnly
Resolve-DnsName mp.weixin.qq.com -Type AAAA -Server 172.18.0.2 -DnsOnly
Resolve-DnsName mp.weixin.qq.com -Type AAAA -Server fd00:ffff:ffff:ffff::2 -DnsOnly
~~~

确认两条 DNS 入口结果一致，在可用的双栈网络复查 AAAA。再确认代理域名仍取到 FakeIP、广告域名按规则拦截、Yacd 切换节点可用。Android 另查 Wi-Fi 与蜂窝网切换。若需回退，停止测试内核后重新启用原有配置。


## Yacd

Windows 只在本机管理时建议沿用 `127.0.0.1:9999`，浏览器打开 [本机面板](http://127.0.0.1:9999/ui/#/proxies)。ImmortalWrt 可以继续使用自己的 LAN 地址，例如 `192.168.10.2:9999`。手机使用 `127.0.0.1`，从应用内打开。管理端口与 VPN 代理端口独立。

桌面和 Linux 请保留 `experimental.clash_api.external_ui`。填 `yacd` 时先看配置文件同级的 yacd 目录。也可以填 `../ui` 或 `../yacd`。相对路径以配置文件所在目录为准。选用受信任的面板专用目录，不要让其他账号写入。Android 始终读取内置文件。桌面端省略 external_ui 时只启用 API。

下面仅示范确需双栈局域网管理的 Windows 或 Linux 配置片段。使用前将占位值替换为自己生成的随机密钥。普通本机用户无需扩大监听范围。

~~~json
{
  "experimental": {
    "clash_api": {
      "external_controller": "[::]:9999",
      "external_ui": "../ui",
      "secret": "REPLACE_WITH_A_RANDOM_LOCAL_SECRET"
    }
  }
}
~~~

显式使用 `[::]` 会监听所有接口。该模式检查 TCP 对端和 HTTP Host，允许回环、私网 IPv4 或本地 IPv6 ULA。请使用实际本机或局域网 IP 打开面板。管理 API 要求密钥，局域网密钥至少 16 字节且仅含无空格可打印 ASCII 字符。静态网页无需认证。HTTP 不加密，须用系统防火墙限制可信网段，不能在公网做端口转发。不要在 URL 中放密钥。

若界面异常，先查 `/ui/` 是否返回页面，再检查浏览器是否仍缓存旧资源或旧控制器地址。未携带凭据请求 `/version` 时返回 401 属于预期行为。用 Yacd 填入正确的控制器地址和密钥。日常可用 `"log": {"level":"error"}` 仅保留核心错误，排查连接时短暂改为 `info`。核心日志支持 `silent`，环境变量和第三方库仍可能独立输出诊断。

### 在外管理旁路由

R2.7.7 的 Linux 旁路由可按[域名 HTTPS 配置](R2.7.7.md)启用独立的远程入口。下方 SSH 方法适合未开启域名 HTTPS 的设备。

继续保留面板的局域网来源和 Host 检查。公网域名直连管理端口可能被拒绝。已有 SSH 权限时，可以让 SSH 转发到旁路由自己监听的 LAN 地址。例如旁路由监听 192.168.10.2:9999 时使用下面的命令，把占位值换成自己的 SSH 登录名及主机名。

~~~powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19999:192.168.10.2:9999 user@router.example.org
~~~

浏览器访问 [本机转发入口](http://127.0.0.1:19999/ui/#/proxies)。如果面板仅监听回环，将命令中转发的目标地址改为 127.0.0.1。SSH 窗口关闭后转发结束。不要把 API 密钥写进命令和链接。

### Windows 快速检查

Windows 构建包中随附 `Test-Windows.ps1`，源码中位于 `scripts`。它不读取 JSON、不打印节点账号、不清缓存、不写路由。TUN 运行时，在另一个 PowerShell 窗口执行第一条。按 Ctrl+C 正常退出内核，稍等几秒后执行第二条。

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-Windows.ps1 -PanelPort 9999
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-Windows.ps1 -PanelPort 9999 -Stopped
~~~

默认检查 TUN 地址 172.18.0.1、DNS 172.18.0.2 和回环面板 9090。可用 `-PanelPort 9999`、`-TunAddress` 与 `-TunDns` 指定实际值。添加 `-Offline` 时只查本机进程、网卡、路由、DNS 设置和面板。默认还会用虚拟 DNS 查询百度和 Google 的 A 与 AAAA 记录，经系统解析访问这两个站点的 IPv4 HTTPS。纯 IPv4 网络上直连域名的 AAAA 可以为空。检测到面板页面不代表已通过 API 身份验证，检测到 TUN 路由不代表物理网卡具有 IPv6。停止检查只确认进程和指定地址消失，退出后还要试一次普通网页。

## Linux 策略规则的归属

R2.6 先申请本次 TUN 的路由，再清理符合本程序特征的历史规则。仅凭协议号 236 不能判定规则的归属。涉及主路由表的旧规则还要有同一地址族私有表规则作依据。不要与其他程序共用相同的表号、标记和规则组合。服务停止后用 ip -4 rule 和 ip -6 rule 核对现场，尤其注意从外网连接设备时的管理回程。
