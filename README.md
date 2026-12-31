# sb-rust R2.7.6 fix1 · 分方向判断排队与自适应 FEC

本次推送请用完整的 fix1 源码包。程序版本号仍为 2.7.6。控制器及时释放已断开的 Yacd 日志订阅，较早发起的测速结果不再覆盖较新的完成记录。测速后在“链路 · FEC”查看各阶段耗时。若使用外部面板目录，请一并更新 `yacd/`。

沿用 SB-XHTTP direct 两端的 `"fec": "auto"`。建议先替换 VPS，再替换客户端。与 2.7.5 fix1 混用时继续使用原有的交付反馈，双端升级后自动协商 `arrival-v1`。主路先送业务，辅助 TCP 按需预热并共享。固定 `xor-2+1`、关闭 FEC、HY2 和 TUIC 仍沿用原配置。

Yacd 的 **链路 · FEC** 增加最近采样的接收交付速率、发送提交速率、提前交付块和分方向排队计数。打开面板后等待第二次采样。使用外置 Yacd 时同步更新随包的 `yacd/`。见 [R2.7.6 说明及验证方法](docs/R2.7.6.md)。

## 沿用的 R2.7.5 行为

SB-XHTTP direct 客户端和服务端继续使用 `"fec": "auto"`，原来的 JSON 无需添加字段。先升级服务端，再升级客户端。两端协商成功后才使用辅助连接预热。固定 `"xor-2+1"`、禁用 FEC 和原有 HY2 拥塞控制均沿用原设置。

## 新连接与大流量传输

- 共享 XMUX 连接组内，主路完成必要的握手和目标注册后就能收发数据。即便上一条业务刚触发纠错，新业务也不用先等两条辅助路。辅助路接入同一业务票据，不重复连接目标网站。
- 单条业务累计收发达到 512 KiB 后，连接组在持续活跃、未发现共同拥塞时尝试预热两条辅助 TCP。预热经过认证，不发送视频内容或校验数据。持续大流量时每组最多每 45 秒触发一轮。出现单路停顿时，纠错可以抢先使用辅助连接。
- 三条连接按组复用。已协商预热的连接连续空闲 75 秒后回收，达到使用期限或请求上限时停止接收新业务。重流量隔离、组已满或出口切换时可以另建连接组。未使用的节点不会因为打开面板而常驻三条连接。
- 纠错仍根据传输状态自动升降。共用链路拥堵时可以停发可选校验。降载期间首块最多可提前发送 8 KiB，每组每个发送方向共享最多 16 KiB 的额度，已使用的字节仍计入发送预算。只对有实际等待的业务计数。

## TUN 和节点地址选择

用户态 TCP 保留 BBRv3。有效的本地握手 RTT 用于启动，发送调度扣除协议栈处理和任务让出所用时间。超时后收到部分确认时限制补发窗口，避免把重传误作新带宽样本。此处只影响经过 TUN 的本地 TCP 段。

使用默认策略或 `prefer_ipv6` 的公网节点域名，确认物理出口只有 IPv4 时直接走 IPv4。Windows 按接口和地址族匹配默认路由，Linux 检查收包 TUN 以外的路由与地址，Android 采用底层网络回调。桌面系统短暂复用一秒内的同一网络状态，网络代次变化后重新判断。双栈和状态不明时仍按顺序优先尝试 IPv6。显式地址、强制地址族和本机测试映射保持原意。

## Yacd 入口与观察方法

已启用内置 Yacd 或随包提供的外部 Yacd 时，在浏览器中打开 [本机控制器](http://127.0.0.1:9999/) 或 [旁路由控制器](http://192.168.10.2:9999/)，即可进入同一地址下的 `/ui/#/proxies`。请使用实际配置的监听地址和端口。原来的 `/ui/` 和页面书签继续可用。首次使用仍需按面板提示填写密钥。

仅在浏览器请求不带查询参数和认证头的根路径 HTML 页面时临时跳转。管理 API 继续使用原来的认证机制，命令行默认请求和携带 Bearer 的请求保留原有行为。未启用面板时根路径保持不变。此项改动仅涉及提供面板的设备，不要求两端同步升级。

打开“链路 · FEC”，对比同一进程播放视频前后的计数。“辅助路预热成功”每增加一次，表示一组两条辅助连接已完成预热确认。“首块优先发送”统计实际免去节奏等待的次数。前者不代表已发送 XOR，后者为零可能是当时没有排队。计数按本进程全部节点累计。单独维护外部 Yacd 目录时，请同时同步随包的 `yacd/` 静态文件。

## 验证与回退

保留两端的旧程序及原配置。推送 `sb-rust` 分支后由 Actions 构建各平台。Linux amd64 任务中的 `scripts/standby_loopback.py` 会在本机阻塞两条辅助路的回包，验证新业务的主路回显、三个业务的目标连接数，以及辅助路恢复后的继续传输。另有 `auto_loopback.py` 验证单路停顿时的 XOR 恢复和共同变慢时的降载。回环结果不代表公网延迟。回退时可先恢复客户端，再恢复服务端。

## 沿用的 R2.7.4 多连接协同控制与 TUN BBRv3

原来的 direct 节点继续用 `"fec": "auto"`。双端更新后，同一 XMUX 连接组的业务流按实际交付量协调发包和可选校验。用户态 TUN 的 TCP 连接自动使用 BBRv3，无需修改 JSON。HY2 保持原实现。

Windows 新建节点连接时，若本机 TUN 以外存在可用 IPv4 但没有公网 IPv6 源地址，自动跳过无效的 IPv6 等待。恢复双栈后，新建连接继续 IPv6 优先。显式指定的地址族保持原样。

[R2.7.4 配置、测试、限制与回退](docs/R2.7.4.md)

## 沿用的 R2.7.3 动态纠错

在 SB-XHTTP direct 双端的 `transport` 中保留 `"fec": "auto"` 即可。单路启动的 TCP 业务可以在传输中加路。辅助通道先补回短时停顿前尚未交付的数据，再为后续数据提供 2+1 纠错。链路恢复或出现共同排队时，后续数据可以退回主路，保留已建立的辅助通道。固定纠错和纯 XMUX 继续可用。

节点域名默认 IPv6 优先，HY2 和 TUIC 的 IPv4 回退连接支持按需复查 IPv6。Yacd 新增“链路 · FEC”，可区分客户端连节点的地址族和网站看到的出口。

[R2.7.3 机制、边界与实测](docs/R2.7.3.md) · [R2.7.2 配置、验证和回退](docs/R2.7.2.md) · [R2.7.1 基础算法](docs/R2.7.1.md) · [客户端示例](examples/auto-client.json) · [服务端示例](examples/auto-server.json) · [原版固定纠错](docs/R2.7.0.md)

未启用新选项时保留原有连接方式。继续沿用 Windows IPv6 UDP 限长、IPv6 优先、HY2 拥塞控制和 TUN 的 DNS 保留队列。Linux 选默认出口时先排除本实例接收流量的 TUN，再按路由优先级选择。

## 沿用的 [R2.6.5 双栈策略](docs/R2.6.5.md)

双栈下，`prefer_ipv6` 和 `auto` 依次尝试 IPv6、IPv4。IPv6 仍在解析、建连或握手时，客户端不会同时发起 IPv4 连接。只有首选地址不可用、连接失败或超时才会回退。新建节点连接不会仅凭旧的接口状态跳过 AAAA。指定 IPv4 字面地址、`prefer_ipv4` 或单栈策略时遵循显式选择。

## 沿用的热点共享功能

- HTTP CONNECT 等待路由和出站建连结果，区分 400、403、502、504。连接以域名为目标时沿用域名规则。只有真实 IP 时按 IP 分流，CONNECT 成功后才发送的 TLS 域名无法参与这次选路。
- 普通 Android 应用没有通用的免 ROOT 热点透明转发接口。电视需要使用显式代理。若应用自行直连，请保留已验证的电脑 TUN 共享方案。
- [热点设置、诊断、无 ROOT 调研和测试](docs/R2.6.4.md) · [热点网关与设备名单](docs/R2.6.3.md) · [Windows 对照测试](scripts/Test-Hotspot.ps1)
- 使用旧服务器时保留默认单连接。开启纠错先更新服务器。

## 沿用的 [R2.6.2](docs/R2.6.2.md) 功能

- Linux 全量 TUN 结合 auto_redirect 时，重新查找误入 TUN 的本机 TCP、UDP 回复包的出口。覆盖 IPv4 与 IPv6，保留已有数据包标记和管理监听策略。
- 完善 SB-XHTTP 双向写入及关闭超时、CDN 重复 GET、HY2 分片和 TUN 收包路径。增加分段域名识别、DNS 上游超时与恢复测试。
- 推送后优先检查 linux-amd64-musl 的 IPv4 和 IPv6 入站回程测试。未取得有效运行结果前保留旧程序和独立管理通道。

## 沿用的 [R2.6.1](docs/R2.6.1.md) 功能

- SB-XHTTP 保留单流直连。H2 本地接受扩窗后才更新提示，失败时立即退还本次额度。下载窗口采样与保活共用一次时钟读取。
- 普通地址查询支持合并空 EDNS 请求。TCP 保活选项按连接处理。上游 TCP 或 DoT 复用连接中断时，合格的查询最多重试一次。
- HY2 的 TCP 握手分段解析借用原缓冲区。请求和响应的填充直接写入输出帧。保留 Brutal、Gecko、端口跳跃、TUIC v5 和独立的 ENC CDN 备用通道。
- 沿用 [Android 应用分流](docs/ANDROID.md)、[DNS 与路由](docs/POLICY.md)、[节点参数](docs/R2.4.md) 和 [CDN 配置](docs/CDN.md)。保留原程序备份，先查看构建和回环测试结果。

## 沿用的 R2.3 功能

- Android 以底层网络的地址和默认路由共同判断可用地址族，单独显示识别结果。识别信息不足时保留尝试其他地址族的能力。
- HY2、TUIC 和 CDN H3 沿用网络切换时的连接失效处理。双栈新建连接遵循 [R2.6.5 顺序策略](docs/R2.6.5.md)。
- 可选的 SB-XHTTP CDN 使用单独的 ENC 密钥和标准 HTTPS。默认 H2，支持主动选 H3 或在 ENC 开始前从 H3 回退到 H2。上传有限重试，源站提交前排序、去重。下载有保活和超时，尚不支持断点恢复。
- 新增配置生成工具、配置拒绝测试、双栈顺序测试、ENC 错误密钥及分包测试，扩展双进程回环检查。测试安排见 [验证记录](docs/VALIDATION.md)。旧版结果只适用于对应旧版。

## Linux 旁路由

启用方式见 [LAN DNS](docs/LAN_DNS.md)。旁路由未启用 auto_redirect 时不为 LAN DNS 运行 nft。启用后可用 lan_dns_redirect 指定接口、私网地址和来源网段。LAN DNS 只转换指定来源到本机 IPv4 的 DNS 查询。全量策略路由还会创建独立的 inet 回程表。普通网站连接保留原有 TUN 路由。

## 先选配置

- 使用桌面或旁路由的双栈 TUN 时，从 [r52-tun.json](examples/r52-tun.json) 开始。Android 从 [r52-android.json](examples/r52-android.json) 开始。两份模板保留相同的 DNS 规则和网络自适应策略。无需按物理网络有无 IPv6 切换 JSON。
- 模板中的节点、规则下载网址、账户和密钥都是占位值。替换节点时同步改 DNS 和路由中的直连例外。远程规则使用自己的 HTTPS 网址和可信证书。首次加载要能连通。模板未含真实的排除地址，桌面按需把原有的 /128 写入 route_exclude_address。
- 先用 check 检查，再用独立端口测试。原 Go R5.2 的配置还不能整份照搬。简易 client.json、tun.json 和 android.json 仅供初次验证。srs-fragment.json 是片段，server.json 需要先填本机证书和密钥。
- [DNS、TUN 和路由说明](docs/POLICY.md) 记录支持的条件、例外和检查方法。

## 从 Windows 推送远程构建

在已有的 D:\dev\sb-rust 工作树中保留 .git，先备份未提交的个人改动，解压覆盖发布包。个人配置继续保存在仓库外。不要混入 Go 版本目录。核对脚本和来源后，若 Windows 标记文件为网络下载，可单独解除该脚本的下载标记。若管理员要求签名，请遵循本机策略。

~~~powershell
Set-Location 'D:\dev\sb-rust'
Unblock-File -LiteralPath '.\Push-R2.ps1'
.\Push-R2.ps1
~~~

脚本检查当前分支和 origin，验证文件摘要，暂存清单中的源码和清单本身。若覆盖了第一份 2.7.4 包，脚本同时清理已停用的 TUN 源文件 cubic.rs，仅删除与旧包一致的文件。若该文件有本地编辑，脚本会保留文件并停止。随后创建提交并普通推送至已有 sb-rust 分支。已有暂存改动时停止，保留现有历史。

| 任务 | 目标与产物 |
|---|---|
| resolve | 先生成本次各平台共用的 Cargo.lock，产物为 sb-rust-R275-lock |
| linux-amd64-musl | x86_64 静态内核，面向 ImmortalWrt，含 TCP、UDP 双进程测试 |
| linux-arm64-musl | aarch64 静态内核，面向 Oracle A1、N1 等 64 位系统，含 SB-XHTTP FEC 双进程和半关闭测试 |
| windows-amd64 | Windows 11 x64 命令行客户端，使用 tun-rs 的 Wintun 嵌入选项 |
| android | API 26+，arm64-v8a，独立应用 net.sbx.rust，原生 Java VpnService 绑定 Rust 内核 |
| tests | Rust 传输、规则与配置的测试 |

APK 复用已有的 ANDROID_KEYSTORE_BASE64、ANDROID_KEYSTORE_PASSWORD、ANDROID_KEY_ALIAS、ANDROID_KEY_PASSWORD 四个仓库密钥。若设置了 ANDROID_SIGNING_CERT_SHA256，签名前会核验。签名步骤需要在可信仓库执行，证书私钥不会进入源文件包。首次安装后打开 sb-rust，导入 Android 配置并点启动 VPN 授权。手机一次只能由一个 VPN 服务接管流量。

## 先做隔离测试

1. 在服务器另建测试目录，将 examples/server.json 复制为自己的配置，换成空闲的 TCP、UDP 端口。不要和现用服务争用 443。客户端和服务端端口一起改。
2. 在 Linux 上执行 ./sb-rust generate reality-keypair。私钥只给服务器，公钥替换客户端示例的 public_key。自行生成随机 UUID、REALITY short_id、HY2 及 TUIC 密码和 Yacd 密钥。所有示例身份均公开，严禁直接使用。
3. REALITY 要选择服务器能够正常连接的 TLS 1.3 与 h2 站点。双方的 server_name、short_id、路径和 UUID 一致。HY2、TUIC 使用自己的有效域名证书，支持客户端另设 tls.certificate_path 指向 PEM 信任根。服务端 TLS 私钥和证书只保存在服务器。R2 拒绝 insecure 为 true 的配置。
4. 桌面先复制 examples/client.json 测试回环代理 127.0.0.1 端口 10808。保留 external_ui 为 yacd 即可使用内置面板。更换节点域名、端口、密码、公钥、UUID 和控制器密钥。示例只做简单分流，使用前应换成自己的规则。
5. Linux 按真实路径执行 ./sb-rust check -c config.json 和 ./sb-rust run -c config.json。Windows 分别执行 .\sb-rust.exe check -c config.json 和 .\sb-rust.exe run -c config.json。check 只检查本地配置与部分文件，不能验证远端可用性或性能。Linux 解压后若执行权限丢失，可使用包里的 tar.gz 或自行 chmod +x sb-rust。
6. 默认使用本机 Yacd。Linux 旁路由也可显式指定本机的私网 IPv4 和端口，例如将 experimental.clash_api.external_controller 设为 192.168.10.2:9999。保留至少 16 字节、无空格的可打印 ASCII 随机 secret。在可信局域网打开 [旁路由控制器](http://192.168.10.2:9999/)。面板默认使用网页所在地址作为 API。管理 API 对密码做校验，静态页面可公开读取。HTTP 不加密，请用防火墙限制管理来源，勿做公网端口映射。
7. 验证普通代理后再试 examples/tun.json。Windows 需要管理员权限，Linux 需要 TUN 设备、路由管理权限及相应系统工具。不要在唯一的远程管理连接中直接开启全局 TUN。Android 复制 examples/android.json，填入相同信息后在应用内导入，按下启动按钮。Yacd 已包含在 APK 中。Android 监听默认网络改变，切换时刷新 DNS 状态。已有长连接仍可能需要重连。

运行时若含 REPLACE_ 占位值会被拒绝。请让个人配置独立于源码仓库。遇到无法解析的旧字段时，先按 R2 示例制作对应的测试配置。不要将生产私钥发到问题报告里。

## 支持范围

- 主通道为 VLESS 加 REALITY 的 SB-XHTTP direct。默认每条外层连接使用一个 HTTP/2 POST。启用 XMUX 后可同时使用多个 POST，保持路径原样，按使用次数、连接年龄和空闲时间轮换。没有多 IP 聚合或业务重放。校验 h2 协商和二进制响应。请求建连预算 15 秒，最大帧 64 KiB，报头 32 KiB，上传半关闭后可读响应。自动窗口从 4 MiB 起步，传输中可升至 8 或 16 MiB，每个出站和监听器各有 24 MiB 额外额度。下载提示两分钟过期，网络变化时失效。可用 direct_receive_window 明确指定 1 至 16 MiB 的字节数。流控停滞检测只在等待发送额度时执行，默认 75 秒，fast 为 60 秒。心跳与超时并未完全复制 Go 的底层 socket 行为。
- HY2 通过认证协商带宽，保留客户端上传和服务端下载的 Brutal。此预览版客户端 up_mbps 与 down_mbps 为 1 到 1000 的整数，分别独立启用。服务端采用认证客户端声明的下载速率，上限每连接 1000 Mbps，不使用时回退 BBR。服务端集中监听一个 UDP 端口，跳跃需配映射，可选 Gecko，保留密码认证。没有实现完整的 Go HY2 扩展。
- TUIC v5 使用 Wind Quinn，可以选 bbr3、bbr、cubic、new_reno。bbr3 的实现与 R5.2 的 Go 移植不同。udp_over_stream 对应 UoT v2 单目标连接，不能同时指定 udp_relay_mode。常规 TUIC 还可选 native 或 quic。示例关闭 0-RTT。
- 前端只暴露上述三个节点协议，以及 direct、block、selector、urltest。Linux 的 SB-XHTTP、TUIC 入站只走系统解析与直接出口，不接入客户端分流和流量统计。HY2 入站使用共用网络库。桌面 SOCKS、HTTP 与 mixed 入口限制在回环地址。安卓通过应用 UID 排除自己的出口，避免套回 VPN。进程匹配需要平台提供相应元数据。
- DNS、TUN、SRS、条件路由和 Yacd 保留在客户端。详见 [策略说明](docs/POLICY.md)。

## 兼容范围

ENC 仅在独立的 SB-XHTTP CDN 模式中开放。直连继续使用 REALITY 和 VLESS。本版提供私有 Vision 双端模式，未覆盖 Go 配置的全部字段。Linux x86_64 调试构建完成，已验证 R2.7.0 普通客户端及固定纠错 Vision 客户端连接 R2.7.1 自动模式服务端。Windows、Android、ARM64 实机和公网线路仍需单独验证。程序代码来源和构建依赖见 [第三方说明](THIRD_PARTY.md) 和 [WutherCore 对照](docs/WutherCore.md)。
