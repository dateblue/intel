# sb-rust R2.5 · 双栈接入和单流传输

内核版本 2.5.0，Android 显示 R2.5。基于 R2.4，适用原来的客户端和服务端 JSON。请先看 [R2.5 变更、验收与回退](docs/R2.5.md)。本包仅含待远程构建的源码。原有 [Vision、Gecko 和跳端口说明](docs/R2.4.md) 继续适用。

- SB-XHTTP 单流直连可启用配套的 flow 和 vision_inner_tls。支持双向 Vision 帧与符合条件时的内层切换。外层始终保留 REALITY 和 HTTP/2。需要本版两端，ENC CDN 继续独立使用。
- HY2 支持固定端口、端口跳跃、双端 Gecko 和无混淆模式。Linux 可选 listen_ports。已有外部映射时不要同时启用它。
- 保留 HY2 Brutal、TUIC v5 BBRv3、TUN、DNS、分流、Yacd 和 Android 应用选择。未修改系统启动脚本或服务。
- 此包不带任何用户配置。请只推送源码，将私有配置保留在仓库外。

## R2.5 fix2

从 R2.5 升级只需更新 Android APK。首页分开显示底层网络、DNS 策略、当前节点和实际连接，优先处理 IPv4 单栈 Wi-Fi 与双栈移动网络切换。保留手机配置及服务器部署。详见 [Android 说明](docs/ANDROID.md#单栈网络和切换)。

## 从 R2.4 升级

保留上版程序、APK 和私有 JSON。通过下文 PowerShell 命令推送，等待 GitHub Actions 的构建与测试结果。Windows、ImmortalWrt、Android、KR 各自保留原有配置。手机先断开 VPN，用相同签名的新版覆盖安装。若一直使用外部旧 Yacd，请把本版的 `yacd` 目录内容同步到配置指向的专用目录。无需清空其他配置或缓存。

1. 先用原域名节点复测。在 IPv4 单栈 Wi-Fi 上确认手机显示的底层网络，分别实测 HY2 和 TUIC，再切换到双栈 Wi-Fi 或移动数据重复验证。数字 IPv4 诊断节点只用作对照。
2. 如需备用线路，客户端与 Linux 服务端均使用 R2.5，按 [ENC CDN 配置与验收](docs/CDN.md) 添加独立入口和节点。两端原有直连参数不动。
3. 仍使用原 APK 应用 ID、图标、签名变量、应用分流和退出操作。见 [手机说明](docs/ANDROID.md)。Yacd 保留服务工作线程的单次注册策略。见 [面板与访问控制](docs/POLICY.md#yacd)。

## 沿用的 R2.3 功能

- Android 以底层网络的地址和默认路由共同判断可用地址族，单独显示识别结果。识别信息不足时保留尝试其他地址族的能力。
- 使用 R2 DNS 的 HY2、TUIC 和 CDN H3 对节点域名独立解析 A 与 AAAA。在首选尝试等待 250 毫秒后允许另一族参与建连，先失败时直接开始另一次尝试。字面 IP 和显式单族策略不做双族竞争。网络事件使旧 QUIC 缓存失效，新建连接不再复用旧网络的缓存。
- 可选的 SB-XHTTP CDN 使用单独的 ENC 密钥和标准 HTTPS。默认 H2，支持主动选 H3 或在 ENC 开始前从 H3 回退到 H2。上传有限重试，源站提交前排序、去重。下载有保活和超时，尚不支持断点恢复。
- 新增配置生成工具、配置拒绝测试、链路竞争测试、ENC 错误密钥及分包测试，扩展双进程回环检查。测试安排见 [验证记录](docs/VALIDATION.md)。旧版结果只适用于对应旧版。

## Linux 旁路由

启用方式见 [LAN DNS](docs/LAN_DNS.md)。旁路由未启用 auto_redirect 时不为 LAN DNS 运行 nft。启用后可用 lan_dns_redirect 指定接口、私网地址和来源网段。此功能只处理送往本机 LAN IPv4 的 DNS 查询，保留普通网站连接原有的 TUN 路由。

## 先选配置

- 使用桌面或旁路由的双栈 TUN 时，从 [r52-tun.json](examples/r52-tun.json) 开始。Android 从 [r52-android.json](examples/r52-android.json) 开始。两份模板保留相同的 DNS 规则和网络自适应策略。无需按物理网络有无 IPv6 切换 JSON。
- 模板中的节点、规则下载网址、账户和密钥都是占位值。替换节点时同步改 DNS 和路由中的直连例外。远程规则使用自己的 HTTPS 网址和可信证书。首次加载要能连通。模板未含真实的排除地址，桌面按需把原有的 /128 写入 route_exclude_address。
- 先用 check 检查，再用独立端口测试。原 Go R5.2 的配置还不能整份照搬。简易 client.json、tun.json 和 android.json 仅供初次验证。srs-fragment.json 是片段，server.json 需要先填本机证书和密钥。
- [DNS、TUN 和路由说明](docs/POLICY.md) 记录支持的条件、例外和检查方法。

## 从 Windows 推送远程构建

在已有的 D:\dev\sb-rust 工作树中保留 .git，先备份未提交的个人改动，解压覆盖发布包。个人配置继续保存在仓库外。不要混入 Go 版本目录。

~~~powershell
Set-Location 'D:\dev\sb-rust'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Push-R2.ps1
~~~

脚本检查当前分支和 origin，验证文件摘要，只暂存清单中的源码和清单本身，创建提交后普通推送至已有 sb-rust 分支。已有暂存改动时停止，保留现有历史。

| 任务 | 目标与产物 |
|---|---|
| resolve | 先生成本次各平台共用的 Cargo.lock，产物为 sb-rust-R25-lock |
| linux-amd64-musl | x86_64 静态内核，面向 ImmortalWrt，含 TCP、UDP 双进程测试 |
| linux-arm64-musl | aarch64 静态内核，面向 Oracle A1、N1 等 64 位系统 |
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
6. 默认使用本机 Yacd。Linux 旁路由也可显式指定本机的私网 IPv4 和端口，例如将 experimental.clash_api.external_controller 设为 192.168.10.2:9999。保留至少 16 字节、无空格的可打印 ASCII 随机 secret。在可信局域网打开 http://192.168.10.2:9999/ui/#/proxies 。面板默认使用网页所在地址作为 API。管理 API 对密码做校验，静态页面可公开读取。HTTP 不加密，请用防火墙限制管理来源，勿做公网端口映射。
7. 验证普通代理后再试 examples/tun.json。Windows 需要管理员权限，Linux 需要 TUN 设备、路由管理权限及相应系统工具。不要在唯一的远程管理连接中直接开启全局 TUN。Android 复制 examples/android.json，填入相同信息后在应用内导入，按下启动按钮。Yacd 已包含在 APK 中。Android 监听默认网络改变，切换时刷新 DNS 状态。已有长连接仍可能需要重连。

运行时若含 REPLACE_ 占位值会被拒绝。请让个人配置独立于源码仓库。遇到无法解析的旧字段时，先按 R2 示例制作对应的测试配置。不要将生产私钥发到问题报告里。

## 支持范围

- 主通道为 VLESS 加 REALITY 的 SB-XHTTP direct。每次独立连接只用一个 HTTP/2 POST，不拼尾斜杠，无 XMUX、连接池轮换、多 IP 聚合或重放。校验 h2 协商和二进制响应。请求建连预算 15 秒，最大帧 64 KiB，报头 32 KiB，上传半关闭后可读响应。默认窗口 4 MiB，快速读满后新连接可升至 8 或 16 MiB，额外额度每出站 24 MiB，提示两分钟过期。可用 direct_receive_window 明确指定 1 至 16 MiB 的字节数。流控停滞检测只在等待发送额度时执行，默认 75 秒，fast 为 60 秒。心跳与超时并未完全复制 Go 的底层 socket 行为。
- HY2 通过认证协商带宽，保留客户端上传和服务端下载的 Brutal。此预览版客户端 up_mbps 与 down_mbps 为 1 到 1000 的整数，分别独立启用。服务端采用认证客户端声明的下载速率，上限每连接 1000 Mbps，不使用时回退 BBR。服务端集中监听一个 UDP 端口，跳跃需配映射，可选 Gecko，保留密码认证。没有实现完整的 Go HY2 扩展。
- TUIC v5 使用 Wind Quinn，可以选 bbr3、bbr、cubic、new_reno。bbr3 的实现与 R5.2 的 Go 移植不同。udp_over_stream 对应 UoT v2 单目标连接，不能同时指定 udp_relay_mode。常规 TUIC 还可选 native 或 quic。示例关闭 0-RTT。
- 前端只暴露上述三个节点协议，以及 direct、block、selector、urltest。Linux 的 SB-XHTTP、TUIC 入站只走系统解析与直接出口，不接入客户端分流和流量统计。HY2 入站使用共用网络库。桌面 SOCKS、HTTP 与 mixed 入口限制在回环地址。安卓通过应用 UID 排除自己的出口，避免套回 VPN。进程匹配需要平台提供相应元数据。
- DNS、TUN、SRS、条件路由和 Yacd 保留在客户端。详见 [策略说明](docs/POLICY.md)。

## 兼容范围

ENC 仅在独立的 SB-XHTTP CDN 模式中开放。直连继续使用 REALITY 和 VLESS。本版提供私有 Vision 双端模式，未覆盖 Go 配置的全部字段，也未保证跨版本互通。未在本次准备中执行本地编译、真机测量或公网 CDN 验证。程序代码来源和构建依赖见 [第三方说明](THIRD_PARTY.md) 和 [WutherCore 对照](docs/WutherCore.md)。
