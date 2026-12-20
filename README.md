# SB-Rust R2.1 · R5.2 直连与分流预览版

R2.1 新增 Linux 旁路由 DNS 转送和局域网面板，沿用 R2 的协议格式。服务器可继续使用 R2。参考基准是 2026 年 12 月的 sb-R5.2-fixed.zip。Rust 实现了 R5.2 的一部分，命令行程序名为 sb-rust。保留旧的 Go 服务、配置和安装包即可回退。两个程序测试时使用不同的端口、数据目录和 TUN 设备名。

参考代码和差异见 [WutherCore 对照](docs/WutherCore.md)。已执行的测试和未验证范围见 [验证记录](docs/VALIDATION.md)。

## Linux 旁路由

启用方式见 [LAN DNS](docs/LAN_DNS.md)。未启用 auto_redirect 时不运行 nft。启用后可用 lan_dns_redirect 指定接口、私网地址和来源网段。此功能只处理送往本机 LAN IPv4 的 DNS 查询，保留普通网站连接原有的 TUN 路由。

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
| linux-amd64-musl | x86_64 静态内核，面向 ImmortalWrt，含 TCP、UDP 双进程测试 |
| linux-arm64-musl | aarch64 静态内核，面向 Oracle A1、N1 等 64 位系统 |
| windows-amd64 | Windows 11 x64 命令行客户端，使用 tun-rs 的 Wintun 嵌入选项 |
| android | API 26+，arm64-v8a，独立应用 net.sbx.rust，原生 Java VpnService 绑定 Rust 内核 |
| tests | Rust 传输、规则与配置的测试 |

APK 复用已有的 ANDROID_KEYSTORE_BASE64、ANDROID_KEYSTORE_PASSWORD、ANDROID_KEY_ALIAS、ANDROID_KEY_PASSWORD 四个仓库密钥。若设置了 ANDROID_SIGNING_CERT_SHA256，签名前会核验。签名步骤需要在可信仓库执行，证书私钥不会进入源文件包。安装后在系统 VPN 列表选择本应用并授权。手机一次只能由一个 VPN 服务接管流量。

## 先做隔离测试

1. 在服务器另建测试目录，将 examples/server.json 复制为自己的配置，换成空闲的 TCP、UDP 端口。不要和现用服务争用 443。客户端和服务端端口一起改。
2. 在 Linux 上执行 ./sb-rust generate reality-keypair。私钥只给服务器，公钥替换客户端示例的 public_key。自行生成随机 UUID、REALITY short_id、HY2 及 TUIC 密码和 Yacd 密钥。所有示例身份均公开，严禁直接使用。
3. REALITY 要选择服务器能够正常连接的 TLS 1.3 与 h2 站点。双方的 server_name、short_id、路径和 UUID 一致。HY2、TUIC 使用自己的有效域名证书，支持客户端另设 tls.certificate_path 指向 PEM 信任根。服务端 TLS 私钥和证书只保存在服务器。R2 拒绝 insecure 为 true 的配置。
4. 桌面先复制 examples/client.json 测试回环代理 127.0.0.1 端口 10808。把 yacd 文件夹放到配置文件同级目录。更换节点域名、端口、密码、公钥、UUID 和控制器密钥。示例只做简单分流，使用前应换成自己的规则。
5. Linux 按真实路径执行 ./sb-rust check -c config.json 和 ./sb-rust run -c config.json。Windows 分别执行 .\sb-rust.exe check -c config.json 和 .\sb-rust.exe run -c config.json。check 只检查本地配置与部分文件，不能验证远端可用性或性能。Linux 解压后若执行权限丢失，可使用包里的 tar.gz 或自行 chmod +x sb-rust。
6. 默认使用本机 Yacd。Linux 旁路由也可显式指定本机的私网 IPv4 和端口，例如将 experimental.clash_api.external_controller 设为 192.168.10.2:9999。保留至少 16 字节、无空格的可打印 ASCII 随机 secret。将 yacd 放在配置文件同级目录，在可信局域网打开 http://192.168.10.2:9999/ui/#/proxies 。面板默认使用网页所在地址作为 API。管理 API 对密码做校验，静态页面可公开读取。HTTP 不加密，请用防火墙限制管理来源，勿做公网端口映射。
7. 验证普通代理后再试 examples/tun.json。Windows 需要管理员权限，Linux 需要 TUN 设备、路由管理权限及相应系统工具。不要在唯一的远程管理连接中直接开启全局 TUN。Android 复制 examples/android.json，填入相同信息后在应用内导入，按下启动按钮。Yacd 已包含在 APK 中。Android 监听默认网络改变，切换时刷新 DNS 状态。已有长连接仍可能需要重连。

运行时若含 REPLACE_ 占位值会被拒绝。请让个人配置独立于源码仓库。遇到无法解析的旧字段时，先按 R2 示例制作对应的测试配置。不要将生产私钥发到问题报告里。

## 支持范围

- 主通道为 VLESS 加 REALITY 的 SB-XHTTP direct。每次独立连接只用一个 HTTP/2 POST，不拼尾斜杠，无 XMUX、连接池轮换、多 IP 聚合或重放。校验 h2 协商和二进制响应。请求建连预算 15 秒，最大帧 64 KiB，报头 32 KiB，上传半关闭后可读响应。默认窗口 4 MiB，快速读满后新连接可升至 8 或 16 MiB，额外额度每出站 24 MiB，提示两分钟过期。可用 direct_receive_window 明确指定 1 至 16 MiB 的字节数。流控停滞检测只在等待发送额度时执行，默认 75 秒，fast 为 60 秒。心跳与超时并未完全复制 Go 的底层 socket 行为。
- HY2 通过认证协商带宽，保留客户端上传和服务端下载的 Brutal。此预览版客户端 up_mbps 与 down_mbps 为 1 到 1000 的整数，分别独立启用。服务端采用认证客户端声明的下载速率，上限每连接 1000 Mbps，不使用时回退 BBR。服务端固定端口、密码用户，暂不接受混淆、跳端口或旧版服务端限速项。没有实现完整的 Go HY2 扩展。
- TUIC v5 使用 Wind Quinn，可以选 bbr3、bbr、cubic、new_reno。bbr3 的实现与 R5.2 的 Go 移植不同。udp_over_stream 对应 UoT v2 单目标连接，不能同时指定 udp_relay_mode。常规 TUIC 还可选 native 或 quic。示例关闭 0-RTT。
- 前端只暴露上述三个节点协议，以及 direct、block、selector、urltest。Linux 的 SB-XHTTP、TUIC 入站只走系统解析与直接出口，不接入客户端分流和流量统计。HY2 入站使用共用网络库。桌面 SOCKS、HTTP 与 mixed 入口限制在回环地址。安卓通过应用 UID 排除自己的出口，避免套回 VPN。进程匹配需要平台提供相应元数据。
- DNS、TUN、SRS、条件路由和 Yacd 保留在客户端。详见 [策略说明](docs/POLICY.md)。
 
## 与现用 R5.2 的差距

暂未移植 SB-XHTTP CDN、VLESS Encryption、内层 Vision、可靠重传模式及 sing-box 的全部规则动作和配置字段。直连使用 REALITY 和 VLESS，旧 ENC 配置会报错。客户端和服务端建议成对隔离测试。未验证与 Go 旧版本互通，未测公网速度、长时资源用量或实际省电效果。

R2 使用 Rust 网络库和自编的直连适配，未引入 WutherCore 整套运行时。代码入口在 src，直连 H2 在 vendor/sb-h2，REALITY 服务端与 SRS 分别在 vendor/core-reality 和 vendor/sb-srs。保留的网络库内部含未在 R2 JSON 开放的通用模块。上游 clash-lib 使用了不稳定 Rust 接口，当前通过 .cargo/config.toml 的 RUSTC_BOOTSTRAP 构建，升级 Rust 前需重新验证。来源、许可和改动范围见 THIRD_PARTY.md。
