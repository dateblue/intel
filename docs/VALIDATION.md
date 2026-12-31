# R2.7.6 验证范围

[本版验证方法](R2.7.6.md)覆盖双向排队、旧版协商、缓存额度、连接并发、TUN、回程与 Yacd。Linux 网络命名空间和设备实测须单独确认。

## R2.7.1 验证范围

[R2.7.1 说明](R2.7.1.md)列出两端协议、迁移与实机验收方法。以下是应执行的验证项目，构建和运行结果以对应提交的 Actions 日志为准。

- `scripts/mux_loopback.py` 计数实际 TCP 套接字和目标连接，检查普通模式、Vision、单个业务取消、持续并发扩容、能力不匹配、旧客户端兼容和空闲复用。
- `scripts/auto_loopback.py` 用两个真实进程和本机 TCP 中继，注入单路停顿和多路同步延迟，检查新流决策、迟到原片去重与健康组选择。`scripts/auto_compare.py` 单独运行，比较共享带宽下降时的有效载荷和外层开销。
- `scripts/window_rtt.py` 在 150 ms 往返延迟场景增加 XMUX 固定窗口和自适应上传、下载窗口对照。
- `tests/quality.rs` 覆盖样本去重、增强与退避到期。`tests/linux_routes.rs` 复用实际 netlink 消息解析代码验证出口选择。
- `scripts/fec_loopback.py` 通过本机真实 TCP 与两个独立进程，检查三路汇合、校验恢复、迟到去重、普通与 Vision、双向 FIN、旧模式拒绝、UDP 保持单连接，并测量共享瓶颈。可用 `--legacy` 指定单独编译的旧程序。回环测试不要求获得固定的测速结果。
- 服务端配组单测覆盖重复号、UUID 隔离、目标不符、未配齐超时、取消、并发上限和单次拨号。独立纠错测试依次挡住三条线路之一并检查收尾确认。
- `tests` 和 `windows-amd64` 通过 `clash-lib` 的 `mtu_budget` 集成测试运行本机 IPv6 Quinn 收发，记录封装前的最大 UDP 载荷，检查 65,537 字节数据逐字节一致。附加开销和 Gecko 填充单独校验。回环无法覆盖运营商链路。
- `sb-h2` 测试检查自动窗口采样、探测间隔、固定窗口、内存额度和静默连接。`linux-amd64-musl` 增加一次传输中改变路径延迟的双进程测试，记录应用层 RTT 和收发数据摘要。
- 使用原配置更新 Windows 客户端，复查至少两个默认路径探测周期。对比同一节点、相近时段的有效吞吐和 CPU 占用。保留可回退版本。

## R2.6.5 验证范围

[双栈连接顺序](R2.6.5.md)由 tests/r25.rs 和 tests/ipv6_order.rs 验证。后者在 Linux 上启动本地 DNS、IPv4 和 IPv6 监听器、SB-XHTTP 服务及 HTTP CONNECT 客户端，检查延迟响应、明确断开、无响应和恢复四种情况。它使用临时证书和测试配置，要求本机支持 IPv6 回环和 OpenSSL。

按 [R2.6.4 说明](R2.6.4.md)检查设备请求统计和 CONNECT 结果。保留[热点识别及访问限制测试](R2.6.3.md)。工作流通过后仍需在真实手机、热点和终端上验证应用行为。

| 任务 | 通过标准 |
|---|---|
| resolve | profile.py 检查版本与源码，生成共享锁文件。 |
| tests | 运行 sb-cdn、sb-h2、sb-srs、sb-rust 及 watfaq-netstack 测试，覆盖超时、回程规则、半关闭、分片、会话冲突及 TUN 报文过滤。 |
| linux-amd64-musl | 运行 DNS、嗅探与传输回环。mixed_smoke.py 检查代理响应码、预读数据、并发、TLS 及 SOCKS5。loopback.py 在五种出站上增加 CONNECT 和 TLS 数据回传。linux_reply.py 在两个隔离网络命名空间模拟两组不同的远程地址，核对主路由、TUN 选择、TCP 443 和 19983、UDP 回包、规则计数、单表恢复与退出清理。 |
| 其他平台 | Linux ARM64、Windows AMD64 进行构建和版本、配置、面板检查。Android ARM64 使用现有签名流程。 |

若 Linux 运行器无法访问 TUN 或创建网络命名空间，工作流会明确标记跳过。应核对本次运行摘要。部署到真实旁路由之前请单独验证外网路径和回退条件。

## R2.6.1 验证范围

[本版升级说明](R2.6.1.md) 列出兼容范围和验收办法。交付前执行静态检查、Python 测试端回环、版本推导、清单校验和解压检查。Rust 编译、真实内核回环、APK 签名和设备性能以远程构建及实测为准。

- tests 覆盖 H2 扩窗失败后的预算回收、延迟通知和再次扩窗，检验 TUN 的 TCP 与 UDP 保活差异，以及 HY2 分段帧、尾随数据和填充范围。
- linux-amd64-musl 通过 dns_transport.py 模拟 TCP 上游、对端零值和短空闲期限、连接中途关闭及 EDNS 选项隔离。dns_concurrent.py 检查并发请求数，dns_rules.py 检查命中 FakeIP 的 HTTPS 和 SVCB 返回空答案。所有测试均使用临时配置。
- 不将本地测试工具的自检视作 Rust 运行结果。真实网络需要额外比较直连、DNS 和手机切换表现。

## R2.6 验证范围

验收步骤见 [R2.6](R2.6.md)。本包交付前检查了源码结构、版本、示例配置、工作流、推送清单和独立的 Python 延迟测试工具。实际 Rust 编译、协议双进程回环、Linux 隔离网络、Android 构建及设备实测仍需以新工作流和部署结果为准。

- 直连覆盖 Vision 分段、异常握手、接收窗口额外额度、上传半关闭与写阻塞。scripts/window_rtt.py 对比固定窗口与自动窗口。仅在测试子进程中打开 SB_TEST_TRACE。
- HY2 跳跃测试加入服务重启后的连接检查。Linux 隔离测试加入无关同协议号规则的保留检查。
- Android 测试覆盖 Wi-Fi 残留 IPv6 路由或地址、双栈恢复、短时间重复回调等情况。实机仍需覆盖移动网络与 Wi-Fi 往返切换。

## R2.5 验证范围

[R2.5 变更及验收](R2.5.md) 列出了远程工作流和实机验收范围。以下旧版记录不能替代本版编译、设备测试或速度测试。

## R2.4 验证范围

本次交付包含完整源码与远程测试任务。未在本地编译、未运行新版 Rust 程序，也未在设备上部署。前期检查涉及源文件差异、清单、版本、JSON、YAML、脚本和独立的 Python 回环测试工具。Python 测试工具单独可用不代表 Rust 传输已通过。以下项目需在 GitHub Actions 查看实际结果。

| 阶段 | 本版新增验证 |
|---|---|
| tests | 跳跃端口集合、区间、时间、异常配置、Gecko 重排与超时、Vision 模式和受限 TLS 1.3 识别 |
| desktop | 固定端口与跳跃示例、Vision 客户端示例随产物检查 |
| Linux amd64 | 原直连和 Vision 分别跑双进程测试，检查目标 TLS 1.3 双向切换、约 5.5 MiB 回环传输、TCP 半关闭、UDP 和模式不一致。HY2 跑固定端口与跳跃、无混淆模式及 Gecko，检查首端口无响应、一个会话跨过两次跳跃、双向 Gecko 帧格式。有权限时在隔离网络命名空间检查真实 nftables 重定向与退出清理。 |
| Android | 沿用前版的 JNI 与 JVM 检查，构建并签名 arm64 APK。需另做 VPN、网络切换和实机吞吐验证。 |

配置与边界详见 [R2.4 说明](R2.4.md)。服务器端口映射、云安全规则、实际吞吐、旧 Go 跨端互通均未现场验证。以下为历史版本记录。

## sb-rust R2.3 验证范围

R2.3 以修复 Yacd 整页刷新的 R2.2 为底稿。本轮按远程编译方式准备源码。交付前检查源码范围、版本、模板、脚本、面板资源、工作流、Git 覆盖差异及压缩包清单。本轮未编译 Rust、Java 或 APK，未执行远程构建或实机测试。下列检查由推送后的 Actions 执行。

| 任务 | 应核查的结果 |
|---|---|
| resolve | 解析新依赖，输出本次共用的 Cargo.lock。保留锁文件产物和提交号以便复现。 |
| tests | 配置拒绝条件、地址族顺序、ENC 配对与错误密钥、记录校验、上传去重和乱序、下载保活和截断、原有 Rust 测试。 |
| Linux amd64 | 双进程 SB-XHTTP 直连、HY2、TUIC、ENC CDN H2、H3 不可用时回退 H2，独立 TCP、UDP、并行连接和停止服务端后的反向检查。具备 TUN 与命名空间权限时运行 LAN DNS 测试。 |
| Linux arm64 与 Windows | 构建、示例检查、面板和退出流程。 |
| Android | 地址族判断与提示、应用选择、VPN 生命周期的 JVM 检查、JNI 导出、APK 打包和签名验签。 |

双族回环场景下的系统可能只有 IPv4 出口，仍需合成的握手等待测试及实机切网共同核实。H3 成功连接、第三方 CDN 的回源行为、长连接、实际吞吐和与 Go 互通均需另行验证。客户端和 Linux 服务端的配置步骤见 [CDN 说明](CDN.md)。

新依赖在 GitHub Actions 的 resolve 任务中统一生成锁。仓库随包锁文件是解析起点。其余任务下载同一锁文件并执行 `python scripts/prepare_r23.py --locked`，再用 Cargo 的 `--locked` 选项构建。准备脚本只适合一次性构建工作树，会在该工作树的目标目录建立 BLAKE3 副本，并为 Cargo.toml 临时添加路径覆盖。不能跳过准备步骤直接用旧锁构建 R2.3。若要用独立新副本在没有锁文件产物时复现，可先运行 `python3 scripts/prepare_r23.py`，之后执行 `cargo test --locked -p sb-cdn -p sb-h2 -p sb-srs -p sb-rust --lib --tests`。

---

## 以下是 R2.2 历史验证记录

2026 年 12 月 21 日。以 R2.1 完整源码为基线。测试使用隔离的 Linux x86_64 GNU 环境、Rust 1.100.1 和锁定依赖的测试配置。没有连接生产节点，没有上传私有 JSON，也没有触发远程构建。

## 验证结果

| 范围 | 已做的检查 |
|---|---|
| Rust | 48 项测试通过，涵盖配置、SRS 解析、策略、网络切换、H2、管理接口、Android 的 JNI 状态机与用户态网络栈。6 份示例通过命令行 check。 |
| APK 界面与资源 | Android API 35 的 AAPT2 资源编译和链接通过。应用和桌面入口均显示 sb-rust，均有图标引用。完成 Java 源码检查和最低 API 26 的 D8 转换。 |
| 应用分流 | 9 项 JVM 场景通过，验证全部、仅选中、绕过选中、空名单、自身排除与不可用包处理。 |
| 停止和重连 | JVM 覆盖提前断开、重复操作、旧会话、启动失败与 64 轮并发取消。Linux 进程内连续两次启动内核，验证同端口重用、页面响应以及重连后的新日志。通过本地模拟慢速规则服务器验证初始化期间可以取消。 |
| Yacd | 测试缺失和不完整的外部目录、44 个内置文件和 gzip 解码、重定向、API 鉴权、父目录面板、双栈监听、Host 和 Origin 校验以及阻止读取配置文件。 |
| 单流和代理 | 测试上传结束后继续下载、首包尾部、PING 应答超时和取消建连时的资源释放。SB-XHTTP、HY2、TUIC v5 的 UoT 和原生 UDP 路径均使用隔离的本地双进程验证。 |
| DNS | 测试 hosts、直连、FakeIP 双栈、IPv4 单栈、规则集拦截、evaluate、respond、反向映射、后台刷新和指定出口。16 个并发请求取得各自的响应 ID，同名 A 和 AAAA 各向本地上游发出一次查询。 |
| 源码包 | 文件摘要、ZIP 内容、工作流 YAML、Bash 语法和源码范围已检查。使用 PowerShell 7 和临时 Git 仓库模拟在 R2.1 上覆盖、暂存、提交并推至本机临时仓库。额外的私有测试文件未进入提交。 |

## R2.2 在隔离环境复现

以下是开发者复查用命令。日常用户可直接推送分支使用 GitHub Actions。回环测试需要 Python 3.11 或以上和 OpenSSL。

~~~bash
python3 -B scripts/profile.py
cargo test --locked -p sb-h2 -p sb-srs -p sb-rust --lib --tests
cargo build --locked --bin sb-rust
for example in client tun android r52-tun r52-android linux-lan-dns-test; do
    ./target/debug/sb-rust check -c "examples/$example.json" || exit 1
done
for test in dashboard_lifecycle dns_concurrent loopback dns_local dns_rules dns_detour; do
    python3 -B "scripts/$test.py" ./target/debug/sb-rust || exit 1
done
~~~

Android 远程任务执行 scripts/android.sh 和 scripts/sign.sh。工作流检查 JNI 导出、资源、启动入口、应用规则和会话测试，签名后核验签名证书。签名密钥仅在远程签名步骤中使用。

## 仍需实机确认

- 本地没有真实 Android VPN 授权、系统通知、厂商桌面和 UID 路由环境。未执行 NDK 发行构建、正式签名和真机安装。按 [手机验收](ANDROID.md#手机验收) 先测连接中取消、通知栏断开、断开并退出以及再次连接，再用两个应用验证分流。
- 未在 Windows 11、ARM、musl 或真实 Linux TUN 上运行新版。本机没有 /dev/net/tun。网络命名空间测试有权限时由 GitHub Actions 执行，仍需按 [旁路由说明](LAN_DNS.md) 确认实际 DNS 转发及规则清理。Windows 检查见 [策略说明](POLICY.md)。
- 测试覆盖本地 TCP、UDP、受控 DNS 与合成流量。未实测公网吞吐、续航、长时间占用、实际运营商单栈切换和旧 Go 节点互通。QUIC Initial 的检查仅覆盖出站选择。
- 检查时保留了网络库未使用字段或函数的提示，以及 Android 兼容旧系统调用的弃用提示。未通过关闭警告跳过质量检查。

## R2.2 面板更正

12 月 21 日。用户在 Windows 本机验证 /ui/sw.js 返回 200，/ui//sw.js 返回 404。根据这两个返回值搭建本机模拟服务器，使用原始仪表盘和 Chromium 141 复现连续整页刷新。前文的静态文件检查未覆盖浏览器执行脚本这一环节。

移除主脚本中重复注册、检查和刷新服务工作线程的旧逻辑。保留 registerSW.js 的单次注册和手动切换控制器的行为，更新 Workbox 中对应脚本的缓存版本。Chromium 验证了新窗口和同一浏览器会话替换面板时的加载情况。加入构建前静态检查。使用已安装的桌面程序时，替换配置指向的外部面板目录，重启客户端。内置资源在下一次编译后更新。Android 仅使用内置资源。

本次只更正前端静态文件、打包说明和检查。没有更改 Rust 核心、协议、JSON、Android 源码或签名设置。前文的内核测试沿用原始 R2.2 的结果，本次没有重新编译各平台发行程序。
