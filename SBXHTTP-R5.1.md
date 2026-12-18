# SB-XHTTP R5.1 升级说明

**2026-12-18 · 1.15.0-alpha18-sbxhttp-recovery-r5.1**

本版从 [dateblue/intel 的 R5 提交](https://github.com/dateblue/intel/commit/46eeb0187f7a8a060b80b3df7a3acaf5d2cb273b) 制作，保留精简注册表、Android 外壳和现有配置结构。以 SB-XHTTP 直连为主，CDN 作为备用。两端使用同一提交的产物。

## 先看部署条件

- **常规 JSON 继续用。** 原有 UUID、REALITY 密钥、短 ID、ENC 密钥、路径、flow、DNS 和 TUN 配置均可沿用。Windows 单栈 DNS 适配文件和调用点保持原样。网关 MAC 和 CIDR 源地址绑定都按需使用。
- **先备份两端程序、Windows DLL 和现有配置。** 在独立目录用新程序执行 `sing-box version` 及 `sing-box check -c config.json`。检查通过后在同一维护窗口替换两端。Windows 请配套替换同一压缩包中的 `sing-box.exe` 和 `libcronet.dll`。如需回退，一起恢复两端程序和配套 DLL。
- **HY2 服务端** 会拒绝单项密码为空、两个账户复用同一密码、展开后目录为空、反代 URL 缺失主机或使用非 HTTP(S) 协议、静态响应状态码为 233 或超出 200 至 599 的配置。状态码 0 仍采用默认值。
- **Naive 和 HY2 Realm** 使用 Go 标准库管理 HTTP/2。保留 TLS 协商与直接发送明文 H2 前言的方式，移除从 HTTP/1.1 升级到 h2c 的方式。Naive 校验 CONNECT 的端口，保留 UDP-over-TCP 的两种保留地址。
- **备用 CDN** 必须保留下行及上传确认的 `X-SBXHTTP-CDN: 1` 响应头。若反代剥离上传确认头，客户端会报 `invalid acknowledgement`。该标记只能识别协议响应，数据认证仍由 ENC 提供。请关闭对二进制流的压缩、内容转换及缓存。沿用普通 TLS、VLESS ENC 和空 flow。
- **可选 CIDR** 按接口选择匹配的本地地址。绑定的地址族要正确，找不到匹配地址时拨号报错。网关 MAC 未就绪时规则不匹配，避免将它作为单一身份认证条件。

## 直连优先

| 部位 | R5.1 的处理 | 预期作用和限制 |
|---|---|---|
| 建连 | 每个普通直连会话由原拨号器和 REALITY 完成认证，在同一连接上发起一次 H2 POST。取消或握手失败时关闭该会话 | 防止对不可回放的流式上行重复发起 HTTP 请求。仍保留原有握手超时、早写、独占连接和健康探测 |
| H2 内存 | 两端在普通直连的 SETTINGS 声明最大单帧 64 KiB。原默认流控窗口及 `direct_receive_window` 配置范围不变 | 64 KiB 能容纳四条 8192 字节明文对应的加密记录。Go 的上传暂存长度与对端设置及收到设置的时机有关。实际起始值可能只有 16 KiB，不能据此计算固定节省量或公网提速比例 |
| 取消和收尾 | 监听器取消时关闭已登记连接。请求取消可以打断同步读取 VLESS 首包、阻塞写和首次刷新。出错时释放会话，正常上传 EOF 允许继续下行 | 处理网络切换、对端复位和慢读场景。保持空闲的活跃会话不受普通空连接超时影响 |
| VLESS ENC | 调用方空间足够时原地解密一条记录，小缓冲区保留剩余明文。认证失败、非法记录、截断后停止继续读。读到首字节前的超时仍可重试 | 减少大缓冲读取时的复制，避免越过 Vision 切换边界。未改密钥派生、算法、计数器、记录格式及原有写合并逻辑 |
| 备用 CDN | 自动模式 H3 探测最多 2.5 秒，短截止时间仅分配剩余时间的一半。网络重置清除旧冷却，旧探测不能污染新网络。下载按会话复用最多 32 KiB 的帧缓冲 | H2 保留回退机会。只对已完整接收的序号提前去重，未收完整的并发副本仍由入队时二次判断。已有 502/504 同序号重传和乱序窗口保留 |

不引入 XMUX、多 IP 聚合、MultiTCP 或自维护的 HTTP/2 分支。独立的 Replay-v2 沿用原有语义。SB-XHTTP 使用私有传输格式，不能直接与 Xray XHTTP 互通。

## 与官方源码的对应关系

核对日期为 2026-12-18。以下区分发布版、主分支提交及未合并提案。

- [sing-box 1.15.0-beta.2](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.2) 为预发布版。本分支沿用 alpha.18 的 Android 接口，选择性移植 [网关 MAC 匹配](https://github.com/SagerNet/sing-box/commit/14a43338398ad27cfa31c7eb39f313cd8094c711)、[CIDR 绑定](https://github.com/SagerNet/sing-box/commit/1561c2b103f7c231d1bdedbc98b87ded132be4ae)、[HTTP/2 服务端](https://github.com/SagerNet/sing-box/commit/8b1baf3f027bca8b6f8cede647d56c84f4ee1872)及 [h2c 调整](https://github.com/SagerNet/sing-box/commit/dbff0eafc0519d62abf85b1a844c576783d818a1)。[libbox 修复](https://github.com/SagerNet/sing-box/commit/0c977d1d876779d506a760a111453267bf44074f) 仅移植网络质量、STUN 测试和状态订阅的结束回调逻辑，保留原有指针接口。未引入新 Windows GUI、SSTP、VPN 地址池或 TLS disorder。
- [sing](https://github.com/SagerNet/sing/commit/5380e42d66c55d154c2cf269a68ae8f6c4b62433) 与 beta.2 使用相同提交。[sing-tun](https://github.com/SagerNet/sing-tun/commit/61fe5bd47106424f406e9cbcf579fbe01221b513) 固定到 Windows IPv6 Ping 修复提交，晚于 beta.2 锁定的 [Go 栈 TCP 分发循环修复](https://github.com/SagerNet/sing-tun/commit/1f4fbb5fdec8f79ba7ecc4775d4c882414aaf306)。保留 R5 的 Windows DNS 适配。
- [Hysteria 2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1) 已发布。继续使用 [sing-quic 的 dev 提交](https://github.com/SagerNet/sing-quic/commit/5d931954bd6568b03c6d0e8625fa672d3b5bdd58)。R5 已处理静态伪装拒绝 CONNECT 和带宽换算边界。R5.1 进一步校验用户索引、密码和伪装配置，认证失败进入反代时清除 HY2 专用头和代理认证头。保留 Gecko、端口跳跃和原拥塞控制。
- [NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/releases/tag/v154.0.8037.49-5) 已发布。保留 [Cronet Go 包装层](https://github.com/SagerNet/cronet-go/commit/e6cf7d3dc950a87e7f49edaa3ca74e344df9b0bf) 和原生库提交 `e565c81beeef`。修复第八帧尚有填充字节时提前切换底层读取的问题。保留不完整帧头状态，识别短写，向调用方传递刷新失败。Windows DLL 按 go.mod 和 go.sum 固定版本及校验值。

### Xray 逐项判断

| 官方项目 | 状态 | SB-XHTTP 采用方式 |
|---|---|---|
| [#7295](https://github.com/XTLS/Xray-core/pull/7295) | 已合并，已见于 [v26.11.9 的代码](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/hub.go) | 借鉴 H2 参数调节思路，直连采用固定帧上限，保留既有窗口配置 |
| [#7582](https://github.com/XTLS/Xray-core/pull/7582) · [提交](https://github.com/XTLS/Xray-core/commit/b813aa5f512c74e1bc1505469a17007889d1fbb6) | 已合并，晚于 [v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | 补充监听器、请求与会话退出联动。使用 sing-box 的连接接口和 Go 的取消回调 |
| [#7459](https://github.com/XTLS/Xray-core/pull/7459) · [#7579](https://github.com/XTLS/Xray-core/pull/7579) | 已合并，晚于当前发布版 | R5 已有先关 UDP 再关 QUIC 以及拒绝重复 GET 的处理，本次保留 |
| [#7609](https://github.com/XTLS/Xray-core/pull/7609) · [#7649](https://github.com/XTLS/Xray-core/pull/7649) | 已合并，晚于当前发布版 | 本项目原有 HTTP 解析器按头部边界读取，新增正文伪 Host 的回归测试。Xray 专用 ReadVReader 与本项目路径不同，未移植 |
| [#7613](https://github.com/XTLS/Xray-core/pull/7613) | 开放，未合并 | 采纳减少长流临时内存的目标。保留官方 Go 栈，通过两端协商限制大帧。未复制其独立 H2 实现或 8 KiB 方案 |
| [#7296](https://github.com/XTLS/Xray-core/pull/7296) | 开放草稿 | R5 已有写入中断及关闭同步。R5.1 把首次刷新和 CDN 心跳刷新纳入取消处理 |
| [#7159](https://github.com/XTLS/Xray-core/pull/7159) | 开放，未合并 | 该提案讨论下载保活。R5.1 继续使用现有零长度心跳和读停滞保护。CDN 强制终止 GET 后无法在本会话透明续传 |
| [#7370](https://github.com/XTLS/Xray-core/pull/7370) | 已关闭，未合并 | 本项目自行实现同序号去重。R5.1 增加已收完整副本的提前确认及客户端确认头检查 |
| [#7674](https://github.com/XTLS/Xray-core/pull/7674) · [#7452](https://github.com/XTLS/Xray-core/pull/7452) · [#7679](https://github.com/XTLS/Xray-core/pull/7679) | 开放，未合并 | 未改 H2 指纹、Vision 切换算法或 HY2 BBR 启动逻辑。相关性能主张尚未在本项目验证 |

## 远程构建和验收

推送到 `pqc-new` 会触发 [build-slim.yml](.github/workflows/build-slim.yml)。Android arm64 APK、Windows amd64、Linux amd64 和 Linux arm64 按原矩阵并行构建。APK 保留原仓库签名机制。Linux 继续检查静态链接。命令行包内含源提交号及 SHA256SUMS。

Linux amd64 作业会执行竞态检测和同版双进程回环。两端使用同一份新生成的可执行文件，密钥和配置在临时目录生成。共 11 种模式，每种 4 条会话，额外对直连 ENC 和备用 CDN 各做一轮包含 26 秒静默的检查。核对上行 SHA-256 和下行字节。自动模式使用本地无响应 UDP 端口验证回退。生产 H3、真实 CDN、Windows 单栈、Android 真机和高峰线路仍需现场验证。

本包交付的是源码。静态检查与压缩包校验不能代替编译、竞态检测或实网测速。以本次提交的 [Actions 结果](https://github.com/dateblue/intel/actions/workflows/build-slim.yml) 为准。仓库中的 R5 验证记录仅对应上一版本。
