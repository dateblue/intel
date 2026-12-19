# SB-XHTTP R5.2 使用说明

2026-12-19 · 1.15.0-alpha18-sbxhttp-recovery-r5.2

以 R5.1 为基础，按自用场景优化单流直连。选取了 sing-box beta.3 和后续 testing 提交，保留原精简注册表、版本基线、Android 外壳和签名流程。以下是源码改动说明，实际构建、竞态测试和速度以远程结果为准。

## 更新与回退

1. 保留 D:\dev\sing-box 中的 .git，解压覆盖源码。压缩包根目录直接包含 go.mod 和 .github。务必带上 third_party/sing-quic，主模块和 test 子模块均通过本地 replace 使用它。保留的三个旧 HTTP/2 文件只含包声明，供覆盖升级清除旧实现。
2. 正常使用原 JSON 即可。建议同时更新客户端、服务端。更新 Windows 时使用本次包内配套的 sing-box.exe 和 libcronet.dll。备份原程序和配置，先用新程序执行 sing-box check -c config.json。回退时恢复两端原程序，若启用了新增配置项，先恢复原配置。
3. 远程编译仍用原有 GitHub Actions。Linux amd64 的竞态检测增加 HTTP 客户端和 QUIC 相关包。双进程回环保留 11 种模式，新增 hy2-bbr3 与 tuic-bbr3。原来的直连 ENC、CDN 静默测试保留。回环不能代替真实跨境线路、Windows 单栈、Android 真机或公网 H3 测试。

## 直连优先

| 变更 | 实际行为 | 边界 |
|---|---|---|
| H2 写入停滞保护 | 客户端在 H2 取走上传数据后开始计时，下次读取请求体时解除。服务端按最多 64 KiB 的写入块和刷新分别计时。默认 75 秒，fast 为 60 秒 | 即使 PING 正常，等不到下一次流控进展也会关闭本会话。长期背压也可能触发。无待发数据时不计时 |
| 读写截止时间及上传半关闭 | 客户端的读、写可单独设置截止时间。读超时后清除截止时间可继续接收原先待读的数据。CloseWrite 只结束请求体，响应仍可读 | 作用于普通直连载体。上层封装是否透传半关闭取决于该封装。服务端保留原读超时机制 |
| 读缓冲 | 按需启动一个读取协程，一次只保留一个待读结果。初始 4 KiB，读满后下次扩至 32 KiB，不等待凑满 | 以一次内存复制换取可中断的读和小块读取合并。没有承诺实网提速 |
| 接收窗口 | 未手动指定时，客户端从 4 MiB 起步。若从收到响应头起三个响应头等待时长内读完两个窗口，后续新连接可逐级试用 8、16 MiB。只采纳 1 至 250 毫秒的响应头时间样本 | 这是启发式估计，包含服务端处理时间。额外额度每出站最多 24 MiB，提示两分钟失效，切网清除。指定 direct_receive_window 可固定 1 至 16 MiB。服务端上传窗口默认仍为 4 MiB |
| 生命周期 | 建连计时包含拨号、TLS、H2 前言及响应头。保留独立物理连接、最大帧 64 KiB、ALPN 和二进制响应校验 | 一条直连会话仅发一次 POST，失败后由应用建立新连接。无 XMUX、多 IP 聚合、后台测速或透明重放 |

[sing-box a7aa70b7](https://github.com/SagerNet/sing-box/commit/a7aa70b7c2ea0ad6e0d09740db2828aa141d2fdf) 的自研 H2 隧道客户端用于原有 HTTP 隧道、V2Ray HTTP 和轻量 gRPC 路径。保留精简版协议注册范围。SB-XHTTP 独立使用 Go HTTP/2，以上超时、半关闭和窗口策略是本项目实现。没有宣称官方支持 SB-XHTTP。

## 其他纳入项目

- [sing-box beta.3](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.3) 相关的 [DNS 超时处理](https://github.com/SagerNet/sing-box/commit/dde6227f)、[反向映射调整](https://github.com/SagerNet/sing-box/commit/731fba6) 和 [UDP 目的地址与空数据报修复](https://github.com/SagerNet/sing-box/commit/360da27441c6ce16619b2aeb743be3e26b521e55) 已纳入。共享 DNS 查询超时后允许其他使用者完成，反向映射只采用 A、AAAA，移除 HTTPS hints 和 ECH public name 跟踪。Windows IPv4 单栈适配文件及两个调用点保留。
- 后续 testing 的 [H3 回退](https://github.com/SagerNet/sing-box/commit/6d7278f) 和 [可选轮换](https://github.com/SagerNet/sing-box/commit/d84a67ca518d48f03b5ddfb4da34f7c169a09020) 已适配。通用 HTTP 客户端可配置 connection_rotation_interval，默认关闭。轮换保留回退记录，旧响应读完关闭后释放。SB-XHTTP 独占的直连不会因此轮换。
- [Naive](https://github.com/SagerNet/sing-box/commit/4a0bcf0) 更新至 [Cronet Go 29b0a1b8](https://github.com/SagerNet/cronet-go/commit/29b0a1b87e3eef112ebb24164ec096418aeb139b)。支持 stream_receive_window、connection_receive_window、connection_rotation_interval。旧 quic_session_receive_window 仍在 QUIC 且未设新连接窗口时生效，可能提示弃用。
- HY2 和 TUIC v5 共用数据报大小反馈。对不超过 1452 字节的候选包先试发实际数据。仅 QUIC 明确在入队前拒绝过大的首包时，才允许重新分片一次。已交付任何分片后不重发整组。每 64 次符合条件的超限发送尝试恢复大包，不另发探测包。分片总数限制 255，保留 TUIC 流模式和两个协议各自报头格式。此处未改变 TCP 拥塞控制。
- 备用 CDN 仅在 cdn_protocol 为 auto 时限制冷启动并发探测。首个会话探测 H3，其余先走 H2。H3 成功后正常并行，失败冷却两分钟，切网重置，旧探测结果隔离。显式 h2、h3 不走该选择逻辑。

## 可选 BBRv3

TUIC v5 可在客户端出站和服务端入站原对象中分别添加或替换一项。

~~~json
"congestion_control": "bbr3"
~~~

HY2 可在两端各自的原对象中使用以下字段。

~~~json
"bbr_profile": "bbr3"
~~~

两个字段都接受 bbrv3 别名。每端只控制自己的发送方向，下载重点在服务端。HY2 只有协商选中 BBR 时使用该项，原本选中 Brutal 的路径保持不变。建议先在一个 TUIC 节点试用，保留原设置作同线路对照。单独更换内核不会切换 QUIC 算法。

[Itsusinn/tuic v2.5.0](https://github.com/Itsusinn/tuic/releases/tag/v2.5.0) 已发布，采用 Wind 的 Bbr3Lfn。本项目以 [SagerNet/sing-quic](https://github.com/SagerNet/sing-quic/commit/5d931954bd6568b03c6d0e8625fa672d3b5bdd58) 为基线，移植 [Kaguya 的 Go BBRv3](https://github.com/LostAttractor/kaguya/tree/3b56eada416fccfc03aedb56668892936aeb4b9f/pkg/outbound/protocol/tuic/congestion/bbr)，适配单调时钟、批量 ACK、丢包与无效样本回收。两种实现不等同。原有 bbr、cubic、new_reno 及 HY2 的三种旧配置档保留。新控制器属于实验性选项，见 [来源和许可](third_party/sing-quic/bbr3/README.md)。新增组件带有 AGPL-3.0 与 IETF 许可说明，分发产物时请保留并提供对应源码。

## Xray 相关边界

沿用 R5.1 的同序号上传重试与去重、204 确认头校验、下行心跳与停滞处理。已交付的数据不会因 502 或 504 无限制重放。没有把 [#7370](https://github.com/XTLS/Xray-core/pull/7370)、[#7159](https://github.com/XTLS/Xray-core/pull/7159)、[#7296](https://github.com/XTLS/Xray-core/pull/7296) 当成新的已合并功能。没有引入 Xray 线协议、整套 XMUX 或断开的 CDN GET 自动续传。没有把 [#7679](https://github.com/XTLS/Xray-core/pull/7679) 的启动策略套用到旧 BBR。R5.1 的历史 PR 状态见原说明，本文只列本版代码取舍。
