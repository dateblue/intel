# WutherCore 参考范围

对照 [WutherCore](https://github.com/MiChongs/WutherCore/tree/cb8789df7d6610ee6c1f31caefc72b66af3b01a5) 的源码和功能说明。以下区分上游已有功能和本包真正使用的代码。

| 模块 | WutherCore 范围 | 本包实际做法 |
|---|---|---|
| XHTTP | [传输说明](https://github.com/MiChongs/WutherCore/blob/cb8789df7d6610ee6c1f31caefc72b66af3b01a5/docs/XHTTP.md) 包含客户端与服务端、多种 HTTP 版本与上下行组织方式 | 按 R5.2 的单流直连约束独立实现 H2 双向 POST，见 vendor/sb-h2 和 src/server.rs。没有接入 XMUX 或通用 packet-up。 |
| REALITY | core-reality 提供服务端握手、认证和回落 | 取服务端代码，客户端经 clash-lib 和定制 Rustls 接入。上游此快照的服务端构造空 EncryptedExtensions，R2 会先检查客户端提供 h2，再在响应中选定 h2。客户端校验协商结果。 |
| SRS | core-ruleset 解析 sing-box 二进制规则 | 复用 v1–v5 解析及规则中间表示，增加本地与 HTTPS 加载的适配。部分依赖系统上下文的匹配条件暂不具备完整数据。 |
| HY2、TUIC | 官方 README 在出站列表中说明这两项 | R2 还要在 Linux 提供两项入站。HY2 使用修改过的 clash-lib，TUIC v5 使用 Wind，使用独立的双端回环测试。 |
| Android | VpnService 文件描述符、JNI、套接字绕行、网络变化通知 | 单独的 Java VpnService，将 TUN 描述符交给 Rust。支持按应用选择 VPN 范围，始终排除本应用 UID。通过 ConnectivityManager 回调更新 DNS 的网络状态。未实现逐套接字 protect。 |
| DNS、策略、Yacd | 上游有自己的 DNS、规则与管理接口 | R2 使用 clash-rs 网络库，实现独立的有序 DNS 规则、地址族自适应和组合路由，内置 Yacd 静态文件与带鉴权的控制器。 |

上游功能清单无法证明与私人 R5.2 配置、SB-XHTTP 线格式、Android 发行包或具体网络环境一致。R2 的测试结论只适用于实际执行的测试组合。

## R2.4 Vision 复核

核对提交 cb8789df7d6610ee6c1f31caefc72b66af3b01a5。[VLESS 出站](https://github.com/MiChongs/WutherCore/blob/cb8789df7d6610ee6c1f31caefc72b66af3b01a5/crates/core-outbound/src/proto/vless.rs#L354-L368) 写入零长度附加字段。[VLESS 入站](https://github.com/MiChongs/WutherCore/blob/cb8789df7d6610ee6c1f31caefc72b66af3b01a5/crates/core-inbound/src/vless.rs#L260-L267) 拒绝非空附加字段。订阅测试出现 flow 不能证明传输层已支持 Vision。R2.4 使用单独的 SB-XHTTP 双端实现。
