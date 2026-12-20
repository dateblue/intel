# SB-Rust R2.1 验证记录

## R2.1 本地验证

- Linux x86_64 GNU 调试构建的 40 项 Rust 测试通过，0 项失败。6 份独立示例和配套的旁路由 JSON 通过 check。
- 独立双进程回环测试通过。额外用客户端和服务器配置的本地副本验证了 IPv4、IPv6 回环地址下的 SB-XHTTP、HY2 和 TUIC TCP 与 UDP 收发。用本地证书、测试 DNS 和规则集替代外部服务。通过 SOCKS 入口检查收发和代理链，未接入生产主机或使用实际 TUN。
- 本地已检查 Yacd 页面、API 鉴权、分组以及 DNS 分流。打包时校验清单并在临时 Git 仓库模拟暂存。未在 Windows PowerShell 下执行推送。
- 本机没有 /dev/net/tun。真实 DNS 转发和规则清理需在提供 TUN 的远程测试环境和实际旁路由上验证。步骤见 [LAN DNS 说明](LAN_DNS.md)。

## R2 基线记录

2026 年 12 月 20 日。基线为 sb-R5.2-fixed.zip。验证机为隔离 Linux x86_64 GNU 环境，Rust 1.100.1，未连接生产节点，未改动原有部署。

## 可复现检查

以下命令在源码根目录运行。构建依赖由 Cargo.lock 指定，首次获取需要网络，回环测试使用 Python 3.11 以上和 OpenSSL，自动创建临时证书与凭据。

~~~bash
python3 scripts/profile.py
cargo build --locked --bin sb-rust
cargo test --locked -p sb-h2 -p sb-srs -p sb-rust --lib --tests
./target/debug/sb-rust check -c examples/client.json
./target/debug/sb-rust check -c examples/tun.json
python3 scripts/loopback.py ./target/debug/sb-rust
python3 -B scripts/dns_local.py ./target/debug/sb-rust
python3 -B scripts/dns_rules.py ./target/debug/sb-rust
python3 -B scripts/dns_detour.py ./target/debug/sb-rust
./target/debug/sb-rust check -c examples/r52-tun.json
./target/debug/sb-rust check -c examples/r52-android.json
~~~

## 验证结果

| 项目 | Linux 隔离环境中的记录 |
|---|---|
| Rust | 5.2.0-preview.2 的 x86_64 GNU 调试构建通过。sb-h2、sb-srs 和 sb-rust 共 31 项测试通过，0 项失败 |
| DNS 分流 | 两个回环上游、预定义 hosts、本地 SRS、广告 NXDOMAIN、双栈 FakeIP、evaluate 与 respond、过期应答与后台刷新通过 |
| 网络切换 | 同一个运行中的解析器依次接收 IPv4、双栈、IPv4、IPv6、IPv4、双栈六轮模拟状态。验证公网直连 AAAA 的抑制和恢复，并检查内网、其他上游和 FakeIP 不受影响 |
| TUN 数据路径 | 在用户态网络栈入口注入原始 IPv4 和 IPv6 UDP 包，检查两组虚拟 DNS 的正常应答和广告 NXDOMAIN，并与 TCP DNS 流的应答逐字节比较 |
| 路由 | 组合条件的放行和拒绝、HTTP Host 与 TLS SNI 嗅探及首包回放、显式 resolve、启用 FakeIP 时对真实地址的反向映射通过 |
| 代理与控制器 | SB-XHTTP direct、HY2、TUIC v5 的 UoT 和原生 UDP 四组双进程回环通过。包含 Yacd 静态资源、控制器鉴权、切换分组、TCP 和 UDP 回显、关闭服务端的反向验证 |
| DNS 出站 | UDP DNS 经 NETFLIX 选择组和 HY2 成功。关停代理后，未观察到这条查询转为直连。另一个直连上游仍可用。DoQ 仅检查本地指定地址收到 QUIC Initial |
| 模板 | client、tun、android、r52-tun 和 r52-android 的 JSON 在 Linux 命令行通过 check。两个增强模板还通过模拟 Android 文件描述符的配置翻译测试 |
| Android | Java 代码通过 Android API 35 存根编译，JNI 桥接模块通过独立工程类型检查。未链接 Android 原生库或打包签名 |

并行测试时曾出现 HY2 转发 DNS 首次查询超过脚本原先的 1 秒等待时间。将这条测试的等待上限改成 6 秒后，单独复测通过。运行时协议超时未作调整。没有测量公网首包延迟。

## 验证边界

环境没有 /dev/net/tun。普通套接字无法通过 Linux TUN 设备校验，最终测试直接使用项目的用户态协议栈，跳过系统驱动、路由安装和系统 DNS 设置。TCP 测试使用内存流，未覆盖内核 TCP 连接建立。尚未在 Windows、Android、ARM 或 musl 环境实测，也未验证物理断网切换、公网 DoQ 证书与解析、真实远程 SRS、旧 Go 节点互通、持续吞吐及功耗。未执行远程工作流。

源码包附带 SOURCE-SHA256.txt。按清单重新解压核对文件内容，并检查文件名、Git 暂存范围、工作流 YAML 和 Bash 语法。本机运行时有上游库未使用字段等编译警告。示例路径 /r1-test 沿用首版测试配置，部署前客户端和服务端一起改为自用路径。
