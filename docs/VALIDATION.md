# sb-rust R2.2 验证记录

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

## 在隔离环境复现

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
