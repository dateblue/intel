# SB-XHTTP R5 升级说明

**2026-12-17 · 私有精简版 · 1.15.0-alpha18-sbxhttp-recovery-r5**

从 R4-rc2（`dateblue/intel@ec8d62570e31`）升级。沿用 sing-box 1.15.0-alpha.18、现有 Android 外壳和 JSON 结构，按功能回移上游更新。R5 是本分支版本号。优先使用 SB-XHTTP 直连，CDN 留作备用。没有增加 XMUX、跨会话共享、MultiTCP、多 IP 聚合、自动改写配置或自动切换节点。

## 使用与回退

1. Windows x64 请将同一包内的 `sing-box.exe` 和 `libcronet.dll` 放在同一个目录，勿混用旧 DLL。Linux ARM64 适用于 Oracle A1，Linux amd64 适用于 x86-64 设备。两份 Linux 文件均为静态 musl 构建。
2. 保留 R4-rc2 可执行文件、原 DLL、JSON 和密钥。解压到新目录，先执行 `sing-box version` 及 `sing-box check -c config.json`，再按原服务方式使用。Windows PowerShell 使用 `.\sing-box.exe`，Linux 使用 `./sing-box` 或绝对路径。按实际路径指定原配置。
3. 可先换一台客户端，再换一台服务端。出现异常时恢复原程序及配套 DLL。沿用原 UUID、Reality 密钥、短 ID、路径、flow、ENC 和可靠模式，正常配置无需增加字段。直连需 REALITY，CDN 需普通 TLS、VLESS ENC 和空 flow。不要混用两种模式。
4. 继续使用原 Windows 仅 IPv4 网络的 `dns_direct` 适配逻辑。未改变 DNS 选择、优先级或 Fake-IP 策略。不要为 R5 单独切换单栈 JSON。
5. 如果旧系统依赖 TLS 1.2 的 SHA-1 握手签名、带查询串的直连路径、超大自定义头、负值带宽或超范围带宽，请先做兼容测试。打包不再强制启用 `tlssha1=1`。直连的 HTTP 头预算为 32 KiB，查询串会被拒绝。规范路径保持不变。

## 主路径改动

- **直连 H2**。每个逻辑会话继续独占底层连接。请求收到响应头后退出专门的等待协程，H2 继续持有上行请求体。握手取消改用可解除的回调，成功后释放。读取用一次性发布同步，省去每次读的互斥锁。响应被拒时先发布错误并关闭底层连接，再关闭响应体。早写失败保留已知的失败原因。
- **资源上限**。仅无活动流的直连 H2 连接启用 15 秒闲置回收。安静的在用流仍保留，原有 balanced、fast、流控窗口不变。关闭直连 HTTP 自动解压，启动日志不再输出私有路径。服务端保留短写检查和写阻塞保护。
- **ENC 写入**。只复用头及密文缓冲，不把明文、会话密钥或加密状态放入共享池。对独立直连载体，单次大块 Write 最多合并 4 条完整密文记录，无延迟等待。每条明文记录仍最多 8192 字节，顺序、认证、计数和单次握手不变。写失败后停止沿用该发送状态。未开启 ENC 或 Vision 已进入直接传输阶段时，不会获得这项批量写收益。
- **本机微基准**。模拟直接载体，对同一组输入各跑两轮。一次 64 KiB 写入从 8 次载体写降低到 2 次，128 KiB 从 16 次降低到 4 次。128 KiB 写入每操作分配从 48 次降低到平均 0 次（池命中，按基准显示精度）。这是程序内调用量，不代表公网速率、HTTP/2 帧数或 TCP 包数。

## 备用 CDN

- 仍为每会话一个下载 GET 和最多 8 个并发上传 POST。已确认但乱序的包不能推进连续确认位置。最早未确认序号与下一个待发送序号之间最多保留 16 个位置，服务端重排窗口仍为 32。该保护限制迟到包引发的连锁 409，接收应用长时间不读时仍可能背压。
- 首个不超过 16 KiB 的小块立即发送，后续部分批次按需启动 10 毫秒定时器。空闲上传不再每秒唤醒 100 次。服务端 POST 请求体最长等待 20 秒，跟随会话取消释放配额。ENC 握手双端最长 45 秒，调用方期限更短时优先短期限，直连仍为 15 秒。
- 保持下行心跳。仅应用正在读取、连续 90 秒没有进展时关闭故障会话。未读和已缓存数据不计入停滞。保留失败原因，H3 通过连接结束回调回收 UDP。原有 502/504 同序号有限重试和服务端去重继续有效。中断后的下载不能自动续传，R5 没有添加新的下载恢复协议。

## 官方更新取舍

| 来源 | 处理 |
| --- | --- |
| [sing-box 1.15.0-beta.1](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.1) 与 [testing 快照](https://github.com/SagerNet/sing-box/commit/5984ccd545866e5647ba0017abdde4e1533eb73a) | 保持原私有 alpha.18 API。未整体替换 libbox、迁移至 sing-ffi 或增加 VPN 协议。 |
| [Go 工具链](https://github.com/SagerNet/sing-box/commit/7f2d987fb6dea7086605b9ea19712f242738a4e8)、[Vision](https://github.com/SagerNet/sing-box/commit/885df6fcc3962a7a8d48d5c9fa1f36f0d70b0401)、[TUN](https://github.com/SagerNet/sing-tun/commit/9b1f375535b15a1bd2923d008a2e48a7c3084e36) | Go 1.27.5，sing-vmess 对齐 b26a184，sing-tun 对齐 9b1f375。R4 已有 Vision 双向 splice 基础。TUN 变更包含转发 NAT 峰值后内存回收及 Android 路由相关修复。 |
| [Naive 入站](https://github.com/SagerNet/sing-box/commit/dd9aad9b71b9264eb4863e803c556f5dd41a8532)、[Cronet](https://github.com/SagerNet/sing-box/commit/5758d911915f700412b1a4e6e7d72139b48e0916)、[HTTP/3](https://github.com/SagerNet/sing-box/commit/bb1b47dcef4171875a5c9d8c1f72edc0b0e187d7) | Naive GET/HEAD 返回 404，Cronet 与原生库同步至官方 preamble 版本。通用 HTTP/3 代理建流为降级预留时间，只移植对应逻辑。SB-XHTTP 自用的 auto 回退仍独立。 |
| [Hysteria 2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.14.1) · [#1744](https://github.com/HyNetworks/hysteria/pull/1744) · [#1746](https://github.com/HyNetworks/hysteria/pull/1746) | 两项均已发布。适配 file/string 静态响应拒绝 CONNECT 和带宽换算边界，另修 string 自定义响应头写入顺序。0 的意义不变。使用现有 sing-quic，保留 Gecko、端口跳跃及原拥塞控制。 |
| [Xray #7459](https://github.com/XTLS/Xray-core/pull/7459) · [#7579](https://github.com/XTLS/Xray-core/pull/7579) · [#7582](https://github.com/XTLS/Xray-core/pull/7582) | 已合并。R4 已有先关 UDP、拒绝重复 GET 等对应保护。R5 优化取消与资源回收，未复制 Xray 的整条调用链。 |
| [#7370](https://github.com/XTLS/Xray-core/pull/7370) · [#7159](https://github.com/XTLS/Xray-core/pull/7159) · [#7296](https://github.com/XTLS/Xray-core/pull/7296) | 本轮核对分别为关闭未合并、开放未合并、开放草稿。沿用私有协议及自有测试。不能与 Xray 原生 XHTTP 直接互通。 |
| [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) · [GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888) | x/net 升至 v0.65.0、Brotli 升至 v1.3.0，同步 x/crypto、x/sys、x/term、x/text 和独立测试模块。 |

## 验证和限制

R5 自连、R4-rc2 客户端接 R5 服务端、R5 客户端接 R4-rc2 服务端，各验证 9 种模式、每种 4 个会话。共 108 个会话，上传 SHA-256 与下行字节核对通过。直连覆盖普通、ENC、ENC 加 Vision、内层 TLS 加 Vision 四种 SB-XHTTP 组合。另测常规 REALITY 加 Vision、备用 CDN H2 加 ENC、HY2 Gecko、TUIC 和 Naive。直连 ENC 和 CDN ENC 各静默 26 秒后仍能传输。单独验证本地 UDP 无响应时 auto 回退 H2。模拟迟到 3 秒、两次丢失 ACK 并返回 502/504 时，6 MiB 完整一致，未产生 409。

测试容器禁止创建 Linux netlink 监听套接字。双进程回环使用单独编译的测试程序，仅模拟网络变更监听不可用。交付程序没有此改动。实际 Linux amd64 静态程序通过版本和 10 组双端配置检查。Linux ARM64 和 Windows x64 完成交叉编译与文件、依赖核验。未实机验证 Windows TUN、Android、ARM64、真实运营商、成功的 H3 CDN 或公网吞吐。未签发 APK。保留原 Android SFA 固定提交和现有签名流程，不含用户密钥。

Go 竞态测试、重点包 vet、模块校验、精简注册检查通过。govulncheck 在 Linux amd64 的 Go CLI 调用路径未报告可达已知漏洞。另有 4 项在导入包中但未发现调用。检查不涵盖全部原生库、运行环境或未知漏洞。具体结果见 `R5-验证记录.txt`。

## 构建与复验

完整源码包含原仓库文件及 `.github/workflows/build-slim.yml`。工作流默认使用触发本次构建的提交，保持 `pqc-new` 推送触发和手动选 ref，Android 沿用 SFA `faf6a7f5cdeb6b610a97b283cb314281c0336e23`。首次构建需下载 Go 模块、外部 Android 工程和对应工具链。只取源码根目录内容进行版本管理，勿提交本地证书和配置。

```bash
python3 scripts/verify_slim_profile.py
go mod verify
TAGS=with_quic,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0
go test -mod=readonly -race -count=2 -timeout=150s -tags "$TAGS" -ldflags=-checklinkname=0 ./transport/sbxhttp ./protocol/vless/... ./protocol/hysteria2 ./protocol/naive ./transport/http ./transport/v2ray ./common/sniff ./dns ./option
go test -run '^$' -bench '^BenchmarkDirectCarrier$' -benchmem -ldflags=-checklinkname=0 ./protocol/vless/encryption
go build -ldflags=-checklinkname=0 -o sb-vlessenc-keygen ./cmd/sb-vlessenc-keygen
python3 scripts/test_sbxhttp_loopback.py --client ./sing-box --server ./sing-box --keygen ./sb-vlessenc-keygen
```

最后一项需 Python 3.10+ 和 OpenSSL，创建一次性本地证书与回环进程。可另加 `--modes naive cdn-auto` 或 `--modes direct-enc cdn --idle 26`。不要把临时测试密钥用于真实部署。
