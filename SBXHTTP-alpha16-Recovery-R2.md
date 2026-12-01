# sing-box alpha.16 / SB-XHTTP Recovery R2（测试候选）

日期：2026-12-01。用户原始分支 HEAD：`4ba7672c7`（alpha15 Recovery R1）。官方 alpha.16 tag：`21ce047e1941eddc15f3bb99e77f99f3163a1f05`。本包直接使用用户压缩包内已有的官方 Git 对象，对 alpha.15→alpha.16 的实际文件差异做三方应用，并保留自研源码和精简注册表。不是把 testing 分支历史全部重放。

## 官方基线
- 更新原版 alpha.16 Go 依赖（包括 sing-quic `27f15a98d9c9`→`fc401f541d5e`，quic-go→`65dfae751cb1`，sing、sing-tun 等）；HY2 Brutal/Gecko、DNS、FakeIP、uTLS、REALITY、TUN 等修复随官方差异继承，不额外修改这些依赖的内部实现。
- REALITY client 的官方异步验证失败 fallback 与旧自研修改三方合并；保留原有 SB-XHTTP / Vision / VLESS Encryption、PQC Slim 注册表、badtls、ktls、oomprofile。官方 changelog 恢复为 alpha.16 版本；原分支未包含的 Android/Apple/Desktop gitlink 仍不引入，Android 壳由原 CI 单独拉取。
- 官方 go.mod 最低版本仍是 Go 1.26.11；沿用现有 Go 1.27.4 CI，默认版本字符串改为 `1.15.0-alpha16-sbxhttp-recovery-r2`。

## 本次独立修复（非 Xray 已合并功能）
1. 直连非 Replay-v2 与 CDN 的服务端关闭：先取消逻辑连接；若写入正在占用互斥锁，使用 ResponseController.SetWriteDeadline 中断；HTTP handler 返回前在支持 deadline 的 writer 上等待正在写入的调用完成。空闲 writer 不施加已过期 deadline。未更改正常连接的空闲/保活时间。
2. CDN 客户端在 GET 请求开始之前注册会话，让 Reset/Close 可以取消等待响应的会话；通过互斥保护 response body 的交接，关闭时若迟到则释放 body。先关闭底层连接，再释放下载 body。
3. CDN H3 私有 transport 管理原始 UDP socket（含握手中 socket）；关闭 socket 再关闭 transport，拒绝关闭后新返回的 socket。
4. CDN 上行：在读取 body 后重新检查会话是否已关闭；重排序窗口计算避免 uint64 加法溢出。已有相同序号去重、有限重试及 502/504 处理保持不变；测试覆盖部分消费时的重复 seq。保留已有 20 秒下载心跳、分包格式与 1 GET/有限 POST 单会话模式。不新增共享连接池、XMUX、多 IP、多 TCP、下行自动续传，不改变 JSON 或 wire version。

## Xray 核对（截至 2026-12-01）
- https://github.com/XTLS/Xray-core/releases ：可见最新发布 v26.11.9。主分支完整 commits 页面无法读取。
- https://github.com/XTLS/Xray-core/pull/7370 与 https://github.com/XTLS/Xray-core/pull/7371 ：关闭未合并。当前 CDN 实现已经具有序号去重和有限重试，不重复移植。
- https://github.com/XTLS/Xray-core/pull/7159 ：开放未合并，仅下行帧及保活，不实现断线恢复；已有心跳，不改协议。
- https://github.com/XTLS/Xray-core/pull/7296 ：草稿；借鉴中断阻塞写与关闭生命周期思想，独立实现，不复制 Xray patch。
- https://github.com/XTLS/Xray-core/pull/7459 ：开放未合并；借鉴 socket 关闭顺序，仅修改自研 CDN H3，不修改 sing-quic 内部。
- 官方 Xray 与私有 SB-XHTTP 不是同一线协议，不能因此混用两端。

## 验证结果与限制
- `python scripts/verify_slim_profile.py`：通过。
- `git diff --cached --check`：通过。
- `GO111MODULE=off GOTOOLCHAIN=local go test -race -count=1 -timeout=30s conn.go response_lifecycle_test.go`（在 transport/sbxhttp 下）：通过，两项只依赖标准库的测试。
- 完整 `go test`/`go build`：未完成。本环境仅 Go 1.23.2，go.mod 需要 1.26.11，下载新 Go 时 DNS/网络拒绝。CDN 测试、QUIC API、真实 HTTP/2 writer、Android、Windows、Linux 编译、旧/新混合版本及生产性能都未验证。必须按现有 CI 的 Go 1.27.4 编译测试后才部署。不要称为已验证稳定版。
- 新增测试为短小回归测试；原有测试保留。原 CI 已有 Linux amd64 race test，不另增构建 job。

## 配置和部署
原则上不修改现有 SB-XHTTP 字段/格式；检查官方移除的 `auto_redirect_tproxy_mark`，以及被弃用的数字 `fallback_delay`（改为时长字符串），检查 TUN auto_redirect 规则。保持现有编译 tags、APK 签名和配置。先做分支或备份，再使用增量补丁或完整源码包（不要同时使用）。不自动推送、不自动重启、不自动改服务端配置。

PowerShell（从原 HEAD 4ba7672c7 的干净工作区运行；先备份用户修改）:

```powershell
 git status --short
 git apply --check 'D:\Downloads\SBXHTTP-alpha16-Recovery-R2.patch'
 git apply 'D:\Downloads\SBXHTTP-alpha16-Recovery-R2.patch'
 python scripts/verify_slim_profile.py
 go test -count=1 -timeout=300s -tags 'with_quic,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0' -ldflags '-checklinkname=0' ./transport/sbxhttp ./transport/v2ray ./protocol/vless ./protocol/vless/encryption ./option
```

使用 GitHub Actions 原有 workflow（先审核改动，再由用户自行推送），优先测试 Windows、Linux 的 HY2、REALITY 直连及 CDN 单通道。测试下行正常 EOF、并发关闭、弱网/502/504、网络切换、持续吞吐、HY2 兼容性；通过后才替换生产二进制。旧二进制和配置留作回滚。
