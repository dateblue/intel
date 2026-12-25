# SB-Rust R2.6.2 · ImmortalWrt

升级时沿用已验证的 R2.1 旁路由 JSON、文件名和 procd 服务参数，不需要重复挂载临时 DNS 转发脚本。重启服务后用全新域名测试，避免把旧连接或缓存命中误认为规则有效。

## 适用范围

Linux 的 TUN 已能处理流入虚拟网卡的 TCP 和 UDP 53。发给路由器自己 LAN 地址的查询通常会先进入本地路由表。启用本版 `auto_redirect` 后，内核通过系统 `nft` 向独立的 IPv4 NAT 表写入两条目的地址转换规则，将符合条件的 DNS 流量交给 TUN 的 IPv4 DNS 地址。客户端仍可通过这个入口请求 A 和 AAAA。

本版还通过独立的 inet 表处理本机服务的回程。适用条件及验证见 [本机回程说明](R2.6.2.md)。普通连接仍由 R2 的 TUN 策略路由处理。没有移植 Go 版的通用 TCP 重定向、NFQUEUE 预匹配、fw4 放行规则或 IPv6 目的地址转换。发给其他 DNS 服务器、加密 DNS 和路由器本机发起的请求不匹配这两条新增规则。原有 TUN 路由和 DNS 分流仍生效。

## 配置

以下为已有配置中 TUN 入站的示例。单独的实验文件 examples/linux-lan-dns-test.json 只供隔离测试，里面没有生产节点。

```json
{
  "type": "tun",
  "tag": "tun-in",
  "interface_name": "sing-box",
  "address": ["172.18.0.1/30", "fd00:ffff:ffff:ffff::1/126"],
  "auto_route": true,
  "auto_redirect": true,
  "dns_mode": "hijack",
  "dns_address": ["172.18.0.2", "fd00:ffff:ffff:ffff::2"],
  "lan_dns_redirect": {
    "interface": "br-lan",
    "address": "192.168.10.2",
    "source": "192.168.10.0/24"
  }
}
```

- 省略 auto_redirect 或设置为 false 时保留 R2 行为。启用后需要 Linux、auto_route、TUN IPv4 DNS 地址、IPv4 转发和 nftables 权限。不要把这项 Linux 设置复制到 Windows 或 Android。
- 省略 lan_dns_redirect 时，程序在启动时查找 br-lan 上唯一的私网 IPv4 和对应网段。地址不唯一、没有合适的地址或接口名不同，需明确填写。可将 source 设为单台设备的 /32。启动时校验地址归属和来源网段，避免选到其他接口。DNS 目标从 dns_address 读取。
- 如果局域网 DNS 原先提供本地自定义域名，启用后这些客户端新建的 DNS 查询也会交给 R2。需要时先在 hosts 里补上本地记录，或缩小 source。此选项不会修改 UCI、dnsmasq 或 fw4 配置文件。
- 规则在 TUN 建立后安装。正常停止时删除本次创建的独立表。程序每 45 秒检查接口并通过 nft 原子刷新地址集合。如果整个表被清除，下一次刷新会尝试重建。进程崩溃或被强制结束后，集合元素最多保留 120 秒，随后停止匹配新连接。异常退出可能留下不再匹配的空表，已有连接跟踪记录和终端缓存各自按原时限过期。
- 管理 API 可绑定 Linux 主机的指定私网 IPv4 地址，保留至少 16 字节的无空格可打印 ASCII 密码。Yacd 在浏览器中默认使用页面来源地址。仅在可信 LAN 使用明文 HTTP，禁止公网端口映射。API 的绑定与 DNS 的来源网段是两项独立设置。

## 升级和验证

1. 从 GitHub Actions 的 linux-amd64-musl 产物取出二进制。Yacd 已内置，外部面板目录可以保留。保留现有配置、规则缓存和旧内核用于回退。先把新版放到 /opt/sb-rust/sb-rust-r262，私有配置文件放在同一目录。以下沿用 sb-rust-wrt-r2.1.json 作为配置文件名示例，按实际路径替换。配置和证书、私钥都不要提交到 Git。
2. 先执行检查。check 不创建 TUN 或向防火墙写规则。

```sh
cd /opt/sb-rust
chmod 755 sb-rust-r262
chmod 600 sb-rust-wrt-r2.1.json
./sb-rust-r262 version
./sb-rust-r262 check -c sb-rust-wrt-r2.1.json
```

3. 确认检查通过后，先结束临时 DNS 测试，再结束原客户端。确保旧客户端、socat 已从 9999 和同名 TUN 退出。保留本机控制台。直接启动新内核，无需再开测试脚本。

```sh
cd /opt/sb-rust
./sb-rust-r262 run -c sb-rust-wrt-r2.1.json
```

4. 日志应显示 `auto_redirect LAN DNS active`。全量路由另有 `auto_redirect local replies active`，可运行 `sh docs/check-reply.sh` 查看回程计数。在第二个路由器终端用 `nft list tables | grep sb_rust_dns_` 检查独立表。浏览器打开 http://192.168.10.2:9999/ui/#/proxies 。从 Windows 终端发起新查询，避免仅靠原有缓存判断。下面的测试要求使用本次配套的 DNS 分流配置。

```powershell
$q = 'r262-' + [guid]::NewGuid().ToString('N') + '.google.com'
nslookup -type=A $q 192.168.10.2
nslookup -vc -type=A $q 192.168.10.2
nslookup -type=AAAA www.google.com 192.168.10.2
nslookup www.baidu.com 192.168.10.2
curl.exe -q -4 --noproxy "*" -I --max-time 8 https://www.baidu.com/
curl.exe -q -4 --noproxy "*" -I --max-time 8 https://www.google.com/generate_204
```

5. 等待三分钟，再用新的随机域名验证，以检查续期。按 Ctrl+C 停止，确认本次表消失。验收通过后先停掉测试进程，将新版程序放回原服务路径，再用原有 procd 服务启动。需要回退时，停止新服务并恢复已备份的程序和对应配置。

## 验证范围

[测试安排](VALIDATION.md) 包含独立的 Linux LAN DNS 和本机回复测试。运行环境缺少 TUN 或网络命名空间时，需核对 Actions 中的跳过提示。只有目标机器上的实测能确认公网可达性。
