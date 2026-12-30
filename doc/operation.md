# 运行与维护

## 启动与停止

| 命令 | 作用 |
| --- | --- |
| `sudo systemctl enable --now bpfroute` | 启动，并在开机时自动启动 |
| `sudo systemctl restart bpfroute` | 重启，应用新配置 |
| `sudo systemctl stop bpfroute` | 停止，还原[系统改动](#系统改动) |

不同状态下的流量：

| 状态 | 流量 |
| --- | --- |
| 正常停止 | 全部直连。局域网设备通过代理的 TCP 连接断开 |
| 正在重启 | 继续分流，已有连接不中断。通过内置 Shadowsocks 的连接会断开，数秒后恢复 |
| 进程崩溃，或因配置错误无法启动 | 继续分流，已有连接不中断。DNS 查询和内置 Shadowsocks 不可用，相应的连接失败。systemd 每 5 秒重试启动 |
| 关机 | 继续分流，直到其他程序全部退出。内置服务端在网络停止前断开客户端 |

配置错误会导致重启失败，因此重启前应先运行 `sudo bpfroute check`。

以下情况会中断已有连接：

- 出站的名称、`port`、`owner`、`oifname`、`mark` 或 `table` 改变时，局域网设备通过该出站的 TCP 连接断开。
- 设置了 `oifname` 的出站改变或删除时，通过该出站的所有连接断开。

### 停止后阻止直连

局域网设备的流量可以用[防火墙标记](configuration.md#防火墙标记)控制：只转发带标记的流量，停止 bpfroute 后没有标记的流量即被阻止。

本机的直连流量没有标记，需要在停止 bpfroute 后另行加载防火墙规则。

### 系统改动

bpfroute 启动时进行以下改动，停止时还原：

| 改动 | 条件 |
| --- | --- |
| 策略路由规则 `fwmark <mark.tproxy> lookup <rule.table>` | 使用代理出站 |
| 路由 `local default dev lo table <rule.table>` | 使用代理出站 |
| 每个出站的策略路由规则和路由表 | 出站设置了 `oifname` |
| `net.ipv4.conf.lo.accept_local = 1` | 使用代理出站 |

运行期间，被其他程序删除的规则和路由会自动恢复。运行时数据保存在 `/run/bpfroute/`。

## 查看出站和连接

`bpfroute route` 接受 IP 地址、域名或 URL：

```console
$ sudo bpfroute route www.reddit.com
www.reddit.com -> proton
  dns  10.2.0.1, 2a07:b944::2:1

  151.101.1.140 -> proton
    names
      www.cnn.com            queried by 52:54:00:12:34:56, firefox
      www.reddit.com (must)  queried by curl, firefox
    connections
      tcp  host       192.168.1.5:44312 -> 443  proton
      tcp  vz-nspawn  10.0.5.2:38114 -> 443     main    idle 0 s
      udp  host       192.168.1.5:51820 -> 443  proton  idle 3 s
```

| 输出 | 含义 |
| --- | --- |
| `->` | 不匹配任何来源条件的程序所使用的出站 |
| `dns` | 解析该域名的 DNS 服务器 |
| `unreachable` | 该出站当前不可用的原因 |
| `stun ->` | WebRTC 使用的出站，与其他流量不同时显示 |
| `names` | 解析到该 IP 地址的域名，以及查询它的程序或设备 |
| `connections` | 当前连接：协议、来源接口（`host` 为本机）、来源地址、目的端口、实际出站、空闲时间 |

局域网设备离开网络后，其 TCP 连接约 3 分钟后不再显示。

## 监控页面

在配置中设置 [`monitor`](configuration.md#global) 后，用浏览器打开 `address` 和 `port` 对应的地址，例如 <http://127.0.0.1:7799>。

页面分为三个标签页：

| 标签页 | 内容 |
| --- | --- |
| 活动 | 当前打开的连接 |
| 已关闭 | 已关闭和被拒绝的连接 |
| DNS 查询 | 被接管的查询及其响应、类型和出站 |

连接按设备和程序分组，显示目标、协议、端口、匹配的规则、出站和持续时间。点击表头排序，点击规则或出站进行筛选。

以下内容不显示：

- 本机内部的连接
- 监控启动前已建立的连接
- 没有程序接收的入站流量，如 ICMP 和端口扫描

外部代理服务的客户端连接和它发起的连接分别显示，bpfroute 无法得知两者的对应关系。内置 Shadowsocks 服务端的流量显示在对应设备下。

监控页面没有登录验证，因此只监听回环地址。事件接口的格式见[监控接口](monitor.md)。

### AS 和国家/地区

显示 AS 和国家/地区需要 [IPinfo Lite](https://ipinfo.io/lite) 的 `ipinfo_lite.mmdb` 数据库（CC BY-SA 4.0，需要免费注册）。将其路径填入 `monitor.geoip`，并允许所有用户读取：

```bash
sudo chmod 644 /var/lib/bpfroute/ipinfo_lite.mmdb
```

## 日志

```bash
journalctl -t bpfroute                # 全部日志
journalctl -t bpfroute -p warning     # 警告和错误
journalctl -t bpfroute -g '^net:'     # 单个模块
```

日志记录启动过程、系统改动、接口变化和错误，不记录单条连接。每条日志以模块名开头：

```
bpfroute v0.1.0 running on Linux 7.3.11-arch1-1 (/etc/bpfroute/bpfroute.conf)
config: outbound proxy: shadowsocks, port 34685, resolvers: 1.1.1.1:53
load: loaded 28 programs
net: IPv4 rule priority 900 fwmark 0x1 lookup 100: added
net: wlan0: attached as LAN interface
ready
```

日志级别由 [`log-level`](configuration.md#global) 设置。全部日志见[日志参考](log.md)。

## 故障排查

### 网站无法访问

按以下顺序检查：

| 检查 | 方法 |
| --- | --- |
| 出站是否正确 | `sudo bpfroute route 域名`，或在监控页面查看匹配的规则 |
| 出站是否可用 | `sudo bpfroute route 域名` 输出中的 `unreachable` |
| DNS 服务器是否响应 | 日志中的 `resolver … not responding` 或 `failed to reach …` |
| Shadowsocks 服务器能否连接 | 日志中的 `client …: failed to connect to …` 或 `failed to resolve server …` |
| Shadowsocks 服务器是否拒绝 | 服务器日志中的 `refused connection from …` |
| 是否有丢包 | `sudo bpfroute stat` 中持续增长的项，见[错误统计](stat.md) |

### 开机后无法联网

设置了 `not-ready = reject` 时，bpfroute 首次加载成功之前，本机不能发起连接，但仍可通过 SSH 登录。查看日志中的错误，或停止服务恢复直连：

```bash
sudo systemctl stop bpfroute
```

### 域名使用了错误的出站

先确认查询已被接管：域名应出现在监控页面的“DNS 查询”中。程序使用内置 DoH 时，查询不会被接管。

如果 `bpfroute stat` 中的 `domain_conflict` 增长，说明多个域名解析到同一个 IP 地址，参见 [`must`](configuration.md#must)。

清空已记录的域名映射和 DNS 缓存：

```bash
sudo bpfroute flush
```

## 已知限制

### 本机程序

- 不处理原始套接字和内核套接字（如 WireGuard）的流量，这些流量直连。
- 携带源路由选项的 TCP 连接会被拒绝。
- 绑定到非本机地址的套接字不能建立连接。
- bpfroute 启动前已打开的套接字按当前持有它的进程识别；无法识别时，在监控页面显示为“未知进程”，重启对应的服务后恢复。
- `unit()` 按 cgroup 名称匹配，用户会话中的同名单元也会匹配。

### 指定网卡的出站

- 绑定到其他网卡或其地址的套接字不能使用该出站。
- 已连接的 UDP 套接字重新连接到使用另一个出站的地址时会失败。

### 局域网设备

- 接口须启用 IP 转发。来源地址与接口的路由不符的包会被丢弃。
- 最多同时记录 65536 条流。达到上限时，占用最多的设备的最旧连接会断开。
- TCP 连接空闲 5 天后失效。
- 分片的 DNS 查询、两层以上的 VLAN 标签和超过 8 层的 IPv6 扩展头不受支持，相应的包会被丢弃。
- 设备位于另一台路由器之后时，该路由器后的所有设备视为同一设备。

### 域名

- 最多记录 32768 条域名映射。达到上限时，占用最多的程序或设备的最旧记录会被淘汰。
- 每个响应最多记录 64 个 IP 地址。
- 停止 bpfroute 或重启系统后，域名映射清空，重新查询后恢复。

### 代理

- 外部代理的监听套接字不能使用 MPTCP。
- 其他程序在某个 UDP 端口上监听所有地址，且未设置 `SO_REUSEADDR` 时，本机收不到远端同一端口经代理返回的 UDP 数据。这是 TPROXY 的限制。

### 入站设备

- 从同一个公网 IPv4 地址连入的多个设备无法区分，可以为每个设备设置单独的 `inbound`。

### 服务

- 不要为 `bpfroute.service` 设置 `MemoryMax=`。套接字的状态计入该服务的内存，达到上限后新连接会失败。

## 安装的文件

| 路径 | 说明 |
| --- | --- |
| `/usr/bin/bpfroute` | 主程序 |
| `/usr/lib/bpfroute/shadowsocks` | 内置 Shadowsocks 程序，由主程序启动 |
| `/usr/lib/systemd/system/bpfroute.service` | systemd 服务 |
| `/usr/lib/systemd/system/bpfroute-disconnect.service` | 关机时断开内置服务端的客户端，随 `bpfroute.service` 启动 |
| `/etc/bpfroute/bpfroute.conf` | 配置文件，重新安装时保留 |
| `/var/lib/bpfroute/` | IP 列表、域名列表和 GeoIP 数据库 |

还包括 bash、zsh 和 fish 的命令补全。bash 需要安装 `bash-completion`，zsh 需要启用 `compinit`。
