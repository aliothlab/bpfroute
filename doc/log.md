# 日志参考

```bash
journalctl -t bpfroute                       # 全部日志
journalctl -t bpfroute -p warning            # 警告和错误
journalctl -t bpfroute -g '^net:'            # 单个模块
journalctl -t bpfroute -g 'server phone:'    # 单个 Shadowsocks 服务端
```

日志记录 bpfroute 自身的运行情况，不记录单条连接。连接使用的出站可在[监控页面](operation.md#监控页面)或通过 `bpfroute route` 查看。

## 格式

```
[模块: ][对象: ]事件[: 原因][, 处理方式]
```

例如：

```
net: eth9: failed to attach: Numerical result out of range, retrying every 5 s
```

| 模块 | 内容 |
| --- | --- |
| `config` | 配置 |
| `load` | 内核程序和表 |
| `net` | 接口、策略路由规则和路由 |
| `units` | systemd 单元 |
| `dns` | DNS 转发 |
| `sweep` | 过期记录清理 |
| `monitor` | 监控 |
| `shadowsocks` | 内置 Shadowsocks 服务端和客户端 |

没有模块名的日志来自守护进程。

## 级别

| 级别 | 含义 |
| --- | --- |
| `err` | 功能已停止，不会自动恢复 |
| `warning` | 功能暂时不可用，正在重试或需要修改配置 |
| `notice` | 异常情况，已自动处理 |
| `info` | 启动、停止、状态变化，以及被拒绝的外部请求 |
| `debug` | 详细过程 |

默认记录 `info` 及以上级别，可通过 [`log-level`](configuration.md#global) 修改。

由外部流量触发的日志最高为 `notice`，并限制频率：同一对象的同一原因每 30 秒最多 3 条。省略的条数附在下一条日志末尾，如 `5 similar messages suppressed`。

## 启动

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `bpfroute v0.2.0 running on Linux 7.3.11-arch1-1 (/etc/bpfroute/bpfroute.conf)` | 启动时的第一条日志，包含版本和配置文件 |
| `info` | `load: recovered links from previous run, programs still attached` | 检测到上次运行时加载的内核程序，继续使用 |
| `info` | `load: rejecting outgoing connections until startup is finished` | `not-ready = reject` 生效，启动完成前阻止本机发起连接 |
| `info` | `load: still rejecting outgoing connections until startup is finished` | 上次启动未完成，继续阻止本机发起连接 |
| `info` | `load: not-ready not configured, outgoing connections not routed until startup is finished` | 未设置 `not-ready`，启动完成前本机直连 |
| `info` | `config: ipset cn: 7459 lines from /var/lib/bpfroute/cn.ip` | 已读取 `file()` 引用的文件 |
| `info` | `config: inbound phone: shadowsocks, port 10000` | 入站监听所有地址 |
| `info` | `config: inbound phone: shadowsocks, 192.0.2.1:10000, [2001:db8::1]:10000` | 入站监听指定地址 |
| `info` | `config: outbound main: tproxy, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53` | 代理出站。内置客户端显示为 `shadowsocks` |
| `info` | `config: outbound direct: direct, resolvers: 127.0.0.53:53` | 直连出站 |
| `info` | `config: outbound proton: direct, oifname wg0, mark 0x8, table 101, resolvers: 10.2.0.1:53` | 指定网卡的出站 |
| `info` | `config: /etc/bpfroute/bpfroute.conf: 4 outbounds, 15 route rules, 4 dns rules, 7482 prefixes, 7 domains` | 配置读取完成 |
| `notice` | `load: failed to reuse pinned maps: layout changed, flushing flows and addresses` | 升级后内核表的结构改变，已清空连接记录和域名映射 |
| `info` | `load: outbound hk: changed, resetting forwarded connections` | 出站被删除，或其端口、所有者、网卡、标记、路由表改变，局域网设备的相关连接将断开 |
| `info` | `load: loaded 28 programs` | 内核程序加载完成 |
| `info` | `dns: listening on port 42306, UDP and TCP, cache size 4096` | DNS 转发已启动 |
| `info` | `load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 1` | 已修改系统设置，停止时还原 |
| `info` | `net: IPv4 rule priority 900 fwmark 0x1 lookup 100: added` | 已添加策略路由规则或路由。删除时为 `removed` |
| `debug` | `net: IPv6 route local default dev lo table 100: File exists` | 规则或路由已存在 |
| `debug` | `net: IPv4 route any/0 router none metric 0 table 101: added` | 已添加指定网卡出站的路由 |
| `info` | `units: found 2 cgroups of 3 units` | `unit()` 已匹配到运行中的单元 |
| `debug` | `units: /sys/fs/cgroup/system.slice/nginx.service` | 匹配的每个 cgroup |
| `debug` | `load: /run/bpfroute/bpf/links/connect4: attached` | 内核程序已挂载 |
| `debug` | `load: /run/bpfroute/bpf/links/connect4: program replaced` | 内核程序已更新 |
| `info` | `load: startup finished, accepting outgoing connections` | 已解除 `not-ready` 限制 |
| `info` | `load: /run/bpfroute/bpf/links/unix_connect: detached` | 已卸载新配置不需要的程序 |
| `info` | `load: attached 28 links, 27 reused` | 所有内核程序挂载完成 |
| `info` | `shadowsocks: server ready: main, proton` | 服务端已开始监听 |
| `info` | `shadowsocks: client ready: main, hk` | 客户端已开始监听 |
| `info` | `shadowsocks: outbound hk: server vps-hk resolved to 203.0.113.1 by /etc/hosts` | 从 `/etc/hosts` 获得服务器地址 |
| `info` | `shadowsocks: outbound hk: server vps.example.com not in /etc/hosts, client resolves it through direct` | 服务器域名不在 `/etc/hosts` 中，通过 `server_resolver` 指定的出站解析 |
| `info` | `shadowsocks: client hk: server vps.example.com resolved to 2001:db8::1, 203.0.113.1` | 服务器域名首次解析成功、地址改变，或解析失败后恢复 |
| `warning` | `shadowsocks: server phone: failed to listen on 192.0.2.7:10000: Cannot assign requested address, retrying every 1 s` | 入站的监听地址尚不可用 |
| `info` | `ready` | 启动完成，新配置已生效 |
| `info` | `monitor: listening on http://127.0.0.1:7799` | 监控页面已启动 |
| `warning` | `monitor: failed to open /var/lib/bpfroute/ipinfo_lite.mmdb: No such file or directory, GeoIP data unavailable` | 无法读取 GeoIP 数据库，不显示 AS 和国家/地区 |

启动失败时，最后一条日志为 `err`，包含失败的步骤和原因。配置错误包含文件名和行号，例如：

```
config: /etc/bpfroute/bpfroute.conf:25: unknown type 'x', expected direct, tproxy, shadowsocks
```

## 网络接口

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `net: eth0: attached as uplink` | 开始处理外网接口 |
| `info` | `net: wlan0: attached as LAN interface` | 开始处理 `lan` 中的接口 |
| `info` | `net: wg0: attached as layer 3 uplink` | 开始处理没有链路层首部的接口，如 WireGuard |
| `info` | `net: wlan0: not present, waiting for it` | `lan` 或 `oifname` 中的接口尚不存在 |
| `info` | `net: eth77: renamed from eth7` | 接口已重命名 |
| `info` | `net: eth7: removed` | 接口已删除 |
| `info` | `net: vcan0: unsupported link type 280, ignoring` | 不支持的接口类型 |
| `warning` | `net: wg0: in lan but not an Ethernet device, not routing its traffic` | `lan` 中的接口不是以太网类型，不处理其流量 |
| `warning` | `net: eth9: more than 256 interfaces, ignoring` | 接口数量超过上限 |
| `warning` | `net: eth9: failed to attach: Numerical result out of range, retrying every 5 s` | 无法在接口上挂载内核程序 |
| `info` | `net: outbound proton: using wg0, 10.2.0.2, 2a07:b944::2:2` | 指定的网卡可用，或其地址改变。缺少地址时显示 `no IPv6 address` |
| `warning` | `net: outbound proton: wg0 is down, rejecting connections` | 指定的网卡不可用，恢复前相关连接失败 |
| `warning` | `net: outbound proton: no IPv4 default route through eth1` | `main` 表中没有经该网卡的默认路由 |
| `warning` | `net: outbound proton: rp_filter of wg0 is 1, replies to LAN hosts will be dropped` | 网卡启用了严格的反向路径过滤，局域网设备收不到响应，见[指定网卡](configuration.md#指定网卡) |
| `info` | `net: outbound proton: closed 2 connections` | 已断开使用旧配置的连接 |
| `warning` | `net: outbound proton: failed to list sockets: Cannot allocate memory` | 无法断开使用旧配置的连接，这些连接不能再发送数据 |

## 运行

### 路由和内核表

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `notice` | `net: IPv4 rule priority 900 fwmark 0x1 lookup 100: was removed, restored` | 规则或路由被其他程序删除，已恢复 |
| `warning` | `net: IPv6 route local default dev lo table 100: failed to add: Network is down, retrying every 5 s` | 无法添加规则或路由 |
| `notice` | `net: netlink receive buffer overrun, reading everything again` | 网络变化过于频繁，已重新读取全部状态 |
| `warning` | `net: IPv4 route any/0 router none metric 0 table 101: failed to remove: Device or resource busy` | 无法删除规则或路由 |
| `warning` | `net: more than 4096 local addresses, ignoring the rest` | 本机 IP 地址数量超过上限 |
| `warning` | `net: more than 64 networks in lan, ignoring the rest` | `lan` 接口的网段数量超过上限，超出的网段无法访问指定网卡的地址 |
| `warning` | `net: more than 512 routing rules, ignoring the rest` | 策略路由规则数量超过上限 |
| `warning` | `net: more than 256 routes of an outbound, ignoring the rest` | 经指定网卡的路由数量超过上限 |
| `notice` | `sweep: map lan_flows: full, evicted 32768 oldest entries` | 表已满，已淘汰占用最多的程序或设备的最旧记录 |
| `warning` | `sweep: map lan_flows: failed to read: Operation not permitted, retrying in 60 s` | 无法读取表 |
| `warning` | `sweep: map lan_flows: failed to delete entries: Operation not permitted, retrying in 60 s` | 无法删除表中的记录 |
| `warning` | `sweep: map lan_flows: failed to check for idle connections: Operation not permitted, retrying in 60 s` | 无法检查空闲连接 |
| `warning` | `load: map uplinks: failed to update: Cannot allocate memory` | 无法更新表 |
| `warning` | `net: failed to delete connection tracking entry: Operation not permitted` | 设备的流改变出站后，无法删除内核的连接跟踪记录，这条流可能一直不通 |
| `warning` | `load: failed to iterate over sockets: Cannot allocate memory` | 无法识别代理的 UDP 套接字，发往该代理的 UDP 流量可能失败 |

### DNS

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `warning` | `dns: failed to record address: Cannot allocate memory` | 无法记录域名映射，`domain()` 不匹配该 IP 地址 |
| `notice` | `dns: domain conflict: www.example.com and reddit.com share 151.101.1.140, queried by firefox` | 两个域名解析到同一个 IP 地址，且匹配不同的规则。第一个是刚查询的域名，见 [`must`](configuration.md#must) |
| `warning` | `dns: outbound main: resolver 1.1.1.1:53 not responding` | DNS 服务器 5 秒内未响应，后续查询使用下一个服务器 |
| `warning` | `dns: outbound main: failed to reach resolver 1.1.1.1:53: no proxy is listening on TCP and UDP port 1080` | 无法连接 DNS 服务器，原因可能是代理未运行、指定的网卡不可用或连接被拒绝 |
| `info` | `dns: outbound main: resolver 1.1.1.1:53 responding again` | DNS 服务器已恢复 |
| `warning` | `dns: failed to fork TCP worker: Resource temporarily unavailable` | 无法处理 TCP 查询 |
| `warning` | `failed to watch descriptor: No space left on device` | 无法处理 DNS 查询，epoll 监视数量达到上限 |
| `warning` | `dns: TCP worker terminated by signal SIGSYS` | TCP 查询的处理进程异常退出 |

### 子进程

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `warning` | `monitor: terminated by signal SIGKILL, restarting in 5 s` | 监控进程异常退出，不影响分流 |
| `err` | `monitor: exited with status 1, not restarting` | 监控进程启动后 10 秒内退出，不再重启 |
| `warning` | `shadowsocks: server: terminated by signal SIGKILL, restarting in 1 s` | Shadowsocks 进程异常退出。客户端退出期间，使用该出站的连接失败 |
| `warning` | `shadowsocks: client: exited with status 1, restarting in 5 s` | Shadowsocks 进程启动后 10 秒内退出，原因见上一条日志 |
| `warning` | `shadowsocks: client: failed to start: Resource temporarily unavailable, retrying in 5 s` | 无法启动子进程 |

### Shadowsocks 服务器地址

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `shadowsocks: outbound hk: server vps-hk changed to 2001:db8::1 by /etc/hosts` | `/etc/hosts` 中的服务器地址已改变 |
| `info` | `shadowsocks: outbound hk: server vps.example.com no longer in /etc/hosts, client resolves it through direct` | 服务器域名已从 `/etc/hosts` 中删除，改为通过 DNS 解析 |
| `warning` | `shadowsocks: outbound hk: server vps-hk no longer in /etc/hosts, keeping 203.0.113.1` | 服务器域名已从 `/etc/hosts` 中删除，且未设置 `server_resolver`，继续使用原地址 |
| `warning` | `shadowsocks: failed to pass server addresses to client: Resource temporarily unavailable` | 客户端未收到新的服务器地址，继续使用原地址 |
| `warning` | `shadowsocks: client hk: failed to resolve server vps.example.com: no answer` | 服务器域名连续 30 秒无法解析，使用该出站的连接失败 |
| `warning` | `shadowsocks: client hk: failed to resolve server vps.example.com: no such name, keeping 203.0.113.1` | 服务器域名连续 30 秒无法解析，继续使用原地址 |

`failed to resolve server` 的原因：

| 级别 | 原因 | 说明 |
| --- | --- | --- |
| `warning` | `no answer` | 所有 DNS 服务器均未响应 |
| `warning` | `no such name` | 域名不存在（NXDOMAIN） |
| `warning` | `no address record` | 域名没有 A 或 AAAA 记录 |
| `warning` | `resolver reported an error` | DNS 服务器返回错误，如 SERVFAIL 或 REFUSED |
| `warning` | `no usable address` | 响应中只有回环等不可用的地址 |
| `warning` | `no resolver reachable` | 无法连接任何 DNS 服务器 |

## Shadowsocks 服务端

### 被拒绝的请求

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `shadowsocks: server phone: refused connection from 198.51.100.7:51234: authentication failed` | TCP 连接被拒绝并重置 |
| `info` | `shadowsocks: server phone: dropped packet from 198.51.100.7:51234: authentication failed` | UDP 包被丢弃，不响应 |

原因：

| 级别 | 原因 | 说明 |
| --- | --- | --- |
| `info` | `truncated header` | 数据长度小于请求头 |
| `info` | `authentication failed` | 密钥不匹配，或不是 Shadowsocks 请求 |
| `info` | `timestamp predates replay history by 2 s` | 时间戳早于服务端重启前收到的最新请求，无法排除重放。常见于重启后，客户端会自动重连 |
| `notice` | `timestamp is behind local clock by 45 s` | 客户端时间比服务器慢 30 秒以上 |
| `notice` | `timestamp is ahead of local clock by 45 s` | 客户端时间比服务器快 30 秒以上 |
| `notice` | `salt already used` | 重放的 TCP 请求，包括已过期的请求 |
| `info` | `packet ID already used or too old` | 重复或过旧的 UDP 包 |
| `notice` | `unexpected header type` | 请求和响应类型不符 |
| `notice` | `invalid header length` | 请求头长度错误 |
| `notice` | `variable-length header authentication failed` | 请求头的可变部分无法解密 |
| `notice` | `neither payload nor padding` | 请求既没有数据也没有填充，不符合 SIP022 3.1.3 |
| `notice` | `invalid address` | 目的地址格式错误 |
| `info` | `destination is an address of this host` | 目的地址是服务器本机的回环、链路本地等地址 |
| `warning` | `out of memory` | 服务器内存不足 |

### 重放检测

TCP 请求因时间戳或重放被拒绝时，日志包含更多信息：

```
timestamp is behind local clock by 62 s, salt not received in the last 36012 s, 5 SYN-ACK retransmissions
salt already used, first received 61 s ago
```

Shadowsocks 2022 的每个请求使用不同的随机盐（SIP022 3.1.3），相同的盐出现两次即为重放。

| 日志 | 结论 |
| --- | --- |
| `salt already used` | 重放。日志中的地址是重放请求的来源 |
| `salt not received in the last N s`，N 比时间差多 30 以上，且有 4 次以上 `SYN-ACK retransmissions` | 请求延迟到达，通常由客户端网络中断引起 |
| `salt not received in the last N s`，N 比时间差多 30 以上，且 `SYN-ACK retransmissions` 少于 4 次 | 无法确定。如果每次连接都出现，且时间差相近，通常是客户端时间不准确 |
| `salt not received in the last N s`，N 较小 | 无法确定。服务端记录的时间不足以判断 |

`SYN-ACK retransmissions` 为内核重传 SYN-ACK 的次数。UDP 请求没有这些信息。

### 客户端地址

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `notice` | `shadowsocks: server phone: authenticated connection from 198.51.100.7:51234: address not seen in the last 36012 s` | 新的客户端地址通过 TCP 验证 |
| `notice` | `shadowsocks: server phone: authenticated packet from 198.51.100.7:51234: address not seen in the last 36012 s` | 新的客户端地址通过 UDP 验证 |

客户端使用新的地址通过验证时记录一条。如果该地址不属于你的设备，说明密钥可能已泄漏，应更换密钥。

- 每个服务端分别记录最近使用的 256 个地址，重启服务后重新记录。
- 客户端启用 IPv6 隐私扩展（RFC 8981）时，地址会定期改变，每次改变都会记录。
- UDP 的来源地址可以伪造，应以 TCP 日志为准。

## Shadowsocks 客户端

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `warning` | `shadowsocks: client main: rejected response from 203.0.113.9:8443: authentication failed` | TCP 响应无效，该出站不可用 |
| `info` | `shadowsocks: client main: dropped response from 203.0.113.9:8443: authentication failed` | UDP 响应无效，已丢弃 |

除[服务端的原因](#被拒绝的请求)外，还包括：

| 级别 | 原因 | 说明 |
| --- | --- | --- |
| `info` | `response before request` | 在发送请求前收到响应 |
| `info` | `response to another request` | 响应与请求不对应 |
| `info` | `unknown client session ID` | UDP 会话未知 |
| `info` | `more than two server sessions` | 服务器在一分钟内重启了两次 |

## Shadowsocks 连接和系统错误

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `warning` | `shadowsocks: client main: failed to connect to 203.0.113.9:8443: Connection refused` | 无法连接服务器 |
| `debug` | `shadowsocks: server phone: failed to connect to www.example.com: Connection refused` | 服务端无法连接客户端请求的地址 |
| `debug` | `shadowsocks: server phone: failed to resolve www.example.com: no such name` | 服务端无法解析客户端请求的域名 |
| `warning` | `handshake: failed to pass connection to client: Resource temporarily unavailable` | 无法将新连接交给客户端，程序重传 SYN 时重试 |
| `warning` | `handshake: failed to send packet: Network is down` | 无法重新发送 SYN 或发送 RST，程序重传 SYN 时重试 |
| `warning` | `shadowsocks: client main: failed to bind source address 8.8.8.8:53: Permission denied` | 无法将 UDP 响应发送给程序 |
| `warning` | `shadowsocks: more than 16384 UDP sessions, refusing new ones` | UDP 会话数量达到上限 |
| `warning` | `shadowsocks: failed to create UDP session: Too many open files` | 文件描述符或内存不足 |
| `warning` | `shadowsocks: failed to accept connection: Too many open files, retrying in 1 s` | 文件描述符不足 |
| `warning` | `shadowsocks: failed to create TCP socket: Too many open files` | 文件描述符不足 |
| `warning` | `shadowsocks: failed to create DNS socket: Too many open files` | 文件描述符不足 |
| `warning` | `shadowsocks: failed to watch descriptor: No space left on device` | epoll 监视数量达到上限 |
| `warning` | `shadowsocks: /etc/resolv.conf: invalid nameserver address 'localhost', ignoring` | `/etc/resolv.conf` 中的地址无效 |
| `warning` | `shadowsocks: failed to declare origin: Operation not permitted` | 内核拒绝了流量来源信息，相应流量未发送 |
| `warning` | `shadowsocks: failed to look up neighbour: No buffer space available` | 无法获取设备的 MAC 地址，改用 IP 地址识别 |
| `warning` | `shadowsocks: failed to set socket option 6/1: Invalid argument` | 内核不支持该套接字选项 |

## 停止

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `received SIGTERM, shutting down, programs still attached` | 重启服务或关机。内核程序继续运行 |
| `info` | `received SIGINT, shutting down` | 停止服务 |
| `warning` | `failed to close connection: Operation not permitted` | 关机时无法断开内置服务端的客户端 |
| `info` | `load: detached 28 links` | 内核程序已卸载 |
| `warning` | `load: /proc/sys/net/ipv4/conf/lo/accept_local: failed to set to 0: Permission denied` | 无法还原系统设置 |
