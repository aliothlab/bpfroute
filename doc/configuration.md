# 配置参考

配置文件为 `/etc/bpfroute/bpfroute.conf`。修改后先检查，再重启服务：

```bash
sudo bpfroute check && sudo systemctl restart bpfroute
```

## 文件结构

配置分为六段，按下表的顺序书写，每段最多出现一次。`outbound` 和 `route` 必填。

| 段 | 内容 |
| --- | --- |
| [`global`](#global) | 全局选项 |
| [`inbound`](#inbound) | Shadowsocks 服务端 |
| [`outbound`](#outbound) | 出站 |
| [`set`](#set) | IP 集合和域名集合 |
| [`dns`](#dns) | DNS 规则 |
| [`route`](#route) | 路由规则 |

每行一条语句，`#` 之后为注释：

| 语法 | 用于 |
| --- | --- |
| `名称 { … }` | 段、入站、出站、集合、规则块 |
| `选项 = 值[, 值]` | `global`、`inbound`、`outbound` |
| `条件(值[, 值]) -> 动作` | `dns`、`route` |

已定义但未被引用的出站或集合视为错误。

## global

```
global {
	log-level = info
	not-ready = reject
	lan       = wlan0, ve-*
	dns-cache = 4096
	mark {
		tproxy = 1
		direct = 2
		hijack = 4
	}
	rule {
		priority = 900
		table    = 100
	}
	monitor {
		address = 127.0.0.1
		port    = 7799
		geoip   = ipinfo_lite.mmdb
	}
}
```

| 选项 | 说明 | 默认 |
| --- | --- | --- |
| `log-level` | 日志级别：`err`、`warning`、`notice`、`info`、`debug` | `info` |
| `not-ready` | 设为 `reject` 时，bpfroute 首次加载成功之前，本机不能发起连接 | 直连 |
| `lan` | 需要分流的局域网接口，如热点和容器网桥，最多 16 个。接口须启用 IP 转发 | 不处理转发流量 |
| `dns-cache` | [DNS 缓存](#缓存)的条数，1 到 65536 | 不缓存 |
| `mark` | [防火墙标记](#防火墙标记) | 见下文 |
| `rule` | bpfroute 添加的策略路由：`priority` 为优先级，`table` 为路由表编号 | 无 |
| `monitor` | [监控页面](operation.md#监控页面)。`address` 只能是回环地址，`geoip` 为 GeoIP 数据库的绝对路径或相对于 `/var/lib/bpfroute/` 的路径，可省略 | 不启用 |

使用代理出站时，`mark.tproxy`、`rule.priority` 和 `rule.table` 必填。使用[指定网卡](#指定网卡)时，`rule.priority` 必填。

`lan` 中的接口名可以用 `*` 结尾，匹配所有以此开头的接口，包括之后新增的接口。通配符不能匹配外网接口，否则外部发往本机 53 端口的查询也会被接管。例如 `ve*` 还会匹配 Docker 的 `veth…`，应写为 `ve-*`。

### 防火墙标记

bpfroute 为经过它的流量设置标记，供防火墙规则使用。三个标记的值不能相同。

| 标记 | 流量 |
| --- | --- |
| `mark.tproxy` | 交给代理的流量 |
| `mark.direct` | 局域网设备的直连流量，省略时不标记 |
| `mark.hijack` | 局域网设备被接管的 DNS 查询，省略时不标记 |

如果防火墙的 `input` 链默认丢弃，需要放行 `mark.tproxy` 和 `mark.hijack`。以下规则还限制局域网设备只能转发由 bpfroute 判定为直连的流量：

```
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif lo accept
		meta mark { 1, 4 } accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		iifname { "wlan0", "ve-*" } meta mark 2 accept
	}
}
```

## inbound

每个入站是一个 Shadowsocks 2022 服务端，同时监听 TCP 和 UDP。连入设备的流量按 `route` 分流。

```
inbound {
	phone {
		type = shadowsocks
		port = 10000
		key  = phone.key
	}
}
```

| 选项 | 说明 |
| --- | --- |
| `type` | `shadowsocks`，加密方法为 `2022-blake3-aes-256-gcm` |
| `port` | 监听端口 |
| `address` | 监听地址，最多 8 个。`0.0.0.0` 表示所有 IPv4 地址，`::` 表示所有 IPv6 地址。默认监听全部 IPv4 和 IPv6 地址 |
| `key` | 密钥文件的绝对路径，或相对于 `/etc/bpfroute/` 的路径 |

密钥文件的内容是 32 字节密钥的 Base64 编码，与其他 Shadowsocks 2022 实现的 `password` 相同。文件必须属于 root，且其他用户不能读写。生成密钥：

```bash
sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/bpfroute/phone.key'
```

防火墙需要放行监听端口的 TCP 和 UDP。客户端与服务端的时间相差不能超过 30 秒。

## outbound

最多 32 个出站。所有类型都有以下选项：

| 选项 | 说明 |
| --- | --- |
| `type` | [`direct`](#direct)、[`shadowsocks`](#shadowsocks) 或 [`tproxy`](#tproxy) |
| `dns` | 使用该出站的域名由哪些 DNS 服务器解析，最多 4 个。格式为 `地址`、`地址:端口` 或 `[IPv6 地址]:端口`。`none` 表示拒绝查询 |

一个 DNS 服务器无响应或不可达时，改用列表中的下一个。在只有 IPv6 的网络中使用时，列表需要包含 IPv6 地址。

### direct

直连：

```
direct {
	type = direct
	dns  = 127.0.0.53
}
```

`dns` 为 `127.0.0.53`（systemd-resolved）时，需要在 `route` 中添加 `skuid(systemd-resolve) -> direct`，否则 systemd-resolved 的上游查询会形成循环。

#### 指定网卡

从指定的网卡直连，例如 WireGuard：

```
wireguard {
	type    = direct
	oifname = wg0
	mark    = 8
	table   = 101
	dns     = 10.2.0.1
}
```

| 选项 | 说明 |
| --- | --- |
| `oifname` | 网卡名，不能是 `lo` 或 `lan` 中的接口 |
| `mark` | 该出站的防火墙标记，不能与其他标记相同 |
| `table` | 该出站的路由表编号，由 bpfroute 管理，不能与其他路由表相同 |

三个选项须同时设置，`dns` 不能是回环地址。bpfroute 占用 `rule.priority` 和下一个优先级。

网卡不存在、未启用或没有对应协议的 IP 地址时，连接失败并返回 `ENETUNREACH`；网卡恢复后自动可用。

系统需要满足以下条件：

- **路由**：该网卡不能是系统的默认路由。使用 systemd-networkd 配置 WireGuard 时，`.netdev` 中不设置 `RouteTable=`，`.network` 中只设置 `Address=`。以太网卡使用 `main` 表中经该网卡的路由。
- **反向路径过滤**：该网卡的 `rp_filter` 不能为 1。防火墙中有 `fib saddr . iif oif missing drop` 规则时，需要先放行该网卡。
- **地址转换**：局域网设备使用该出站时，防火墙需要放行出站标记并进行源地址转换：

  ```
  table inet filter {
  	chain forward {
  		type filter hook forward priority filter; policy drop;
  		ct state established,related accept
  		iifname "wlan0" meta mark { 2, 8 } accept
  	}
  }
  table inet nat {
  	chain postrouting {
  		type nat hook postrouting priority srcnat;
  		oifname "wg0" masquerade
  	}
  }
  ```

### shadowsocks

使用内置的 Shadowsocks 2022 客户端：

```
proxy {
	type            = shadowsocks
	server          = vps.example.com
	server_port     = 8443
	server_resolver = direct
	key             = proxy.key
	port            = 34685
	dns             = 1.1.1.1
}
```

| 选项 | 说明 |
| --- | --- |
| `server` | 服务器的 IP 地址或域名 |
| `server_port` | 服务器端口 |
| `server_resolver` | 使用哪个直连出站的 `dns` 解析服务器域名。`server` 是 IP 地址，或域名在 `/etc/hosts` 中时可省略 |
| `key` | 密钥文件，同 [`inbound`](#inbound) |
| `port` | 客户端在本机监听的端口，不能与其他出站相同 |

客户端到服务器的流量使用第一个未设置 `oifname` 的直连出站，无需添加规则。

服务器域名的解析方式：

- **`/etc/hosts`**：优先使用。同一域名有多行时使用第一行，保存文件后立即生效。
- **DNS**：不在 `/etc/hosts` 中的域名通过 `server_resolver` 解析，并按 TTL 更新，间隔为 30 秒到 5 分钟。有 IPv6 路由时使用 IPv6 地址，否则使用 IPv4 地址。解析失败时继续使用原地址。

服务器地址变化后，新的 TCP 连接和所有 UDP 会话使用新地址，已建立的 TCP 连接保持不变。

`bpfroute check` 不解析域名。域名有误时，错误记录在日志中。

### tproxy

将流量交给本机的透明代理：

```
proxy {
	type  = tproxy
	port  = 34684
	owner = proxy
	dns   = 1.1.1.1
}
```

| 选项 | 说明 |
| --- | --- |
| `port` | 代理监听的 TPROXY 端口。代理须监听 `[::]`，同时接收 IPv4 和 IPv6 |
| `owner` | 运行代理的用户。设置后，其他用户的程序监听该端口时不会收到流量 |

建议设置 `owner`，否则代理未运行时，任何本机用户都可以监听该端口并接收流量。

## set

```
set {
	ipset private {
		10.0.0.0/8 192.168.0.0/16
		fc00::/7
	}
	ipset cn {
		file(cn.ip)
	}
	domain cn {
		file(cn.domain)
	}
	domain reddit {
		reddit.com redd.it
	}
}
```

| 集合 | 元素 |
| --- | --- |
| `ipset` | IP 地址或 CIDR |
| `domain` | 域名，同时匹配其所有子域名 |

元素以空白分隔。`file()` 从文件读取，每行一个元素，路径为绝对路径或相对于 `/var/lib/bpfroute/` 的路径。文件更新后需要重启服务。

在规则中用 `@名称` 引用集合。`ipset` 和 `domain` 可以同名。

## dns

`dns` 决定哪些 DNS 查询由 bpfroute 接管：

```
dns {
	proc(resolvectl)                              -> pass
	unix(/run/systemd/resolve/io.systemd.Resolve) -> reject
	skuid(systemd-resolve)                        -> pass
	dport(53)                                     -> hijack
}
```

规则从上到下匹配，使用第一条匹配的规则。没有匹配的规则时为 `pass`。

| 动作 | 说明 |
| --- | --- |
| `hijack` | 接管查询。按 `route` 为查询的域名选择出站，并由该出站的 `dns` 解析。出站为 `reject` 或 `dns = none` 时返回 REFUSED |
| `pass` | 不接管，按普通流量处理 |
| `reject` | 拒绝连接 Unix 套接字，只能用于 `unix()` |

省略 `dns` 段时不接管任何查询，也不能使用 `domain()` 条件。

### systemd-resolved

Arch Linux 默认由 systemd-resolved 代替程序查询 DNS，因此 bpfroute 无法得知查询来自哪个程序。上面的示例解决了这个问题：

1. `unix() -> reject` 禁止程序连接 systemd-resolved 的套接字，glibc 随后按 `/etc/resolv.conf` 直接发送 DNS 查询。
2. `dport(53) -> hijack` 接管这些查询。
3. 两条 `pass` 规则使 `resolvectl` 和 systemd-resolved 的上游查询不受影响。

`unix()` 需要内核启用 BPF LSM，Arch Linux 的内核默认启用。以下命令的输出应包含 `bpf`：

```bash
cat /sys/kernel/security/lsm
```

`unix()` 只对本机程序生效，不影响容器。通过 D-Bus 使用 systemd-resolved 的程序也不受影响，其连接无法匹配 `domain()`。

### 缓存

`dns-cache` 为每个出站分别缓存 UDP 查询的响应，缓存时间由 TTL 决定。以下响应不缓存：

- 来自回环地址上的 DNS 服务器，如 systemd-resolved
- 带有 EDNS 选项的查询
- TTL 为 0、被截断或出错的响应

缓存已满时淘汰最久未使用的条目。`bpfroute flush` 和重启服务会清空缓存。

## route

```
route {
	skuid(systemd-resolve)    -> direct
	unit(steam.slice)         -> hk
	iifname(ve-*) {
		smac(02:00:00:00:00:01) -> wireguard
		dport(853)              -> reject
	}
	domain(@reddit)           -> hk(must)
	daddr(@private)           -> direct
	domain(@cn) || daddr(@cn) -> direct
	final                     -> proxy
}
```

规则从上到下匹配，使用第一条匹配的规则。动作为出站名称或 `reject`。`final` 匹配所有剩余流量，必须是最后一条规则。

连接的出站在建立时确定，之后不再改变。

### 条件

| 条件 | 匹配内容 | 适用于 |
| --- | --- | --- |
| `skuid(用户)` | 用户名或 UID | 本机程序 |
| `skgid(用户组)` | 用户组名或 GID | 本机程序 |
| `proc(程序名)` | 可执行文件名，不含路径，最长 63 字节 | 本机程序 |
| `unit(单元)` | systemd 单元及其下级单元，使用完整名称，如 `steam.slice` | 本机程序 |
| `iifname(接口)` | 流量进入的接口，须包含在 `lan` 中，支持 `*` 结尾 | 局域网设备 |
| `inbound(名称)` | 设备连入的 `inbound` | 入站设备 |
| `smac(MAC)` | 来源 MAC 地址 | 局域网设备、入站设备 |
| `saddr(地址, @集合)` | 来源 IP 地址或 CIDR | 局域网设备、入站设备 |
| `daddr(地址, @集合)` | 目的 IP 地址或 CIDR | 全部 |
| `dport(端口, 起始-结束)` | 目的端口 | 全部 |
| `proto(协议)` | `tcp`、`udp` 或 `stun` | 全部 |
| `domain(域名, @集合)` | 域名及其子域名，见[域名匹配](#域名匹配) | 全部 |
| `unix(路径)` | 程序连接的 Unix 套接字，只能用于 `dns` | 本机程序 |

说明：

- `skuid()`、`skgid()`、`proc()` 和 `unit()` 使用创建套接字时的信息。
- `proc()` 匹配脚本的解释器，如 `python3.14`，而不是脚本名。
- 入站设备与本机在同一网络时，`smac()` 才有效。
- `unit()` 按名称匹配，也匹配用户会话中的同名单元。
- `smac()`、`proc()` 和 `unit()` 可以被伪造，不应作为安全边界。
- 一条规则不能同时使用本机程序的条件和设备的条件，也不能同时使用 `iifname()` 和 `inbound()`。

### 组合条件

一个条件中的多个值满足任意一个即可。多个条件用 `&&`（与）和 `||`（或）连接，`&&` 优先于 `||`。可以用括号改变优先级，括号不能嵌套：

```
proc(steam) && proto(udp)                       -> direct
(domain(@cn) || daddr(@cn)) && proto(stun)      -> reject
```

多条规则有共同条件时，可以写成规则块。规则块不能嵌套：

```
iifname(wlan0) {
	dport(853) -> reject
	final      -> direct
}
```

规则块内没有匹配的规则时，继续匹配块之后的规则。规则块内的 `final` 匹配符合块条件的所有剩余流量。

`dns` 和 `route` 各自最多 256 条规则，含 `||` 的规则按展开后的条数计算。全部规则最多使用 64 个不同的条件，带 `must` 的 `domain()` 计为两个。

### 域名匹配

bpfroute 记录被接管的查询返回的 IP 地址，并在建立连接时根据目的 IP 判断域名。记录按来源区分，不同程序和设备互不影响：

| 来源 | 区分方式 |
| --- | --- |
| 本机程序 | 进程。该进程未查询过时，使用同一单元中同名程序最近一次的记录 |
| 局域网设备 | MAC 地址 |
| 入站设备 | MAC 地址；来自其他网络时，使用 IPv4 地址或 IPv6 地址的前 64 位 |

以下连接无法匹配 `domain()`：

- 使用内置加密 DNS（DoH、DoT）的程序
- 直接连接 IP 地址，或域名在 `/etc/hosts` 中
- 域名由其他程序代为查询

这些连接可以用 `daddr()` 或 `unit()`、`skuid()`、`smac()` 等来源条件匹配。

### must

多个域名可能解析到同一个 IP 地址，常见于使用同一 CDN 的网站。默认使用来源最近一次查询的域名。如果某个域名必须使用指定出站，在出站后添加 `(must)`：

```
domain(reddit.com)             -> hk(must)
domain(hltv.org) && dport(443) -> proxy(must)
domain(@cn)                    -> direct
```

来源查询过 `reddit.com` 后，它到该 IP 地址的连接始终匹配 `reddit.com`，不受之后其他查询的影响。使用同一 IP 地址的其他网站也会使用该出站。

- `must` 只能用于包含 `domain()` 的规则。
- 带 `must` 的域名规则必须位于其他域名规则之前。
- 多条 `must` 规则匹配同一 IP 地址时，使用第一条。
- 记录保留到执行 `bpfroute flush`，或因记录已满被淘汰。

`bpfroute stat` 中的 `domain_conflict` 是发生冲突的次数。查看冲突的域名：

```bash
journalctl -t bpfroute -g 'domain conflict'
```

### WebRTC

`proto(stun)` 匹配第一个包为 STUN 的 UDP 流量，可用于识别 WebRTC。以下规则拒绝到中国大陆的 WebRTC，其余到中国大陆的流量直连：

```
domain(@cn) || daddr(@cn) {
	proto(stun) -> reject
	final       -> direct
}
```

`domain(@cn)` 匹配 STUN 和 TURN 服务器，`daddr(@cn)` 匹配没有域名的点对点连接，两者都需要。

- `proto(stun)` 不能用于 `dns`。
- 出站设置了 `oifname` 时，规则须同时包含 `iifname()`。
- 本应使用指定网卡的本机流量，不能再由 `proto(stun)` 规则改到其他出站，否则会被拒绝。
- 通过 TCP 或 TLS 连接 TURN 服务器的流量不匹配，可以按端口拒绝，如 `dport(3478, 5349) && daddr(@cn) -> reject`。
- 入站设备发往本机的流量不匹配。

### 适用范围

| 流量 | 是否分流 |
| --- | --- |
| 本机程序发起的连接 | 是 |
| 从 `lan` 接口进入并转发的流量 | 是 |
| 入站设备的流量，包括发往本机的流量 | 是 |
| 从其他接口进入并转发的流量 | 否 |
| 外部发往本机的流量 | 否 |
| ICMP 等非 TCP、UDP 流量 | 否 |

入站设备可以通过 `direct` 访问本机和局域网。需要禁止时，在 `daddr(@private) -> direct` 之前添加：

```
inbound(phone) && daddr(@private) -> reject
```

### reject

| 来源 | 结果 |
| --- | --- |
| 本机程序，TCP | `connect()` 返回 `ECONNREFUSED` |
| 本机程序，UDP | 发送返回 `EPERM` |
| 局域网设备，TCP | 收到 RST |
| 局域网设备，UDP | 收到 ICMP 端口不可达 |
