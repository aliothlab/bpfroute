# 配置

`/etc/bpfroute/bpfroute.conf`。六段，各写一次，顺序固定：

```
global   { 程序自己的设置和它留给系统的接口 }
inbound  { 别的设备连进来的入口 }
outbound { 出站 }
set      { 事先知道的地址集合和域名集合 }
dns      { 哪些 DNS 查询由它接管 }
route    { 哪条流走哪个出站 }
```

三种写法，一行一条，`#` 之后是注释：

| 写法 | 用在 |
| --- | --- |
| `名字 { … }` | 段、出站、集合、`route` 里的一层嵌套 |
| `属性 = 值[, 值]` | `global`、`inbound`、`outbound` |
| `条件(值[, 值]) -> 去向`，几个条件用 `&&`、`\|\|`、`( )` 连起来 | `dns`、`route` |

没有写的就没有：没有内置的出站、集合、端口、默认去向。

## global

```
global {
	not-ready = reject
	lan       = wlan0, vz-nspawn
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
		geoip   = /var/lib/ipinfo/ipinfo_lite.mmdb
	}
}
```

| | 含义 | 不写 |
| --- | --- | --- |
| `not-ready = reject` | 开机后第一次加载完成之前，以及加载失败期间，本机不能发起连接 | 这段时间本机直连 |
| `log-level = 级别` | 日志写到哪一级为止：`err`、`warning`、`notice`、`info`、`debug`，越往后越细，见 README 的“[日志](../README.md#日志)” | `info` |
| `lan = 接口, …` | 把本机当路由器的设备所在的接口（容器网桥、热点）。从这些接口进来、要转发出去的流量按 `route` 走，没有哪条规则匹配就落到 `final`；它们发到 53 端口的查询按 `dns` 走。名字结尾可以写 `*`，和 nftables 一样：`ve-*` 是名字以 `ve-` 开头的每一个接口，以后出现的、改成这样的名字的也算；上联也这样开头的话，它也在内 | 没有 LAN 主机：别的机器经本机转发的流量它一概不碰，照内核和防火墙的规则走 |
| `dns-cache = 条数` | 被接管的查询的答案留多少条（1 到 65536），见“dns”；上游是本机回环地址的不留 | 不留，每次查询都问上游 |
| `mark.tproxy` | 交给代理的包带的标记 | 有 `tproxy`、`shadowsocks` 出站时必须写 |
| `mark.direct` | LAN 主机的直连包带的标记 | 不打标记 |
| `mark.hijack` | LAN 主机被接管的 DNS 查询带的标记 | 不打标记 |
| `rule` | 程序自己装的那条路由规则的优先级和表号：带 `mark.tproxy` 的包查这张表，表里只有一条指向 `lo` 的路由。出站写了 `oifname` 时也要写 `priority`；没有代理出站时不用写 `table` | 同上 |
| `monitor` | 一个网页，实时显示每条连接和每次被接管的查询：谁发起的、去哪、走了哪个出站、是哪条规则定的。`address` 和 `port` 是它监听的地址和端口，都要写，地址只写一个，而且只能是回环地址；`geoip` 是 GeoIP 数据库文件（见 README 的“[监测](../README.md#监测)”；相对路径在 `/var/lib/bpfroute/` 下找），可以不写 | 不启动，内核里也不产生任何事件 |

标记是接口：程序判完的包带着它继续往下走，防火墙用不用、怎么用由你决定。被拒绝的包不在其中：拒绝由程序自己完成（见“route”），包到此为止。防火墙的 input 默认丢弃时，要放行 `mark.hijack` 和 `mark.tproxy`，否则 LAN 主机的 DNS 查询到不了本程序，交给代理的包到不了代理。用 `fib daddr type unicast` 放行后者不够：上联没有 IPv6 的时候，去 IPv6 地址的包不符合它。例子，LAN 主机只有程序判为直连的才转发，没经程序判过的一律出不去：

```
table inet filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname { "wlan0", "vz-nspawn" } meta mark 2 accept
    }
}
```

## inbound

```
inbound {
	phone {
		type = shadowsocks
		port = 10000
		key  = phone.key
	}
}
```

一个入站是一个 Shadowsocks 2022 服务端。连进来的每台设备的流量按 `route` 走，和 `lan` 里的设备一样，不算这个服务端进程的；监测里也是这台设备的。

| | 含义 |
| --- | --- |
| `type` | 只有 `shadowsocks`，加密方法是 `2022-blake3-aes-256-gcm` |
| `port` | 监听的端口，必须写，TCP 和 UDP 都监听。这个端口别的用户不能再绑定 |
| `address` | 监听的地址，可以写几个，用逗号隔开；IPv6 地址不加方括号。`0.0.0.0` 是所有 IPv4 地址，`::` 是所有 IPv6 地址，不包括 IPv4，和系统的 `net.ipv6.bindv6only` 无关。不写就是两族的所有地址，和 `0.0.0.0, ::` 一样 |
| `key` | 密钥文件，相对路径在 `/etc/bpfroute/` 下找。里面是 32 字节的 base64，和别的实现的 `password` 相同；要属于 root，别人不能读写 |

`port` 总是本机监听的端口，`server_port` 总是对方的。两个入站可以用同一个端口，只要没有地址是两边都收的。

以前的 `listen = 10000` 现在写 `port = 10000`；`listen = 192.0.2.1:10000` 写 `address = 192.0.2.1` 和 `port = 10000`。`monitor` 也一样。

做一个密钥：

```bash
sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/bpfroute/phone.key'
```

两端的时钟相差不能超过 30 秒。防火墙要放行这个端口的 TCP 和 UDP。

不写这一段：没有服务端，没有这个进程，内核里也没有为它装入什么。结构、权限、怎样从 shadowsocks-rust 换过来，在 [doc/shadowsocks.md](shadowsocks.md)。

## outbound

```
outbound {
	direct {
		type = direct
		dns  = 127.0.0.53
	}
	main {
		type  = tproxy
		port  = 34684
		dns   = 1.1.1.1, 2606:4700:4700::1111
		owner = ss-local
	}
	hk {
		type            = shadowsocks
		server          = vps.example.com
		server_port     = 8443
		server_resolver = direct
		key             = hk.key
		port            = 34685
		dns             = 1.1.1.1
	}
}
```

| | 含义 |
| --- | --- |
| `type = direct` | 不经代理。可以写明从哪个接口出去，见下面的 `oifname` |
| `type = tproxy` | 交给本机 `port` 上的透明代理，目的地原样保留，TCP 和 UDP |
| `type = shadowsocks` | 自带的 Shadowsocks 2022 客户端：送到 `server` 的 `server_port` 端口，`key` 同 `inbound`，`port` 是它在本机监听的端口。它自己发出的流量走第一个没有写 `oifname` 的 `direct` 出站，不用写规则 |
| `server` | 地址或者名字，见下面 |
| `server_resolver` | `server` 是名字、`/etc/hosts` 里又没有时，用哪个出站的 `dns` 去问它的地址，查询也从那个出站走。写出站的名字，只能是 `type = direct` 的，它的 `dns` 不能是 `none`；写在前面还是后面都一样。`server` 是地址或者在 `/etc/hosts` 里时可以不写 |
| `dns` | 走这个出站的查询由谁回答：地址、`地址:端口`、`[v6]:端口`，可以写几个（前一个不答，或者没有路可走，换下一个；会用到只有 IPv6 的网络时，里面要有 IPv6 地址）；`none` 表示这个出站的查询一律被拒绝 |
| `owner` | `tproxy` 才有：只有这个用户的套接字能成为这个出站 |

不写 `owner` 时，谁在这个端口上监听谁就是代理：代理没在运行的时候，本机任何用户都可以占住端口冒充它。

`server` 写名字时，`/etc/hosts` 里有就用那里的，不查 DNS；没有就去问 `server_resolver` 写的那个出站的 `dns`。

**由 DNS 解析**：地址变了会自己换过去，不用重启。查询直接发出，不经过代理，`dns` 段的规则也不接管它；这条不用写规则。有去 IPv6 的路就用 IPv6 的地址，没有就用 IPv4 的，每次新连接时看。答案到了 TTL 再问，最短 30 秒，最长 5 分钟。问不到时接着用原来的地址；一直问不到，30 秒后日志里写一行警告。`bpfroute check` 不联网，所以域名拼错了它看不出来，看日志。

`dns` 是 `127.0.0.53` 时，systemd-resolved 自己的查询也要能直接出去，`route` 里要有 `skuid(systemd-resolve) -> direct`，否则它们会互相等。想用另一个 DNS，另写一个 `direct` 类型的出站，再填它的名字。

**用 `/etc/hosts` 固定**：想自己定用哪个地址，或者不想让本地网络看见这个域名，就写在那里。有 IPv4 和 IPv6 两个地址时，写两行，用第一行；要换就把另一行挪到前面，或者把第一行注释掉：

```
203.0.113.1   vps.example.com
2001:db8::1   vps.example.com
```

存盘就生效，不用重启。名字或者整个文件被删掉：有 `server_resolver` 就改问 DNS；没有就接着用原来的地址，日志里写一行警告，`bpfroute check` 报错。`server` 写的都是地址时，不读也不监视 `/etc/hosts`。

不管怎样换：已经连着的 TCP 不断，新的走新地址；UDP 立刻换过去，程序的套接字接着用。连不上时不会自己换另一个。

从指定的接口出去，比如 WireGuard：

```
	proton {
		type    = direct
		oifname = wg0
		mark    = 8
		table   = 101
		dns     = 10.2.0.1, 2a07:b944::2:1
	}
```

| | 含义 |
| --- | --- |
| `oifname` | 接口名，和 nftables 的 `oifname` 一样。走这个出站的 TCP、UDP 和 DNS 查询只从它出去。不能是 `lo`，不能是 `lan` 里的 |
| `mark` | 这个出站的包带的标记，不能和别的标记相同 |
| `table` | 程序放这个接口的路由的表，不能和别的表相同，也不要让别的程序往里面写 |

三个要一起写，还要有 `global` 里的 `rule { priority }`：程序用这个优先级和它的下一个。

- 接口不在、停了，或者没有这一族的地址，走这个出站的连接立刻失败（`ENETUNREACH`），不会改走别的接口；好了自动恢复，不用重启。启动时接口还没有不算错误，日志里写一行在等它。对端不通时接口看不出来，连接会超时，一样不改走别处。
- WireGuard 这一类没有二层头的接口，不用给它配路由。以太网接口照用 `main` 表里经它的路由，包括默认路由；默认路由变了跟着变。
- 接口在系统里不要设成默认路由，否则别的直连也从它出去。用 systemd-networkd 时，`.netdev` 里不写 `RouteTable=`，`.network` 里只写 `Address=`。
- LAN 主机的包从接口出去时，来源还是它自己的地址。要防火墙放行它们的标记，再把来源换成接口的（masquerade）：

```
table inet filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname { "wlan0", "vz-nspawn" } meta mark { 2, 8 } accept
    }
}
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "wg0" masquerade
    }
}
```

- 接口的 `rp_filter` 不能是 1（Arch 的默认是 2）；防火墙里按反向路径丢包的规则（`fib saddr . iif oif missing drop`）要先放行这个接口，否则答复进不来。
- 自己绑定了别的接口或者别的接口的地址的套接字，走这个出站时失败。已经连着的 UDP 套接字，不断开就改连到另一个出站的，也失败：内核会留着原来的来源地址。
- `dns` 不能写本机的回环地址：查询会由本机的解析器从别的接口发出去。
- 换配置时去掉或者改动了它，它开着的连接断开；别的出站的不受影响。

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

`ipset` 的元素是地址或前缀，`domain` 的元素是域名（连同它的所有子域名）；元素用空白分隔。`file(路径)` 读一个文件，一行一个元素；相对路径在 `/var/lib/bpfroute/` 下找。两种集合各有各的名字空间，用 `@名字` 引用。

## dns

```
dns {
	proc(resolvectl)                              -> pass
	unix(/run/systemd/resolve/io.systemd.Resolve) -> reject
	skuid(systemd-resolve)                        -> pass
	dport(53)                                     -> hijack
}
```

从上到下第一条匹配的生效，都不匹配就是 `pass`。

| 去向 | |
| --- | --- |
| `hijack` | 这个查询由本程序接管：先按 `route` 给它定出站（来源条件照常，`domain()` 看被查的名字），再转给那个出站的 `dns`；出站是 `reject` 或者 `dns = none` 时回答 REFUSED。答案里的地址会被记下来，之后连这些地址的连接能被 `domain()` 匹配 |
| `pass` | 不接管：这个包按 `route` 当作普通流量走 |
| `reject` | 只和 `unix()` 一起用：本机进程对这个 Unix 套接字的 `connect()` 得到 `ECONNREFUSED` |

不写 `dns` 段：DNS 不被接管，`domain()` 不能用。

上面四行各管一件事：

| 行 | 作用 |
| --- | --- |
| `unix(…) -> reject` | 发行版自带的 `nsswitch.conf`（`hosts:` 里有 `resolve [!UNAVAIL=return]`）下，glibc 不发 53 端口的包，而是经这个套接字把名字交给 systemd-resolved，离开本机的查询全是 systemd-resolved 的，分不出是谁问的。连不上这个套接字时 glibc 按 `nsswitch.conf` 往下走到 `dns`，自己向 `/etc/resolv.conf` 里的地址发 53 端口的查询，这个查询带着发起进程的身份，被下面的 `hijack` 接管 |
| `proc(resolvectl) -> pass` | `resolvectl` 也用这个套接字，写在前面让它照常 |
| `skuid(systemd-resolve) -> pass` | systemd-resolved 自己向上游发的查询不接管（`direct` 的 `dns = 127.0.0.53` 靠它回答） |
| `dport(53) -> hijack` | 其余发到 53 端口的查询，本机的和 `lan` 里的 |

`unix()` 由内核安全模块的钩子 `socket_connect` 执行，只判断本机网络命名空间里的进程；容器里的 systemd-resolved 不受影响。它要求内核启用了 BPF LSM（Arch 的内核是启用的），不满足时程序报错退出，不会悄悄不生效：

```bash
cat /sys/kernel/security/lsm
```

输出里要有 `bpf`。不写 `unix()` 这一行时这个钩子不加载。

`dns-cache`：每个出站各有一份。这次要问的上游是本机的回环地址（`127.0.0.0/8`、`::1`）时不留，也不用留着的，每次都问它：像 systemd-resolved 这样的解析器自己有缓存，网络一变它就清空，这里再留一份，会在它清空之后还给出旧的地址。其余的只留经 UDP 来的、只问一个问题、不带 EDNS 选项的普通查询的答案；键是出站、问题（名字不分大小写）和查询里影响答案的标志位。留多久由答案里最小的 TTL 定；“不存在”的答案要带着区的 SOA 才留，时间再受 SOA 的 minimum 限制；被截断的、出错的、TTL 为 0 的不留。从缓存回答时 TTL 按已经过去的时间减掉，答案里的地址照样记给 `domain()`。条数满了丢掉最久没用的。`bpfroute flush` 连它一起清空，重启服务也清空。

## route

```
route {
	skuid(systemd-resolve) -> direct
	iifname(vz-nspawn) {
		smac(02:00:00:00:00:01) -> proton
		dport(853)              -> reject
	}
	skgid(tproxy-direct)       -> direct
	unit(steam.slice)          -> proton
	proc(steam) && proto(udp)  -> direct
	domain(hltv.org, @reddit)  -> proton
	daddr(@private)            -> direct
	domain(@cn) || daddr(@cn) {
		proto(stun)             -> reject
		final                   -> direct
	}
	final                      -> main
}
```

从上到下第一条匹配的生效。括号里的值是“任一”，`&&` 连起来的条件是“全部”，`||` 连起来的是“任一”。两种写在一起时 `&&` 先结合，要改次序就加括号，括号里面不能再有括号：

| 写法 | 意思 |
| --- | --- |
| `甲 \|\| 乙 && 丙` | 甲成立，或者乙和丙都成立 |
| `(甲 \|\| 乙) && 丙` | 丙成立，并且甲、乙至少一个成立 |

有 `||` 的一行会拆成几条规则，和一条一条写出来完全一样。拆开以后，整个 `route` 至多 256 条，`dns` 也是。

`条件 { … }` 是一个块，只嵌一层：外面的条件成立才看里面的，里面都不匹配就接着往下。块里最后可以写 `final`，外面的条件成立、里面别的都不匹配时就用它，不再往下。整个 `route` 的 `final` 必须有，写在最后。

去向是出站名或 `reject`；有 `domain()` 条件的规则可以写成 `出站(must)`，见“[一个地址属于两个域名](#一个地址属于两个域名)”。

`reject` 由程序自己执行，不经过防火墙：

| 谁 | 得到什么 |
| --- | --- |
| 本机进程 | TCP 的 `connect` 得到 `ECONNREFUSED`，UDP 的发送得到 `EPERM` |
| LAN 主机，TCP | RST |
| LAN 主机，其余（UDP、分片、带 IP 选项的 TCP） | ICMP 端口不可达，来源是本机在该接口上的地址 |

| 条件 | 匹配 | 对谁成立 |
| --- | --- | --- |
| `skuid(用户)` `skgid(组)` | 创建套接字的用户、组 | 本机进程 |
| `proc(名字)` | 进程的可执行文件名（不含目录，最长 63 字节），创建套接字时取 | 本机进程 |
| `unit(单元)` | 进程在这个 systemd 单元里，或在它下面任意一层；写单元的全名（`.service` `.scope` `.slice`），创建套接字时取 | 本机进程 |
| `iifname(接口)` | 流量进来的接口，必须是 `lan` 里的。结尾也可以写 `*`，但不能比 `lan` 里写的更宽 | LAN 主机 |
| `inbound(名字)` | 流量从哪个 `inbound` 进来 | 经 `inbound` 的设备 |
| `smac(MAC)` `saddr(地址, @集合)` | 来源的 MAC、地址。经 `inbound` 的设备，地址是它连进来用的；和本机在同一个网络上时有 MAC | LAN 主机、经 `inbound` 的设备 |
| `daddr(地址, @集合)` | 目的地址 | 都 |
| `dport(端口, 起-止)` `proto(tcp, udp, stun)` | 目的端口、协议；`stun` 是第一个包是 STUN 的 UDP，见“[WebRTC](#webrtc)” | 都 |
| `domain(域名, @集合)` | 被查的名字；连接的目的地址，对连它的程序或 LAN 主机来说，是不是这些名字解析出来的（见“[一个地址属于两个域名](#一个地址属于两个域名)”） | 都 |
| `unix(路径)` | `connect()` 的目标是这个 Unix 套接字；只在 `dns` 里，去向只能是 `reject` 或 `pass` | 本机进程 |

### 一个地址属于两个域名

大型 CDN 上，不同的网站会解析到同一个地址。程序不改答案里的地址，看到的只有真实的地址，所以谁查的就记给谁：LAN 主机按 MAC；经 `inbound` 的设备也按 MAC，从别的网络来的按 IPv4 地址或者 IPv6 地址的前 64 位；本机按进程，这个进程自己没查过时，看同一个程序（同一个单元里、可执行文件同名）的别的进程最近一次查到的。各自以最近一次得到的答案为准，名字不在任何 `domain()` 里也算数。别的程序、别的设备查了什么，对它没有任何影响。

一个域名必须走某个出站，不许同一个地址上的别的域名盖掉它，就在去向后面写 `(must)`：

```
	domain(reddit.com)             -> proton(must)
	domain(hltv.org) && dport(443) -> hk(must)
	domain(@cn)                    -> direct
```

- 谁查过 `reddit.com`、得到了哪个地址，这个地址对谁就一直算 `reddit.com` 的，不管之后又查了什么。代价是同一个地址上别的网站也跟着走 `proton`。
- 几个写了 `must` 的共用一个地址，全都算，写在前面的规则生效，和先查谁无关。
- 写了 `must` 的域名规则要放在所有没写 `must` 的域名规则上面，否则 `bpfroute check` 报错，指出是哪两行。没有 `domain()` 的规则不受限制，不能写 `must`。
- 只对查过的那个进程、程序或设备有效。同一个程序的两个进程，一个两个名字都查过，另一个只查过没写 `must` 的那个：各按各的。
- 不会自己失效。只有 `bpfroute flush`，或者记录满了被挤掉，才不再算。
- 换配置时，查过的名字按新的配置重新算：加上、去掉 `must` 都立刻生效，不用再查一次。
- 整份配置里不同的条件至多 64 个，带 `must` 的 `domain()` 算两个。

- 都没写 `must` 时会判错的：同一个进程先后查了两个共用地址、出站不同的域名，再用手里的旧答案去连前一个。它会走后一个域名的出站，直到它再查一次前一个。`bpfroute stat` 的 `domain_conflict` 数的是这样的一对域名碰上了几次，`journalctl -t bpfroute -g 'domain conflict'` 列出是哪两个、哪个地址、谁问的。
- 算同一个来源的：经同一个外面的代理服务端（比如 ssserver）出去的几部手机；LAN 主机后面还有路由器时，它后面的所有设备。
- 自己和同程序的进程都没有查过的，`domain()` 对它就不成立，按 `daddr()` 和后面的规则走。名字交给别的程序去查的就是这种：不写 `unix(…) -> reject` 时，查询全是 systemd-resolved 的。
- `must` 管的是查过的名字。地址不是经本程序查到的（程序自带的加密 DNS、写死的地址），它不知道是哪个域名。这种也绝对不能走错的，用 `unit()`、`skuid()`、`smac()` 这样的来源条件定死出站。

### WebRTC

浏览器的 WebRTC 每次和一个地址开始通话，发的第一个 UDP 包都是 STUN，不管在哪个端口。`proto(stun)` 看的就是这条流的第一个包的内容：普通的 QUIC、游戏、DNS 不会被它当成 WebRTC。上面例子里的块拒绝去国内的 WebRTC，别的去国内的直连；去国外的 WebRTC 没有规则特意写它，和普通流量一样往下匹配。块外面的两个条件都要有：

| 只写 | 拒绝 | 漏掉 |
| --- | --- | --- |
| `domain(@cn)` | 域名在 `@cn` 里的 STUN、TURN 服务器，地址在国外也算 | 点对点的对方：它只有地址，没有域名 |
| `daddr(@cn)` | 地址在国内的，不管有没有域名 | 域名在 `@cn` 里、地址在国外的服务器 |

- 有 `must` 的域名规则时，这个块写在它们下面：没写 `must` 的 `domain()` 不能放在它们上面。
- 要整个直连的程序，把它自己的规则（`skgid()`、`unit()`）写在这个块上面。
- 原来按端口拒绝的（`dport(3478, 5349, 19302) -> reject`）要去掉，不然国外的 WebRTC 用到这些端口时还是被拒绝。
- `proto(stun)` 能和别的条件、别的出站随意搭配，只是不能写在 `dns` 里。去向是写了 `oifname` 的出站时，要同时写 `iifname()`：本机的套接字在发出第一个包之前就要定下来源地址，那时还没有内容可看。同样的原因，本来要从这样的出站出去的，被一条 `proto(stun)` 规则判给别的出站，本机发的会被拒绝，不会换过去。
- 只看第一个包，之后不变。先发别的再发 STUN 的，照普通的 UDP 走；对方先发来、防火墙放进来的，答复照原路直连回去。
- 经 TCP 或 TLS 去 TURN 服务器的，不是 UDP，照普通的 TCP 走。只能按端口拒绝：`dport(3478, 5349) && daddr(@cn) -> reject`。用 443 端口的和网页分不开。
- 经 `inbound` 的设备发给本机自己的，看不到内容，当作普通的 UDP。

### 哪些流量归它管

LAN 主机是从 `lan` 里的接口进来、要转发出去的流量；别的接口上经本机转发的流量不归它管。发给本机自己的流量不归它管。经 `inbound` 进来的流量归它管，按那台设备判定，去本机自己的地址也一样：规则判为 `direct` 出站（没有写 `oifname` 的）的连得到，判为别的都拒绝。这种流量不出本机，防火墙看到的是 `lo`，分不出是从外面来的，所以只有 `route` 拦得住。要让一个 `inbound` 的设备碰不到本机和 LAN，在 `daddr(@private) -> direct` 之前写 `inbound(名字) && daddr(@private) -> reject`。一条规则里同时写本机进程的条件和设备的条件是错误，同时写 `iifname()` 和 `inbound()` 也是。

每条流的出站在它开始时定下，之后不变。

改完先检查，不碰内核：

```bash
bpfroute check
```

## 地址表和域名表

`/var/lib/bpfroute/cn.ip`：一行一个前缀，IPv4 和 IPv6 都在里面。`/var/lib/bpfroute/cn.domain`：一行一个域名。文件名是 `set` 里 `file()` 写的那个；文件由你自己准备和更新。

表更新后让它生效：

```bash
bpfroute check && systemctl restart bpfroute
```
