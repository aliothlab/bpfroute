# bpfroute

分流：按来源、目的地、端口、域名决定每条连接和每次 DNS 查询走哪个出站，决定在内核（BPF）里做。它不解析域名，不改流量的内容。Shadowsocks 2022 的服务端和客户端是它带起的两个没有特权的进程，写进配置才有；别的代理照样可以接。

## 安装

Arch Linux：包 `bpfroute-git`，PKGBUILD 在 [aliothlab/archrepo](https://github.com/aliothlab/archrepo) 的 `packages/bpfroute-git/`。

从源码：

```bash
sudo pacman -S --needed base-devel clang bpf libbpf openssl systemd-libs
```

```bash
make
```

```bash
make check
```

```bash
sudo make install
```

装下 `/usr/bin/bpfroute`、`bpfroute.service`、`/var/lib/bpfroute/`，和一份什么都不分的 `/etc/bpfroute/bpfroute.conf`（只有一个直连出站；已有配置时不覆盖）；还有 `/usr/lib/bpfroute/shadowsocks` 和它的两个用户，配置里用到 Shadowsocks 时由 `bpfroute` 启动，没有别的服务要管。

还有 bash、zsh、fish 的补全，在各自规定的目录里：Tab 补全子命令，`run` 和 `check` 后面补全文件，`route` 后面补全这台机器知道的主机名。bash 要装 `bash-completion` 才会去读它（zsh 要在 `.zshrc` 里启用过 `compinit`），开着的终端要重新打开。

## 配置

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

### global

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
| `log-level = 级别` | 日志写到哪一级为止：`err`、`warning`、`notice`、`info`、`debug`，越往后越细，见“日志” | `info` |
| `lan = 接口, …` | 把本机当路由器的设备所在的接口（容器网桥、热点）。从这些接口进来、要转发出去的流量按 `route` 走，没有哪条规则匹配就落到 `final`；它们发到 53 端口的查询按 `dns` 走。名字结尾可以写 `*`，和 nftables 一样：`ve-*` 是名字以 `ve-` 开头的每一个接口，以后出现的、改成这样的名字的也算；上联也这样开头的话，它也在内 | 没有 LAN 主机：别的机器经本机转发的流量它一概不碰，照内核和防火墙的规则走 |
| `dns-cache = 条数` | 被接管的查询的答案留多少条（1 到 65536），见“dns”；上游是本机回环地址的不留 | 不留，每次查询都问上游 |
| `mark.tproxy` | 交给代理的包带的标记 | 有 `tproxy`、`shadowsocks` 出站时必须写 |
| `mark.direct` | LAN 主机的直连包带的标记 | 不打标记 |
| `mark.hijack` | LAN 主机被接管的 DNS 查询带的标记 | 不打标记 |
| `rule` | 程序自己装的那条路由规则的优先级和表号：带 `mark.tproxy` 的包查这张表，表里只有一条指向 `lo` 的路由。出站写了 `oifname` 时也要写 `priority`；没有代理出站时不用写 `table` | 同上 |
| `monitor` | 一个网页，实时显示每条连接和每次被接管的查询：谁发起的、去哪、走了哪个出站、是哪条规则定的。`address` 和 `port` 是它监听的地址和端口，都要写，地址只写一个，而且只能是回环地址；`geoip` 是 GeoIP 数据库文件（见“监测”；相对路径在 `/var/lib/bpfroute/` 下找），可以不写 | 不启动，内核里也不产生任何事件 |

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

### inbound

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

不写这一段：没有服务端，没有这个进程，内核里也没有为它装入什么。结构、权限、怎样从 shadowsocks-rust 换过来，在 [doc/shadowsocks.md](doc/shadowsocks.md)。

### outbound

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

### set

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

### dns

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

### route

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

#### 一个地址属于两个域名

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

#### WebRTC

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

#### 哪些流量归它管

LAN 主机是从 `lan` 里的接口进来、要转发出去的流量；别的接口上经本机转发的流量不归它管。发给本机自己的流量不归它管。经 `inbound` 进来的流量归它管，按那台设备判定，去本机自己的地址也一样：规则判为 `direct` 出站（没有写 `oifname` 的）的连得到，判为别的都拒绝。这种流量不出本机，防火墙看到的是 `lo`，分不出是从外面来的，所以只有 `route` 拦得住。要让一个 `inbound` 的设备碰不到本机和 LAN，在 `daddr(@private) -> direct` 之前写 `inbound(名字) && daddr(@private) -> reject`。一条规则里同时写本机进程的条件和设备的条件是错误，同时写 `iifname()` 和 `inbound()` 也是。

每条流的出站在它开始时定下，之后不变。

改完先检查，不碰内核：

```bash
bpfroute check
```

## 它在系统里动的东西

| | 启动时 | `systemctl stop` 时 |
| --- | --- | --- |
| `/run/bpfroute/` | 内核里的程序和表的入口（在服务自己的 bpffs 里，别的程序看不到），改过系统的什么；shadowsocks 服务端收过的最新的请求的时间，8 个字节 | 删掉，只留下最后一样，重启以后防重放要用 |
| 路由规则 `fwmark mark.tproxy lookup rule.table`，IPv4 和 IPv6 | 装上，被别的程序删掉就补回 | 删掉 |
| 路由 `local default dev lo table rule.table`，IPv4 和 IPv6 | 同上 | 删掉 |
| 每个写了 `oifname` 的出站：路由规则 `fwmark mark lookup table`；下一个优先级上，从接口的地址去 `lan` 的网段查 `main`，去别处查 `table`；`table` 里经这个接口的路由，和一条兜底的 `unreachable default` | 同上 | 删掉，先断开经它走的连接 |
| `net.ipv4.conf.lo.accept_local` | 设为 1 | 改回原值 |

规则和路由的 protocol 是 `kernel`，systemd-networkd 不会清掉这一类。规则万一不在，带标记的包被丢弃，不会直接出去。

别的它都不碰：不改 systemd-resolved、systemd-networkd、nftables、`nsswitch.conf` 的配置，也不需要它们为它做特别的配置。不需要 dnsmasq。

### 停和重启

| | 内核里的程序、表、规则、路由 | 流量 |
| --- | --- | --- |
| `systemctl stop bpfroute` | 全部还原，见上表 | 直连 |
| `systemctl restart bpfroute` | 不动，新的装好后逐个替换 | 照常分流，开着的连接不断；经自带的 Shadowsocks 服务端、客户端的断开，几秒后恢复，这期间不会改为直连 |
| 进程崩溃、被杀，配置写错起不来 | 不动，每 5 秒自动重启 | 照常分流，开着的连接不断；这期间不回答 DNS 查询，自带的 Shadowsocks 服务端、客户端也不在，判为走它们的被拒绝。所以重启之前先 `bpfroute check` |
| 关机、重启机器 | 不动，守护进程等别的程序都结束了才退出 | 照常分流，直到最后 |
| 关机、重启机器，恰好在它崩溃之后、或者起不来的时候 | 随 systemd 结束而消失 | 还没有结束的程序直连 |

`stop` 之后想拦住本来不该直连的流量：LAN 主机和容器的，用标记写自己的 nft 规则（见“[global](#global)”），没有标记的就是没经本程序判过的。本机自己的不能这样拦，它的直连本来就不带标记，这样写会把正常的直连也拦掉；要拦，就在 `stop` 之后自己另加载一条禁止出站的规则，启动之前再去掉。

内核里的那一份由 systemd 拿着：服务停了它就放手，不论守护进程那时在不在。守护进程不在的时候 `stop`，流量一样立刻直连，只是路由规则、路由和 `accept_local` 要到下次启动或者关机才还原；没有带标记的包，它们不起作用。

不经 systemd 直接运行 `bpfroute` 时，按 Ctrl-C 全部还原。

## 地址表和域名表

`/var/lib/bpfroute/cn.ip`：一行一个前缀，IPv4 和 IPv6 都在里面。`/var/lib/bpfroute/cn.domain`：一行一个域名。文件名是 `set` 里 `file()` 写的那个；文件由你自己准备和更新。

表更新后让它生效：

```bash
bpfroute check && systemctl restart bpfroute
```

## 日常

改了配置：

```bash
sudo systemctl restart bpfroute
```

重启期间内核里的程序和状态不动，已有的连接不断（经自带的 Shadowsocks 服务端、客户端的除外，它们跟着重启），没有流量绕过。守护进程停着时分流照常，有四件事等它回来：被接管的 DNS 查询没人回答；sslocal 重启后 UDP 出站的登记；新出现的网卡和本机新拿到的地址（`oifname` 的接口重建之后，走它的一直失败，到它回来）；被删掉的路由规则。

一个出站的名字、端口、`owner` 或 `oifname`、`mark`、`table` 变了，内核里经它走的流就作废：LAN 主机的 TCP 连接断开重连，本机的不受影响（写了 `oifname` 的，本机的也断开）。别的出站、出站的顺序都不影响。记下的是名字，所以换了配置之后，已经查过的名字立刻按新的 `domain()` 条件算，不用再查一次。

忘掉记下的地址，清空 `dns-cache`：

```bash
sudo bpfroute flush
```

一个地址、域名或 URL 走哪个出站，现在有哪些连接连着它（只是问一下，不会记进去）：

```bash
sudo bpfroute route www.reddit.com
```

```
www.reddit.com -> proton
  dns  10.2.0.1, 2a07:b944::2:1

  151.101.1.140 -> proton
    names
      www.cnn.com            asked by 52:54:00:12:34:56, firefox
      www.reddit.com (must)  asked by curl, firefox
    connections
      tcp  host       192.168.1.5:44312 -> 443  proton
      tcp  vz-nspawn  10.0.5.2:38114 -> 443     main    idle 0 s
      udp  host       192.168.1.5:51820 -> 443  proton  idle 3 s
```

箭头后面是一个没有被任何来源条件点名的程序会走的出站。给域名时，每个地址按刚问过这个域名算；只给地址时，按没有问过任何域名算。从 STUN 开始的流（WebRTC）去向不同时，下面多一行 `stun -> 出站`。`names` 是这个地址现在代表哪些域名，对谁：程序的名字，或者 LAN 主机的 MAC。`connections` 每行是协议、本机（`host`）或者 LAN 主机所在的接口、来源、目的端口、实际走的出站。

列出来的只有还在的连接：本机的 TCP 是套接字还在的，LAN 主机的 TCP 是还没有两端都发过 FIN、没有被 RST、也没有沉默的，UDP 是最近 120 秒内有过包的；后面带着空闲了多少秒。

LAN 主机可以不说一声就走：手机离开热点时，它的连接不会发 FIN，也不会发 RST。所以一条连接 2 分钟没有它的包，就请内核用 ARP 或者邻居发现问它还在不在。已经不在的，这条连接算沉默，`bpfroute route` 不再列出，监测里也从“活动”挪到“已关闭”，离开之后 3 分钟左右。设备还在、连接只是闲着的，照样列着，直到 2 小时 4 分没有一个包。沉默的只是不列出来，内核里的记录还在：设备回来接着用，连接照常，也会重新列出来。

出了问题，先看哪里在丢：

```bash
sudo bpfroute stat
```

每行是一种失败和它的次数，各是什么意思、常见的原因，在 [doc/stat.md](doc/stat.md)。

一个网站打不开，要知道断在哪一步，照一条连接经过的次序看：

| 哪一步断了 | 在哪里看得出来 |
| --- | --- |
| 名字归错了出站，或者被规则拒绝 | `bpfroute route 名字` 的第一行；监测里那一条连接写着命中的是哪条规则 |
| 解析器不回答、送不到 | 日志：`dns: outbound main: resolver 1.1.1.1:53 not responding`，或者 `failed to reach …: 原因`；次数在 `relay_timeout`、`relay_failed` |
| 本机这一头去不了：代理不在、接口停了或者没有那一族的地址 | `bpfroute route 地址` 的第二行：`unreachable: …`；次数在 `no_proxy`、`oif_down` |
| 自带的客户端连不上它的服务器 | 日志：`shadowsocks: client main: failed to connect to …: 原因`，或者 `failed to resolve server …` |
| 服务器收到了，不认 | 服务器那一头的日志：`shadowsocks: server phone: refused connection from …: 原因` |
| 服务器去不了目的地 | 服务器那一头的日志同样写着地址和原因 |
| 以上都没有 | 包已经从选好的出站离开了本机，问题在外面 |

## 日志

```bash
journalctl -t bpfroute
```

里面是程序本身做的事：启动的每一步、读了什么配置、装入了多少程序、改了系统的哪些地方、挂上和放开了哪些接口、监测和转发器出了什么事。一条连接走了哪个出站不写日志，看监测或者 `bpfroute route`。

```
bpfroute v0.1.0 running on Linux 7.3.11-arch1-1 (/etc/bpfroute/bpfroute.conf)
load: recovered links from previous run, programs still attached
config: outbound main: tproxy, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53
load: loaded 28 programs
net: IPv4 rule priority 900 fwmark 0x1 lookup 100: added
net: wlan0 (6): attached (lan)
ready
```

行首是模块，可以只看一个：`journalctl -t bpfroute -g '^net:'`；加 `-p warning` 只看出了问题的。要记得更细，或者只记出了问题的事，在 `global` 里写 `log-level = debug` 或者 `log-level = warning`，再重启服务。每一种日志和它的级别都在 [doc/log.md](doc/log.md)。

## 监测

配置里写了 `monitor` 才有。用浏览器打开它的 `address` 和 `port`，例如 http://127.0.0.1:7799 。

一张表，一台机器一块：本机的块里是它的每个进程，容器写登记的名字，别的写地址；名字前的图标说它是本机、容器或虚拟机、局域网设备、代理客户端，还是从上联进来的。每个来源写着它自己的 AS 和国家/地区（从外面来的才有）、协议/端口、规则、出站、去了几个目标、连接数和持续时间；点开，每一行是一个目标，也是这几列，AS 是目标的。窗口窄了，次要的列依次收起，半个屏幕也够用。点表头排序，表头最右边的箭头全部展开或收起；点一行里的规则或出站，只看和它一样的。

三页：开着的、已经关闭的（被拒绝的也在这里）、被接管的 DNS 查询（名称、响应、查询类型、出站）。只留在本机之内的流量不显示。

进程名是可执行文件的名字，从内核来；程序里没有写死任何一个，换代理、换服务都不用改。后端只报事实，`/events` 的格式是固定的，写在 [doc/monitor.md](doc/monitor.md)，可以拿它自己做别的页面。

出站和规则是分流当时的判定，不是事后从 conntrack 标记反推的；不抓包、不扫 `/proc`、不读 nftables。因此不显示没有进程在听的入站包（ICMP、扫描）和监测启动之前就已经建立的连接；没被接管的 DNS 查询（`dns` 里判为 `pass` 的）显示为普通连接。

经 `inbound` 的流量显示在那台设备名下。外面的代理服务替哪个客户端发起了哪条出站连接，只有它自己知道，内核里没有这层关系，页面不猜：一行是客户端到这个服务，另一行是这个服务到外面，分开列。

它是守护进程的一个子进程，用户是 `bpfroute-monitor`：启动后放弃全部权限，用 Landlock 把文件系统收到只剩系统消息总线（容器名从那里来）、cgroup 的目录名（服务名从那里来）和 GeoIP 数据库所在的目录，手里只有事件流和几张只读的表。它退出不影响分流，守护进程会把它重新起起来。页面没有登录，所以只允许回环地址，并且拒绝 Host 不是这个地址的请求。只在内存里保留最近的记录，还开着的连接不管多早开始都留着。内核不为每条连接唤醒它：页面开着时它每 100 毫秒取一次事件，没有页面开着时每秒一次，积压到环的四分之一才提前叫它。

AS（自治系统）的名称、编号和国家/地区来自 IPinfo Lite（CC BY-SA 4.0）的 `ipinfo_lite.mmdb`，下载它需要一个免费令牌。文件放在 `geoip` 写的路径上，由你自己下载和定期更新，要让所有用户都能读（`chmod 644`）。不配这一步也能用，只是不显示这一列。

页面内嵌了 Google Sans Flex 和 Google Sans Code 两种字体（OFL 1.1，见 `FONT-LICENSES.txt`），不从网络加载任何东西。

## 开机时起不来

写了 `not-ready = reject` 时：第一次加载期间以及加载失败的整段时间里，本机只能应答别人发起的 TCP 连接（ssh）、拿地址，不能发起连接；LAN 主机不通。服务每 5 秒重试一次。要先恢复直连：

```bash
sudo systemctl stop bpfroute
```

配置写错时程序在碰内核之前就退出，正在运行的那一份不受影响。

## 行为上要知道的

- 经 `inbound` 的设备，共用一个 IPv4 地址连进来的分不开（比如同一个路由器后面、从互联网上来的几台）；给它们各写一个 `inbound`。
- 转发的流量只管 `lan` 里的接口。别的接口上经本机转发的流量照内核和防火墙原来的规则走。
- `lan` 里的 `ve-*` 这样的名字不要把上联也包括进去：它会当作写了上联的名字，互联网上发到本机 53 端口的查询就会被接管，设备没有经过地址转换的直连连接会断。启动日志里带 `(lan)` 的就是归它管的接口。`ve*` 少一个横线，会把 Docker 的 `veth…` 也包括进去。
- `unix() -> reject` 拦的是 `connect()`。经 D-Bus 找 systemd-resolved 的程序（`org.freedesktop.resolve1`）不经过这个套接字，它们的名字照旧由 systemd-resolved 问它的上游，不按 `route` 分，它们的连接也不会符合 `domain()`。
- `dns-cache` 只管经 UDP 来的查询；经 TCP 来的每次都问上游。
- `domain()` 认的是本程序回答过的地址，HTTPS 记录里附带的也算。程序自带的加密 DNS、写死的地址、`/etc/hosts`、程序启动前别处缓存的地址不在其中，这些连接按 `daddr()` 和后面的规则走。一个答案里超过 64 个的地址不记。重启机器、`systemctl stop` 之后，也是这样，直到再查一次。记录一共 32768 条，本机每查到一个地址记两条（进程的、程序的），LAN 主机一条；同一个地址查了几个名字，每个名字都记。满了以后让位的是占得最多的那个程序或设备自己最旧的，挤不到别人的；LAN 主机一共挤不掉本机的一半，反过来也一样。
- `br_netfilter` 加载时，同一网桥上容器之间的包会经过防火墙的 forward 链；本程序和容器出网不受影响。
- 绑定到网卡的套接字（`SO_BINDTODEVICE`）也分流。
- 套接字绑在不属于本机的地址上时不能 `connect`（代理除外）。
- 代理的答复只给本机和 LAN 主机。要的那一个不在了（热点关了、网桥没了、本机换了地址），路由会把它指向上联，在那里丢掉。程序关掉 UDP 套接字之后还收到代理的答复，本机和 LAN 主机的内核都会想用 ICMP 告诉对方：这样的 ICMP 错误也不出去，它带着真实的地址，还引用了内容。直连的不受影响。
- 自己带了源路由（IPv4 的源路由选项、IPv6 的路由头）的 TCP 连接，第一个包要先去的不是 `connect()` 写的那个地址，拒绝。
- LAN 主机的包按来源地址做严格的反向路径检查，LAN 主机接口要开着转发；内核里没有记录的 TCP 中途包被拒绝。
- LAN 主机被拒绝的包就地改写成回包，从进来的接口发回去。RST 按 RFC 9293 3.10.7.1；ICMP 引用原包至多 548（IPv4）、1232（IPv6）字节。同一条流每秒至多回应一次。只丢弃、不回应的：发给广播或多播的、来源不是单个主机的、本身是 RST 的、本机在该接口上没有同一协议的地址时的 ICMP。
- LAN 主机用本机的哪个地址找本机的 UDP 服务，应答就从哪个地址发出（服务自己指定了来源地址的除外）。内核对 TCP 本来如此；对 UDP 它取出接口的地址，LAN 主机找的若是本机另一个接口上的地址，应答就对不上。
- 上联可以是没有二层头的接口（WireGuard、ipip、sit、ip6tnl）。
- IPv6 扩展头越过去看端口，最多八层；更多的、被截断的，丢弃。叠了两层以上 VLAN 标签的 LAN 主机的帧，丢弃。
- 转发器的端口在本机地址上只有 root 能绑定，守护进程停着时也一样。它在两次启动之间不变；第一次由内核挑一个没人用的。
- 代理答复 UDP 时要绑定对面的地址和端口。本机若有别的程序在同一个端口号上监听所有地址又没有设 `SO_REUSEADDR`，和对面这个端口的 UDP 就收不到答复，这是 TPROXY 本身的限制。
- 同时记得住的 LAN 主机的流至多 65536 条。再多时，占得最多的那台设备让出它最久没动的，别的设备不受影响；让位的若是还开着的 TCP 连接，它会收到 RST。开着的 TCP 连接 5 天没有一个包，也算没有了。
- 代理不能是 MPTCP 监听；本机程序用 MPTCP 往外连没有限制。
- TCP、UDP 之外的协议（ICMP、SCTP）和原始套接字：本机的直连，LAN 主机的不打标记。
- 内核自己建的套接字（比如 WireGuard）不分流。
- 程序加载之前就开着的套接字，加载时补认：算作开着它的进程里最早开始的那个的，名字是那个进程现在运行的文件。那一刻不在任何进程手里的（正在经 unix 套接字交给别人）只知道用户和组：UDP 从它再一次 `connect()` 或者指明目的地发送起，算作发送的那个进程的；监听的写“未知进程”，直到那个服务重启。
- `proc()` 看的是可执行文件的名字：改 `argv[0]`、线程名不影响；脚本看到的是解释器（`python3.14`）；同名的另一个文件也匹配。它是方便，不是隔离。
- `unit()` 看的是进程所在 cgroup 的路径里有没有一层叫这个名字，系统的单元、用户会话里同名的单元、手工建的同名 cgroup 都算。系统单元的 cgroup 只有 root 能动；用户会话里的由用户自己决定，和组一样。单元没在运行就什么都不匹配。
- `unit()` 在 cgroup 建立时认它，在它对外可见之前，所以单元里第一个进程的第一个套接字就已经按规则走；程序启动时已经存在的，启动时找一遍。路径超过 1022 字节的 cgroup 不认；同时记得住的至多 65536 个。
- 按 MAC 匹配的 LAN 主机，同一网段里的设备可以伪造它的 MAC。
- 每个 `tproxy` 出站要是一个双栈监听（`[::]`）：每个出站每种协议只登记一个套接字。

## 对内核的依赖

| | 用到的 | 内核升级时 |
| --- | --- | --- |
| 给用户态的稳定接口 | 挂载点（cgroup 的套接字钩子、tcx、sk_lookup、sockops、迭代器（`tcp` `udp` `task_file` `bpf_sk_storage_map`）、LSM、tracepoint）、helper、表的类型、`struct sockaddr_un` | 不变 |
| 按名字找的内核字段 | `task_struct` 的 `tgid` `group_leader` `start_boottime` `cred` `mm` `nsproxy` `cgroups`；`css_set.dfl_cgrp`；`cgroup.kn`；`kernfs_node.id`；`cred` 的 `fsuid` `fsgid`；`mm_struct.exe_file`；`file` 的 `f_path` `f_cred`；`dentry.d_name`；`nsproxy.net_ns`；`net.net_cookie`；`socket` 的 `file` `sk`；`sock` 的 `sk_socket` `sk_type` `sk_rx_dst_ifindex`；`tcp_sock.inet_conn`；`inet_connection_sock.icsk_inet`；`inet_sock.sk`；`sock_common` 的地址、端口、族、状态、网络命名空间；`bpf_sock_addr_kern.uaddr`；迭代器上下文的 `udp_sk` `sk_common` `uid` `task` `file` `sk` `value` | 字段挪位置不需要重新编译（加载时按名字定位）；字段改名或删掉时加载失败，程序报错退出 |
| tracepoint `cgroup_mkdir` `cgroup_rmdir` 的参数；`cgroup` 的 `kn` `root`，`kernfs_node.id`，`cgroup_root.hierarchy_id` | `(struct cgroup *, const char *)`。只在写了 `unit()` 时用 | 加载前对照运行中内核的类型信息检查，不一致就报错退出 |
| LSM 钩子 `socket_connect` 的参数 | `(struct socket *, struct sockaddr *, int)` | 加载前对照运行中内核的类型信息检查，不一致就报错退出 |

不用 kfunc。需要 7.3 或更新的内核。

## 服务的权限

`bpfroute.service` 只留 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`，系统调用限制在 `@system-service` 和 `bpf`，去掉用不到的几组（io_uring 也在里面，它做的事不经过系统调用的过滤），文件系统只读。配置里有 `monitor` 或者自带的 Shadowsocks 时，守护进程另外留着让它们换成自己的用户要的 `CAP_SETUID`、`CAP_SETGID`，有 Shadowsocks 时还留着交给它们的 `CAP_NET_BIND_SERVICE`、`CAP_NET_RAW`；用不到的启动后就丢掉。转发 TCP 查询的子进程先放掉从父进程带来的映射（只剩一页计数）和描述符，丢掉全部权限，连上上游之后用 seccomp 把自己限制到读和写；答案里的地址交给守护进程记。

监测是另一个子进程：只带着事件流和记答案的那条管道，另外以只读方式打开流、记下的地址和计数这几张表；绑好监听端口后换成自己的用户 `bpfroute-monitor`（系统消息总线认的是用户，root 不带任何权限也能让 systemd 以 root 运行任何东西），设 `no_new_privs`，用 Landlock 把文件系统收到只读的 `/run/dbus` 和 GeoIP 数据库所在目录、只能列目录的 `/sys/fs/cgroup`，禁止再绑定或连接任何 TCP、UDP 端口，然后丢掉全部权限。其中任何一步失败它就退出，不会不受限地跑。

服务端和客户端是守护进程的另外两个子进程，运行的是另一个程序，各有自己的用户；监听之后放掉全部权限，用 seccomp 和 Landlock 把自己关起来，不能读守护进程的任何东西，见 [doc/shadowsocks.md](doc/shadowsocks.md)。

不要给它加 `MemoryMax=`：每个套接字的那一小块状态记在这个服务的内存账上。

## 设计

[doc/requirements.md](doc/requirements.md) 是需求，[doc/design.md](doc/design.md) 是设计和取舍，[doc/architecture.md](doc/architecture.md) 是分层和加东西的地方，[doc/conventions.md](doc/conventions.md) 是改动这个仓库的规范，[doc/log.md](doc/log.md) 是全部日志，[doc/stat.md](doc/stat.md) 是全部计数，[doc/shadowsocks.md](doc/shadowsocks.md) 是服务端和客户端，[doc/test-plan.md](doc/test-plan.md) 是全部情况和每一步的预期。

## 用编辑器打开

编辑器里的 clangd 要知道每个文件怎样编译，还要有从内核程序生成的头文件，这两样都不在仓库里。克隆之后运行一次，新加了文件或者 `make clean` 之后再运行一次：

```bash
make compile_commands.json
```

没有它，clangd 会对没有错的代码报错，例如找不到 `bpfroute.skel.h`。内核也是这样，见它的 `scripts/clang-tools/`。

## 测试

先有 `doc/test-plan.md` 里的表，测试按表里的编号报告，格式是 KTAP。`make check-plan KERNEL_SOURCE=内核源码目录` 检查表和测试一一对应，表里引用的每个内核函数都在源码里，`doc/log.md` 和源码里的日志也一一对应，每一条 `#include` 都是 `doc/architecture.md` 的分层允许的。

| | 测什么 | 在哪里跑 |
| --- | --- | --- |
| `make check` | 配置语言、地址表、缓存、DNS 报文的解析、日志的格式，包括随机改坏的输入 | 任何机器，不需要 root |
| `make check-clangd` | 用 clangd 打开 `src/` 和 `test/` 里的每一个 C 文件和头文件，和编辑器一样；有一条报错或警告就不过 | 有 python3 的机器，不需要 root |
| `make check-style` | 内核自己的检查：`checkpatch.pl --strict`、sparse、内核用 `W=1` 和 `W=2` 编译时的告警、clang-tidy 的 `linuxkernel-*` 和 clang 静态分析器，还有函数长度、排版、没有推送的提交的说明。例外都在 `test/style/exceptions` 里，每条写着原因；多出一条就不过，用不到的例外也不过 | 有 clang、sparse、linux-headers 的机器，不需要 root |
| `make check-page` | 网页拿到一份事件之后显示了什么；同一份事件换掉所有程序名再比一遍 | 有 python3 和 chromium 的机器，不需要 root |
| `make check-completion` | 装到一个空目录，在终端里对着每个 shell 按 Tab，看最后运行的是什么 | 装了 bash 和 bash-completion、zsh、fish 的机器，缺哪个跳过哪个；不需要 root |
| `make check-bpf` | 装入每个内核程序，用 `BPF_PROG_TEST_RUN` 喂构造好的包，逐字节看结果 | root；自己建网络命名空间，不碰这台机器的网络 |
| `make fuzz-shadowsocks` | 随机的报文喂给 Shadowsocks 的解析，`FUZZ_SECONDS=` 改时间 | 有 clang 的机器，不需要 root |
| `make check-shadowsocks` | 服务端和客户端单独跑：按规范另写的一份实现、shadowsocks-rust、sing-box 对着它；`check-shadowsocks-san` 用能发现内存错误的版本 | 用完就扔的虚拟机 |
| `test/net/run.py` | 外面的世界实际收到了什么。搭环境时 `OWN=1`，服务端和客户端换成自带的 | 用完就扔的虚拟机 |

内存和未定义行为的检查：

```bash
make clean check SANITIZE=address,undefined
```

`test/net/` 以 root 改写所在机器的网络配置、防火墙和 `/etc/bpfroute/`，所以只在虚拟机里跑。`test/vm/mkimage.sh` 用 pacstrap 做一个镜像，`test/vm/run.sh` 启动它、搭好环境、跑一条命令、把输出留在给它的目录里；内核日志里有任何抱怨都算失败：

```bash
sudo test/vm/mkimage.sh vm
```

```bash
make && test/vm/run.sh vm/guest.img vm/vmlinuz out 'python3 test/net/run.py'
```

内核自己的检查（KASAN、lockdep、kmemleak 等）要换一个内核：在 Arch 的内核源码里，把 `test/vm/debug.config` 加到现在这份配置上，编译，模块装进镜像的目录，再做一次镜像。它慢好几倍，跑的时候设 `KSFT_MACHINE_SLOW=yes`：

```bash
zcat /proc/config.gz > .config && scripts/kconfig/merge_config.sh .config ~/bpfroute/test/vm/debug.config && make -j"$(nproc)" bzImage modules
```

`run.py` 后面可以跟段名只跑几段，`-v` 打印每一次检查。`test/net/laptop.py test/net/laptop.conf` 在同一个环境上跑一份只有两个出站、没有热点的配置。`test/net/wifi.sh up` 把上联和热点换成模拟无线网卡（WPA2），之后照常跑 `run.py`。`test/net/bench.py` 量内核程序的耗时。

### 本程序在内核里花的时间

`test/net/bench.py` 在一台按指令数计时的虚拟机里量（QEMU `-icount shift=0`，一条指令记 1 纳秒），这样结果不随机器的忙闲变化。数字是指令条数，不是真实时间；真实时间取决于机器。包括代理自己收发的包。

| | 每个包或每条连接的指令数 |
| --- | --- |
| 本机 UDP，直连 / 代理，每个包 | 2.0 千 / 9.7 千 |
| LAN 主机 UDP，直连 / 代理，每个包 | 2.4 千 / 9.4 千 |
| 本机 TCP，直连 / 代理，从建立到关闭 | 9.8 千 / 30 千 |
| LAN 主机 TCP，直连 / 代理，从建立到关闭 | 17 千 / 36 千 |

已建立的本机 TCP 连接，发出一个包约 150 条，收到一个包约 140 条。除了被接管的 DNS 查询，包和连接都不经过用户态。

整个服务的内存，守护进程、监测子进程和内核里的表都在内，和 `systemctl status bpfroute` 里的 `Memory` 是一个数。两个 CPU 的机器上：刚启动 4.7 MB，启动时装入程序的那一刻最高 9.0 MB；记着 1 千条 LAN 主机的流时 5.2 MB，1 万条时 8.5 MB。CPU 多的机器上显示的会多一些，也会来回变：内核给每个 CPU 预记最多 256 KB，没用掉的也算在里面（`include/linux/memcontrol.h` 的 `MEMCG_CHARGE_BATCH`）。16 个 CPU 时刚启动 5.4 到 6.2 MB，其中真正用掉的，`memory.stat` 里的 `anon` 加 `kernel`，是 4.5 MB。域名的记录每条在守护进程和内核里一共约 0.4 KB，至多 32768 条；监测留着最近发生的事，至多 1 MB。表里有多少条就占多少，没用了就还给系统。重启不清空的表记在上一次启动的账上，所以 `restart` 之后显示的会再少几百 KB。

## 许可证

GPL-2.0-or-later，全文见 `LICENSE`。`/usr/lib/bpfroute/shadowsocks` 链接 OpenSSL，它的 Apache-2.0 只和 GPLv3 兼容，所以编译出来的这一个程序按 GPLv3 分发。内嵌的字体是 OFL 1.1，见 `FONT-LICENSES.txt`。
