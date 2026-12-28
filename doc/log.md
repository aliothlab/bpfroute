# 日志

程序说自己做了什么：读了什么配置、装入了什么、改了系统的哪些地方、挂上了哪些接口、拒绝了谁、什么时候停。一条连接、一个查询走了哪个出站不写在这里，那是[监测](../README.md#监测)和 `bpfroute route` 的事。

```bash
journalctl -t bpfroute                       # 全部
journalctl -t bpfroute -p warning            # 只看出了问题的
journalctl -t bpfroute -g '^net:'            # 只看接口和路由
journalctl -t bpfroute -g 'server main:'     # 只看一个服务端
journalctl -t bpfroute -g 'timestamp'        # 只看一种原因
journalctl -t bpfroute -g ': authenticated'  # 谁用过服务端的密钥
```

`-u bpfroute` 还带上 systemd 自己关于这个服务的话。

## 一行的样子

```
[子系统: ][对象: ]事件[: 原因][, 怎样处理][, N similar messages suppressed]

net:         eth0:        attached as uplink
net:         eth9:        failed to attach: Numerical result out of range, retrying every 5 s
shadowsocks: server main: refused connection from 192.0.2.7:62222: authentication failed
```

| 部分 | 规则 |
| --- | --- |
| 子系统 | `config` 配置，`load` 内核里的程序和表，`net` 接口、路由规则和路由，`units` 单元的 cgroup，`dns` 转发器，`sweep` 清理，`monitor` 监测，`shadowsocks` 自带的服务端和客户端。没有的是守护进程本身 |
| 对象 | 配置或系统里的名字：`eth0`、`outbound hk`、`server main`、`client hk`。编号不写 |
| 事件 | 过去式说发生了什么：`attached`、`refused`；没做成的一律 `failed to 动词 对象` |
| 原因 | 系统调用失败时是 `strerror()` 的原文；别的取自一张表。只说看到了什么，不说推测：写 `authentication failed`，不写“密钥错了”，因为随机的数据也是这样 |
| 怎样处理 | 还会再试写 `retrying`，沿用旧的写 `keeping`，不管它写 `ignoring` |

- 一件事一行，英文，结尾没有句号，数字和单位之间有空格。
- 改动系统的，只在真的改了的时候写。
- 一直没好的事不重复：开始时按它的级别写一次，之后每次重试只写 `debug`，好了再写一次。
- 命令（`check`、`stat`、`route`、`flush`）成功时不出声，出错时写到标准错误，措辞和日志一样，只写 `warning` 和更严重的。

## 级别

| 级别 | 意思 | 要不要去管 |
| --- | --- | --- |
| `err` | 有东西停了，不会自己好。守护进程的最后一行如果是它，就是退出的原因 | 要 |
| `warning` | 有东西现在不工作，要么在重试，要么要改配置 | 要 |
| `notice` | 不该常有，但已经处理好了 | 常有时看一看 |
| `info` | 正常的启动、停止和改动；预料之中的拒绝 | 不用 |
| `debug` | 每一步的细节。平时不写 | |

**来自网络的内容最高只能是 `notice`。** 否则谁都能让这台机器的日志里出现 `warning`，把真正的问题埋掉。其中不知道密钥也能造成的是 `info`，要知道密钥、或者重放录下的数据才能造成的是 `notice`。本机自己去连、没有连成的不算在内。

写到哪一级为止，在配置文件的 `global` 里指定，重启服务后生效。不写是 `info`：

```
global {
	log-level = debug
}
```

自带的服务端和客户端用同一个级别。写 `warning` 时，正常的启动和停止一行都没有；`err` 是最少的一级：服务为什么停了总会写出来。守护进程写第一行之前就先看了这一项，所以配置的别处写错时照样算数；这一项自己写错时按 `info`。

单元里没有写 `LogLevelMax=`（`systemd.exec(5)`）：它会在 journald 那里把配置文件要的 `debug` 再滤掉。

## 限速

别人发来什么就写什么的，都限速。限速按**对象和原因**算：同一个服务端因为同一个原因，30 秒内至多三行，下一行的末尾带上中间略去了多少。一个原因刷屏时，别的原因、别的服务端照样写得出来。

## 模块

| 文件 | 管什么 |
| --- | --- |
| `src/lib/log.c` | 怎样写出去：级别、前缀、换掉控制字符、限速。不知道任何一件具体的事。守护进程和 `shadowsocks` 用同一份 |
| 各处的 `pr_info()` 等 | 只发生在一个地方的事，格式就写在那里，编译器检查参数，`grep` 找得到出处 |
| 对象的宏：`server_log()`、`client_log()`、`outbound_log()`、`iface_log()` | 对象怎样称呼。和内核的 `netdev_info()` 一样，每种对象只写一次 |
| 原因的表：`src/ss/refusal_list.h`、`src/ss/dns_error_list.h` | 一个原因的名字、级别、文字。协议代码只返回名字，不写日志 |
| `child_status_str()` | 一个子进程是怎样结束的：监测、服务端、客户端、TCP 查询的进程都用它 |

写出去之前，小于空格的字节和 DEL 换成 `?`，所以来自外面的名字不能另起一行，也不能控制终端。DNS 名字里其余不能直接显示的字节照 RFC 1035 5.1 写成 `\DDD`。

内核里的程序不写日志。出了错加一个计数（[stat.md](stat.md)），要守护进程马上做事的叫醒它，由它来写。

## 每一种情况

`make check-plan` 拿这几张表和源码比对：源码里每一处日志、表里每一个原因在这里都有例子，级别一样；这里的每个例子在源码里都有出处。

### 启动

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `bpfroute v0.1.0 running on Linux 7.3.11-arch1-1 (/etc/bpfroute/bpfroute.conf)` | 每次启动的第一行 |
| `info` | `load: recovered links from previous run, programs still attached` | 内核里有上一次留下的程序 |
| `info` | `load: rejecting outgoing connections until startup is finished` | 内核里什么都没有，配置写了 `not-ready = reject` |
| `info` | `load: still rejecting outgoing connections until startup is finished` | 上一次没能启动完，本机还关着 |
| `info` | `load: not-ready not configured, outgoing connections not routed until startup is finished` | 内核里什么都没有，配置没写 `not-ready` |
| `info` | `config: ipset cn: 7459 lines from /var/lib/bpfroute/cn.ip` | 读完一个 `file()` |
| `warning` | `config: app straight: /data/adb/bpfroute/straight.list: no such file, the set is empty` | 名单的文件还没有，照样启动。只有手机上有这种集合 |
| `info` | `config: inbound phone: shadowsocks, port 10000` | 每个入站，没有写 `address` |
| `info` | `config: inbound phone: shadowsocks, 192.0.2.1:10000, [2001:db8::1]:10000` | 写了 `address`，每个地址都列出 |
| `info` | `config: outbound main: tproxy, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53` | 每个代理出站；自带客户端的写 `shadowsocks` |
| `info` | `config: outbound direct: direct, resolvers: 127.0.0.53:53` | 直连出站 |
| `info` | `config: outbound proton: direct, oifname wg0, mark 0x8, table 101, resolvers: 10.2.0.1:53` | 写了 `oifname` 的 |
| `info` | `config: /etc/bpfroute/bpfroute.conf: 4 outbounds, 15 route rules, 4 dns rules, 7482 prefixes, 7 domains` | 配置读完，没有错 |
| `notice` | `load: failed to reuse pinned maps: layout changed, flushing flows and addresses` | 升级后表的结构变了 |
| `info` | `load: outbound hk: changed, resetting forwarded connections` | 新配置里没有它，或者它的端口、所有者、接口、标记、表变了 |
| `info` | `load: loaded 28 programs` | 全部通过校验器 |
| `info` | `dns: listening on port 42306, UDP and TCP, cache size 4096` | 配置接管 DNS 查询 |
| `info` | `load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 1` | 原来不是 1 |
| `info` | `net: IPv4 rule priority 900 fwmark 0x1 lookup 100: added` | 原来没有这条规则。路由同样；换了编号时旧的写 `removed` |
| `debug` | `net: IPv6 route local default dev lo table 100: File exists` | 原来就有，没有动它 |
| `debug` | `net: IPv4 route any/0 router none metric 0 table 101: added` | `oifname` 的表里的每条路由，和按来源地址的规则 |
| `info` | `units: found 2 cgroups of 3 units` | 配置用了 `unit()` |
| `debug` | `units: /sys/fs/cgroup/system.slice/nginx.service` | 其中的每一个 |
| `debug` | `load: /run/bpfroute/bpf/links/connect4: attached` | 每个挂载点，第一次挂上 |
| `debug` | `load: /run/bpfroute/bpf/links/connect4: program replaced` | 每个挂载点，换掉上一次的程序 |
| `info` | `load: startup finished, accepting outgoing connections` | 撤掉 `not-ready` 的那一个程序 |
| `info` | `load: /run/bpfroute/bpf/links/unix_connect: detached` | 新配置用不到的挂载点 |
| `info` | `load: attached 28 links, 27 reused` | 全部挂好 |
| `info` | `shadowsocks: server ready: main, proton` | 列出的服务端都在监听。在 `ready` 前后 |
| `info` | `shadowsocks: client ready: main, hk` | 客户端同上。它和服务端是两个独立的进程，各写一行 |
| `info` | `shadowsocks: outbound hk: server vps-hk resolved to 203.0.113.1 by /etc/hosts` | `server` 写的是名字，`/etc/hosts` 里有 |
| `info` | `shadowsocks: outbound hk: server vps.example.com not in /etc/hosts, client resolves it through direct` | 那里没有，由客户端去问 `server_resolver` 那个出站的 `dns` |
| `info` | `shadowsocks: client hk: server vps.example.com resolved to 2001:db8::1, 203.0.113.1` | 启动后第一次问到、地址变了、警告过之后又问到时写 |
| `warning` | `shadowsocks: server phone: failed to listen on 192.0.2.7:10000: Cannot assign requested address, retrying every 1 s` | `inbound` 写的地址还没有 |
| `info` | `ready` | 从这里开始按新配置分流，systemd 也在这时认为它启动完成 |
| `info` | `monitor: listening on http://127.0.0.1:7799` | 监测开始监听 |
| `warning` | `monitor: failed to open /var/lib/bpfroute/ipinfo_lite.mmdb: No such file or directory, GeoIP data unavailable` | `geoip` 写了，文件没有或者不对 |

启动中任何一步失败，最后一行是 `err`，写着是哪一步、内核怎么说，然后退出。配置的错误带着文件和行号：`config: /etc/bpfroute/bpfroute.conf:25: unknown type 'x', expected direct, tproxy, shadowsocks`。

### 接口

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `net: eth0: attached as uplink` | 启动时已经有的，或者新出现的 |
| `info` | `net: wlan0: attached as LAN interface` | 它在 `lan` 里 |
| `info` | `net: wg0: attached as layer 3 uplink` | WireGuard、ipip 这一类，没有链路层首部 |
| `info` | `net: wlan0: not present, waiting for it` | 启动时 `lan` 或 `oifname` 里的接口还没有；写的是 `ve-*` 这样的，一个相符的都没有 |
| `info` | `net: eth77: renamed from eth7` | 改名。程序一直留在上面，下一行起按新名字管 |
| `info` | `net: eth7: removed` | 接口没了 |
| `info` | `net: vcan0: unsupported link type 280, ignoring` | 不认识的链路类型，每个接口一次 |
| `warning` | `net: wg0: in lan but not an Ethernet device, not routing its traffic` | 每个接口一次 |
| `warning` | `net: eth9: more than 256 interfaces, ignoring` | 每个接口一次 |
| `warning` | `net: eth9: failed to attach: Numerical result out of range, retrying every 5 s` | 内核不让挂。第一次是 `warning`，之后的重试是 `debug` |
| `info` | `net: outbound proton: using wg0, 10.2.0.2, 2a07:b944::2:2` | `oifname` 的接口可以用了，或者地址变了。没有的那一族写 `no IPv6 address` |
| `warning` | `net: outbound proton: wg0 is down, rejecting connections` | 用着的接口停了、没了、改名了，或者启动时就停着。只写一次，直到恢复 |
| `warning` | `net: outbound proton: no IPv4 default route through eth1` | 以太网接口，`main` 表里过了 2 秒还没有经它的默认路由。只写一次，直到有了 |
| `warning` | `net: outbound proton: rp_filter of wg0 is 1, replies to LAN hosts will be dropped` | 有 `lan`，而那个接口的反向路径检查是严格的 |
| `info` | `net: outbound proton: closed 2 connections` | 换配置或者停止时，断开了经它走的套接字 |
| `warning` | `net: outbound proton: failed to list sockets: Cannot allocate memory` | 经它走的套接字没有断开；它们的包仍然出不去 |

### 运行中

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `notice` | `net: IPv4 rule priority 900 fwmark 0x1 lookup 100: was removed, restored` | 规则或路由没了，已经补回 |
| `warning` | `net: IPv6 route local default dev lo table 100: failed to add: Network is down, retrying every 5 s` | 补不回去；重试时是 `debug` |
| `notice` | `net: netlink receive buffer overrun, reading everything again` | 短时间里接口和地址变化太多 |
| `warning` | `net: IPv4 route any/0 router none metric 0 table 101: failed to remove: Device or resource busy` | 撤不掉 |
| `warning` | `net: more than 4096 local addresses, ignoring the rest` | 后面的不认作本机的 |
| `warning` | `net: more than 64 networks in lan, ignoring the rest` | 从后面这些网段访问 `oifname` 接口的地址，得不到答复 |
| `warning` | `net: more than 512 routing rules, ignoring the rest` | 路由规则太多，或者 `oifname` 接口的地址太多 |
| `warning` | `net: more than 256 routes of an outbound, ignoring the rest` | `main` 表里经那个以太网接口的路由太多 |
| `notice` | `sweep: map lan_flows: full, evicted 32768 oldest entries` | 一张表到了 65536 条，占得最多的让出了最旧的 |
| `warning` | `sweep: map lan_flows: failed to read: Operation not permitted, retrying in 60 s` | 内核不让看这张表 |
| `warning` | `sweep: map lan_flows: failed to delete entries: Operation not permitted, retrying in 60 s` | 不让删里面的记录 |
| `warning` | `sweep: map lan_flows: failed to look for silent connections: Operation not permitted, retrying in 60 s` | 没能找出哪些连接沉默了 |
| `warning` | `load: map uplinks: failed to update: Cannot allocate memory` | 内核没有内存 |
| `warning` | `load: failed to iterate over sockets: Cannot allocate memory` | 没能登记新起来的代理的 UDP 套接字 |
| `warning` | `dns: failed to record address: Cannot allocate memory` | `domain()` 对这个地址不成立 |
| `notice` | `dns: domain conflict: www.example.com and reddit.com share 151.101.1.140, queried by firefox` | 两个域名共用一个地址，`domain()` 条件不同，同一个来源都问过。前一个是刚问的；后一个是这个地址原来算作的：写了 `must` 的，或者上一次问的。一个答案一行，和 `domain_conflict` 一起涨。LAN 主机问的写它的 MAC 或地址 |
| `warning` | `dns: outbound main: resolver 1.1.1.1:53 not responding` | 问了它，5 秒没有回答，这段时间里它也没有回答过别的。下一个查询改问下一个。每个解析器只写一次，直到它又回答了 |
| `warning` | `dns: outbound main: failed to reach resolver 1.1.1.1:53: no proxy is listening on TCP and UDP port 1080` | 查询到不了那里：代理没在听，`oifname` 的接口停了（`wg0 is down`）或者没有那一族的地址（`wg0 has no IPv6 address`），或者对面说那里没有人（`Connection refused`）。只写一次，同上 |
| `warning` | `dns: outbound direct: failed to reach resolver 192.0.2.1:53, mark 0xc0064: Network is unreachable` | 到网络自己的 DNS 没有路。mark 说明是哪个网络。只有手机上有这种出站 |
| `info` | `dns: outbound main: resolver 1.1.1.1:53 responding again` | 写过上面两行之一的，又回答了 |
| `warning` | `dns: failed to fork TCP worker: Resource temporarily unavailable` | 这个 TCP 查询没有回答 |
| `warning` | `failed to watch descriptor: No space left on device` | `epoll` 的上限。这个 DNS 查询没有回答 |
| `warning` | `dns: TCP worker terminated by signal SIGSYS` | 同上 |
| `warning` | `monitor: terminated by signal SIGKILL, restarting in 5 s` | 分流不受影响 |
| `err` | `monitor: exited with status 1, not restarting` | 启动不到 10 秒就停了 |
| `warning` | `shadowsocks: server: terminated by signal SIGKILL, restarting in 1 s` | 分流不受影响；没有客户端时，判为走它的连接被拒绝 |
| `warning` | `shadowsocks: client: exited with status 1, restarting in 5 s` | 启动不到 10 秒就停了，原因在它自己的上一行。会一直试 |
| `warning` | `shadowsocks: client: failed to start: Resource temporarily unavailable, retrying in 5 s` | 没有内存或者描述符。服务端、监测进程同样 |
| `info` | `shadowsocks: outbound hk: server vps-hk changed to 2001:db8::1 by /etc/hosts` | `/etc/hosts` 改了，从现在起用这个地址 |
| `info` | `shadowsocks: outbound hk: server vps.example.com no longer in /etc/hosts, client resolves it through direct` | 问到之前留在原来的地址 |
| `warning` | `shadowsocks: outbound hk: server vps-hk no longer in /etc/hosts, keeping 203.0.113.1` | 名字没有了，或者整个文件没有了。只写一次，直到它又有了 |
| `warning` | `shadowsocks: failed to pass server addresses to client: Resource temporarily unavailable` | 客户端还用原来的 |
| `warning` | `shadowsocks: client hk: failed to resolve server vps.example.com: no answer` | 问了 30 秒也没有问到，走它的连接都失败。只写一次，直到问到。会一直试 |
| `warning` | `shadowsocks: client hk: failed to resolve server vps.example.com: no such name, keeping 203.0.113.1` | 同上，原来的地址接着用 |

解析失败的原因：

| 级别 | 原因 | 什么时候 |
| --- | --- | --- |
| `warning` | `no answer` | 每个解析器都没有回答 |
| `warning` | `no such name` | 名字不存在（NXDOMAIN） |
| `warning` | `no address record` | 名字存在，没有 A 和 AAAA |
| `warning` | `resolver reported an error` | SERVFAIL、REFUSED 等 |
| `warning` | `no usable address` | 只有回环这样的地址 |
| `warning` | `no resolver reachable` | 没有网络 |

### 服务端拒绝了谁

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `shadowsocks: server phone: refused connection from 198.51.100.7:51234: authentication failed` | TCP，已经复位 |
| `info` | `shadowsocks: server phone: dropped packet from 198.51.100.7:51234: authentication failed` | UDP，没有回应 |

两种都带下表里的一个原因，级别由原因决定。不知道密钥也能造成的是 `info`，要知道密钥、或者重放录下的数据才能造成的是 `notice`；预料之中的也是 `info`。来自网络的内容没有比 `notice` 更高的，否则谁都能让这台机器的日志里出现 `warning`，把真正的问题埋掉。

| 级别 | 原因 | 什么时候 |
| --- | --- | --- |
| `info` | `truncated header` | 第一次收到的数据比一个头还短 |
| `info` | `authentication failed` | 解不开：密钥不同，或者根本不是 Shadowsocks |
| `info` | `timestamp predates replay history by 2 s` | 时间戳和本机相差不到 30 秒，但是不比服务端启动以前收过的都新，分不出是不是重放。重启时正在路上或正在重发的请求会这样，设备自己会再连，不用管，见下 |
| `notice` | `timestamp is behind local clock by 45 s` | 时间戳比本机慢了 30 秒以上，见下 |
| `notice` | `timestamp is ahead of local clock by 45 s` | 快了 30 秒以上 |
| `notice` | `salt already used` | 同一个 TCP 请求来了第二次，不管过期没有：有人复制了它，见下 |
| `info` | `packet ID already used or too old` | 同一个 UDP 包来了第二次，网络本来就可能重复送达；或者比最新的晚了 2048 个以上 |
| `notice` | `unexpected header type` | 应该是请求，写的是应答，或者反过来 |
| `notice` | `invalid header length` | 头里的长度对不上 |
| `notice` | `variable-length header authentication failed` | 头的前一半对，后一半解不开 |
| `notice` | `neither payload nor padding` | SIP022 3.1.3 不允许 |
| `notice` | `invalid address` | 目的地的格式不对 |
| `info` | `destination is an address of this host` | 设备要去这台机器自己的地址，不代为连接 |
| `warning` | `out of memory` | 本机的问题，不是对方的 |

**过期的请求是重放，还是晚到。** TCP 的这几种原因后面还写着依据：

```
timestamp is behind local clock by 62 s, salt not received in the last 36012 s, 5 SYN-ACK retransmissions
salt already used, first received 61 s ago
```

客户端给每个请求一个新的随机盐（SIP022 3.1.3），TCP 重发的数据内核只交上来一次。所以同一个盐来了第二次，就是有人复制了这个请求，没有别的解释。被接受过的、因为时间被拒绝过的都记着，比防重放需要的久得多，见[防重放](shadowsocks.md)。

| 日志 | 能确定什么 |
| --- | --- |
| `salt already used, first received 61 s ago` | **重放。** 61 秒前收到过一模一样的。写着的地址是后到的那一份的 |
| `salt not received in the last N s`，N 比慢的秒数多 30 以上；`SYN-ACK retransmissions` 是 4 或 5 | **晚到，不是把收到过的再发一次。** 这份数据第一次收到，而且这条连接不是刚建立的：内核隔 1、2、4、8、16 秒重发 SYN-ACK，一直没有等到对方的回答。对方或者路上断了网，恢复以后才送到。唯一的例外是有人在路上拦下原来的那一份，自己开一条连接、故意半分钟不回答，再把它发来 |
| 同上，`SYN-ACK retransmissions` 小于 4 | **判断不了。** 这份数据第一次收到，连接是刚建立的。设备的时钟慢，每条连接都会这样，秒数差不多；原来的那一份在路上被拦下、只有复制的到了，也是这样；设备用了 TCP Fast Open 而第一个包丢了，也是 |
| `salt not received in the last N s`，N 不够大 | **判断不了是不是收到过。** 服务端刚启动，或者请求太多，那时的记录已经没有了 |

`SYN-ACK retransmissions` 是内核的 `tcpi_total_retrans`，是次数，不是时间。SYN 太多、内核改用 SYN cookie 时它总是 0。UDP 没有握手也没有盐，只有原因，判断不了。

**为什么时间对的也可能拒绝。** 防重放靠记住 62 秒内见过的盐。服务端重启之后这些记录没有了，系统时间往回拨过也一样。这时如果照常接受，录下请求的人就能重放一次而不被认出。所以只收比以前收过的都新的，满一分钟后恢复成只看相差 30 秒，见[防重放](shadowsocks.md)。有一台设备的时钟快几秒时，别的设备在重启后也会有几秒是这样。两种原因都符合时先说时钟，因为它不会自己好。

### 谁用了服务端的密钥

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `notice` | `shadowsocks: server phone: authenticated connection from 198.51.100.7:51234: address not seen in the last 36012 s` | TCP。一个新的地址用对了密钥，时间戳也对，不是重放 |
| `notice` | `shadowsocks: server phone: authenticated packet from 198.51.100.7:51234: address not seen in the last 36012 s` | 同上，UDP；会话中途换到新的地址也写 |

**每个地址只写第一次。** 设备换了网络，地址也是新的；那个时候自己的设备都没有用过这个地址，就是别人有这个密钥，换掉它。N 秒是程序确实知道的那一段，这期间这个地址没有用过这个服务端的密钥；再往前不知道。

- 服务端重启以后从头记，每个地址又各写一行，N 接近 0。所以刚启动时的几行不说明有新的人。
- 地址是整个 IPv6 地址，不是前 64 位：设备开着隐私扩展（RFC 8981）时地址每天换，每换一次写一行。
- 每个服务端各算各的，同一个地址用两个服务端是两行。TCP 和 UDP 合在一起算。
- 记得住最近用过的 256 个地址，忘掉的再来时又写一行，N 从忘掉的那个最后一次用时算起。
- 30 秒内至多三行。没有写出来的不算见过，它下一次来时再写，这以后的 N 从略去的时候算起；末尾的 `similar messages suppressed` 就是有过这样的。
- 这一行说的是密钥，不是请求做成了没有：接着还可能有一行拒绝，例如目的地不许去。

有两种情况，写着的地址不是有密钥的人的：有人在路上拦下一个请求，赶在 30 秒之内、原来的那一份没有到的时候从自己的地址发来，服务端看到的和原来的一样，但是他读不懂应答；UDP 的来源地址可以伪造，TCP 的不能。

### 客户端和本机

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `warning` | `shadowsocks: client main: rejected response from 203.0.113.9:8443: authentication failed` | TCP。这个出站不能用，多半要改配置。原因除上表外还有下面的 |
| `info` | `shadowsocks: client main: dropped response from 203.0.113.9:8443: authentication failed` | UDP。谁都能冒充服务器的地址发一个，所以只是 `info` |
| `info` | `response before request` | 请求还没有发出，应答就来了 |
| `info` | `response to another request` | 应答里的盐不是这个请求的 |
| `info` | `unknown client session ID` | 同上，UDP |
| `info` | `more than two server sessions` | 服务器一分钟内重启了两次，SIP022 3.2.4 |
| `warning` | `shadowsocks: client main: failed to connect to 203.0.113.9:8443: Connection refused` | 连不上远端服务器。程序的连接被复位 |
| `debug` | `shadowsocks: server phone: failed to connect to www.example.com: Connection refused` | 设备要的地址连不上，每个都写 |
| `debug` | `shadowsocks: server phone: failed to resolve www.example.com: no such name` | 设备要的名字问不到 |
| `warning` | `shadowsocks: client main: failed to bind source address 8.8.8.8:53: Permission denied` | 没能从这个地址把应答发给程序 |
| `warning` | `shadowsocks: more than 16384 UDP sessions, refusing new ones` | |
| `warning` | `shadowsocks: failed to create UDP session: Too many open files` | 描述符或内存不够 |
| `warning` | `shadowsocks: failed to accept connection: Too many open files, retrying in 1 s` | 同上 |
| `warning` | `shadowsocks: failed to create TCP socket: Too many open files` | 同上 |
| `warning` | `shadowsocks: failed to create DNS socket: Too many open files` | 同上 |
| `warning` | `shadowsocks: failed to watch descriptor: No space left on device` | `epoll` 的上限 |
| `warning` | `shadowsocks: /etc/resolv.conf: invalid nameserver address 'localhost', ignoring` | |
| `warning` | `shadowsocks: failed to declare origin: Operation not permitted` | 内核没有收下设备或者出站的声明，这条流量没有发出 |
| `warning` | `shadowsocks: failed to look up neighbour: No buffer space available` | 没问到设备的网卡地址，这一次按 IP 地址认它 |
| `warning` | `shadowsocks: failed to set socket option 6/1: Invalid argument` | 内核不认识一个选项 |

### 停止

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `received SIGTERM, shutting down, programs still attached` | `systemctl restart`、关机 |
| `info` | `received SIGINT, shutting down` | `systemctl stop` |
| `info` | `load: detached 28 links` | 紧接着上一行。后面是删掉的每条规则和路由，和改回去的 `accept_local` |
| `warning` | `load: /proc/sys/net/ipv4/conf/lo/accept_local: failed to set to 0: Permission denied` | 改不回去 |

## 为什么是标准错误

写到标准错误，行首带 `<级别>`（`sd-daemon(3)`），不用 journald 的原生协议，也就没有自定义的结构化字段。

- **最后一行会丢归属。** 用原生协议时，journald 263 收到一条消息后，按发送者的进程号去 `/proc` 查它属于哪个服务（`src/journal/journald-native.c`、`journald-context.c`）。一个进程写完退出的原因就结束，查的时候它可能已经不在了，最要紧的那一行就不在 `journalctl -u bpfroute` 里。标准错误是 systemd 替这个服务打开的，属于谁事先就知道；换了进程写，journald 也会逐条更新 `_PID`、`_UID`（`journald-stream.c`），所以子进程的行照样分得清是哪个进程写的。
- **沙箱要多开一个口。** 服务端和客户端的系统调用过滤只准创建 IPv6 套接字，landlock 也不准连接 unix 套接字（`src/ss/confine.c`）。为了日志放开它，不值得。
- **换来的不多。** 字段的用处是筛选，固定的格式加上 `-g` 已经够用。

systemd 正在改成按 pidfd 认发送者（264 的开发版，要内核 6.17 以上），第一条理由那时会消失。264 进入 Arch 之后再看一次，剩下的两条还在就不改。

## 看过的做法

| 项目 | 学来的 | 没有照做的 |
| --- | --- | --- |
| Linux | `pr_fmt()` 的前缀，`netdev_info()` 这样按对象写日志的宏，`include/net/dropreason-core.h` 用一张表生成原因的枚举和文字，限速后说略去多少，括号里不写编号 | 限速按调用的位置算，不同的原因共用一处时会互相盖掉，这里按对象和原因算 |
| WireGuard | 对象在前，事件在中间，对端在后 | 对端发来的不对一律是 `debug`。这里是 `info` 和 `notice`：使用者要看得见自己的设备为什么连不上 |
| systemd | 函数分成写日志的和不写日志的，一个错误只写一次；没做成但继续时说明 `ignoring` | 结构化字段，消息编号，运行中经 D-Bus 改级别 |
| OpenSSH | 限速是一个有名字的对象，放在它所限的东西里；略去的行数会写出来 | 迟滞和衰减：三个数就够了 |
| nginx | 错误属于哪一级集中在一个函数里判断，不散在各处 | 自动补上“正在做什么”的一大段上下文 |
| HAProxy | 连接失败的原因是一个枚举，每个有短名和一句说明 | |
| FRR | | 每条日志一个编号，另有一份对照表写着原因和建议。两份文字要一起维护，这里由本文和 `check-plan` 担任 |
| shadowsocks-rust | 时间戳不对时写出相差多少 | 不区分是早于启动还是时钟不同 |

把全部日志的文字集中到一个文件也想过，没有这样做：编译器不再能在写日志的地方检查参数；从日志找到代码要多跳一次；每加一条日志都要改那个共用的文件，改动更大。上面这些项目都没有这样做。集中的只是会重复的部分：对象的称呼和原因。
