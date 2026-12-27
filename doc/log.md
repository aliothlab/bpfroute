# 日志

守护进程说自己做了什么：读了什么配置、装入了什么、改了系统的哪些地方、挂上了哪些接口、什么时候停。一条连接、一个查询走了哪个出站不写在这里，那是[监测](../README.md#监测)和 `bpfroute route` 的事；只有两个域名在同一个地址上碰上了，会写出是哪两个。

```bash
journalctl -t bpfroute            # 全部
journalctl -t bpfroute -p warning # 只看出了问题的
journalctl -t bpfroute -g '^net:' # 只看接口和路由
```

`-u bpfroute` 还带上 systemd 自己关于这个服务的话。

## 规则

- 一件事一行。行首是模块：`config` 配置，`load` 内核里的程序和表，`net` 接口、路由规则和路由，`units` 单元的 cgroup，`dns` 转发器，`monitor` 监测。没有模块的是守护进程本身。
- 改动系统的，只在真的改了的时候写。重启之后路由规则本来就在，就不会写 `added`。
- 一直没好的事不重复：开始时按它的级别写一次，之后每次重试只写 `debug`，好了再写一次。没有开始和结束、可能接连发生的，同一个对象、同一个原因半分钟内至多三行，下一行的末尾说略去了多少：`…, 8 similar messages suppressed`。一个原因刷屏时，别的原因照样写得出来。
- 来自外面的文字里，小于空格的字节和 DEL 写成 `?`：一行不会变成两行，也不能控制终端。
- 用词照内核和 systemd 的日志：`failed to …: 原因`、`renamed from`。
- 命令（`check`、`stat`、`route`、`flush`）成功时不出声，出错时写到标准错误，措辞和日志一样。`stat`、`route`、`flush` 要 root；不是 root 时说的是没有权限，只有真的没在运行才说 `bpfroute is not running`。

| 级别 | 意思 |
| --- | --- |
| `err` | 有东西停了，不会自己好。守护进程的最后一行如果是它，就是退出的原因 |
| `warning` | 有东西现在不工作，要么在重试，要么要改配置 |
| `notice` | 不该常有，但已经处理好了 |
| `info` | 正常的启动、停止和改动 |
| `debug` | 每一步的细节。平时不写 |

写到哪一级为止，在配置文件的 `global` 里指定，重启服务后生效。不写是 `info`：

```
global {
	log-level = debug
}
```

自带的服务端和客户端用同一个级别。写 `warning` 时，正常的启动和停止一行都没有；`err` 是最少的一级，不能再少：服务为什么停了总会写出来。守护进程写第一行之前就先看了这一项，所以它也管读配置之前的那几行，而且配置的别处写错时照样算数；这一项自己写错时按 `info`。

命令不看这一项，只写 `warning` 和更严重的。

systemd 自己关于这个服务的话不归它管，那是 `LogLevelMax=`（`systemd.exec(5)`）。单元里没有写这一项：它会在 journald 那里把配置文件要的 `debug` 再滤掉。

## 每一种情况

`make check-plan` 拿这几张表和源码比对：源码里每一处日志、每一个原因在这里都有例子，级别一样；这里的每个例子在源码里都有出处。

### 启动

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `bpfroute v0.1.0 running on Linux 7.3.11-arch1-1 (/etc/bpfroute/bpfroute.conf)` | 每次启动的第一行 |
| `info` | `load: recovered links from previous run, programs still attached` | 内核里有上一次留下的程序 |
| `info` | `load: rejecting outgoing connections until startup is finished` | 内核里什么都没有，配置写了 `not-ready = reject` |
| `info` | `load: still rejecting outgoing connections until startup is finished` | 上一次没能启动完，本机还关着 |
| `info` | `load: not-ready= is not set, connections are not routed until startup is finished` | 内核里什么都没有，配置没写 `not-ready` |
| `info` | `config: ipset cn: 7459 lines from /var/lib/bpfroute/cn.ip` | 读完一个 `file()` |
| `info` | `config: inbound phone: shadowsocks, port 10000` | 每个入站，没有写 `address` |
| `info` | `config: inbound phone: shadowsocks, 192.0.2.1:10000, [2001:db8::1]:10000` | 写了 `address`，每个地址都列出 |
| `info` | `config: outbound main: tproxy, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53` | 每个代理出站；自带客户端的写 `shadowsocks` |
| `info` | `config: outbound direct: direct, resolvers: 127.0.0.53:53` | 直连出站 |
| `info` | `config: outbound proton: direct, oifname wg0, mark 0x8, table 101, resolvers: 10.2.0.1:53` | 写了 `oifname` 的 |
| `info` | `config: /etc/bpfroute/bpfroute.conf: 4 outbounds, 15 rules for connections, 4 for DNS, 7482 prefixes, 7 domains` | 配置读完，没有错 |
| `notice` | `load: couldn't reuse pinned maps: layout mismatch, flushing flows and addresses` | 升级后表的结构变了 |
| `info` | `load: outbound hk changed, resetting forwarded connections` | 新配置里没有它，或者它的端口、所有者、接口、标记、表变了 |
| `info` | `load: loaded 28 programs` | 全部通过校验器 |
| `info` | `dns: listening on port 42306 (UDP and TCP), cache size 4096` | 配置接管 DNS 查询 |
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
| `info` | `shadowsocks: outbound hk: server vps-hk is 203.0.113.1` | `server` 写的是名字，`/etc/hosts` 里是这个地址 |
| `info` | `shadowsocks: outbound hk: server vps.example.com is not in /etc/hosts, the client asks the dns of direct` | 那里没有，由客户端去问 `server_resolver` 那个出站的 `dns` |
| `info` | `shadowsocks: client hk: server vps.example.com is 2001:db8::1 and 203.0.113.1, by DNS` | 问到了。启动后第一次问到、地址变了、警告过之后又问到时写 |
| `warning` | `shadowsocks: net: server 'phone': 192.0.2.7:10000 is not an address of this machine, waiting for it` | `inbound` 写的地址还没有。每秒再试 |
| `info` | `ready` | 从这里开始按新配置分流，systemd 也在这时认为它启动完成 |
| `info` | `monitor: listening on http://127.0.0.1:7799` | 监测开始监听 |
| `warning` | `monitor: failed to open /var/lib/bpfroute/ipinfo_lite.mmdb: No such file or directory, GeoIP data unavailable` | `geoip` 写了，文件没有或者不对 |

启动中任何一步失败，最后一行是 `err`，写着是哪一步、内核怎么说，然后退出。配置的错误带着文件和行号：`config: /etc/bpfroute/bpfroute.conf:25: unknown type 'x', expected direct, tproxy`。

### 接口

括号里是接口的编号。

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `net: eth0 (2): attached` | 启动时已经有的，或者新出现的 |
| `info` | `net: wlan0 (6): attached (lan)` | 它在 `lan` 里 |
| `info` | `net: wg0 (10): attached (layer 3)` | WireGuard、ipip 这一类 |
| `info` | `net: wlan0: no such interface, waiting for it` | 启动时 `lan` 或 `oifname` 里的接口还没有；写的是 `ve-*` 这样的，一个相符的都没有 |
| `info` | `net: eth77 (8): renamed from eth7` | 改名。程序一直留在上面，下一行起按新名字管 |
| `info` | `net: eth7 (8): removed` | 接口没了 |
| `info` | `net: vcan0 (9): unsupported interface type 280, ignoring` | 不认识的链路类型，每个接口一次 |
| `warning` | `net: wg0 (10): non-Ethernet device in lan=, not routing its traffic` | 每个接口一次 |
| `warning` | `net: eth9 (300): too many interfaces, only first 256 are used` | 每个接口一次 |
| `warning` | `net: eth9 (12): failed to attach: Numerical result out of range, retrying every 5s` | 内核不让挂。第一次是 `warning`，之后的重试是 `debug` |
| `info` | `net: outbound proton: using wg0 (10), 10.2.0.2, 2a07:b944::2:2` | `oifname` 的接口可以用了，或者地址变了。没有的那一族写 `no IPv6 address` |
| `warning` | `net: outbound proton: wg0 is down, rejecting its connections` | 用着的接口停了、没了、改名了，或者启动时就停着。只写一次，直到恢复 |
| `warning` | `net: outbound proton: no IPv4 default route by eth1` | 以太网接口，`main` 表里过了 2 秒还没有经它的默认路由。只写一次，直到有了 |
| `warning` | `net: outbound proton: rp_filter of wg0 is 1, answers to LAN hosts will be dropped` | 有 `lan`，而那个接口的反向路径检查是严格的 |
| `info` | `net: outbound proton: closed 2 connections` | 换配置或者停止时，断开了经它走的套接字 |

### 运行中

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `notice` | `net: IPv4 rule priority 900 fwmark 0x1 lookup 100: was removed, restored` | 规则或路由被别的程序删掉，已经补回 |
| `warning` | `net: IPv6 route local default dev lo table 100: failed to add: Network is down` | 补不回去，5 秒后再试；重试时是 `debug` |
| `notice` | `net: netlink receive buffer overrun, re-reading everything` | 短时间里接口和地址变化太多 |
| `notice` | `sweep: table lan_flows full, dropped 32768 oldest entries` | 一张表到了 65536 条，占得最多的让出了最旧的 |
| `warning` | `sweep: lan_flows: Operation not permitted` | 内核不让看或者不让删这张表里的记录，60 秒后再试 |
| `warning` | `net: too many addresses, only first 4096 are known` | 本机的地址太多，后面的不认作本机的 |
| `warning` | `net: too many networks in lan, only first 64 are known` | 从后面这些网段访问 `oifname` 接口的地址，得不到答复 |
| `warning` | `net: too many rules, only first 512 are known` | 路由规则太多，或者 `oifname` 接口的地址太多 |
| `warning` | `net: too many routes of an outbound, only first 256 are used` | `main` 表里经那个以太网接口的路由太多 |
| `warning` | `net: outbound proton: failed to list its sockets: Cannot allocate memory` | 经它走的套接字没有断开；它们的包仍然出不去 |
| `warning` | `load: map uplinks: Cannot allocate memory` | 内核没有内存 |
| `warning` | `load: socket iterator: Cannot allocate memory` | 没能登记新起来的代理的 UDP 套接字 |
| `warning` | `dns: failed to record address: Cannot allocate memory` | `domain()` 对这个地址不成立 |
| `notice` | `dns: domain conflict: www.example.com and reddit.com share 151.101.1.140, asked by firefox` | 两个域名共用一个地址，`domain()` 条件不同，同一个来源都问过。前一个是刚问的；后一个是这个地址原来算作的：写了 `must` 的，或者上一次问的。一个答案一行，和 `domain_conflict` 一起涨。LAN 主机问的写它的 MAC 或地址。名字里的控制字符写成 `?` |
| `warning` | `dns: failed to fork TCP worker: Resource temporarily unavailable` | 这个 TCP 查询没有回答 |
| `warning` | `dns: TCP worker terminated by signal SIGSYS` | 同上 |
| `warning` | `monitor: terminated by signal SIGKILL, restarting in 5s` | 分流不受影响 |
| `err` | `monitor: exited with exit status 1, not restarting` | 启动不到 10 秒就停了 |
| `warning` | `shadowsocks: server terminated by signal SIGKILL, restarting in 1s` | 分流不受影响；没有客户端时，判为走它的连接被拒绝 |
| `warning` | `shadowsocks: client exited with exit status 1, restarting in 5s` | 启动不到 10 秒就停了，原因在它自己的上一行。会一直试 |
| `info` | `shadowsocks: outbound hk: server vps-hk is 2001:db8::1 now` | `/etc/hosts` 改了，从现在起用这个地址 |
| `info` | `shadowsocks: outbound hk: server vps.example.com is not in /etc/hosts now, the client asks the dns of direct` | 从 `/etc/hosts` 里拿掉了，改问 DNS；问到之前留在原来的地址 |
| `warning` | `shadowsocks: outbound hk: vps-hk is not in /etc/hosts any more, its server stays 203.0.113.1` | 名字没有了，或者整个文件没有了。只写一次，直到它又有了 |
| `warning` | `shadowsocks: client hk: no address of vps.example.com: no answer` | 问了 30 秒也没有问到，走它的连接都失败。原因还有 `there is no such name`、`the name has none`、`the resolver has failed`、`none that it has can be one`（只有回环这样的地址）、`no resolver can be reached`（没有网络）。只写一次，直到问到。会一直试 |
| `warning` | `shadowsocks: client hk: no address of vps.example.com: no answer, its server stays 203.0.113.1` | 同上，原来的地址接着用 |
| `warning` | `shadowsocks: cannot tell the client: Resource temporarily unavailable` | 新地址没能交给客户端，它还用原来的 |
| `warning` | `shadowsocks: failed to fork: Resource temporarily unavailable` | 5 秒后再试 |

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
| `notice` | `timestamp is behind local clock by 45 s` | 时间戳比本机慢了 30 秒以上。或者两边的时钟不一样，或者有人在重放以前录下的请求，从这一条分不出是哪一种 |
| `notice` | `timestamp is ahead of local clock by 45 s` | 快了 30 秒以上 |
| `notice` | `salt already used` | 同一个 TCP 请求来了第二次 |
| `info` | `packet ID already used or too old` | 同一个 UDP 包来了第二次，网络本来就可能重复送达；或者比最新的晚了 2048 个以上 |
| `notice` | `unexpected header type` | 应该是请求，写的是应答，或者反过来 |
| `notice` | `invalid header length` | 头里的长度对不上 |
| `notice` | `variable-length header authentication failed` | 头的前一半对，后一半解不开 |
| `notice` | `neither payload nor padding` | SIP022 3.1.3 不允许 |
| `notice` | `invalid address` | 目的地的格式不对 |
| `info` | `destination is an address of this host` | 设备要去这台机器自己的地址，不代为连接 |
| `warning` | `out of memory` | 本机的问题，不是对方的 |

**为什么时间对的也可能拒绝。** 防重放靠记住 62 秒内见过的盐。服务端重启之后这些记录没有了，系统时间往回拨过也一样。这时如果照常接受，录下请求的人就能重放一次而不被认出。所以只收比以前收过的都新的，满一分钟后恢复成只看相差 30 秒，见[防重放](shadowsocks.md)。有一台设备的时钟快几秒时，别的设备在重启后也会有几秒是这样。两种原因都符合时先说时钟，因为它不会自己好。

### 客户端和本机

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `warning` | `shadowsocks: client main: rejected response from 203.0.113.9:8443: authentication failed` | TCP。这个出站不能用，多半要改配置。原因除上表外还有下面的 |
| `info` | `shadowsocks: client main: dropped response from 203.0.113.9:8443: authentication failed` | UDP。谁都能冒充服务器的地址发一个，所以只是 `info` |
| `info` | `response before request` | 请求还没有发出，应答就来了 |
| `info` | `response to another request` | 应答里的盐不是这个请求的 |
| `info` | `unknown client session ID` | 同上，UDP |
| `info` | `more than two server sessions` | 服务器一分钟内重启了两次，SIP022 3.2.4 |
| `warning` | `shadowsocks: tcp: client main: cannot reach 203.0.113.9:8443: Connection refused` | 连不上远端服务器。程序的连接被复位 |
| `warning` | `shadowsocks: udp: client main: cannot reach 203.0.113.9:8443: Network is unreachable` | UDP 同上 |
| `debug` | `shadowsocks: tcp: server phone: cannot reach www.example.com` | 设备要的地址连不上，每个都写 |
| `warning` | `shadowsocks: udp: cannot answer from 8.8.8.8:53: Permission denied` | 没能从这个地址把应答发给程序 |
| `warning` | `shadowsocks: udp: 16384 sessions are open, no more are taken` | UDP 会话太多 |
| `warning` | `shadowsocks: udp: no new session: Too many open files` | 描述符或内存不够 |
| `warning` | `shadowsocks: tcp: accept4: Too many open files` | 同上，1 秒后再收新的连接 |
| `warning` | `shadowsocks: tcp: socket: Too many open files` | 同上 |
| `warning` | `shadowsocks: dns: socket: Too many open files` | 同上 |
| `warning` | `shadowsocks: loop: epoll_ctl: No space left on device` | 同上 |
| `warning` | `shadowsocks: dns: /etc/resolv.conf: 'localhost' is not an address` | 这一行不用 |
| `warning` | `shadowsocks: origin: not taken: Operation not permitted` | 内核没有收下设备或者出站的声明，这条流量没有发出 |
| `warning` | `shadowsocks: neigh: recv: No buffer space available` | 没问到设备的网卡地址，这一次按 IP 地址认它 |
| `warning` | `shadowsocks: net: setsockopt 6 1: Invalid argument` | 内核不认识一个选项 |

### 停止

| 级别 | 日志 | 什么时候 |
| --- | --- | --- |
| `info` | `received SIGTERM, shutting down, programs still attached` | `systemctl restart`、关机 |
| `info` | `received SIGINT, shutting down` | `systemctl stop` |
| `info` | `load: detached 28 links` | 紧接着上一行。后面是删掉的每条规则和路由，和改回去的 `accept_local` |
| `warning` | `load: /proc/sys/net/ipv4/conf/lo/accept_local: Permission denied` | 改不回去 |

## 为什么这样写

写到标准错误，行首带 `<级别>`（`sd-daemon(3)`），不用 journald 的原生协议。原生协议能带结构化字段，但 journald 是按发送者的进程号去 `/proc` 查它属于哪个服务的（`src/journal/journald-context.c`）；一个进程写完退出的原因就结束，查的时候它可能已经不在了，最要紧的那一行就不在 `journalctl -u bpfroute` 里。标准错误是 systemd 替这个服务打开的，journald 事先知道它是谁的。

[honk](https://github.com/daeuniverse/honk)（读的是 `c0c9de7`）的日志也看过：

| honk 的做法 | 这里 |
| --- | --- |
| 第一行写版本和配置路径，就绪时写一行 | 一样 |
| 逐项写装入、挂接、改的 sysctl | 一样，但只在真的改了时写 |
| 接口的每种状态有固定的一句话和级别；挂不上的第一次 `warn`，之后 `debug` | 一样 |
| 接连发生的告警限速 | 一样，再加上略去了多少行 |
| 按源码模块分层 | 一样，分成六个模块 |
| `lan` 里的接口还没出现时 `warn` | 用 `info`：本程序排在网络之前启动，开机时接口还没有是正常的 |
| `debug` 里记逐条连接 | 不记 |
| `log_level` 配置项 | 一样，写作 `log-level` |
| 自己的日志文件、轮转、时间戳 | 不做：journald 已经有了 |
