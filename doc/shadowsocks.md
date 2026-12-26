# Shadowsocks 2022

`inbound` 是服务端：别的设备连进来，经这台机器上网。`outbound` 的 `type = shadowsocks` 是客户端：判为走它的流量送到远端的服务器。协议只有 `2022-blake3-aes-256-gcm` 一种，TCP 和 UDP，IPv4 和 IPv6，和 shadowsocks-rust（包括安卓客户端）、sing-box 互通。

自己实现只为一件事：内核里分得清一条流量是哪台设备的。用别的服务端时，经它出去的流量在内核看来都是那个进程的。

不做的：别的加密方法、旧协议、SIP023 的多用户标识、SOCKS5 和 HTTP 入口、插件、多路复用、多线程。

## 三个进程

| 单元 | 用户 | 特权 | 做什么 |
| --- | --- | --- | --- |
| `bpfroute.service` | root | `CAP_BPF` `CAP_PERFMON` `CAP_NET_ADMIN` | 分流。读整份配置，把服务端和客户端各自要知道的那一点写进 `/run/bpfroute/server.conf`、`client.conf` |
| `bpfroute-server.service` | `bpfroute-server` | 监听之后没有 | 所有 `inbound` |
| `bpfroute-client.service` | `bpfroute-client` | 主进程监听之后没有；一个不读网络数据的辅助进程留着 `CAP_NET_RAW` `CAP_NET_BIND_SERVICE` | 所有 `shadowsocks` 出站 |

服务端解析公网上任何人发来的数据，所以不能和管着全机网络的守护进程在一个进程里，也不和客户端在一起：它被攻破时，拿到的只有几个 `inbound` 的密钥和一个什么特权都没有的用户，拿不到远端服务器的密钥，也冒充不了客户端。客户端和守护进程分开是同一个道理。各占约 1.5 MB 内存。

后两个是同一个程序 `/usr/lib/bpfroute/shadowsocks`，只链接 libcrypto。它是 GPL-2.0-or-later：OpenSSL 的许可证是 Apache-2.0，和 bpfroute 其余部分的 GPL-2.0-only 不能合在一个程序里。

### 什么时候启动和停止

不用自己启用。`bpfroute.service` 带起两个 `.path` 单元，它们看着各自的配置文件：文件在而服务不在，就启动服务（`PathExists=`）。不用 `Wants=` 直接带服务，是因为它只在 `bpfroute.service` 启动的那一刻看一次：停掉后立刻再启动，服务可能还没来得及结束，systemd 以为已经在运行，等它结束以后就没有人再启动它。单独停掉一个要连 `.path` 一起停：`systemctl stop bpfroute-client.path bpfroute-client`。

| | 服务端和客户端 |
| --- | --- |
| 配置里没有 `inbound`，或者没有 `shadowsocks` 出站 | 对应的那一个不存在：没有进程，没有文件；`inbound` 的内核程序也不装入 |
| `systemctl restart bpfroute`，和它们有关的内容没变 | 不动，经过它们的连接不断 |
| 内容变了，或者换了新版本 | 只有变了的那一个重启，1 秒左右，经过它的连接断开 |
| `systemctl stop bpfroute` | 跟着停 |
| 守护进程崩溃、被杀 | 不动 |
| 它们自己崩溃、被杀 | 1 秒后重启。这期间判为走客户端的连接被拒绝，不会改为直连 |

守护进程只在内容不同时才换掉文件（写好新的再 `rename()`）。服务用 inotify 看着那个目录，文件换了就结束，由 systemd 带着新的内容再启动；文件没了就以状态 3 结束，systemd 不再启动它。文件的第一行是它自己的 inode 编号，服务启动时拿它和目录里的比一次，所以在它开始看之前换掉的也不会漏。正要启动时文件没了，systemd 交给它的是单元里写着的一份空的（`SetCredential=`），它自己一看没有文件，照样以状态 3 结束，而不是启动失败。

### 密钥

- 每个密钥一个文件，要求属于 root、别人不能读写，否则 `bpfroute check` 报错。配置文件里只写路径，照旧可以让所有人读。
- `/run/bpfroute/*.conf` 是 0600；systemd 用 `LoadCredential=` 交给服务，只有那个服务看得到，不在环境变量和命令行里。
- 日志和报错从不显示密钥的内容。用过的缓冲区清零。崩溃时不存内存转储（`LimitCORE=0`），密钥在内存里。

## 内核怎样知道是哪台设备

服务端在用一个套接字之前说明它是替谁用的（`src/bpf/origin.h`）：

```c
setsockopt(fd, SOL_BPFROUTE, BPFROUTE_ORIGIN, &origin, sizeof(origin));
```

`struct origin` 是设备连到服务端用的地址和端口、网卡地址、`inbound` 的名字。接收的是 `cgroup/setsockopt` 程序 `take_origin`。它只收 `bpfroute-server` 这个用户的，名字要是配置里有的，TCP 只能在 `connect()` 之前说；其余的得到 `EPERM`、`EINVAL`、`ENOPROTOOPT`。没被收下时服务端不连接，流量不会以服务端自己的身份出去。

| 套接字 | 什么时候说 |
| --- | --- |
| TCP，到目的地 | `connect()` 之前，每个套接字一次 |
| UDP，到目的地 | 第一次发送之前，每个会话一次；设备换了地址再说一次 |
| UDP，查询域名 | `connect()` 之前 |

从那以后这个套接字按那台设备判定：`inbound()`、`smac()`、`saddr()` 看声明里的值，`skuid()`、`proc()`、`unit()` 这些本机进程的条件对它不成立。

**一台设备是什么。** 和本机在同一个网络上时是它的网卡地址：服务端向内核问（rtnetlink），不管设备用哪个 IPv4、IPv6 地址都一样，也和它直接经本机上网时是同一台，解析过的域名是同一份记录。从别的网络来的没有网卡地址，是它的 IPv4 地址，或者 IPv6 地址的前 64 位。几台设备在同一个路由器后面、共用一个 IPv4 地址连进来时，分不开；给它们各写一个 `inbound`。

**域名。** 设备要的若是域名，由服务端去问 `/etc/resolv.conf` 里的地址；这个查询也带着声明，按 `dns` 段被接管，答案记给那台设备，`domain()` 照常。

## 服务端怎样对待不该来的

| | |
| --- | --- |
| 密钥不对、重放、格式不对、时间差超过 30 秒 | TCP 立刻复位，UDP 不回应，不给探测的人任何别的信息。日志里写原因，限制行数 |
| 目的地是回环、链路本地、组播、广播地址，包括解析出来是这些的域名 | 拒绝：拿到密钥的人不该能访问只对这台机器自己开放的服务。局域网的地址由 `route` 决定 |
| 10 秒没有完成第一个请求的连接 | 复位；这样的连接最多 1024 个，再多时关掉最老的 |
| 别的用户想绑定 `inbound` 的端口 | 内核程序拒绝，服务端没在运行的时候也一样 |

**防重放。** 盐记 60 秒，UDP 会话的包编号用 2048 宽的窗口（RFC 6479 的做法）。重启后没有这些记录，所以启动后的 60 秒里，时间戳早于启动时刻的请求一律拒绝。

## 程序的结构

`src/ss/`。一个线程，一个 epoll。所有连接共用一个读缓冲区；一条连接只在一个块没收全、或者对面暂时收不下时有自己的缓冲区，对面收不下就不再读，占用有上限。

| 文件 | |
| --- | --- |
| `main.c` `conf.c` `log.c` `loop.c` `net.c` | 启动和放弃特权；配置；日志；epoll 和定时器；监听、地址检查、辅助进程 |
| `tcp.c` `udp.c` | 服务端和客户端 |
| `proto.c` | 报文的格式：只处理内存，不碰套接字，模糊测试测它 |
| `crypto.c` `blake3.c` | AES-256-GCM 用 libcrypto。BLAKE3 只用来导出密钥，输入不超过一个块，约 60 行，用作者公布的测试向量检查；Arch 的 libblake3 会带进 oneTBB 和 C++ 运行库 |
| `dns.c` | 查询域名：`getaddrinfo()` 会阻塞，也不能在发送之前声明 |
| `origin.c` `neigh.c` | 声明；问网卡地址 |

- 客户端等程序的第一段数据最多 100 毫秒，和头一起发出；没有、或者不到 900 字节，就带随机长度的填充。
- 一个方向结束时只关那个方向。在一个块中间断开是错误，两侧都复位，不会被当成正常结束。
- 加密后超过网卡 MTU 的 UDP 包由内核分片。shadowsocks-rust 和 sing-box 会丢掉这样的包。
- UDP 的应答要从程序原来要去的地址和端口发出，绑定别人的地址要 `CAP_NET_RAW`，小于 1024 的端口还要 `CAP_NET_BIND_SERVICE`。这件事由辅助进程做：收到一个地址，交回一个绑好的套接字。地址是服务器说的，所以本机自己的地址一律不绑。
- 一条连接在启动时就开着、之后换了服务端的，不迁移：重启就断，程序自己会重连。

协议的依据是 [SIP022](https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md)。每种情况预期的结果在 [shadowsocks-test-plan.md](shadowsocks-test-plan.md) 和 [test-plan.md](test-plan.md) 的“Shadowsocks”一节。

## 从 shadowsocks-rust 换过来

不改配置就不会有任何变化：`tproxy` 出站照常用外面的代理，`inbound` 不写就没有。

1. 每个密钥一个文件，内容是原来 json 里的 `password`。例子里是 `phone`：

   ```bash
   sudo install -m 600 /dev/null /etc/bpfroute/phone.key
   ```

   ```bash
   sudo sh -c 'jq -r .password /etc/shadowsocks-rust/server/main.json > /etc/bpfroute/phone.key'
   ```

2. 留一份现在的配置：

   ```bash
   sudo cp /etc/bpfroute/bpfroute.conf /etc/bpfroute/bpfroute.conf.rust
   ```

3. 改 `/etc/bpfroute/bpfroute.conf`：

   | 原来 | 换成 |
   | --- | --- |
   | 出站 `type = tproxy`，`owner = ss-local` | `type = shadowsocks`，加 `server` 和 `key`，去掉 `owner`；`port` 和 `dns` 不变 |
   | 没有 | `inbound` 段，每个 `ssserver` 服务一个，写在 `outbound` 前面 |
   | `skgid(ss-local) -> direct` | 去掉：自己的客户端不用写 |
   | `skgid(ss-server) { … }` 这样管服务端流量的 | `inbound(名字, 名字) { … }` |

4. 检查：

   ```bash
   sudo bpfroute check
   ```

5. 换过去。手机上的客户端什么都不用改：

   ```bash
   sudo sh -c 'systemctl disable --now "shadowsocks-rust-*@*"; systemctl restart bpfroute'
   ```

一条命令退回原来的样子（`@` 后面换成自己的名字）：

```bash
sudo sh -c 'cp /etc/bpfroute/bpfroute.conf.rust /etc/bpfroute/bpfroute.conf; systemctl restart bpfroute; systemctl stop bpfroute-server bpfroute-client; systemctl enable --now shadowsocks-rust-local@main shadowsocks-rust-server@main'
```
