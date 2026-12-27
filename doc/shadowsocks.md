# Shadowsocks 2022

`inbound` 是服务端：别的设备连进来，经这台机器上网。`outbound` 的 `type = shadowsocks` 是客户端：判为走它的流量送到远端的服务器。协议只有 `2022-blake3-aes-256-gcm` 一种，TCP 和 UDP，IPv4 和 IPv6，和 shadowsocks-rust（包括安卓客户端）、sing-box 互通。

自己实现只为一件事：内核里分得清一条流量是哪台设备的。用别的服务端时，经它出去的流量在内核看来都是那个进程的。

不做的：别的加密方法、旧协议、SIP023 的多用户标识、SOCKS5 和 HTTP 入口、插件、多路复用、多线程。

## 三个进程，一个服务

只有 `bpfroute.service`。守护进程按配置带起另外两个，都是同一个程序 `/usr/lib/bpfroute/shadowsocks`，只链接 libcrypto：

| 进程 | 用户 | 特权 | 做什么 |
| --- | --- | --- | --- |
| `bpfroute` | root | `CAP_BPF` `CAP_PERFMON` `CAP_NET_ADMIN`；带着另外两个时多四项，见下面 | 分流。读整份配置，把另外两个各自要知道的那一点交给它们 |
| `bpfroute-server` | `bpfroute-server` | 监听之后没有 | 所有 `inbound` |
| `bpfroute-client` | `bpfroute-client` | 主进程监听之后没有；一个不读网络数据的辅助进程留着 `CAP_NET_RAW` `CAP_NET_BIND_SERVICE` | 所有 `shadowsocks` 出站 |

服务端解析公网上任何人发来的数据，所以不能和管着全机网络的守护进程在一个进程里，也不和客户端在一起：它被攻破时，拿到的只有几个 `inbound` 的密钥和一个什么特权都没有的用户，拿不到远端服务器的密钥，也冒充不了客户端。客户端和守护进程分开是同一个道理。

另外执行一个程序，而不是 `fork()` 之后接着跑：守护进程的内存里有两边的密钥和全部配置，`fork()` 出来的带着一份副本，执行新的程序以后什么都不剩。守护进程也因此不装入 libcrypto。

### 什么时候启动和停止

| | 服务端和客户端 |
| --- | --- |
| 配置里没有 `inbound`，或者没有 `shadowsocks` 出站 | 对应的那一个不存在；没有 `inbound`、也没有要查的域名时，听它们说话的内核程序也不装入 |
| `systemctl restart bpfroute` | 跟着重启，经过它们的连接断开；直连的和经别的代理的不断 |
| `systemctl stop bpfroute` | 跟着停 |
| 守护进程崩溃、被杀 | systemd 清掉它们，5 秒后一起回来。这期间判为走客户端的连接被拒绝，不会改为直连；直连的照常 |
| 服务器的名字换了地址，在 `/etc/hosts` 里或者 DNS 里 | 客户端不重启，连着的不断，见“服务器的地址” |
| 重启时配置有错，起不来 | 同上，直到配置改对。所以先 `bpfroute check` 再重启 |
| 它们自己崩溃、被杀，或者内存不够时被内核杀掉（`OOMPolicy=continue`） | 守护进程 1 秒后再启动它，不到 10 秒又结束的隔 5 秒，一直试下去。另一个和分流都不受影响 |

守护进程不等它们准备好就算启动完成：它在网络之前启动（`Before=network-pre.target`），那时 `inbound` 写的地址可能还没有。服务端碰到这种情况每秒再试一次，日志里写一行；所有 `inbound` 在一个进程里，等到齐了才一起开始。`/etc/resolv.conf` 也一样，每次查询之前看它换了没有。

每个子进程拿着守护进程的一个 pidfd，那边一结束它就结束，所以在终端里手动运行、守护进程被强行杀掉时，也不会留下一个没人管的服务端。

### 服务器的地址

`server` 可以是名字：`/etc/hosts` 里有就用那里的，没有就由客户端去问 `server_resolver` 那个出站的 `dns`。读这个文件的是守护进程，客户端的沙箱里照旧什么文件都没有；查 DNS 的是客户端，答案由那个什么特权都没有的进程解析，不由守护进程。

- 守护进程用 inotify 监视 `/etc` 这个目录，不是文件：编辑器和 `sed -i` 是写一个新文件换掉旧的。只在有出站写了名字时才监视。
- 地址变了，它往一根管道里写一次所有服务器的地址，16 字节一个，按配置里的次序；没有写在文件里的给全零，意思是“自己去问”。客户端读到底，最后一次的算数。管道满了（客户端很久没读），旧的都作废，倒掉再写。客户端重新启动之前也写一次。
- 客户端把 UDP 会话的套接字 `connect()` 到新地址，会话编号不变。服务器按编号认会话，应答送往最后一个包的来处（SIP022 3.2.4），所以服务端按编号认会话、不管包从哪个套接字来时（自带的就是），目的地看见的端口也不变；shadowsocks-rust 给每个监听地址各记各的会话，会当作新来的，程序的套接字照样接着用，只是目的地看见的端口变了。去不了新地址的会话关掉，下一个包开新的。
- 已经连着的 TCP 换不了地址，留在原来的上面，直到它自己结束。

自己去问时（`src/ss/where.c`）：

| | |
| --- | --- |
| 问谁 | `server_resolver` 那个出站的 `dns`，从那个出站走。客户端在 `connect()` 之前对内核说明，见“内核怎样知道是哪台设备”。所以既不经过客户端自己，也不被 `dns` 段接管 |
| 问什么 | A 和 AAAA 各一次，每次用新的端口和编号；2 秒没有回答就问下一个，每个至少一次，一共至少三次。上次回答了的那个先问 |
| 用哪个 | 每次连接时看：有去 IPv6 的路就用 IPv6 的，没有就用 IPv4 的。一族有几个时，在用的还在答案里就不换，否则用第一个。回环、链路本地、组播、全零的不用 |
| 多久再问 | 到 TTL，不短于 30 秒（RFC 8767 5），不长于 5 分钟：伪造的答案给再长的 TTL 也留不久。睡眠的时间也算 |
| 没问到 | 隔 1、2、4、8、16 秒，之后每 30 秒再问（RFC 9520 3.2）；原来的地址接着用，不限多久：它最坏只是连不上，没有密钥冒充不了服务器。一直没问到时，30 秒后日志里写一行警告 |
| 还没有地址 | 新的 TCP 连接等这一次查询的结果，没问到就复位；UDP 包丢掉。它们会马上引起一次查询，离上次失败至少 1 秒 |

DNS 被劫持时，对方能让代理断线，也看得见有人在连哪个域名，但解不开内容。IPv6 有路、只是不通时，不会自己换成 IPv4：在 `/etc/hosts` 里写一行 IPv4 的。

### 沙箱

子进程从守护进程那里什么都不带：标准输入是它的配置，标准输出是日志，3 号是那个 pidfd，客户端的 4 号是上面那根管道（只在 `server` 写了名字时），服务端的 4 号是下面“防重放”里的那个文件，其余的描述符全部关掉；环境变量只有 `JOURNAL_STREAM`；换成自己的用户，不在别的组里。`bpfroute.service` 的限制照样管着它（只读的文件系统、没有设备、不能有新的特权、不能有可写又可执行的内存、按类别过滤的系统调用）。读完配置、开始监听以后，收到第一个字节之前，它再把自己关起来（`src/ss/confine.c`）：

| | 服务端 | 客户端 | 客户端的辅助进程 |
| --- | --- | --- | --- |
| 特权 | 没有 | 没有 | `CAP_NET_RAW` `CAP_NET_BIND_SERVICE` |
| 系统调用（seccomp），别的都是 `ENOSYS` | 收发、epoll、内存这些约四十个，和读文件的 | 同左，没有读文件的 | 七个和 `socket()` |
| 套接字的种类 | 只有 `AF_INET6` | 只有 `AF_INET6` | 只有 `AF_INET6` |
| 文件（Landlock） | 只能读 `/etc`、`/run` 下面的，为了 `resolv.conf` | 没有 | 没有 |
| 再监听 TCP、向别的进程发信号、连接抽象的 Unix 套接字（Landlock） | 不能 | 不能 | 不能 |
| 被别的进程调试、内存转储 | 不能 | 不能 | 不能 |

和各用一个 systemd 单元相比，不一样的地方：

- 守护进程多四项特权，只为启动它们：`CAP_SETUID`、`CAP_SETGID` 换用户（启动监测也要），`CAP_NET_BIND_SERVICE`、`CAP_NET_RAW` 交给它们。不带着它们时，启动后马上丢掉；只有服务端时丢掉 `CAP_NET_RAW`。守护进程本来就有 `CAP_BPF` 和 `CAP_NET_ADMIN`，能改写全机的网络，多出来的主要是能换成别的用户。公网来的数据，它只读转发出去的 UDP 查询的应答；服务器的域名由客户端问；读网页请求的监测进程、读 TCP 查询的进程照旧一项都没有。
- 沙箱里最严的那一层是程序自己加的，不是 systemd 在它运行之前加的。从启动到加上之间，它只读过守护进程给的配置。
- `/proc` 的内核参数和 `/proc` 里不是进程的部分（`ProtectKernelTunables=`、`ProcSubset=pid`）在它的文件系统里看得到，由 Landlock 和 seccomp 挡住。
- `/tmp`、IPC 命名空间、cgroup 和守护进程是同一个。前两样用不到，打不开；cgroup 合在一起，`systemctl status` 里的内存和 CPU 是几个进程的和。

### 密钥

- 每个密钥一个文件，要求属于 root、别人不能读写，否则 `bpfroute check` 报错。配置文件里只写路径，照旧可以让所有人读。
- 守护进程把密钥写进内存里的一个匿名文件（`memfd_create()`），封住以后作为标准输入交过去。不在任何目录里，不在环境变量和命令行里。它留着这个文件，再启动子进程时用：和内核里的程序用的是同一份配置，之后改了配置文件也不会两边对不上。
- 日志和报错从不显示密钥的内容。用过的缓冲区清零。崩溃时不存内存转储，密钥在内存里。

## 内核怎样知道是哪台设备

服务端在用一个套接字之前说明它是替谁用的（`src/bpf/origin.h`）：

```c
setsockopt(fd, SOL_BPFROUTE, BPFROUTE_ORIGIN, &origin, sizeof(origin));
```

`struct origin` 是设备连到服务端用的地址和端口、网卡地址、`inbound` 的名字。接收的是 `cgroup/setsockopt` 程序 `take_option`。它只收 `bpfroute-server` 这个用户的，名字要是配置里有的，TCP 只能在 `connect()` 之前说；其余的得到 `EPERM`、`EINVAL`、`ENOPROTOOPT`。没被收下时服务端不连接，流量不会以服务端自己的身份出去。

客户端用同一个办法说明一个套接字从哪个出站走，值是出站的名字，32 字节，后面填零：

```c
setsockopt(fd, SOL_BPFROUTE, BPFROUTE_OUTBOUND, name, OUT_NAME);
```

只收 `bpfroute-client` 这个用户的，只能是配置里 `type = direct` 的出站。`route` 和 `dns` 的规则从此不管这个套接字。只有查询服务器域名的套接字这样说；到服务器去的不说，走程序自己加的那条规则。

| 套接字 | 什么时候说 |
| --- | --- |
| TCP，到目的地 | `connect()` 之前，每个套接字一次 |
| UDP，到目的地 | 第一次发送之前，每个会话一次；设备换了地址再说一次 |
| UDP，查询域名 | `connect()` 之前 |

从那以后这个套接字按那台设备判定：`inbound()`、`smac()`、`saddr()` 看声明里的值，`skuid()`、`proc()`、`unit()` 这些本机进程的条件对它不成立。

**一台设备是什么。** 和本机在同一个网络上时是它的网卡地址：服务端向内核问（rtnetlink），不管设备用哪个 IPv4、IPv6 地址都一样，也和它直接经本机上网时是同一台，解析过的域名是同一份记录。从别的网络来的没有网卡地址，是它的 IPv4 地址，或者 IPv6 地址的前 64 位。几台设备在同一个路由器后面、共用一个 IPv4 地址连进来时，分不开；给它们各写一个 `inbound`。

**域名。** 设备要的若是域名，由服务端去问 `/etc/resolv.conf` 里的地址，文件换了就用新的；这个查询也带着声明，按 `dns` 段被接管，答案记给那台设备，`domain()` 照常。

## 服务端怎样对待不该来的

| | |
| --- | --- |
| 密钥不对、重放、格式不对、时间差超过 30 秒 | TCP 立刻复位，UDP 不回应，不给探测的人任何别的信息。日志里写原因，限制行数 |
| 目的地是回环、链路本地、组播、广播地址，包括解析出来是这些的域名 | 拒绝：拿到密钥的人不该能访问只对这台机器自己开放的服务。局域网的地址、本机在别的接口上的地址由 `route` 决定 |
| 10 秒没有完成第一个请求的连接 | 复位；这样的连接最多 1024 个，再多时关掉最老的 |
| 别的用户想绑定 `inbound` 的端口 | 内核程序拒绝，服务端没在运行的时候也一样 |

**防重放。** 盐记 62 秒（时间戳按整秒算，两头各 30 秒，再加两秒：一秒是取整，一秒是没有察觉的回拨），UDP 会话的包编号用 2048 宽的窗口（RFC 6479 的做法）。有两种时候这些记录靠不住：服务端刚启动，还没有记录；系统时间往回拨了一秒以上，过了期、已经忘掉的请求又在 30 秒以内了，而没有验证的 NTP 可以在路上伪造。这时看时间戳本身：不比以前收过的所有请求都新的，一律拒绝（RFC 8446 8.2）。

以前收过的最新的时间戳写在 `/run/bpfroute/newest-request`，8 个字节，服务端映射到内存里直接改，不多一次系统调用。它不随服务停止而删除，关机才没有。没有它，就是开机以来还没有收过请求，上一次开机时收过的，时间戳最多比关机时晚 30 秒，所以开机 30 秒以后的才收。

代价：重启以后，同一秒里的请求被拒绝，设备重连就好；有设备的时钟快几秒，别的设备就要多等几秒，最多 30 秒。时钟快得很多、收过请求以后才拨回来的机器，要等到那个时间，或者停掉服务、删掉这个文件再启动，那就是接受这段时间里的请求可以被重放。

## 程序的结构

`src/ss/`。一个线程，一个 epoll。所有连接共用一个读缓冲区；一条连接只在一个块没收全、或者对面暂时收不下时有自己的缓冲区，对面收不下就不再读，占用有上限。

| 文件 | |
| --- | --- |
| `main.c` `conf.c` `loop.c` `net.c` | 启动；配置；epoll 和定时器；监听、地址检查、辅助进程。日志用 `src/lib/log.c`，和守护进程同一份 |
| `confine.c` | 沙箱 |
| `tcp.c` `udp.c` | 服务端和客户端 |
| `proto.c` | 报文的格式：只处理内存，不碰套接字，模糊测试测它 |
| `refusal.c` | 不接受的每一种原因：一张表，写着名字、级别和文字 |
| `crypto.c` `blake3.c` | AES-256-GCM 用 libcrypto。BLAKE3 只用来导出密钥，输入不超过一个块，约 60 行，用作者公布的测试向量检查；Arch 的 libblake3 会带进 oneTBB 和 C++ 运行库 |
| `dns.c` | 查询域名：`getaddrinfo()` 会阻塞，也不能在发送之前声明 |
| `where.c` | 客户端：服务器在哪里，什么时候再问 |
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
   | 出站 `type = tproxy`，`owner = ss-local` | `type = shadowsocks`，加 `server`、`server_port` 和 `key`，去掉 `owner`；`port` 和 `dns` 不变 |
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
sudo sh -c 'cp /etc/bpfroute/bpfroute.conf.rust /etc/bpfroute/bpfroute.conf; systemctl restart bpfroute; systemctl enable --now shadowsocks-rust-local@main shadowsocks-rust-server@main'
```
