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

配置文件是 `/etc/bpfroute/bpfroute.conf`，写法见 [doc/configuration.md](doc/configuration.md)。

## 运行

启动、停止、日志、监测和排错见 [doc/operation.md](doc/operation.md)。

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
