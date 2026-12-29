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

[doc/requirements.md](doc/requirements.md) 是需求，[doc/design.md](doc/design.md) 是设计和取舍，[doc/architecture.md](doc/architecture.md) 是分层和加东西的地方，[doc/conventions.md](doc/conventions.md) 是改动这个仓库的规范，[doc/log.md](doc/log.md) 是全部日志，[doc/stat.md](doc/stat.md) 是全部计数，[doc/shadowsocks.md](doc/shadowsocks.md) 是服务端和客户端，[doc/testing.md](doc/testing.md) 是编辑器的设置和测试，[doc/test-plan.md](doc/test-plan.md) 是全部情况和每一步的预期。

## 本程序在内核里花的时间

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
