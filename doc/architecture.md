# 架构

程序由哪些部分组成，谁可以用谁，要加东西时加在哪里。每个部分为什么这样做见[设计](design.md)，怎样写代码见[规范](conventions.md)。

## 四个部分

| 部分 | 源码 | 身份 | 能做什么 |
| --- | --- | --- | --- |
| 内核里的程序 | `src/bpf/` | 内核 | 判定每条连接。守护进程不在时照常工作 |
| 守护进程 | `src/*.c` | root | 读配置，装入和更换内核里的程序，维护它们要查的表，回答接管的 DNS 查询 |
| 监测 `bpfroute-monitor` | `src/monitor.c` | 守护进程的子进程，没有特权 | 把内核报来的事实写成 [monitor.md](monitor.md) 的格式。停了不影响分流 |
| 服务端 `bpfroute-server`、客户端 `bpfroute-client` | `src/ss/` | 两个独立的进程，各有自己的用户 | 处理来自网络的加密数据。不和守护进程共用地址空间，也不链接 libbpf 和 libsystemd |

四个部分之间只有写定的接口：

| 从 | 到 | 接口 | 在哪里写定 |
| --- | --- | --- | --- |
| 守护进程 | 内核里的程序 | 表，`struct config` | `src/bpf/abi.h`、`config.h`、`maps.h` |
| 内核里的程序 | 守护进程 | 计数；新的监听套接字、表满了、新的 cgroup | `src/bpf/stats.h`、`maps.h` |
| 内核里的程序 | 监测 | `struct flow_event` | `src/bpf/event.h` |
| 守护进程 | 服务端、客户端 | 一份配置（memfd）；服务器地址改变时经管道 | `src/shadowsocks.c`、`src/ss/conf.c` |
| 服务端、客户端 | 内核里的程序 | 套接字属于哪台设备的声明 | `src/bpf/origin.h` |
| 监测 | 网页 | 事件流 | [monitor.md](monitor.md) |

## 守护进程的分层

一个文件只能包含更低的层的头文件。同一层之间默认不能包含，例外都写在表里，多写的也算错，绕成一圈的也算错：任何一个文件都能连同它下面的单独拿出来编译和测试。`make check-plan` 按这张表检查 `src/` 里的每一条 `#include`，也检查每个文件都在表里。

| 层 | 文件 | 负责 | 同一层里可以用 |
| --- | --- | --- | --- |
| 7 | `main` | 命令、信号，按什么次序启动 | |
| 6 | `load` `show` | 把下面几层装配起来；`stat`、`route`、`flush` 的输出 | |
| 5 | `units` `state` `exits` `place` `dest` `fill` `net` `routing` `addrs` `sockets` `sweep` `records` `relay` `upstream` `answers` `worker` `dns` `shadowsocks` `monitor` | 各管一件事 | `state` → `routing` `units`；`exits` → `state`；`place` → `exits` `state`；`fill` → `dest`；`net` → `addrs` `exits` `routing`；`sockets` → `sweep`；`answers` → `records`；`upstream` → `relay`；`worker` → `answers` `records` `relay` `upstream`；`dns` → `answers` `records` `relay` `upstream` `worker`；`monitor` → `answers` `records` `units` |
| 4 | `map` `pin` `link` `hooks` `nl` `stats` `fault` `child` | 表的读写、钉住的名字、挂载点、内核的钩子、netlink、计数、一个出站现在为什么不通、子进程 | `link` → `map` `pin` |
| 3 | `table` | 把配置里的地址排成内核查的表 | |
| 3 | `parse` `rule` `domain` `value` `lex` `platform` | 读配置文件 | `parse` → `lex` `platform` `rule` `value`；`rule` → `domain` `lex` `platform` `value`；`domain` → `lex`；`value` → `lex`；`lex` → `platform` |
| 2 | `conf` | 配置读好之后的样子，谁都从这里问 | |
| 2 | `address` `entry` `hosts` `message` `cache` `publish` `vcalloc` | 只算，不写日志 | `hosts` → `address`；`message` → `address`；`cache` → `message` `vcalloc` |
| 1 | `lib/` | 两个程序都要的：日志，事件循环和定时器 | 互相 |

`src/ss/` 是另一个程序，只能用自己目录里的、`src/lib/` 和 `src/bpf/origin.h`。`src/lib/` 不用别的目录里的任何东西，`src/bpf/` 也是。守护进程能用 `src/bpf/` 里写定接口的那几个头文件：`abi.h`、`config.h`、`event.h`、`stats.h` 和它的 `stats_list.h`。`src/bpf/` 里面的次序见[设计](design.md#模块)。

各层的约定：

- 第 2 层只返回结果和原因，由知道对象是谁的上层去写日志。配置的错误由第 3 层自己写，因为只有它知道行号。
- 配置读完就不再变：别的文件看到的是 `const struct conf *conf`。装入时还要改的两步（出站的位置、放掉地址表的原料）由 `load.c` 把可以改的那一份作为参数交给它们。运行中会变的（服务器现在的地址、接口的编号）归管它的那个文件。
- 全局变量只有一个写者，写在声明旁边。别的文件要它改变，调用管它的那个文件的函数。
- 没有收纳杂物的头文件。`foo.h` 只声明 `foo.c` 提供的东西。

## 扩展点

下面是全部允许“加一行”的地方。每一处都是写出来的表；漏了一步由编译器、测试或 `make check-plan` 指出，不靠记性。

| 要加什么 | 加在哪里 | 还要做什么 | 漏了会怎样 |
| --- | --- | --- | --- |
| 一个配置项 | `parse.c` 里所在小节的 `struct key` 表：名字，解析它的函数 | README 里写明 | 没写进 README，`check-plan` 报错。“expected …”的提示由表生成 |
| 一种条件（`skuid`、`dport` 这一类） | `rule.c` 的 `enum` 和 `kinds[]`：名字，说的是程序、设备、包还是名字，怎样记下一个值 | `maps.h` 的一张表，`fill.c` 填它（目的地的在 `dest.c`），`policy.h` 里查它 | 有编号没有那一行，读第一份配置的测试就不过；没有查它，这个条件的网络测试不过 |
| 一个失败计数 | `src/bpf/stats_list.h` 的一行 `KERNEL_STAT()` 或 `RELAY_STAT()`，只能加在各自的末尾 | [stat.md](stat.md) 一行 | `check-plan` 报错。表的大小固定为 64，加计数不改变钉住的布局 |
| 一种拒绝的原因 | `src/ss/refusal_list.h` 的一行 `REFUSAL()`：名字，级别，文字 | [log.md](log.md) 一行 | `check-plan` 报错 |
| 一个域名解析失败的原因 | `src/ss/dns_error_list.h` 的一行 `DNS_ERROR()` | 同上 | 同上 |
| 一行日志 | 用 `pr_*()`、`outbound_log()`、`server_log()` 这一类写 | 同上 | 同上 |
| 一个一直要有的子进程 | 一个 `struct supervised`：名字，怎样启动，隔多久再启动 | 无 | 启动、结束、重试、日志都由 `child.c` 做 |
| 一种向上游询问 DNS 的方式 | `upstream.c`，接口只有 `upstream_ask()` 和给 TCP 子进程的 `upstream_connect()` | 无 | 谁问的、按哪条规则、缓存、记录、监测都在它外面，不用动 |
| 等一个描述符，或者过一会儿再做的事 | 模块自己的 `struct watch`、`struct timer` | 无 | `main.c` 不用知道有它 |
| 监测的一种事实 | `event.h` 的字段，`monitor.c` 写出它 | [monitor.md](monitor.md) 一行，`test/events.py` 一行 | `check-plan` 报错 |
| 一个源文件 | `src/` | 上面的分层表里写上它 | `check-plan` 报错 |
| 一个测试 | [test-plan.md](test-plan.md) 一行，写明预期和依据 | 同一个编号的测试 | `check-plan` 报错 |

监测压缩存放时用的 `words[]` 以一个小于空格的字节代表一段文字，所以最多 31 项，编译时检查。加一种事实不需要动它，只影响占用。

## 不预留的

下面这些想过，现在都不做。预先写好的灵活性没有人用，等到要用时多半不合用，而且每次改动都要照顾它（内核 `Documentation/process/4.Coding.rst` 的“Abstraction layers”说的是同一件事）。

| 不做 | 理由 | 什么时候再考虑 |
| --- | --- | --- |
| 插件、运行时装入的模块 | 权限最高的进程里不能有别处来的代码 | 不考虑 |
| 代理协议的统一接口 | 只有一种协议。别的代理按 `type = tproxy` 接进来，已经是接口 | 需求里出现第二种内置协议 |
| `struct outbound`、`struct flow_event` 里的保留字段 | 两端总是一起编译、一起安装，改布局只要换 ABI 号 | 不考虑 |
| 每张表各自的 ABI 号 | 换布局时清空流和地址，影响只有升级时的一次 | 升级时清空造成了实际的麻烦 |
| 兼容旧的配置写法 | 需求 E3 | 不考虑 |
| 日志的其他去处、格式、轮转 | journald 已经有了 | 见[日志](log.md)的“为什么是标准错误” |
| 可以选的加密方式 | 需求 R10 只要一种 | 需求改变 |

## 一个事实只写一处

一次小改动要动很多文件，多半是因为同一个事实写了好几遍。每个事实有一处是源头，别处要么由它生成，要么由检查比对：

| 事实 | 源头 | 由它生成 | 由 `check-plan` 比对 |
| --- | --- | --- | --- |
| 配置项的名字 | `struct key` 表 | 解析、重复和未知时的提示 | README |
| 计数的名字和说明 | `src/bpf/stats_list.h` | 枚举，`bpfroute stat` 的输出 | [stat.md](stat.md) |
| 拒绝的原因、级别、文字 | `src/ss/refusal_list.h` | 枚举，日志 | [log.md](log.md) |
| 日志的级别名 | `log_levels[]` | 两个程序的配置解析 | |
| 谁可以用谁 | 本文的分层表 | | 每一条 `#include` |
| 事件的字段 | [monitor.md](monitor.md) | | `monitor.c`，`test/events.py` |
| 需求、情况、预期 | [requirements.md](requirements.md)、[test-plan.md](test-plan.md) | | 每个编号都有测试 |

## ABI

`src/bpf/abi.h` 只放按名字钉住、因而会跨越重启的表的键和值。改动它就要把 `ABI` 加一；升级后第一次启动时，记住的流和地址清空一次，日志里有一行 `notice`。

其余的不在这个文件里，改动它们不用换号：`event.h` 是报给监测的事件，两端属于同一次启动；`config.h` 和条件的表随每次启动重建；`stats.h` 的表大小固定，只在末尾加。
