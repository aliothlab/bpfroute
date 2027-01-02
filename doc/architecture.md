# 架构

本文说明 bpfroute 的组成部分、模块之间的依赖，以及增加功能时需要修改的位置。设计的原因见[设计](design.md)，代码风格见[开发规范](conventions.md)。

## 组成部分

| 部分 | 源代码 | 运行身份 | 职责 |
| --- | --- | --- | --- |
| eBPF 程序 | `src/bpf/` | 内核 | 为每条连接匹配规则。守护进程未运行时继续工作 |
| 守护进程 | `src/*.c` | root | 读取配置，加载 eBPF 程序，维护 BPF map，启动其他进程 |
| DNS 转发 `bpfroute-dns` | `src/relay.c` | `bpfroute`，没有特权 | 将 DNS 查询转发给所选出站的 DNS 服务器，记录域名对应的地址 |
| 监控 `bpfroute-mon` | `src/monitor.c` | `bpfroute`，没有特权 | 将内核事件转换为[监控接口](monitor.md)的格式。停止后不影响分流 |
| `bpfroute-server`、`bpfroute-client` | `src/ss/` | `bpfroute-server`、`bpfroute`，没有特权 | 内置的 Shadowsocks 服务端和客户端，不链接 libbpf 和 libsystemd |

各部分只通过以下接口通信：

| 发送方 | 接收方 | 接口 | 定义 |
| --- | --- | --- | --- |
| 守护进程 | eBPF 程序 | BPF map、`struct config` | `src/bpf/abi.h`、`config.h`、`maps.h` |
| eBPF 程序 | 守护进程 | 错误统计；新的监听套接字、表已满、新的 cgroup；出站改变的流；等待代理的 SYN | `src/bpf/stats.h`、`maps.h` |
| eBPF 程序 | 监控 | `struct flow_event` | `src/bpf/event.h` |
| 守护进程 | 服务端、客户端 | 配置（memfd），服务器地址（管道） | `src/shadowsocks.c`、`src/ss/conf.c` |
| 守护进程、客户端 | 对方 | 等待代理的连接及结果（Unix 套接字） | `src/ss/expect.h` |
| 服务端、客户端 | eBPF 程序 | 套接字的来源和出站 | `src/bpf/origin.h` |
| 监控 | 网页 | 事件流 | [监控接口](monitor.md) |

## 守护进程

源文件分为七层，只能包含更低层的头文件。同一层之间的依赖必须列在表中，且不能形成循环。`make check-plan` 根据此表检查 `src/` 中的所有 `#include`。

| 层 | 文件 | 职责 | 同层依赖 |
| --- | --- | --- | --- |
| 7 | `main` | 命令行、信号、启动顺序 | |
| 6 | `load` `show` `disconnect` | 加载过程；`stat`、`route`、`flush` 和 `disconnect` 命令 | |
| 5 | `units` `state` `routing` `marked` `exits` `addrs` `ifaces` `place` `fill` `net` `sockets` `sweep` `records` `upstream` `answers` `relay` `dns` `shadowsocks` `handshake` `conntrack` `services` `pages` `history` `monitor` | 各项功能，见下表 | `state` → `units`；`routing` → `state`；`marked` → `state`；`exits` → `routing` `state`；`place` → `exits` `state`；`net` → `addrs` `exits` `ifaces` `marked` `routing` `state`；`sockets` → `conntrack` `sweep`；`sweep` → `conntrack`；`handshake` → `shadowsocks`；`answers` → `records`；`relay` → `answers` `records` `upstream`；`dns` → `relay`；`services` → `units`；`history` → `answers` `pages`；`monitor` → `answers` `history` `pages` `records` `services` `units` |
| 4 | `map` `pin` `link` `hooks` `nl` `netstate` `rawip` `stats` `fault` `child` `privileges` `machines` | 访问 BPF map、固定的对象、挂载点、netlink、接口和地址、原始套接字、错误统计、出站状态、子进程及其用户和权限、容器名称 | `link` → `map` `pin`；`netstate` → `nl` |
| 3 | `table` | 将 IP 集合转换为内核中的表 | |
| 3 | `parse` `rule` `domain` `value` `lex` | 解析配置文件 | `parse` → `lex` `rule` `value`；`rule` → `domain` `lex` `value`；`domain` → `lex`；`value` → `lex` |
| 2 | `conf` | 解析后的配置 | |
| 2 | `address` `entry` `hosts` `message` `frame` `cache` `publish` `vcalloc` `tab` `json` `geoip` | 数据处理，不写日志 | `geoip` → `address`；`tab` → `vcalloc`；`hosts` → `address`；`message` → `address`；`cache` → `message` `vcalloc` |
| 1 | `lib/` | 日志、事件循环、定时器、沙箱，由守护进程和 Shadowsocks 共用 | 互相 |

其他目录的依赖：

- `src/ss/` 只能使用自身、`src/lib/` 和 `src/bpf/origin.h`。
- `src/lib/` 和 `src/bpf/` 不使用其他目录的头文件。
- 守护进程只能使用 `src/bpf/` 中的 `abi.h`、`config.h`、`event.h`、`stats.h` 和 `stats_list.h`，以及 `src/ss/` 中的 `expect.h`。

第 5 层的文件：

| 文件 | 内容 |
| --- | --- |
| `place.c`、`fill.c` | 出站的编号；将配置写入 BPF map |
| `net.c` | 接口、地址和策略路由：有变化时读取完整的状态，与应有的状态比较后修正 |
| `addrs.c`、`ifaces.c`、`exits.c`、`marked.c` | 本机地址；挂载到接口；指定网卡的出站；断开使用某个标记的连接 |
| `routing.c` | 策略路由规则和路由表 |
| `sockets.c`、`units.c` | 启动前已有的套接字；`unit()` 对应的 cgroup |
| `state.c` | 跨重启保存的状态：固定的表、修改过的系统设置 |
| `sweep.c` | 清理过期记录，表满时淘汰记录 |
| `conntrack.c` | 删除连接跟踪记录 |
| `dns.c`、`relay.c`、`upstream.c` | DNS 转发的套接字；转发进程；向 DNS 服务器查询 |
| `answers.c`、`records.c` | 处理 DNS 响应；域名映射 |
| `shadowsocks.c` | 启动内置服务端和客户端 |
| `handshake.c` | 等待客户端连上服务器的连接 |
| `monitor.c`、`history.c` | 监控进程：打开的连接；最近的事件 |
| `pages.c`、`monitor.html` | HTTP 服务和页面 |
| `services.c` | cgroup 所属的 systemd 服务 |

各层的约定：

- 第 2 层返回错误原因，由了解上下文的上层写日志。配置错误由第 3 层报告，因为只有它知道行号。
- 配置在读取后不再改变，其他文件通过 `const struct conf *conf` 访问。加载时仍需修改的内容（出站编号、释放 IP 集合的原始数据）由 `load.c` 通过参数传递。
- 全局变量只由一个文件写入，并在声明处注明。其他文件通过函数修改。
- `foo.h` 只声明 `foo.c` 提供的内容，不设置通用的头文件。

## eBPF 程序

| 文件 | 内容 |
| --- | --- |
| `socket.bpf.c` | 本机套接字：进程信息、`connect()`、`sendmsg()` |
| `host.bpf.c` | 本机发出和收到的包 |
| `lan.bpf.c` | 局域网设备的包 |
| `proxy.bpf.c` | 登记代理的套接字，将流交给代理或 DNS 转发 |
| `older.bpf.c` | 启动前已有的套接字 |
| `unix.bpf.c`、`unit.bpf.c` | `unix()` 和 `unit()` 条件 |
| `query.bpf.c` | `bpfroute route` 使用的查询，以及过期记录的清理 |
| `not_ready.bpf.c` | `not-ready = reject`，单独的目标文件 |
| `data.bpf.c` | 保存配置的全局变量 |

| 头文件 | 内容 |
| --- | --- |
| `abi.h` | 固定的表的结构，跨重启使用 |
| `config.h` | 配置和查询的结构，每次启动重新生成 |
| `event.h`、`origin.h` | 监控事件；套接字的来源 |
| `maps.h` | 共用的表 |
| `kernel.h` | 通过 CO-RE 访问的内核字段 |
| `policy.h` | 条件、规则和出站 |
| `packet.h`、`address.h` | 解析包；地址运算 |
| `flow.h`、`entry.h`、`publish.h` | 流；访问 eBPF 程序写入的表；访问守护进程写入的表 |
| `identity.h` | 套接字的进程信息 |
| `exit.h` | 指定网卡的出站 |
| `reject.h`、`report.h` | 拒绝响应；监控事件 |
| `announce.h` | 将 SYN 交给守护进程，等待代理就绪 |
| `stats.h`、`stats_list.h`、`count.h` | 错误统计 |

依赖方向：`count`、`maps` ← `entry`、`publish`；`address`、`entry`、`publish` ← `policy`、`packet` ← `flow` ← `exit` ← 各程序。

每个 `.bpf.c` 单独编译，再由 `bpftool gen object` 链接。`maps.h` 中的表声明为 `__weak`，声明不一致时链接失败。

## 增加功能

以下功能已有固定的扩展方式，通常只需在表中增加一行。遗漏的步骤由编译器、测试或 `make check-plan` 报告。

| 功能 | 修改位置 | 还需要 |
| --- | --- | --- |
| 配置选项 | `parse.c` 中对应段的 `struct key` 表 | [配置参考](configuration.md) |
| 规则条件 | `rule.c` 的 `enum` 和 `kinds[]` | 在 `maps.h` 中增加表，在 `fill.c` 中写入，在 `policy.h` 中查询 |
| 错误统计 | `src/bpf/stats_list.h` 的 `KERNEL_STAT()` 或 `RELAY_STAT()`，只能加在末尾 | [错误统计](stat.md) |
| 拒绝请求的原因 | `src/ss/refusal_list.h` 的 `REFUSAL()` | [日志参考](log.md) |
| 域名解析失败的原因 | `src/ss/dns_error_list.h` 的 `DNS_ERROR()` | [日志参考](log.md) |
| 日志 | `pr_*()`、`outbound_log()`、`server_log()` 等 | [日志参考](log.md) |
| 常驻子进程 | `struct supervised`：名称、启动函数和重启间隔 | |
| 向 DNS 服务器查询的方式 | `upstream.c` 的 `upstream_ask()` | |
| 监听描述符或定时执行 | 模块自己的 `struct watch` 或 `struct timer` | |
| 监控字段 | `event.h`、`monitor.c` 和 `history.c` | [监控接口](monitor.md)和 `test/events.py` |
| 源文件 | `src/` | 上文的分层表 |
| 测试 | [测试矩阵](test-plan.md) | 相同编号的测试 |

## 单一来源

每项信息只在一处定义，其他位置由它生成，或由 `make check-plan` 检查是否一致：

| 信息 | 定义 | 生成 | 检查 |
| --- | --- | --- | --- |
| 配置选项 | `struct key` 表 | 解析和错误提示 | [配置参考](configuration.md) |
| 错误统计 | `src/bpf/stats_list.h` | 枚举、`bpfroute stat` 的输出 | [错误统计](stat.md) |
| 拒绝请求的原因 | `src/ss/refusal_list.h` | 枚举、日志 | [日志参考](log.md) |
| 日志级别 | `log_levels[]` | 两个程序的配置解析 | |
| 模块依赖 | 本文的分层表 | | `#include` |
| 监控字段 | [监控接口](monitor.md) | | `history.c`、`test/events.py` |
| 测试用例 | [测试矩阵](test-plan.md) | | 每个编号都有测试 |

## ABI

`src/bpf/abi.h` 定义跨重启使用的表。修改其中的结构时，必须增加 `ABI` 的值，升级后首次启动会清空连接记录和域名映射。

以下内容不影响 ABI：`event.h` 只在一次启动内使用；`config.h` 和规则的表每次启动重新生成；`stats.h` 的表大小固定，只在末尾增加。

## 暂不支持的扩展

以下功能目前没有需求。预先实现会增加维护成本，且往往不符合实际需要，参见内核文档 `Documentation/process/4.Coding.rst` 的“Abstraction layers”。

| 功能 | 原因 |
| --- | --- |
| 插件和运行时加载的模块 | 不在高权限进程中执行外部代码 |
| 代理协议的统一接口 | 只内置一种协议，其他代理可以通过 `type = tproxy` 使用 |
| `struct outbound`、`struct flow_event` 的保留字段 | 两端一起编译和安装，修改结构时增加 `ABI` 即可 |
| 每张表单独的 ABI 版本 | 修改结构只影响升级后的首次启动 |
| 兼容旧的配置格式 | 需求 E3 |
| 其他日志输出和格式 | 见[为什么是标准错误](design.md#为什么是标准错误) |
| 其他加密方法 | 需求 R10 |
