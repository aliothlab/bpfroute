# Android 版运行与维护

本文只列出与 Linux 版不同的部分，其余见[运行与维护](../doc/operation.md)。

所有命令都需要 root 权限：在手机的终端中先执行 `su`，或在电脑上使用 `adb shell "su -c '命令'"`。

## 启动与停止

| 命令 | 作用 |
| --- | --- |
| `bpfroute start` | 启动，并在手机启动时自动启动 |
| `bpfroute reload` | 检查并应用新配置。配置有误时继续使用原配置 |
| `bpfroute stop` | 停止，所有流量恢复直连，重启手机后也不会启动 |

应用新配置时，走代理的连接会断开，出站不变的直连连接不中断。

### 进程被终止

bpfroute 有管理进程、守护进程和 Shadowsocks 客户端三个进程。被系统或清理工具终止后，它们会在几秒内自动重新启动：

| 被终止的进程 | 恢复之前的流量 |
| --- | --- |
| 管理进程 | 不受影响 |
| 守护进程或客户端 | 直连的连接不中断。走代理的连接断开，不会改为直连 |

终止进程的程序会记录在[日志](#日志)中。

## 更新应用集合

`bpfroute apps` 列出[应用集合](configuration.md#应用集合)、使用它们的规则和其中的应用。

`bpfroute apps set` 从标准输入读取全部集合的新内容，立即生效，无需重新加载配置。每行为集合名称和包名，最后一行为 `end`：

```bash
adb shell "su -c 'bpfroute apps set'" <<EOF
proxied org.telegram.messenger
proxied com.android.chrome@0
end
EOF
```

- 未列出的集合会被清空。所有应用最多 4096 个。
- 内容有误或缺少 `end` 时，不做任何修改。
- 只断开出站改变的应用的连接。

## 由 App 管理

“分流”App 的 BPF 模式通过 [`bpfroute app`](interface.md) 命令管理模块。退出 App 不影响分流。

App 只能管理以下配置：一个服务器及其 DNS、各应用的出站和局域网访问、默认出站。其他规则（如域名、IP）需要手动编辑，App 不会修改包含这些规则的配置。

首次选择 BPF 模式时，App 接管符合条件的已有配置：

- 原配置保存为 `/data/adb/bpfroute/bpfroute.conf.old`。
- 密钥移动到 App 的数据目录。重启手机后，首次解锁之前无法读取密钥，走代理的应用不能联网，解锁后自动恢复。清除 App 的数据后需要重新填写密码。

### KernelSU 中的状态

KernelSU 模块列表中的说明显示当前状态：

| 说明 | 状态 |
| --- | --- |
| 正在启动… | 正在启动，或进程被终止后正在恢复 |
| 运行中 | 正常 |
| 走代理的应用暂时无法联网 | App 正在切换运行模式 |
| 运行中 · 无法读取服务器密码 | 手机尚未解锁，或密钥文件不存在 |
| 已停止 | 所有应用直连 |

模块的开关只表示是否启用模块，停止分流后仍为打开。

说明的语言与 App 相同，支持简体中文和英文。

## 日志

日志保存在 `/data/adb/bpfroute/run/bpfroute.log`，超过 1 MiB 时，旧日志保存为 `bpfroute.log.old`。日志包含服务器地址，分享时使用 `bpfroute log` 的输出，其中的地址和服务器名称已隐去。

格式和级别见[日志参考](../doc/log.md)。以下是 Android 版特有的常见日志，级别为“—”的始终记录。

### 启动与停止

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `service: rejecting new connections of apps until startup is finished` | `not-ready = reject` 生效，启动完成前应用不能联网 |
| `notice` | `rejecting proxy traffic: …` | 走代理的应用不能联网。`block mode`：App 正在切换运行模式；`failed to read a server key`：无法读取密钥 |
| `info` | `service: the phone is unlocked, reading the key` | 手机已解锁，走代理的应用恢复联网 |
| `info` | `service: updated, replacing the daemon, programs still attached` | 模块已更新，正在切换到新版本 |
| `info` | `load: counters of the previous version: …` | 更新前的错误统计，更新后重新计数 |
| — | `service: command stop, process … of … (user …)` | 执行启动、停止或重新加载命令的进程及其各级父进程 |
| — | `service: converted the configuration to the format of this version, …` | 更新后，由旧版 App 写入的配置已转换为新的格式，原配置保存为 `bpfroute.conf.old` |
| — | `service: … was changed by hand and cannot be converted …` | 旧版 App 写入的配置缺少必要的规则，仍按原内容运行，但 App 不能修改 |
| — | `service: stopped, all apps connect directly` | 停止完成 |
| — | `service: the app has been uninstalled, removing the module` | App 已卸载，停止分流并移除模块 |

### 进程

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `warning` | `service: process … (…) ended by SIGKILL of process … (…), user …, a child of …, … s ago` | 进程被终止，以及执行终止的进程、其 UID 和父进程 |
| `warning` | `service: killed by another program, continuing as process …` | 管理进程被终止后已重新启动 |
| `warning` | `service: process is missing, asking init to start it` | 管理进程未自动重新启动，守护进程正在请求 init 启动 |
| `info` | `service: shutting down, SIGTERM of process … (…), user …` | 管理进程收到停止信号，以及发送信号的进程 |
| `warning` | `daemon: …, restarting in … s` | 守护进程意外退出，正在重新启动 |
| `warning` | `service: /sys/fs/cgroup/cgroup.procs: …, may be killed together with its parent process` | 未能移出父进程的 cgroup，父进程被清理时可能一起终止 |

### 应用和网络

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `info` | `net: tun0: not in uplink, not routing its traffic` | 接口不在 `uplink` 中，通常属于其他 VPN |
| `warning` | `names: failed to resolve server …` | 服务器域名解析失败，包含原因，稍后自动重试 |
| `warning` | `apps: app(…): not installed` | 配置中的应用未安装，安装后生效 |
| `warning` | `apps: app(…): has the same UID as …, the rule applies to them as well` | 规则对共用同一 UID 的应用同时生效 |
| `warning` | `no-network: app_process …: the apps are rejected, but still see a network` | 系统不支持或暂时无法使应用检测到无网络，应用仍被拒绝联网 |
| `warning` | `no-network: blocked…: …, blocked connections are not shown` | 内核不支持记录，禁止联网的应用发起的连接不显示 |
| `error` | `lookups: …` | 无法从系统的域名解析服务获得查询记录，禁止联网的应用的域名查询不显示，其他功能不受影响 |
| `warning` | `shadowsocks: client …: failed to connect to …: …` | 无法连接服务器，包含原因。`Connection timed out` 表示服务器没有响应 |
| `warning` | `handshake: failed to …` | 无法通知客户端或发送 SYN，应用重传 SYN 时重试 |
| `warning` | `server: no response, the key or the time does not match` | 服务器没有响应，密钥或手机时间不正确 |
| `info` | `server: responds, but some destinations do not` | 服务器正常，部分目的地没有响应 |

### 系统设置

| 级别 | 日志 | 说明 |
| --- | --- | --- |
| `notice` | `settings: Private DNS has a host name: …` | [私人 DNS](configuration.md#私人-dns) 设置了主机名，`domain()` 不生效 |
| `info` | `settings: Private DNS no longer has a host name` | 私人 DNS 恢复为自动或关闭 |
| `warning` | `settings: failed to read Private DNS: …` | 无法读取私人 DNS 设置，按未设置主机名处理 |
| `warning` | `settings: inotify: /data/system/users/0: …` | 无法监视设置，切换网络时才会检测到私人 DNS 的变化 |
| `warning` | `service: failed to update the state shown by KernelSU: …` | KernelSU 中显示的状态不是最新，不影响分流 |

## 已知限制

- 首次启动 bpfroute 之前，系统已缓存的 DNS 响应过期后，`domain()` 才对相应的域名生效。打开并关闭一次飞行模式可以立即清空缓存。
- 使用其他 VPN 的应用由该 VPN 处理，不分流。
- 走代理的应用通过连接互联网地址来查询手机的局域网地址时，得到 `0.0.0.0`。应用因此无法向局域网提供服务时，请将其设为直连。
- 允许网站使用摄像头或麦克风后，Chrome 会通过 WebRTC 向该网站提供所有网卡的地址，包括公网 IPv6 地址。流量仍走代理。
- 连接到手机热点的设备不分流。

## 安装的文件

| 路径 | 说明 |
| --- | --- |
| `/data/adb/modules/bpfroute/` | 模块 |
| `/data/adb/bpfroute/bpfroute.conf` | 配置文件 |
| `/data/adb/bpfroute/` | 密钥、应用集合和 IP、域名列表 |
| `/data/adb/bpfroute/run/` | 日志和运行时数据 |
