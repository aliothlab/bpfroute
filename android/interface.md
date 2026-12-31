# App 接口

App 通过 `su -c` 执行 `bpfroute app` 命令管理模块。当前版本为 1。

| 项目 | 值 |
| --- | --- |
| 程序 | `/data/adb/modules/bpfroute/bin/bpfroute` |
| App 的包名 | `io.github.aliothlab.approuting`，只安装在主用户中 |

| 命令 | 作用 |
| --- | --- |
| [`app state [--follow]`](#状态) | 运行状态 |
| [`app start`、`stop`、`hold`](#启动与停止) | 启动、停止、仅拦截 |
| [`app routes [set]`](#出站) | 各应用的出站和局域网访问 |
| [`app options [set]`](#选项) | 网络连接检查、代理的 DNS |
| [`app server [set]`](#服务器) | 服务器 |
| [`app server test`](#app-server-test) | 测试服务器 |
| [`app server adopt`](#app-server-adopt) | 接管已有的配置 |
| [`app rules`](#规则) | 当前规则 |
| [`app flows --follow`](#连接) | 连接 |
| [`app packages`](#应用) | 已安装的应用 |
| [`app language`](#语言) | 说明的语言 |
| [`app remove`](#安装与移除) | 移除模块 |

## 约定

- 命令固定不变，数据从标准输入传入，不拼接到命令中。
- 输出为 UTF-8，每行一个 JSON 对象，字段 `t` 表示类型。应忽略未知的字段和类型。
- 未知的值为 `null`。
- 写入操作要么全部生效，要么不做修改。运行时，命令返回即已生效；未运行时只修改文件。
- 多个写入操作依次执行，不会互相覆盖。

成功时退出状态为 0。失败时不为 0，标准输出的最后一行为：

```json
{"t":"error","code":"…","message":"…"}
```

`code` 用于选择界面文字，`message` 只用于日志，不包含地址和密钥。

通用的错误代码：

| `code` | 原因 |
| --- | --- |
| `syntax` | 输入的格式有误 |
| `custom` | 配置中有手动编写的规则，App 不能修改 |
| `failed` | 其他错误，详见 `bpfroute log` |

命令不存在时，shell 的退出状态为 127，表示没有 root 权限或没有安装模块。模块版本过旧、不支持 `app` 时，退出状态为 1，标准输出为空。

## 状态

`app state` 输出一次当前状态。`app state --follow` 先输出当前状态，之后在状态改变时输出，标准输入关闭时退出。

```json
{"t":"state","v":1,"version":"0.1.0-12-g7730ec7","module":"ok","run":"on","net":true,"server":"ok","reason":null,"key":"ok","no-network":true,"since":1798460000}
```

| 字段 | 说明 |
| --- | --- |
| `v` | 接口版本，不兼容的修改时增加 |
| `version` | 模块的版本 |
| `module` | 模块在 KernelSU 中的状态，见下表 |
| `run` | 运行状态，见下表 |
| `net` | 是否有可用的 `uplink`。未运行时为 `null` |
| `server` | 服务器的状态，见下表 |
| `reason` | `server` 为 `unresolved` 时的[原因](#解析失败的原因)，否则为 `null` |
| `key` | `ok`；`locked`：首次解锁前无法读取；`missing`：文件不存在。没有服务器时为 `null` |
| `no-network` | 系统能否使应用检测到无网络，用于出站 `no-network`。守护进程启动后检测，结果在 `system_server` 重启前有效，尚未检测时为 `null` |
| `since` | 用户启动的时间，Unix 时间戳，单位为秒。进程重启和重新加载时不变，停止时为 `null` |

`key` 不为 `ok` 时，`run` 仍为 `on`：直连的应用不受影响，走代理的应用不能联网，密钥可以读取后自动恢复。

`module` 的值：

| 值 | 含义 |
| --- | --- |
| `ok` | 正常 |
| `restart` | 首次安装，重启手机后生效 |
| `disabled`、`removed` | 已停用或标记为移除，重启手机后生效，当前仍正常工作 |
| `corrupt` | 文件已损坏，需要重新安装 |

`run` 的值：

| 值 | 含义 |
| --- | --- |
| `off` | 用户已停止，重启手机后也不会启动 |
| `starting` | 正在启动 |
| `on` | 正在运行 |
| `hold` | 仅拦截 |
| `bad` | 配置有误，使用原配置，或只允许必须直连的系统流量 |
| `down` | 模块已停用，或首次安装后尚未重启手机 |

`server` 的值：

| 值 | 含义 |
| --- | --- |
| `ok` | 正常 |
| `unresolved` | 域名解析失败 |
| `unreachable` | 无法建立 TCP 连接 |
| `silent` | 已连接但没有有效的响应，通常是密钥或时间不正确 |
| `null` | 尚未使用 |

`server` 根据实际流量判断，不定时检测。连续多条连接没有响应，无法区分是服务器还是目的地的问题时，守护进程会通过服务器发送一次请求，每分钟最多一次，没有响应才为 `silent`。

### `troubles`

`state` 之后总有一行 `troubles`，列出代理连接没有响应的应用。使用 `--follow` 时，两者各自在内容改变时输出。

```json
{"t":"troubles","apps":[{"uid":10342,"since":1798460000,"count":5,"name":"example.com"}]}
```

| 字段 | 说明 |
| --- | --- |
| `apps` | 当前的全部应用。没有或未运行时为空数组 |
| `since` | 第一条无响应的连接开始的时间 |
| `count` | 连续无响应的次数 |
| `name` | 最近一次的域名，未知时为 `null` |

以下情况计为一次无响应：

| 协议 | 条件 |
| --- | --- |
| TCP | 发送数据后，对端在 10 秒内没有返回数据，或未返回数据就结束连接 |
| QUIC | 2 秒后重传过，且 10 秒内没有收到任何包 |

其他 UDP 协议不一定有响应，不统计。

同时满足以下条件时列出应用：

- 连续 3 次无响应，且至少有 2 个不同的目的地址。
- 期间服务器响应过其他连接，否则属于服务器或网络的问题。
- 期间该应用没有收到过任何 TCP 或 QUIC 响应。因此，QUIC 不可用但 TCP 正常的应用不会列出。

应用收到响应或出站改变后移除。系统代为建立的连接计入对应的应用。

## 启动与停止

| 命令 | 作用 |
| --- | --- |
| `app start` | 启动，并在手机启动时自动启动 |
| `app stop` | 停止 |
| `app hold` | 仅拦截：走代理的应用不能联网，其他流量不受影响。用于切换运行模式 |

命令在操作完成后退出，已处于目标状态时直接成功。

| `code` | 原因 |
| --- | --- |
| `no-server` | 没有设置服务器 |
| `config` | 配置有误 |
| `kernel` | 内核不支持 |
| `down` | 与 `state` 的 `down` 相同 |
| `timeout` | 30 秒内没有完成。操作仍在继续，可以通过 `state` 查看 |
| `stopped` | 启动过程中执行了 `app stop` |

启动过程中可以执行 `app stop`，以后执行的命令为准。启动失败时保持原来的停止状态。

## 出站

`app routes`：

```json
{"t":"routes","default":"proxy","apps":[{"app":"com.tencent.mm@0","route":"direct"},{"app":"com.foo@0","route":"lan-only"}],"lan":["com.bar@0"]}
```

- `lan` 为可以访问局域网的应用，与出站无关，不一定在 `apps` 中。
- 应用名总是包含用户编号，如 `@0`。
- 手动编写的配置中，`app()` 规则同样列出。没有配置时 `default` 为 `proxy`，`apps` 和 `lan` 为空。

`app routes set` 从标准输入读取全部内容：

```
default proxy
direct com.tencent.mm@0
no-network com.game@0
lan-only com.foo@0
proxy com.bar@0
lan com.bar@0
end
```

- 缺少 `end` 时不做修改。最多 4096 个应用，超过时 `code` 为 `too-many`。
- `default` 为 `proxy`、`direct`、`lan-only` 或 `no-network`，适用于其他所有应用、系统组件和以后安装的应用。[必须直连的系统流量](configuration.md#必须直连的系统流量)不受影响。
- 可以包含系统应用和尚未安装的应用。多个应用共用 UID 时，指定其中一个即对全部生效。
- `lan` 允许应用直连访问局域网，包括组播和广播，只在应用走代理时有作用，无论代理是单独指定的还是默认出站。
- 没有服务器时也可以写入，设置服务器后生效。
- `no-network` 立即拒绝所有流量，约 1 秒后应用检测到无网络。状态中的 `no-network` 为 `false` 时，仅拒绝流量。用于 `default` 时，UID 小于 10000 的系统组件也仅拒绝流量。
- 只断开出站改变的应用的连接。改变 `default` 需要重新加载，约 1 秒，走代理的连接会断开。

## 选项

`app options`：

```json
{"t":"options","network-check":true,"proxy-dns":"1.1.1.1"}
```

`app options set` 从标准输入读取，每行一项，省略的选项不变：

```
network-check off
proxy-dns 1.1.1.1
end
```

| 选项 | 说明 | 默认 |
| --- | --- | --- |
| `network-check` | 系统是否检查网络连接和 Wi‑Fi 登录页，对应系统设置 `captive_portal_mode`，下次连接网络时生效。系统没有响应时为 `null` | `on` |
| `proxy-dns` | 走代理的应用使用的 DNS 服务器，格式同 [`server`](#服务器) 的 `dns`，不支持加密 DNS。修改后清空 DNS 缓存，走代理的连接会断开 | `1.1.1.1` |

`proxy-dns` 在手动编写的配置中有多个地址时，返回第一个；写入时替换全部。配置为 `dns = none` 时返回 `null`。

没有服务器时也可以写入，设置服务器后生效。

## 服务器

`app server`：

```json
{"t":"server","host":"vps.example.com","port":8443,"method":"2022-blake3-aes-256-gcm","key":"module","dns":null}
```

| 字段 | 说明 |
| --- | --- |
| `host` | 没有服务器时为 `null` |
| `key` | 密钥的位置。`module`：`/data/adb`；`app`：App 的数据目录 |
| `dns` | 解析 `host` 的 DNS 服务器。使用当前网络的 DNS，或 `host` 为 IP 地址时为 `null` |
| `dns-resolver` | `dns` 的主机为域名时，解析该域名的 DNS 服务器。使用当前网络的 DNS 时为 `null` |

`app server set` 从标准输入读取：

```
host vps.example.com
port 8443
dns https://dns.alidns.com/dns-query
dns-resolver 223.5.5.5
key BASE64
end
```

`dns` 和 `dns-resolver` 可以省略，省略时使用当前网络的 DNS：

| 选项 | 格式 |
| --- | --- |
| `dns` | IP 地址；`tls://主机[:端口]`，默认端口 853；`https://主机[:端口]/路径`，默认端口 443 |
| `dns-resolver` | IP 地址。只在 `dns` 的主机为域名时使用 |

- 协议名为小写。主机为域名、IPv4 地址或带方括号的 IPv6 地址。总长度不超过 255 字节。
- 单独的 IP 地址不能带端口，也不能是回环、组播、未指定或链路本地地址。
- 查询直连发送。失败时不改用其他 DNS 服务器，也不改用不加密的协议。

### 密钥

模块将密钥写入 `/data/user/0/io.github.aliothlab.approuting/no_backup/server.key`，该目录在手机首次解锁后才能读取。文件权限为 0600，所有者和 SELinux 标签与目录相同。写入成功后，删除 `/data/adb` 中原来的密钥文件。

目录由 App 通过 `getNoBackupFilesDir()` 创建。目录不存在时 `code` 为 `no-app`，首次解锁前为 `locked`。

### `app server adopt`

接管已有的配置，在 App 首次选择 BPF 模式时执行：

- 密钥移动到 App 的数据目录，服务器地址不变。
- 配置改写为固定的格式，原配置保存为 `/data/adb/bpfroute/bpfroute.conf.old`。各应用的出站保持不变。
- 配置包含其他规则（如域名、IP）时不做修改，`code` 为 `custom`。
- 已经接管时不做修改。

### `app server test`

使用标准输入中的设置（格式同 `set`）通过服务器发送一次请求，不影响正在使用的配置：

```json
{"t":"test","ok":true,"ms":86}
```

失败时 `code` 为 `unresolved`、`unreachable` 或 `silent`，含义与 `state` 的 `server` 相同。`unresolved` 时包含 `reason`。

最长需要 17 秒：解析 8 秒，连接 3 秒，等待响应 5.5 秒。

### 解析失败的原因

| `reason` | 原因 |
| --- | --- |
| `unreachable` | 无法连接 DNS 服务器 |
| `silent` | DNS 服务器没有响应 |
| `tls` | TLS 握手失败 |
| `certificate` | 证书不受信任 |
| `certificate-name` | 证书与主机不匹配 |
| `certificate-expired`、`certificate-early` | 证书已过期或尚未生效，也可能是手机时间不正确 |
| `http` | 不支持 HTTP/2，或状态码不是 200 |
| `refused` | DNS 服务器返回错误 |
| `malformed` | 响应的格式有误 |
| `no-name` | 域名不存在 |
| `no-address` | 域名没有 A 或 AAAA 记录 |
| `unresolved` | 原因未知 |

以 `bootstrap.` 开头的表示解析 `dns` 的主机时出错，如 `bootstrap.no-name`。

## 规则

`app rules` 先输出 `rules`，然后按匹配的顺序每条规则一行。未运行时只输出第一行，`gen` 为 `null`。

```json
{"t":"rules","gen":305419896}
{"t":"rule","n":1,"text":"app(com.sina.weibo) -> reject","kind":"app"}
```

| 字段 | 说明 |
| --- | --- |
| `gen` | 根据全部规则计算，任意一条规则改变时随之改变 |
| `n` | 显示的序号 |
| `text` | 规则的内容。单独设置出站或局域网访问的应用各占一行 |
| `kind` | 规则的来源，见下表 |

| `kind` | 规则 |
| --- | --- |
| `app` | 各应用的出站 |
| `dns` | `private-dns(automatic) && dport(853, 443) -> reject` |
| `exempt` | `system(essential) -> direct`，见[必须直连的系统流量](configuration.md#必须直连的系统流量) |
| `lan` | 各应用的局域网访问，如 `app(com.bar) && daddr(@lan) -> direct` |
| `final` | 默认出站 |
| `conf` | 手动编写的其他规则 |

[私人 DNS](configuration.md#私人-dns) 设置了主机名时，`dns` 规则不生效。App 通过 `LinkProperties.getPrivateDnsServerName()` 检测并提示用户。

## 连接

`app flows --follow` 依次输出以下内容，每秒最多一次，标准输入关闭时退出：

1. `hello`：版本和出站的名称。
2. 内核中记录的连接，从旧到新。每条为一个 `begin`，已结束的随后有一个 `end`。
3. 被拒绝的连接 `refused`。
4. `{"t":"now"}`，表示已有的记录结束。
5. 新的 `begin`、`end` 和 `refused`。

重新加载配置或启动后，重新从 `hello` 开始，之前的 `id` 全部失效。未运行时只输出 `hello`（`outs` 为空）和 `now`。

```json
{"t":"hello","v":1,"version":"…","outs":{"0":{"name":"direct","type":"direct"}}}
{"t":"begin","id":7,"ts":1798460000,"proto":"tcp","dst":"203.0.113.7","dport":443,"uid":10342,"for_uid":null,"process":"com.tencent.mm:push","out":1,"rule":6,"gen":305419896,"name":"example.com"}
{"t":"end","id":7,"ts":1798460030}
{"t":"refused","id":8,"ts":1798460000,"last":1798460030,"count":37,"proto":"udp","dst":"192.168.1.1","dport":53,"uid":10220,"for_uid":null,"process":null,"out":254,"rule":1,"gen":305419896,"name":null}
```

| 字段 | 说明 |
| --- | --- |
| `out` | `hello.outs` 中的编号，`type` 为 `direct`、`shadowsocks` 或 `reject` |
| `rule`、`gen` | `rules` 中的 `n` 和当时的 `gen`。`gen` 与已读取的不同时，应重新执行 `app rules`。无法对应到当前的规则时，两者均为 `null` |
| `for_uid` | 系统代为建立连接时对应的应用，来自流量统计标记。没有标记或小于 10000 时为 `null` |
| `process` | 发送第一个包的进程的完整名称。进程已结束，或不属于该应用时为 `null` |
| `dst` | 地址。为 `null` 时表示域名查询，仅用于 `refused` |
| `name` | 该应用查询 `dst` 时使用的域名，没有查询过时为 `null`。`dst` 为 `null` 时为查询的域名 |
| `ts` | 开始时间或结束时间。执行命令之前已结束的连接，`end` 的 `ts` 为 `null` |

- UDP 流空闲 120 秒后结束。
- 不包括被接管的 DNS 查询和 bpfroute 自身的连接。

`refused` 合并同一应用到同一地址和端口的被拒绝的连接：

- `ts` 和 `last` 为第一次和最后一次的时间，`count` 为次数。次数增加时，以相同的 `id` 重新输出，每秒最多一次。
- 包括出站为 `no-network` 的应用发起的连接，由系统阻止，没有发出包。不包括到端口 0 的 UDP 连接，系统用它检测本机地址。
- 这些应用通过系统解析域名时，查询不会发出，按域名合并为 `dst` 为 `null`、`dport` 为 53 的记录。应用使用自己的加密 DNS 时没有这类记录。
- `dport` 为 53 的是 DNS 查询。
- `out` 为代理出站时，表示因仅拦截或无法读取密钥而被拒绝。
- 连接最多 4096 条，域名查询最多 1024 条，超过时淘汰最旧的记录。

`app flows clear` 清除已有的记录，不影响已建立的连接和正在执行的 `app flows`。

## 应用

`app packages` 输出一行：

```json
{"t":"packages","apps":[{"app":"me.weishu.kernelsu","uid":10359,"path":"/data/app/…/base.apk"}]}
```

包括主用户中已安装且有联网权限的应用。App 自行查询时，部分应用可能被其他模块隐藏。

- 已停用的应用同样列出。已卸载的预装应用、只安装在其他用户中的应用、已归档和被 `pm hide` 隐藏的应用不列出，但其出站设置保留。
- `path` 为 APK 的路径，用于读取名称和图标。系统没有响应时，列出 `packages.list` 中的全部应用，`path` 为 `null`。

## 语言

`app language` 返回 KernelSU 模块列表中说明的语言，`zh-CN` 或 `en`：

```json
{"t":"language","tag":"zh-CN"}
```

App 单独设置了语言时使用该语言，否则使用系统语言。App 无需执行此命令，`app state --follow` 结束时会检查语言并更新说明。

## 安装与移除

安装和更新使用相同的命令：

```bash
/data/adb/ksud module install module.zip
```

更新立即生效。首次安装后可以执行所有命令，但需要重启手机才能启动，此时 `module` 为 `restart`，`run` 为 `down`。

不能安装时，命令返回非 0，原模块继续运行，输出中包含一行 `{"t":"error","code":"kernel"}`：

| `code` | 原因 |
| --- | --- |
| `kernelsu` | KernelSU 的管理器或内核部分低于 3.3.2 |
| `late-load` | KernelSU 不是在手机启动时加载的 |
| `arch` | 处理器不是 arm64 |
| `corrupt` | 文件不完整，通常是存储空间不足 |
| `kernel` | 内核无法加载 eBPF 程序 |
| `config` | 新版本不支持当前的配置 |

`app remove` 停止分流，删除由 App 写入的配置，并在 KernelSU 中标记为移除。App 被卸载时，模块自动执行相同的操作。

## VPN 模式

VPN 模式不使用模块，状态、测试结果和连接由 App 的引擎提供，格式相同，并增加以下内容：

| 字段 | 增加的值 |
| --- | --- |
| `state` 的 `server`，以及 `app server test` 的 `code` | `local`：无法连接，且服务器在局域网中，App 可能没有访问局域网的权限 |
| `proto` | `icmp`（包括 ICMPv6）和 `ip-编号`。系统无法查询所属的应用，因此 `uid` 为 -1，`dport` 为 0 |
| `refused` 的 `why` | 出站允许但仍被拒绝的原因，见下表。因出站为拒绝时为 `null` |

| `why` | 原因 |
| --- | --- |
| `link` | 目的地为组播、广播或链路本地地址，无法通过代理到达 |
| `lan` | 直连的应用访问局域网，App 不代替其他应用访问局域网 |
| `protocol` | 不是 TCP 或 UDP |
| `full` | 连接数已达上限 |
