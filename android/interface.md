# App 与模块的接口，第 1 版

App 只用 `su -c` 执行下面这些固定命令，数据一律走标准输入，不拼进命令。

- 程序：`/data/adb/modules/bpfroute/bin/bpfroute`
- App 的包名：`io.github.aliothlab.approuting`（只装在主用户）
- 输出：UTF-8，每行一个 JSON 对象。读的一方跳过不认识的字段和 `t`。不知道的写 `null`，不猜。
- 成功退出 0。失败退出非 0，标准输出最后一行是 `{"t":"error","code":"…","message":"…"}`；`code` 是固定的词，App 按它选文案，`message` 只进日志，不含地址和密钥。
- 写操作要么全部生效，要么完全不变。正在运行时，命令返回时已经生效；没有运行时只改文件。
- 同时执行的写操作一个接一个，不会互相覆盖。

## 状态

`bpfroute app state`，一次；`bpfroute app state --follow`，先给现在的，之后每次变化给一行，标准输入关闭时退出。

```json
{"t":"state","v":1,"version":"v0.1.0-162-g7730ec7","module":"ok","run":"on","net":true,"server":"ok","reason":null,"key":"ok","since":1798460000}
```

| 字段 | 值 |
| --- | --- |
| `v` | 接口版本。破坏兼容时加一 |
| `module` | `ok`；`restart` 装好了，重启手机后才由 init 启动；`disabled`、`removed` 在 KernelSU 里被停用、标记移除，现在照常，重启后不再有；`corrupt` 文件和打包时不同，重新安装 |
| `run` | `off` 用户停止了；`starting`；`on`；`hold` 仅拦截；`bad` 配置有错，仍按上一份或保护状态运行；`down` 模块在 KernelSU 里被停用，或者 init 还不认识这个服务（刚装好、还没有重启手机） |
| `net` | 有没有可用的 uplink。没有在运行时为 `null` |
| `server` | `ok`；`unresolved` 解析不了服务器名；`unreachable` TCP 连不上；`silent` 连上了但没有有效回应（密钥或时间不对）；`null` 还没有用过。由真实流量得出，不定时探测；只在连续几条连接都没有回应、分不清是服务器还是目标的问题时，守护进程自己经服务器完成一次请求，没有回应才是 `silent`，一分钟至多一次，结果要等几秒 |
| `key` | `ok`；`locked` 首次解锁前读不到；`missing` App 数据被清除或文件不存在；`null` 还没有设置服务器 |
| `since` | 用户开启的时刻，Unix 秒。中途进程被杀、重新加载都不变。`run` 是 `off` 时为 `null` |

- 密钥读不到时 `run` 仍是 `on`，由 `key` 说明原因：直连的应用照常，走代理的应用不能联网。解锁后自己恢复，App 不用做什么。
- 开关的状态保存下来：用户停止以后，重启手机也不会自己启动。

`state` 后面总有一行 `troubles`：哪些应用经代理的连接得不到回应。`--follow` 时，两行各自在内容变化时再给。

```json
{"t":"troubles","apps":[{"uid":10342,"since":1798460000,"count":5,"name":"example.com"}]}
```

- `apps` 是现在的全部，没有时为空数组。没有在运行时也为空。
- 统计经代理的 TCP 和 QUIC。TCP：发出了数据，对端没有回应任何数据就结束，或者 10 秒没有回应，算一次。QUIC：2 秒以后重发过，10 秒没有收到任何包，算一次。别的 UDP 对方可以不回应，不统计。
- 一条连接发出以后，这个应用收到过 TCP 或 QUIC 的回应，这一条就不算。所以 QUIC 不通、应用改用 TCP 后正常的，不会列出。
- 同时服务器要回应过别的连接，否则是服务器、网络或密钥的问题，看 `state`，不算在应用头上。连续 3 次、去往至少 2 个地址才列出。
- 应用经代理收到 TCP 或 QUIC 的回应，或者它的出站改了，就不再列出。
- `since` 是其中第一条发出的时刻，`name` 是最后一次的域名，不知道时为 `null`。系统替别的应用建立的，算那个应用的。
- 连接有回应、但应用自己说地区不支持的，这里看不出来。

## 语言

`bpfroute app language`：`{"t":"language","tag":"zh-CN"}`，或 `en`。用 `cmd locale get-app-locales` 读用户给 App 单独设置的语言，没有设置就是系统的。语言变了，KernelSU 模块列表里的说明随之改写。App 不用执行，`app state --follow` 结束时会做同样的检查。

## 出站

`bpfroute app routes`

```json
{"t":"routes","default":"proxy","apps":[{"app":"com.tencent.mm@0","route":"direct"},{"app":"com.foo@0","route":"lan-only"}]}
```

- 每个用户分开写，`@0` 不省略。共用 uid 的只写其中任意一个包名也算全部，读出来时列出写进去的那些。
- 现有手写配置里的 `app(…)` 也读出来，这样原来直连的应用不用重设。没有配置时是 `default` 为 `proxy`、`apps` 为空。

`bpfroute app routes set`，从标准输入读整份：

```
default proxy
direct com.tencent.mm@0
block com.sina.weibo@0
lan-only com.foo@0
proxy com.bar@0
end
```

没有 `end` 就不改。每个包名都可以写，系统的也可以，四种出站都行。只断开出站变了的连接。

- 名单的变化不重新加载。`default` 变了要重新加载，1 秒左右，走代理的连接都会重连一次。
- 还没有服务器时也可以写，存下来，设置服务器以后用它。
- 程序自己不预设任何应用的出站。从 v0.1.0-171 或更早的版本更新时，名单里由程序放进去的 8 个系统组件去掉一次，别的都保留。
- 包名没有安装也可以写，装上以后生效。整份至多 4096 个，超过时 `code` 为 `too-many`；写错的一行 `code` 为 `syntax`。

## 选项

`bpfroute app options` → `{"t":"options","lan":false,"network-check":true,"proxy-dns":"1.1.1.1"}`

`bpfroute app options set`，标准输入每行一项，没有写到的不变：

```
lan on
network-check off
proxy-dns 1.1.1.1
end
```

- `lan`：走代理的应用能不能访问局域网，包括多播和广播。默认 `off`：去局域网的走代理，等于访问不到。直连和仅局域网的应用不受影响。打开时，`rules` 里多一条 `kind` 为 `lan` 的规则。
- `network-check`：系统检查网络能不能用、是否需要登录。它不走代理：登录之前代理不可能通。关闭就是系统设置 `captive_portal_mode 0`，下次连接网络时起生效，之后系统不再提示登录公共 WLAN。系统没有回答时为 `null`。
- `proxy-dns`：走代理的应用的查询经代理问它，默认 `1.1.1.1`，没有备用。写法同 `server` 的 `dns`，写错时 `code` 为 `syntax`。改了以后清空 DNS 缓存，走代理的连接重连一次，直连的不断。手写的配置里有几个时读出第一个，`dns = none` 时为 `null`；写入一个就代替全部。
- 没有服务器时也可以写，设置服务器以后用它。手写的配置：改 `lan` 或 `proxy-dns` 时 `code` 为 `custom`。

## 服务器

`bpfroute app server` → `{"t":"server","host":"…","port":8443,"method":"2022-blake3-aes-256-gcm","key":"module","dns":null}`；没有时 `host` 为 `null`。`key` 是 `module`（在 /data/adb）或 `app`（在 App 的目录）。`dns` 是解析 `host` 时问的 DNS，`null` 是当时网络的；`host` 是 IP 地址时总是 `null`。没有 `dns` 这个字段的模块不支持指定。

`dns-resolver`：`dns` 是用域名写的 `tls://` 或 `https://` 时，解析那个域名的 DNS，`null` 是当时网络的。

`bpfroute app server set`，标准输入：

```
host vps.example.com
port 8443
dns 223.5.5.5
key BASE64
end
```

`dns` 这一行可以没有，没有就是当时网络的。只能是一个 IPv4 或 IPv6 地址，不带端口；不能是回环、多播、全 0、链路本地地址，写错时 `code` 为 `syntax`。`host` 是 IP 地址时忽略它。用普通的 DNS 查询直连问它，它没有回应时不改问别的，`server` 为 `unresolved`。

`dns` 还可以是：

```
dns tls://HOST[:PORT]
dns https://HOST[:PORT]/PATH
dns-resolver 223.5.5.5
```

- `tls://` 是 DoT，默认端口 853；`https://` 是 DoH，默认端口 443，路径必须写。只有小写。`HOST` 是域名、IPv4 地址，或带方括号的 IPv6 地址。整个地址最长 255 个字节。
- `dns-resolver` 只在 `HOST` 是域名时有用，写法同原来的 `dns`：一个 IP 地址，不带端口。没有这一行就问当时网络的。
- 两个都是直连。加密的 DNS 没有回应、证书不对时，不改用不加密的，也不改问别的。
- 写错时 `code` 为 `syntax`，什么都不改。

### 域名解析不到的原因

`app state` 的 `server` 为 `unresolved` 时，`reason` 是下面的一个词，否则为 `null`；`app server test` 出错时也带它：`{"t":"error","code":"unresolved","reason":"certificate"}`。开头是 `bootstrap.` 的，是解析 `dns` 里那个域名时出的问题，后面的词相同。

| `reason` | 意思 |
|---|---|
| `unreachable` | 连不上 DNS |
| `silent` | 连上了或发出去了，没有回应 |
| `tls` | TLS 握手失败 |
| `certificate` | 证书不受信任 |
| `certificate-name` | 证书不是给这个名字的 |
| `certificate-expired`、`certificate-early` | 证书过期、还没有生效；手机的时间不对也是这样 |
| `http` | 不是 HTTP/2，或者返回的不是 200 |
| `refused` | DNS 拒绝回答 |
| `malformed` | 回答的格式不对 |
| `no-name` | 没有这个域名 |
| `no-address` | 域名没有 A 和 AAAA 记录 |
| `unresolved` | 没有得到原因 |

密钥由模块写进 App 解锁后才能读的目录 `/data/user/0/io.github.aliothlab.approuting/no_backup/server.key`，属主是 App 的 uid，权限 0600，带正确的 SELinux 标签；配置里只写路径，`/data/adb` 里原来的密钥文件在切换成功后删除。App 从自己的目录读它来显示和修改。属主和标签照抄 `no_backup` 目录的，所以这个目录要先由 App 建好（`getNoBackupFilesDir()` 会建）；没有时 `code` 为 `no-app`，首次解锁前为 `locked`。

`bpfroute app server adopt`：地址不变，只把现在 `/data/adb` 里的密钥搬到上面的目录。首次选择 BPF、模块里已有配置时执行一次。

- 它同时把配置改写成固定的样子（下面“当前规则”的次序），原来 `app(…)` 的出站都保留，旧文件留作 `/data/adb/bpfroute/bpfroute.conf.old`。
- 手写配置里还有别的规则（按域名、IP 等）时不改，`code` 为 `custom`：这种配置由用户照 README 自己改一次，之后 App 就能管。
- 已经是固定的样子、密钥也已经在 App 的目录时，什么都不做，退出 0。所以每次选择 BPF 时都可以执行。

`bpfroute app server test`，标准输入同 `set`，用输入里的 `dns` 解析，经这个服务器完成一次真实请求，不改动正在用的：`{"t":"test","ok":true,"ms":86}`，或 `code` 为 `unresolved`、`unreachable`、`silent`。最长 17 秒：解析至多 8 秒（系统 5 秒后才问网络的第二个 DNS），连接 3 秒，等回应 5.5 秒。0.1.0-187 以前的模块解析只等 4 秒。

## 开关

`bpfroute app start`、`bpfroute app stop`、`bpfroute app hold`。做完才退出。`hold`：走代理的应用不能联网，其余照旧；切换运行模式时用。

错误：`down` 同 `state` 的 `down`、`kernel` 内核不支持、`config` 配置有错、`no-server` 没有服务器、`timeout` 30 秒内没有做完（仍在继续，看 `state`）、`stopped` 做到一半时另一个命令停止了它。已经是那个状态时直接退出 0。

`start` 还没有做完时就可以执行 `stop`，不用等：后来的算数，`start` 立即以 `stopped` 结束。`start` 失败时，用户原来停止的仍然是停止。

## 当前规则

`bpfroute app rules`，先是 `rules`，然后每条一行，次序就是匹配的次序。没有在运行时只有第一行，`gen` 为 `null`：

```json
{"t":"rules","gen":305419896}
{"t":"rule","n":1,"text":"app(com.sina.weibo) -> reject","kind":"app"}
```

`dns` 的 `text`是 `private-dns(automatic) && dport(853, 443) -> reject`：“私人 DNS”没有填主机名时，拒绝系统试探的加密查询。填了主机名时这一条不成立，这些查询走默认出站，看不出是哪个应用的，禁止联网的应用仍能解析域名；App 用 `LinkProperties.getPrivateDnsServerName()` 判断并提示。以前的模块写的是 `uid(1051) && dport(853, 443) -> reject`，更新时自动改写。

`kind`：`app` 由出站生成；`dns`、`lan`、`exempt`、`final`；`conf` 配置文件里手写的其他规则。`exempt` 的 `text` 是 `system(essential) -> direct`：技术上不能走代理的系统流量，逐项见 [README.md](README.md) 的“不能走代理的”。

- 每个单独设置的应用一行，`n` 是显示的次序。
- `gen` 由全部规则的内容得出，任何一条变了它就变。

## 连接

`bpfroute app flows --follow`，标准输入关闭时退出。每秒至多给一批，页面关着时手机上没有任何额外的程序在运行。依次是：

1. `{"t":"hello","v":1,"version":"…","outs":{"0":{"name":"direct","type":"direct"},…}}`
2. 内核里还记着的连接，旧的在前，每条一个 `begin`，已经结束的紧跟一个 `end`。
3. `{"t":"now"}`：以上是打开之前的，以下是新的。
4. 新的 `begin` 和 `end`。

```json
{"t":"begin","id":7,"ts":1798460000,"proto":"tcp","dst":"203.0.113.7","dport":443,"uid":10342,"for_uid":null,"process":"com.tencent.mm:push","out":1,"rule":6,"gen":305419896,"name":"example.com"}
{"t":"end","id":7,"ts":1798460030}
```

| 字段 | 值 |
| --- | --- |
| `out` | `hello.outs` 里的编号。拒绝也是其中一个，`type` 为 `reject` |
| `rule` `gen` | `rules` 里的 `n` 和当时的 `gen`。`gen` 和手里的不同时重新读一次 `rules`。规则已经换过、对不上时两个都是 `null` |
| `for_uid` | 替哪个应用建立的，来自系统的流量标记。没有标记、或者小于 10000 时为 `null` |
| `process` | 发出第一个包的进程的完整名称，`/proc/PID/cmdline` 的第一段。内核记下进程号和它启动的时刻，两样都对得上才写；进程已经结束、不是这个应用自己的进程发出的，为 `null` |
| `name` | 这个应用查询到 `dst` 时用的域名，没有查过为 `null` |
| `end` 的 `ts` | 打开之前就结束的为 `null` |

- UDP 沉默 120 秒算结束。
- 被接管的 DNS 查询不列出，和 `doc/monitor.md` 一样不列本程序自己的连接。
- 重新加载以后，`outs` 可能不同，这时再给一次 `hello`，前面的 `id` 全部作废，从头再来一遍。
- 没有在运行时给 `hello`（`outs` 为空）和 `now`，启动后同样从 `hello` 再来一遍。

被拒绝的不是连接，没有 `begin` 和 `end`。同一个应用去同一个地址和端口的合并成一条：

```json
{"t":"refused","id":8,"ts":1798460000,"last":1798460030,"count":37,"proto":"udp","dst":"192.168.1.1","dport":53,"uid":10220,"for_uid":null,"process":null,"out":254,"rule":1,"gen":305419896,"name":null}
```

- `ts` 是第一次，`last` 是最后一次，`count` 是次数。次数增加时，同一个 `id` 的整行再给一次，每秒至多一次：用新的代替旧的。
- `now` 之前也给，在连接之后。`dport` 是 53 的是 DNS 查询。
- `out` 不是 `reject` 而是代理的，是仅拦截或密钥读不到时被拒绝的。
- 至多 4096 条，旧的让位给新的，不影响连接的记录。

`bpfroute app flows clear`：以后不再列出现在已经有的记录，已经建立的连接不断。

## 应用

`bpfroute app packages`，一行：

```json
{"t":"packages","apps":[{"app":"me.weishu.kernelsu","uid":10359,"path":"/data/app/…/base.apk"}]}
```

- 主用户里已安装、有联网权限（`packages.list` 里有 3003 这个组）的软件包，`uid` 是主用户的。隐藏类的模块会让 App 自己查不到其中一些。
- 不列主用户里没有安装的：已卸载的预装应用、只装在分身里的、已归档的、被 `pm hide` 隐藏的。它们的分流规则不变，装回以后照旧生效。已停用的仍然列出。
- `path` 是它的 APK，任何应用都能读，名称和图标从里面取。是否安装和 `path` 都来自 `cmd package list packages -f -U`。系统没有回答时列出 `packages.list` 里的全部，`path` 为 `null`。

## 安装和移除

`/data/adb/ksud module install module.zip`，首次安装和更新都是它。不能安装时返回非 0，输出里有一行说明原因，原来的模块继续运行：

```json
{"t":"error","code":"kernel"}
```

| `code` | 原因 |
| --- | --- |
| `kernelsu` | 应用或内核里的 KernelSU 比 3.3.2 旧 |
| `late-load` | KernelSU 是开机以后才加载的 |
| `arch` | 不是 arm64 |
| `corrupt` | 文件和打包时不同，多半是空间不够 |
| `kernel` | 内核不接受程序 |
| `config` | 新版本看不懂现在能用的配置 |

- 更新立即生效。首次安装后，命令已经能用，`module` 是 `restart`、`run` 是 `down`，`app start` 返回 `down`；设置了服务器的，重启手机后自己启动。
- `bpfroute app remove`：停止，删掉 App 写的配置，在 KernelSU 里标记移除。App 被卸载时，模块自己做同样的事。

## 没有 root 或模块时

命令本身不存在时 shell 退出 127（KernelSU 没有授权时 `su` 不存在，也是 127 或打不开）。模块装了但版本太旧、不认识 `app` 时，退出 1，标准输出为空：App 按“需要更新模块”处理。
