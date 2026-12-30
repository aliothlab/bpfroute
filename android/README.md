# bpfroute：安卓手机

和 Arch 版是同一个程序，在单独的分支 `android` 上，怎样开发见 [develop.md](develop.md)。配置的写法、规则的含义、Shadowsocks 2022 客户端都一样，见[主 README](../README.md)。这里只写手机上不同的地方。

决定按“哪个应用、去哪里、什么域名”做，在内核里做，不占用系统的 VPN 位置。

## 要求

- 手机已经用 KernelSU 取得 root，3.3.2 或更新的版本，随手机启动时就加载（不是启动后才加载的 late-load）。
- 内核 6.6 或更新，谷歌通用内核（GKI）自带需要的全部功能。
- arm64。

## 安装

只装“分流”App 一个安装包，模块在它里面。在 KernelSU 里授予它超级用户权限，它就安装模块；首次安装后重启一次手机，此前已经可以设置服务器和每个应用的出站。

更新 App 时模块一起更新，立即生效，无需重启。更新期间代理连接会短暂中断并重新建立，不会改为直连。新版本先核对文件、在内核里试加载、检查配置，有一样不行就不安装，原来的继续运行。

已经单独装过模块的，直接装 App、选择 BPF：模块换成 App 里的版本，配置由 App 接管，见“交给 App 管”。

在 KernelSU 里停用或移除模块，下次重启手机起生效；在那之前 App 会说明，可以恢复。

卸载 App 时，模块停止分流，删掉 App 写的配置，下次重启手机时由 KernelSU 移除。手写并用自己密钥的配置不受影响。

不用 App 时，也可以自己安装模块。没有配置文件时不会启动；`/data/adb/bpfroute/bpfroute.conf` 存在时，随手机启动：

```bash
adb push module.zip /data/local/tmp/
adb shell su -c 'ksud module install /data/local/tmp/module.zip'
adb reboot
```

## 配置

`/data/adb/bpfroute/bpfroute.conf`，密钥和 `file(…)` 的列表放在同一个目录，都只让 root 读。密钥别人也能读写时，`check` 报错，不启动。

从电脑上直接写进去，不要先放到 `/data/local/tmp`，那里不是只有 root 能读：

```bash
adb shell "su -c 'umask 077; mkdir -p /data/adb/bpfroute; cat > /data/adb/bpfroute/bpfroute.conf'" < bpfroute.conf
sudo cat /etc/bpfroute/proxy.key | adb shell "su -c 'umask 077; cat > /data/adb/bpfroute/proxy.key'"
```

```
global {
	not-ready = reject
	uplink    = wlan*, rmnet_data*, v4-*
	dns-cache = 4096
}

outbound {
	direct {
		type = direct
		dns  = original
	}
	proxy {
		type            = shadowsocks
		server          = ss.example.com
		server_port     = 8443
		server_resolver = direct
		key             = proxy.key
		# 只在手机里用，从 32768 到 60999 里自己随便选一个
		port            = 34685
		dns             = 1.1.1.1
	}
}

dns {
	dport(53) -> hijack
}

route {
	private-dns(automatic) && dport(853, 443) -> reject
	system(essential)                         -> direct
	final                                     -> proxy
}
```

`server`、`server_port` 和密钥换成你自己的，任何一个 Shadowsocks 2022（`2022-blake3-aes-256-gcm`）服务都行。有几个就写几个出站，名字自己取，`port` 各不相同，再在 `route` 里写各个应用使用哪个。`server` 可以是地址，也可以是名字：名字换了地址会自己跟过去，换网时立即重新查，平时最多 5 分钟，手机睡着的时间也算；服务器同时有 IPv6 和 IPv4 的地址时，用当时的网络去得了的，正在用的还去得了就不换。

`server` 是域名时，它必须直连解析：代理要先知道服务器在哪里才能通。默认问当时网络的 DNS，网络提供方看得到这个域名。也可以指定一个 DNS，只有解析服务器域名时问它：

```
	server-dns {
		type = direct
		dns  = 223.5.5.5
	}
```

再把 `proxy` 里的 `server_resolver` 改成 `server-dns`。用的是普通的 DNS 查询（UDP 53，答案太长或没有回应时用 TCP），沿途仍然看得到这个域名。它没有回应时不会改问别的 DNS。`server` 是 IP 地址时不需要解析。

不想让沿途看到，就用加密的 DNS，写一个：

| 写法 | 含义 |
| --- | --- |
| `dns = tls://223.5.5.5` | DNS over TLS，默认端口 853，`tls://主机:端口` 换一个 |
| `dns = https://223.5.5.5/dns-query` | DNS over HTTPS，默认端口 443，路径必须写 |

主机写成域名时，`server-dns` 里再写 `server_resolver`，指定解析这个域名时问谁，只能是用普通 DNS 查询的出站：

```
	server-dns {
		type = direct
		dns  = https://dns.alidns.com/dns-query
		server_resolver = server-dns-resolver
	}
	server-dns-resolver {
		type = direct
		dns  = 223.5.5.5
	}
```

写成 `server_resolver = direct` 时问当时网络的 DNS。证书按系统信任的根证书和这个主机验证，不对就是失败，不退回不加密的查询。加密的 DNS 只用来解析服务器的域名，不能写在应用使用的出站上。

只有手机上有的：

| 写法 | 含义 |
| --- | --- |
| `uplink = 接口[, 接口]` | 通往网络的接口，必须写。`wlan*` 是 Wi‑Fi，`rmnet_data*` 是蜂窝，`v4-*` 是只有 IPv6 的蜂窝网里给 IPv4 用的那个。别的接口（别的 VPN、热点）不管 |
| `not-ready = reject` | 手机启动后第一次加载成功之前，以及配置有错时，应用和系统都不能联网，只有“不能走代理的”那几项照常，包括电话和短信；别人连进来的（adb）也照常 |
| `dns = original` | 用手机当时那个网络自己的 DNS。只能写在 `direct` 类型的出站 |
| `app(包名)` | 这个应用，每个用户的都算；`app(包名@0)` 只算主用户的，`app(包名@10)` 只算 10 号用户的。应用的广告沙盒算应用自己 |
| `uid(号)` `uid(从-到)` | UID。系统自己的都在 10000 以下 |
| `system(essential)` | 系统的流量里技术上不能走代理的，见下面 |
| `private-dns(automatic)` | “私人 DNS”（Private DNS，有的系统叫“专用 DNS”）没有填主机名时，系统的 DNS（UID 1051）自己发出的加密查询 |

手机上没有 `inbound` 段，也没有 `lan`、`monitor`、`skuid`、`skgid`、`proc`、`unit`、`smac`、`saddr`、`iifname`、`tproxy` 这些：它们说的是电脑或路由器上才有的东西。

例子里有几行不要去掉：

- `private-dns(automatic) && dport(853, 443) -> reject`：“私人 DNS”是“自动”时，系统会试着加密查询，这时看不出是哪个应用问的哪个域名。拒绝后系统继续用普通查询。
- `system(essential) -> direct`：没有它，电话、短信和 Wi‑Fi 登录会出问题。
- `dport(53) -> hijack`：没有它，查询直接发给当时的网络，`domain(…)` 全都不成立。

### 局域网

局域网默认不放行：去局域网的流量和去互联网的一样走代理，家里的设备就访问不到。去链路本地地址、多播和广播的，代理到不了，立即拒绝。要放行，在 `system(essential)` 那一行后面加一条，`set` 里加上这些地址：

```
	ipset lan { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8 }
```

```
	daddr(@lan) -> direct
```

投屏、打印、智能家居的 App 靠多播找设备，需要这一条，或者把那个应用设为直连。直连的应用不受影响。

### 不能走代理的

标准和 GrapheneOS 的“始终开启的 VPN”加“屏蔽未使用 VPN 的连接”相同：能走代理的都走，对时和 Wi‑Fi 通话也是。程序不为任何应用预设出站：没有写到的都按 `final`，系统自己的也一样。只有下面这些例外，合在 `system(essential)` 里，它们不走代理是技术上做不到：

| 什么 | 怎样认出来 | 走代理会怎样 |
| --- | --- | --- |
| 运营商专用网络里的流量：VoLTE 和 VoNR 通话、短信 | 系统为它单独选择了一个不是默认的网络，而且这个网络只许系统使用。UID 不限 | 那些服务器只在运营商自己的网络里，代理服务器到不了 |
| 彩信 | UID 1001（电话）单独选择了一个不是默认的网络 | 同上 |
| 检查网络能不能用，Wi‑Fi 的登录页 | UID 1073，和两个登录页应用（带谷歌服务的是 `com.google.android.captiveportallogin`，别的是 `com.android.captiveportallogin`） | 需要登录的 Wi‑Fi 在登录前连不上代理服务器：查不出要登录，也打不开登录页。代理不通时，系统会以为整个网络都不能用而换掉它 |
| 只有 IPv6 的蜂窝网里，IPv4 的转换 | UID 1029 | 它发出的是已经判断过的包，再判断一次就会绕回来 |

代理客户端去服务器的连接、解析服务器的域名，不经过规则。用 `app(…) -> reject` 拒绝某个组件时，这条规则在前面，拒绝的算数。

检查网络的那一项可以关掉：`bpfroute app options set` 的 `network-check off`，就是 Android 自己的设置 `captive_portal_mode 0`，手机下次连接网络时起生效。关掉以后系统不再判断网络是否需要登录、能不能上网。

这几件事和以前的版本不同：

- 对时走代理。手机的时间和服务器相差 30 秒以上时，服务器拒绝所有连接，对时也就不通。这时请手动设置时间，或者等手机从运营商得到时间。
- Wi‑Fi 通话走代理，这比 GrapheneOS 还严：那里它绕过 VPN。部分运营商会根据 IP 归属地限制它，走代理和直连的结果可能不同。无法使用时，给 Wi‑Fi 通话的组件（多数手机是 `com.google.android.iwlan`，高通平台的是 `vendor.qti.iwlan`）换一个出站，它加密隧道里的语音跟着同一条路走。
- ping 不是 TCP 也不是 UDP，代理带不了，走代理的应用 ping 时立即收到拒绝。
- 走代理的应用在手机上监听时，局域网里别的设备连不上它。系统自己的（adb）和直连的应用照常。

和 GrapheneOS 仍有差别的两处：Wi‑Fi 芯片自己发的保活包（发往 UDP 4500 端口，1 个字节）不经过内核，这里看不到；别的设备发来的 UDP 会送到正在监听的应用，应用的回答仍按规则走。

### DNS

每条查询只有一个去处，本程序不内置备用 DNS。没有回答就是失败，不改问别人。

| 查询 | 问谁 | 没有回答时 |
| --- | --- | --- |
| 服务器的域名，没有指定 DNS | 当时网络下发的 DNS，从手机的地址直连。由系统来问：按下发的次序，每个等 5 秒，共 2 轮；经常不回答的暂时跳过 | 代理不通，状态是“服务器域名解析失败”。2 秒后再试，之后间隔加倍，最长 30 秒；换网络时立即重新问 |
| 服务器的域名，指定了 DNS | 只问指定的，从手机的地址直连。UDP 问 2 次，每次等 1 秒，再用 TCP 问同一个地址，等 1.5 秒。写了几个时依次问 | 同上，不改问网络的 DNS |
| 走代理的应用 | 都经代理问 `proxy` 出站的 `dns`，默认 1.1.1.1。应用自己指定的 DNS（UDP、TCP 53 端口）也换成它。写了几个时，一个 5 秒没有回答，下一条查询换下一个 | 这条查询没有回答，由应用或系统再问 |
| 直连的应用 | 原样发给系统或应用本来要问的那个 DNS，从那个应用用的网络出去。用哪个、何时换下一个由系统决定 | 由系统决定 |
| 被拒绝和仅局域网的应用 | 谁都不问，立即回答“拒绝” | |

- 网络没有下发 DNS 时，系统不发查询，直接报错。Android 没有内置的备用 DNS。
- Wi‑Fi 的 DNS 由路由器下发，蜂窝的由运营商下发，同时连着时各用各的。
- 服务器的域名查到以后每 5 分钟再查一次，没查到之前继续用原来的地址。
- 答案记在本程序里，到期为止；系统不再另外记。`bpfroute flush`、改了 `dns` 都会清空。
- 应用自带的 DoH、DoT 不是 53 端口的查询，和它的其他连接一样按出站走。
- “私人 DNS”是“自动”时，系统试的加密查询被拒绝，用的是上面的普通查询。
- “私人 DNS”填了主机名时，系统只用加密查询，问你填的那个 DNS，由 UID 1051 统一发出，看不出是哪个应用的。这些查询按规则走，默认走代理。这时 `domain(…)` 对所有应用都不成立，禁止联网的应用仍能解析域名。需要按域名分流，就选“自动”或“关闭”。改了设置立即生效，日志里会说。
- v0.1.0-197 和更早的版本里这一条写的是 `uid(1051) && dport(853, 443) -> reject`，填了主机名时所有应用都解析不了域名。App 管的配置更新时自动改写；手写的配置请自己改。

### 按应用

少数应用直连，其余走代理，在 `final` 之前写：

```
	app(com.tencent.mm, com.eg.android.AlipayGphone) -> direct
	final                                            -> proxy
```

少数应用走代理，其余直连：

```
	app(org.telegram.messenger, com.android.chrome) -> proxy
	final                                           -> direct
```

不让某个应用联网，或者只让它用局域网，写在 `route` 的最前面：

```
	app(com.example.one) -> reject
	app(com.example.two) -> lan-only
```

- 排在最前面、只写了 `app()` 或 `uid()` 的 `reject` 什么都拦：互联网、局域网、多播、DNS 查询、别人连进来的。写在别的规则后面时，不拦链路本地地址和多播。
- `lan-only` 只放行私有地址和局域网内的发现。它的 DNS 查询都拒绝，所以局域网的设备只能用 IP 地址或 `.local` 名称。家里的设备用公网 IPv6 地址时算互联网。它只能写在最前面。
- 系统应用替它联网时，连接上有标记的也拦；没有标记的认不出来，比如推送、在浏览器里打开链接。
- UID 小于 10000 的也可以写，但 1000 是整个系统，拒绝它会使对时停止。

也可以把名单放在一个文件里，每行一个包名，`#` 后面是说明。`set` 里写：

```
	app proxied { file(proxied.list) }
```

`route` 里用 `app(@proxied)`。文件和配置放在同一个目录，还没有这个文件时就是空的名单。名单可以随时换，不用 `reload`，见下面的“换名单”。

包名用 `adb shell pm list packages -U` 查，后面的数字是 UID。认的是 UID，所以：

- 几个包共用一个 UID时分不开，规则对它们都成立，`check` 会说出是哪几个。应用重装后 UID 变了，自动跟上。
- 应用交给系统去做的事，算系统应用自己的：系统下载管理器是 `com.android.providers.downloads`，谷歌推送是 `com.google.android.gms`。例子里它们走代理，即使发起下载的应用是直连的。
- 双开和工作资料里的是另一个用户，不写 `@` 就都算。

### 按国家

让去国内的流量直连，需要两个列表，和配置放在同一个目录。`set` 里加：

```
	ipset cn  { file(cn.ip) }
	domain cn { file(cn.domain) }
```

`route` 里，`final` 之前加：

```
	domain(@cn) || daddr(@cn) {
		proto(stun) -> reject
		final       -> direct
	}
```

`proto(stun)` 是 WebRTC，去国内的拒绝，去国外的照后面的规则走，见主 README 的“WebRTC”。

“私人 DNS”里填了主机名时 `domain(…)` 对所有应用都不成立，见上面的“DNS”。

## KernelSU 模块列表

说明中显示当前状态：“正在启动…”“运行中”“走代理的应用暂时无法联网”“已停止”。旁边的开关只表示模块已启用，停止以后它仍然是打开的。

说明有简体中文和英文。在 App 中单独设置过语言时使用该语言，否则使用系统语言，两者都不是简体中文时使用英文。系统语言更改后说明随之更改，这一项在安装后首次重启起生效。

## 使用

都要 root（`adb shell su -c '…'`，或手机上的终端里先 `su`）：

| 命令 | 作用 |
| --- | --- |
| `bpfroute check` | 检查配置，没有问题就什么都不说 |
| `bpfroute start` | 启动，以后手机启动时自动启动 |
| `bpfroute reload` | 换上新的配置。先检查，有错就继续用原来的。出站不变的直连不断开，走代理的会重连 |
| `bpfroute stop` | 停止，网络恢复成没有它的样子。重启手机也不会自己启动，直到 `bpfroute start` |
| `bpfroute flows` | 最近的连接：哪个应用、去哪里、走了哪个出站 |
| `bpfroute apps` | 列出名单、用到它们的规则和里面的应用 |
| `bpfroute apps set` | 换名单，见下面 |
| `bpfroute stat` | 出错的计数，正常时全是 0，更新模块时清零，含义见 [stat.md](../doc/stat.md) |
| `bpfroute log` | 日志，去掉了地址和服务器的名字，可以直接贴给别人看 |
| `bpfroute flush` | 忘掉域名和地址的对应，清空 DNS 缓存 |
| `bpfroute app …` | 给 App 用的，见下面 |

### 换名单

`bpfroute apps set` 从标准输入读，每行是名单的名字和一个包名（可以带 `@用户`），最后一行是 `end`：

```bash
printf 'proxied org.telegram.messenger\nproxied com.android.chrome\nend\n' | adb shell "su -c 'bpfroute apps set'"
```

- 读到的是所有名单完整的新内容，没有提到的名单变成空的。每个名单一个文件，最多一共 4096 个应用。
- 先全部检查，有一处不对就什么都不改，并说明是第几行。没有 `end` 也不改：那是没有写完。
- 命令返回时已经生效。只有出站变了的应用断开重连，别的连接都不断，客户端也不重新启动。
- 没有在运行时只换文件，启动后生效。

### 交给 App 管

[app/](app) 是“分流”App：开关、每个应用的出站、当前的规则、连接。要 Android 17。有两种运行模式：BPF 模式用这个模块，App 只在打开时经 `su` 问它，自己不联网，也没有常驻的程序；VPN 模式不要 root，见 [app/README.md](app/README.md)。

划掉它不影响正在运行的分流。密钥放在它的目录里，所以清除它的数据以后，走代理的应用不能联网，直到重新填写密码。

`bpfroute app …` 读写状态、服务器、每个应用的出站、当前的规则和连接，每行一个 JSON 对象，写法在 [interface.md](interface.md)。

App 只管固定样子的配置：一个服务器和解析它的 DNS，规则是上面例子里的那几条，加上每个应用的出站和局域网的那一条。现有的配置是这样时，`bpfroute app server adopt` 接管它，原来的文件留作 `bpfroute.conf.old`。里面还有按域名、国家、IP 写的规则时它不动，由你自己写。

接管以后密钥搬到 App 的目录，手机解锁以后才能读。所以手机重启后、第一次解锁之前，直连的应用照常，走代理的不能联网；解锁后自己恢复。密钥留在 `/data/adb/bpfroute/` 的，解锁之前也能走代理。

### 日志

日志在 `/data/adb/bpfroute/run/bpfroute.log`，超过 1 MiB 时，旧的改名为 `bpfroute.log.old`。里面有服务器的地址和名字，给别人看请用 `bpfroute log`。

写法和级别同 [log.md](../doc/log.md)。只有手机上有的行里，要去管的是：

| 行 | 意思 |
| --- | --- |
| `net: tun0: not in uplink, not routing its traffic` | 有一个接口不归它管，通常是别的 VPN |
| `names: failed to resolve server …` | 解析不到代理服务器的域名，后面是原因，过几秒再问 |
| `apps: app(…): not installed` | 配置里写的应用没有装，装上后自动生效 |
| `apps: app(…): has the same UID as …` | 后面这几个和它共用一个 UID，规则里没有写，但对它们也成立 |
| `settings: Private DNS has a host name: …` | 见上面的“私人 DNS” |
| `service: rejecting new connections of apps until startup is finished` | `not-ready = reject` 正在起作用 |
| `rejecting proxy traffic: …` | 冒号后面是原因：App 里选了仅拦截，或者密钥现在读不到。直连的照常 |
| `service: the phone is unlocked, reading the key` | 手机解锁了，走代理的恢复 |
| `service: command stop, process … of sh … (user 0), of … (user …), …` | 谁执行了停止、启动、重新加载这些命令：它的进程，它的上级，上级的上级，直到第一个，每个都有名字、进程号、UID。上级里有应用时，UID 在 10000 以上的那个就是它，名字是包名 |
| `service: stopped, all apps connect directly` | 停止做完了，从这时起所有应用均为直连 |
| `service: shutting down, SIGTERM of process … (…), user …` | 管理进程收到了结束的信号，是谁发的 |
| `service: process is missing, asking init to start it` | 没有人执行 `bpfroute stop`，管理进程却不见了，init 也没有重新启动它。守护进程正在请 init 启动 |
| `service: failed to update the state shown by KernelSU: …` | 状态没有写进 KernelSU，模块列表里显示的是旧的。不影响分流 |
| `settings: Private DNS no longer has a host name` | “私人 DNS”改回“自动”或“关闭”，加密查询重新被拒绝 |
| `settings: failed to read Private DNS: …` | 读不到系统的“私人 DNS”设置，当作没有填主机名 |
| `settings: inotify: /data/system/users/0: …` | 看不到设置改变，换网时才重新读“私人 DNS” |
| `daemon: …, restarting in N s` | 守护进程意外结束，已判定的照旧，会自己恢复 |
| `service: updated, replacing the daemon, …` | 刚更新了模块，正在换成新的 |
| `load: counters of the previous version: …` | 更新前 `bpfroute stat` 中不为 0 的计数。更新后从 0 重新开始 |
| `service: killed by another program, continuing as process …` | 管理进程被别的程序结束，已经由 init 重新启动；守护进程还在时连接都没有断 |
| `service: process … (…) ended by SIGKILL of process … (名字), user …, a child of …, … s ago` | 是谁杀的：它的进程名、UID、父进程，多少秒以前 |
| `service: /sys/fs/cgroup/cgroup.procs: …, may be killed together with its parent process` | 没能离开启动它的程序所在的组，那个程序被清理时它也会一起结束 |

**被系统清理时**：启动以后，它一共有三个进程：管理进程、守护进程、Shadowsocks 客户端。手机的内核做不到拒绝强杀，所以由 init 看着管理进程，管理进程看着守护进程，守护进程看着客户端，少了哪个都在几秒内重新启动，三个同时被杀也一样，直到 `bpfroute stop`。init 是系统的第一个进程，没有谁杀得了它。init 也有放弃的时候：重新启动时找不到程序文件，或者有别的程序让它停止这个服务。这时守护进程过 3 秒请它再启动。只有管理进程被杀时连接都不断；另外两个被杀时，走代理的重连。恢复之前走代理的不通，不会改为直连。

## 知道就好

- 第一次启动它之前系统记住的 DNS 答案，过期之前 `domain(…)` 对它们不成立；开关一次飞行模式就清空。
- 开着别的 VPN 时，进了那个 VPN 的应用由那个 VPN 负责，这里只管没有进去的。日志里会说有一个不归它管的接口。
- 连到手机热点的设备照系统原样上网，不分流。

## 编译

要 Android NDK r30、`bpftool`、`zip`。先编译一次依赖的库：

```bash
android/deps.sh NDK aarch64 SOURCES DEPS
```

```bash
make -C android NDK=… DEPS=… module
```

`make -C android NDK=… DEPS=… check-style` 对这个目录里的 C 文件做和 `src/` 一样的检查：`checkpatch.pl --strict`、sparse、gcc 和 clang 的 `W=1`、`W=2` 告警、clang-tidy、函数长度和排版。需要的软件和根目录的 `make check-style` 相同，例外在 `android/test/style/exceptions` 里。

得到 `android/out/aarch64/module.zip`，编译 App 时放进它的安装包。模块的版本由 `android/version.sh` 给出，例如 `v0.1.0-162-g7730ec7`：0.1.0 之后第 162 个提交，还在开发。它从手机版自己的标签 `android-v…` 数起，不管 Linux 版的 `v…`；还没有这种标签时，从 Linux 版最近的那个数起。KernelSU 用来比较新旧的 `versionCode` 是提交的总数。两个都要求仓库有标签和全部历史，浅克隆先执行 `git fetch --unshallow --tags`。

App 要 JDK 21、Gradle 9.9.4、Android SDK 37.2 和 Rust，见 [app/README.md](app/README.md)，`ANDROID_HOME` 是 SDK 的目录：

```bash
gradle -p android/app testDebugUnitTest lintRelease assembleRelease
```

得到没有签名的 `android/app/build/outputs/apk/release/approuting-release-unsigned.apk`，用 `apksigner` 签名后才能安装。推送 `android` 分支时，GitHub Actions 也按上面的步骤做一遍并签好名，见 [develop.md](develop.md#自动构建)；正式版在 GitHub 的 Releases 页面，见 [发版](develop.md#发版)。

[test-plan.md](test-plan.md) 是每一种情况和预期的结果，`test/run.py` 按它的编号在手机的内核上检查。
