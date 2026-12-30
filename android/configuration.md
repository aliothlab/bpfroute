# 配置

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

## 局域网

局域网默认不放行：去局域网的流量和去互联网的一样走代理，家里的设备就访问不到。去链路本地地址、多播和广播的，代理到不了，立即拒绝。要放行，在 `system(essential)` 那一行后面加一条，`set` 里加上这些地址：

```
	ipset lan { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8 }
```

```
	daddr(@lan) -> direct
```

投屏、打印、智能家居的 App 靠多播找设备，需要这一条，或者把那个应用设为直连。直连的应用不受影响。

## 不能走代理的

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

## DNS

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

## 按应用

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

## 按国家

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
