# bpfroute：安卓手机

和 Arch 版是同一个程序，在单独的分支 `android` 上，怎样开发见 [develop.md](develop.md)。配置的写法、规则的含义、Shadowsocks 2022 客户端都一样，见[主 README](../README.md)。这里只写手机上不同的地方。

决定按“哪个应用、去哪里、什么域名”做，在内核里做，不占用系统的 VPN 位置。

## 要求

- 手机已经用 KernelSU 取得 root。
- 内核 6.6 或更新，谷歌通用内核（GKI）自带需要的全部功能。
- arm64。

## 安装

KernelSU 的 App 里选模块的 zip 安装；或者在电脑上：

```bash
adb push bpfroute-VERSION.zip /data/local/tmp/
adb shell su -c 'ksud module install /data/local/tmp/bpfroute-VERSION.zip'
adb reboot
```

没有配置文件时它什么都不做。写好 `/data/adb/bpfroute/bpfroute.conf` 之后，手机每次启动它就跟着启动。

卸载模块时停止分流，删掉程序和日志；配置和密钥留在 `/data/adb/bpfroute/`。

## 配置

`/data/adb/bpfroute/bpfroute.conf`，密钥和 `file(…)` 的列表放在同一个目录，都只让 root 读。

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
	vps {
		type            = shadowsocks
		server          = vps.example.com
		server_port     = 8443
		server_resolver = direct
		key             = vps.key
		port            = 34685
		dns             = 1.1.1.1
	}
}

set {
	ipset private { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 }
	ipset cn  { file(cn.ip) }
	domain cn { file(cn.domain) }
}

dns {
	dport(53) -> hijack
}

route {
	uid(1051) && dport(853, 443)       -> reject
	uid(0-9999)                        -> direct
	app(com.android.captiveportallogin) -> direct
	app(com.tencent.mm)                -> direct
	daddr(@private)                    -> direct
	domain(@cn) || daddr(@cn) {
		proto(stun)                 -> reject
		final                       -> direct
	}
	final                              -> vps
}
```

只有手机上有的：

| 写法 | 含义 |
| --- | --- |
| `uplink = 接口[, 接口]` | 通往网络的接口，必须写。`wlan*` 是 Wi‑Fi，`rmnet_data*` 是蜂窝，`v4-*` 是只有 IPv6 的蜂窝网里给 IPv4 用的那个。别的接口（别的 VPN、热点）不管 |
| `not-ready = reject` | 手机启动后第一次加载成功之前，以及配置有错时，应用不能联网；系统自己的（电话、短信、adb）不受影响 |
| `dns = original` | 用手机当时那个网络自己的 DNS。只能写在 `direct` 类型的出站 |
| `app(包名)` | 这个应用，每个用户的都算；`app(包名@0)` 只算主用户的，`app(包名@10)` 只算 10 号用户的。应用的广告沙盒算应用自己 |
| `uid(号)` `uid(从-到)` | 用户号。系统自己的都在 10000 以下 |

手机上没有 `inbound` 段，也没有 `lan`、`monitor`、`skuid`、`skgid`、`proc`、`unit`、`smac`、`saddr`、`iifname`、`tproxy` 这些：它们说的是电脑或路由器上才有的东西。

`proto(stun)` 是 WebRTC，去国内的拒绝，去国外的照后面的规则走代理，见主 README 的“WebRTC”。

例子里有三行不要去掉：

- `uid(1051) && dport(853, 443) -> reject`：1051 是系统的 DNS。“私人 DNS”在“自动”时，它先试加密查询；拒绝后立即改用普通查询，这样才知道是哪个应用问的哪个域名。
- `uid(0-9999) -> direct`：系统自己的流量不走代理。
- `dport(53) -> hijack`：没有它，`domain(…)` 全都不成立。

“私人 DNS”里填了主机名时系统只用加密查询，`domain(…)` 对所有应用都不成立，日志里会说。请改成“自动”或“关闭”。

## 使用

都要 root（`adb shell su -c '…'`，或手机上的终端里先 `su`）：

| 命令 | 作用 |
| --- | --- |
| `bpfroute check` | 检查配置，没有问题就什么都不说 |
| `bpfroute start` | 启动，手机启动时自动做 |
| `bpfroute reload` | 换上新的配置。先检查，有错就继续用原来的。结果没变的直连连接不断，走代理的会重连 |
| `bpfroute stop` | 停止，网络恢复成没有它的样子 |
| `bpfroute flows` | 最近的连接：哪个应用、去哪里、走了哪个出站 |
| `bpfroute stat` | 出错的计数，正常时全是 0，含义见 [stat.md](../doc/stat.md) |
| `bpfroute flush` | 忘掉域名和地址的对应，清空 DNS 缓存 |

日志在 `/data/adb/bpfroute/run/bpfroute.log`，超过 1 MiB 时旧的改名为 `bpfroute.log.old`。

写法和级别同 [log.md](../doc/log.md)。只有手机上有的行里，要去管的是：

| 行 | 意思 |
| --- | --- |
| `net: tun0: not in uplink, not routing its traffic` | 有一个接口不归它管，通常是别的 VPN |
| `names: failed to resolve server …` | 向当时的网络问不到代理服务器的地址，过几秒再问 |
| `apps: app(…): not installed` | 配置里写的应用没有装，装上后自动生效 |
| `apps: app(…): has the same number as …` | 这两个应用共用一个用户号，分不开，规则对两个都成立 |
| `settings: Private DNS has a host name: …` | 见上面的“私人 DNS” |
| `service: rejecting new connections of apps until startup is finished` | `not-ready = reject` 正在起作用 |
| `daemon: …, restarting in N s` | 守护进程意外结束，已判定的照旧，会自己恢复 |

**断网了怎么办**：KernelSU 的 App 里，模块上的“操作”按钮停止它，再按一次启动。不需要电脑。

## 知道就好

- 第一次启动它之前系统记住的 DNS 答案，过期之前 `domain(…)` 对它们不成立；开关一次飞行模式就清空。
- 开着别的 VPN 时，进了那个 VPN 的应用由那个 VPN 负责，这里只管没有进去的。日志里会说有一个不归它管的接口。
- 连到手机热点的设备照系统原样上网，不分流。

## 编译

要 Android NDK r29、`bpftool`、`zip`。先编译一次依赖的库：

```bash
android/deps.sh NDK aarch64 SOURCES DEPS
```

```bash
make -C android NDK=… DEPS=… module
```

得到 `android/out/aarch64/bpfroute-VERSION.zip`。

[test-plan.md](test-plan.md) 是每一种情况和预期的结果，`test/run.py` 按它的编号在手机的内核上检查。
