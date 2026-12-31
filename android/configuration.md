# Android 版配置参考

本文只列出与 Linux 版不同的部分，其余语法见[配置参考](../doc/configuration.md)。通过 App 设置时无需编辑配置文件。

配置文件为 `/data/adb/bpfroute/bpfroute.conf`。密钥文件和列表文件的相对路径都相对于 `/data/adb/bpfroute/`。

## 示例

除电话、短信等[必须直连的系统流量](#必须直连的系统流量)外，所有流量走代理：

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
		type            = shadowsocks      # 加密方法为 2022-blake3-aes-256-gcm
		server          = ss.example.com   # 服务器的地址和端口
		server_port     = 8443
		server_resolver = direct
		key             = proxy.key        # 密钥文件
		port            = 34685            # 客户端在本机监听的端口，从 32768 到 60999 中任选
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

以下规则不能省略：

| 规则 | 省略后的影响 |
| --- | --- |
| `dport(53) -> hijack` | DNS 查询直接发往当前网络，`domain()` 不生效 |
| `private-dns(automatic) && dport(853, 443) -> reject` | 系统自动使用加密 DNS，`domain()` 不生效。拒绝后，系统使用普通 DNS |
| `system(essential) -> direct` | 电话、短信和 Wi‑Fi 登录页不可用 |

### 写入配置

从电脑直接写入，避免密钥保存在其他程序可以读取的目录中：

```bash
adb shell "su -c 'umask 077; mkdir -p /data/adb/bpfroute; cat > /data/adb/bpfroute/bpfroute.conf'" < bpfroute.conf
adb shell "su -c 'umask 077; cat > /data/adb/bpfroute/proxy.key'" < proxy.key
```

密钥文件的内容是服务器的密码，其他用户不能读写。修改配置后，检查并应用：

```bash
adb shell "su -c 'bpfroute check && bpfroute reload'"
```

## 与 Linux 版的差异

Android 版增加了以下配置：

| 配置 | 位置 | 说明 |
| --- | --- | --- |
| `uplink = 接口[, 接口]` | `global` | 需要分流的外网接口，必填。`wlan*` 为 Wi‑Fi，`rmnet_data*` 为移动数据，`v4-*` 为纯 IPv6 移动网络中的 IPv4 接口。其他接口（如其他 VPN）不分流 |
| `dns = original` | `direct` 出站 | 使用当前网络的 DNS |
| `dns = tls://…`、`dns = https://…` | `direct` 出站 | 加密 DNS，见[服务器域名](#服务器域名) |
| `app 名称 { … }` | `set` | 应用集合，在规则中用 `app(@名称)` 引用 |
| `app(包名)` | `route` | 应用。默认匹配所有用户，`app(包名@0)` 只匹配主用户 |
| `uid(号, 起始-结束)` | `route` | UID。小于 10000 的属于系统 |
| `system(essential)` | `route` | [必须直连的系统流量](#必须直连的系统流量) |
| `private-dns(automatic)` | `route` | “私人 DNS”未设置主机名时，系统发出的加密 DNS 查询 |
| `lan-only` | `route` 的动作 | [只允许访问局域网](#禁止联网) |

`not-ready = reject` 在启动时配置有误的情况下同样生效：应用和系统不能发起连接，[必须直连的系统流量](#必须直连的系统流量)和 adb 不受影响。

以下配置只用于 Linux 版：

- `inbound` 段
- `global` 中的 `lan`、`mark`、`rule` 和 `monitor`
- `tproxy` 出站，以及指定网卡的出站
- `skuid()`、`skgid()`、`proc()`、`unit()`、`unix()`、`iifname()`、`inbound()`、`smac()` 和 `saddr()`

## 按应用分流

少数应用直连，其余走代理：

```
	app(com.tencent.mm, com.eg.android.AlipayGphone) -> direct
	final                                            -> proxy
```

少数应用走代理，其余直连：

```
	app(org.telegram.messenger, com.android.chrome) -> proxy
	final                                           -> direct
```

查询包名和 UID：

```bash
adb shell pm list packages -U
```

应用按 UID 识别：

- 多个应用共用一个 UID 时，规则对它们全部生效，`bpfroute check` 会列出这些应用。
- 应用的广告 SDK 沙盒视为应用本身。
- 由系统代为建立的连接属于对应的系统应用：下载管理器为 `com.android.providers.downloads`，Google 推送为 `com.google.android.gms`。

### 应用集合

应用较多时，将包名写入文件，每行一个，`#` 之后为注释：

```
set {
	app proxied {
		file(proxied.list)
	}
}
```

在 `route` 中使用 `app(@proxied)`。文件不存在时视为空集合。集合可以在运行时更新，见[更新应用集合](operation.md#更新应用集合)。

### 禁止联网

以下规则位于 `route` 的最前面时，对应用的所有流量生效：

```
	app(com.example.one) -> reject
	app(com.example.two) -> lan-only
```

| 动作 | 效果 |
| --- | --- |
| `reject` | 拒绝所有流量，包括局域网、组播、DNS 查询和外部连入的连接 |
| `lan-only` | 只允许访问私有 IP 地址和局域网组播。DNS 查询被拒绝，因此只能使用 IP 地址或 `.local` 名称 |

位于其他规则之后时，如果前面的规则可能允许该应用的部分流量，则不限制组播、链路本地地址和手机内部的流量。

`reject` 和 `lan-only` 也可以作为默认出站。例如，只允许指定的应用联网：

```
	system(essential)            -> direct
	app(org.telegram.messenger) -> proxy
	final                       -> reject
```

此时系统组件和没有对应应用的 UID 同样被拒绝，但其他设备仍可连接 adb 等系统服务。

系统会向被拒绝的应用报告没有网络。UID 小于 10000 的系统组件只有在规则中指定时才会收到，因为部分组件检测到无网络后可能无法正常工作。

系统应用代替该应用联网时，只有带有该应用的流量统计标记（`TrafficStats.setThreadStatsUid()`）的连接会被拒绝。推送等没有标记的连接不受影响。

UID 小于 10000 的系统组件也可以设置。UID 1000 为 Android 系统，拒绝后无法自动同步时间。

## 按国家分流

中国大陆的域名和 IP 直连。在 `set` 中添加：

```
	ipset cn {
		file(cn.ip)
	}
	domain cn {
		file(cn.domain)
	}
```

在 `route` 的 `final` 之前添加：

```
	domain(@cn) || daddr(@cn) {
		proto(stun) -> reject
		final       -> direct
	}
```

`proto(stun)` 匹配 WebRTC，见 [WebRTC](../doc/configuration.md#webrtc)。

## 局域网

默认情况下，走代理的应用无法访问局域网：到私有地址的流量走代理，到链路本地地址和组播地址的流量被拒绝。直连的应用不受影响。

允许应用访问局域网，包括投屏、打印和智能家居的设备发现时，在 `set` 中添加：

```
	ipset lan {
		10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16
		224.0.0.0/4 255.255.255.255
		fc00::/7 fe80::/10 ff00::/8
	}
```

在 `system(essential)` 规则之后添加：

```
	app(com.example.cast) && daddr(@lan) -> direct
```

省略 `app()` 时，对所有应用生效。

## 必须直连的系统流量

系统应用与其他应用使用相同的规则，默认走代理。`system(essential)` 只包括无法通过代理工作的流量：

| 流量 | 识别方式 | 不能走代理的原因 |
| --- | --- | --- |
| VoLTE、VoNR 通话和短信 | 选择了仅供系统使用的网络 | 运营商的服务器只能从其专用网络访问 |
| 彩信 | UID 1001 选择了非默认网络 | 同上 |
| 网络连接检查和 Wi‑Fi 登录页 | UID 1073，以及 `com.google.android.captiveportallogin` 和 `com.android.captiveportallogin` | 登录 Wi‑Fi 之前无法连接代理服务器。检查失败时，系统会切换到其他网络 |
| 464XLAT | UID 1029 | 转换前的 IPv4 流量已经匹配过规则 |

代理客户端到服务器的连接和对服务器域名的解析也始终直连，不匹配规则。

需要注意的情况：

| 功能 | 说明 |
| --- | --- |
| 时间同步 | 走代理。手机与服务器的时间相差超过 30 秒时，代理无法连接，时间也无法自动同步，需要手动设置 |
| Wi‑Fi 通话 | 走代理。部分运营商会限制 IP 归属地，无法使用时，可将对应的组件设为直连，通常为 `com.google.android.iwlan` 或 `vendor.qti.iwlan` |
| ping | 代理只支持 TCP 和 UDP。走代理的应用执行 ping 时立即返回错误 |
| 外部连入 | 局域网设备无法连接走代理的应用监听的端口，adb 和直连的应用不受影响 |

## DNS

查询由应用所用出站的 DNS 服务器解析，没有内置的备用服务器：

| 查询 | DNS 服务器 | 无响应时 |
| --- | --- | --- |
| 走代理的应用 | 代理出站的 `dns`，经代理发送。应用自行指定的服务器同样被替换 | 5 秒后，后续查询改用列表中的下一个 |
| 直连的应用 | 系统或应用指定的服务器，从该应用使用的网络发送 | 由系统决定 |
| 禁止联网或仅局域网的应用 | 返回 REFUSED | — |
| 服务器域名 | 见[服务器域名](#服务器域名) | 见[服务器域名](#服务器域名) |

应用内置的 DoH 和 DoT 不作为 DNS 查询处理，与该应用的其他连接使用相同的规则。

### 私人 DNS

“私人 DNS”（Private DNS，部分系统称为“专用 DNS”）是 Android 的系统设置：

| 设置 | 结果 |
| --- | --- |
| 关闭、自动 | 使用普通 DNS，按应用和域名分流 |
| 指定主机名 | 系统只向该主机发送加密查询，默认走代理。`domain()` 不生效，被拒绝的应用仍可解析域名 |

修改设置后立即生效。

## 服务器域名

`server` 为域名时，由 `server_resolver` 指定的直连出站解析。使用 `direct` 时由当前网络的 DNS 解析，网络运营者可以看到该域名。

可以为它单独指定 DNS 服务器，并将 `proxy` 的 `server_resolver` 改为 `server-dns`：

```
	server-dns {
		type = direct
		dns  = 223.5.5.5
	}
```

支持以下格式：

| 格式 | 协议 |
| --- | --- |
| `223.5.5.5` | 普通 DNS。使用 UDP，响应被截断或无响应时改用 TCP |
| `tls://主机[:端口]` | DNS over TLS，默认端口 853 |
| `https://主机[:端口]/路径` | DNS over HTTPS，默认端口 443 |

加密 DNS 使用系统信任的根证书验证主机，验证失败时不会改用普通 DNS。加密 DNS 只能用于解析服务器域名，每个出站只能设置一个。

加密 DNS 的主机为域名时，还需要设置解析该域名的出站：

```
	server-dns {
		type            = direct
		dns             = https://dns.alidns.com/dns-query
		server_resolver = server-dns-resolver
	}
	server-dns-resolver {
		type = direct
		dns  = 223.5.5.5
	}
```

解析的时机：

| 情况 | 处理 |
| --- | --- |
| 切换网络 | 立即重新解析 |
| 网络未变化 | 每 5 分钟解析一次 |
| 解析失败 | 继续使用原地址。2 秒后重试，间隔逐次加倍，最长 30 秒。不改用其他 DNS 服务器 |

服务器同时有 IPv4 和 IPv6 地址时，使用当前网络可以访问的地址。
