# bpfroute

bpfroute 是基于 eBPF 的 Linux 透明分流工具，按程序、设备、域名或 IP 为每条连接选择出站：直连、代理、指定网卡或拒绝。规则在内核中匹配，本机和局域网设备的直连流量不经过代理程序。

## 功能

支持 IPv4 和 IPv6 的 TCP、UDP 流量。

### 匹配条件

| 对象 | 条件 |
| --- | --- |
| 本机程序 | 用户、用户组、程序名、systemd 单元 |
| 经本机上网的设备，如热点和容器 | 接口、IP、MAC 地址 |
| 目的地 | 域名、IP、端口、协议 |

### 出站

| 类型 | 说明 |
| --- | --- |
| 直连 | 使用系统路由，或指定网卡，如 WireGuard |
| 代理 | 使用内置的 Shadowsocks 2022 客户端，或通过 [TPROXY](doc/configuration.md#tproxy) 使用本机的其他代理程序 |
| 拒绝 | 立即返回错误 |

### 其他功能

- **DNS 分流**：查询使用同一套规则，由所选出站的 DNS 服务器解析。
- **Shadowsocks 2022 服务端**：手机等设备连入后，流量同样按规则分流。
- **监控页面**：在浏览器中实时查看连接及其匹配的规则和出站。

## 工作原理

bpfroute 将 eBPF 程序挂载到内核网络栈，在连接建立时匹配规则。图中蓝色为 bpfroute 的程序，绿色为 netfilter 的钩子：

![eBPF 程序在内核网络栈中的位置](doc/netstack.svg)

| 流量 | 过程 |
| --- | --- |
| 本机 TCP | `connect()` 时匹配规则，标记代理流量，由策略路由送往代理 |
| 本机 UDP | 发包时匹配规则，将代理流量重定向到 `lo`，由策略路由送往代理 |
| 局域网设备 | 包进入局域网接口时匹配规则，代理流量由策略路由送往代理 |
| DNS 查询 | 与代理流量一样送往 DNS 转发，响应中的 IP 地址写入 BPF map，用于匹配域名规则 |

本机和局域网设备的直连流量始终在内核中处理，不经过用户态。详见[工作原理](doc/how-it-works.md)。

## 系统要求

最新的 Arch Linux，目前是 Linux 7.3 和 systemd 263。

Android 版见 [`android` 分支](https://github.com/aliothlab/bpfroute/tree/android/android)。

## 安装

添加 [aliothlab 软件仓库](https://github.com/aliothlab/archrepo#using-the-repository)，然后安装：

```bash
sudo pacman -S bpfroute-git
```

或者从源码编译：

```bash
sudo pacman -S --needed base-devel git clang bpf libbpf openssl systemd-libs
git clone https://github.com/aliothlab/bpfroute.git
cd bpfroute
make
sudo make install
```

## 快速开始

编辑 `/etc/bpfroute/bpfroute.conf`：

```
# 中国大陆的域名和 IP 直连，其余流量走代理

global {
	mark {
		tproxy = 1
	}
	rule {
		priority = 900
		table    = 100
	}
}

outbound {
	direct {
		type = direct
		dns  = 127.0.0.53           # systemd-resolved，或其他 DNS 服务器的地址
	}
	proxy {
		type        = shadowsocks   # 加密方法为 2022-blake3-aes-256-gcm
		server      = 203.0.113.1   # 服务器的地址和端口
		server_port = 8443
		key         = proxy.key     # 密钥文件，绝对路径，或相对于 /etc/bpfroute/ 的路径
		port        = 34685         # 客户端在本机监听的端口
		dns         = 1.1.1.1
	}
}

set {
	ipset private {
		10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
	}
	ipset cn {
		file(cn.ip)       # 每行一个 CIDR；绝对路径，或相对于 /var/lib/bpfroute/ 的路径
	}
	domain cn {
		file(cn.domain)   # 每行一个域名；路径规则同上
	}
}

dns {
	# 让程序直接发送 DNS 查询，绕过 systemd-resolved
	proc(resolvectl)                              -> pass
	unix(/run/systemd/resolve/io.systemd.Resolve) -> reject
	skuid(systemd-resolve)                        -> pass
	dport(53)                                     -> hijack
}

# 从上到下匹配，第一条匹配的规则生效
route {
	skuid(systemd-resolve, systemd-timesync) -> direct
	daddr(@private)                          -> direct
	domain(@cn) || daddr(@cn)                -> direct
	final                                    -> proxy
}
```

下载中国大陆的 IP 列表和域名列表，来自 [china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 和 [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list)：

```bash
curl -fsS https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china{,6}.txt |
	sudo tee /var/lib/bpfroute/cn.ip >/dev/null
curl -fsS https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf |
	sed -n 's|^server=/\(.*\)/.*|\1|p' | sudo tee /var/lib/bpfroute/cn.domain >/dev/null
```

创建密钥文件，内容为服务器的密码：

```bash
sudo install -m 600 /dev/null /etc/bpfroute/proxy.key
sudoedit /etc/bpfroute/proxy.key
```

检查配置并启动：

```bash
sudo bpfroute check && sudo systemctl enable --now bpfroute
```

## 常用命令

| 命令 | 作用 |
| --- | --- |
| `sudo bpfroute check` | 检查配置 |
| `sudo systemctl restart bpfroute` | 重启服务，应用新配置 |
| `sudo systemctl stop bpfroute` | 停止服务，所有流量恢复直连 |
| `sudo bpfroute route 地址` | 查看 IP、域名或 URL 使用的出站，以及当前连接 |
| `sudo bpfroute stat` | 查看错误统计 |
| `sudo bpfroute flush` | 清空 DNS 缓存和域名映射 |
| `journalctl -t bpfroute` | 查看日志 |

## 文档

| 文档 | 内容 |
| --- | --- |
| [配置参考](doc/configuration.md) | 全部配置项和规则语法 |
| [运行与维护](doc/operation.md) | 启动、停止、监控页面、故障排查 |
| [Shadowsocks 2022](doc/shadowsocks.md) | 内置服务端和客户端的工作方式 |
| [日志](doc/log.md) | 每条日志的级别和含义 |
| [错误统计](doc/stat.md) | `bpfroute stat` 各项的含义和常见原因 |

参与开发请先阅读[开发规范](doc/conventions.md)、[架构](doc/architecture.md)、[设计](doc/design.md)和[测试](doc/testing.md)。

## 许可证

[GPL-2.0-or-later](LICENSE)。内置 Shadowsocks 程序链接 OpenSSL（Apache-2.0），其二进制文件按 GPLv3 分发。监控页面内嵌的字体使用 [OFL 1.1](FONT-LICENSES.txt)。
