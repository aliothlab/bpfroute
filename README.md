# bpfroute

分流：按来源、目的地、端口、域名决定每条连接和每次 DNS 查询走哪个出站，决定在内核（BPF）里做。它不解析域名，不改流量的内容。Shadowsocks 2022 的服务端和客户端是它带起的两个没有特权的进程，写进配置才有；别的代理照样可以接。

## 安装

Arch Linux：包 `bpfroute-git`，PKGBUILD 在 [aliothlab/archrepo](https://github.com/aliothlab/archrepo) 的 `packages/bpfroute-git/`。

从源码：

```bash
sudo pacman -S --needed base-devel clang bpf libbpf openssl systemd-libs
```

```bash
make
```

```bash
make check
```

```bash
sudo make install
```

装下 `/usr/bin/bpfroute`、`bpfroute.service`、`/var/lib/bpfroute/`，和一份什么都不分的 `/etc/bpfroute/bpfroute.conf`（只有一个直连出站；已有配置时不覆盖）；还有 `/usr/lib/bpfroute/shadowsocks` 和它的两个用户，配置里用到 Shadowsocks 时由 `bpfroute` 启动，没有别的服务要管。

还有 bash、zsh、fish 的补全，在各自规定的目录里：Tab 补全子命令，`run` 和 `check` 后面补全文件，`route` 后面补全这台机器知道的主机名。bash 要装 `bash-completion` 才会去读它（zsh 要在 `.zshrc` 里启用过 `compinit`），开着的终端要重新打开。

## 配置

配置文件是 `/etc/bpfroute/bpfroute.conf`，写法见 [doc/configuration.md](doc/configuration.md)。

## 运行

启动、停止、日志、监测和排错见 [doc/operation.md](doc/operation.md)。

## 设计

[doc/requirements.md](doc/requirements.md) 是需求，[doc/design.md](doc/design.md) 是设计和取舍，[doc/architecture.md](doc/architecture.md) 是分层和加东西的地方，[doc/conventions.md](doc/conventions.md) 是改动这个仓库的规范，[doc/log.md](doc/log.md) 是全部日志，[doc/stat.md](doc/stat.md) 是全部计数，[doc/shadowsocks.md](doc/shadowsocks.md) 是服务端和客户端，[doc/testing.md](doc/testing.md) 是编辑器的设置和测试，[doc/test-plan.md](doc/test-plan.md) 是全部情况和每一步的预期。

## 许可证

GPL-2.0-or-later，全文见 `LICENSE`。`/usr/lib/bpfroute/shadowsocks` 链接 OpenSSL，它的 Apache-2.0 只和 GPLv3 兼容，所以编译出来的这一个程序按 GPLv3 分发。内嵌的字体是 OFL 1.1，见 `FONT-LICENSES.txt`。
