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

见 [configuration.md](configuration.md)。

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
