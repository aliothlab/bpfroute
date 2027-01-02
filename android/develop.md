# Android 版开发说明

代码和提交遵循[开发规范](../doc/conventions.md)，本文只列出 Android 版特有的内容。

## 分支

| 分支 | 平台 | 说明 |
| --- | --- | --- |
| `main` | Arch Linux | 使用最新的内核，不包含 Android 的代码 |
| `android` | Android，内核 6.6 | 基于 `main` 的某个提交，增加 `android/` 目录和[对共用代码的修改](#对共用代码的修改) |

改动只从 `main` 合并到 `android`。在 `android` 上发现共用代码的错误时，先在 `main` 修复，再拣选到 `android`。

以下情况需要更新 `android`：

| 情况 | 处理 |
| --- | --- |
| 共用代码有安全问题，或影响 Android 的严重错误 | 拣选对应的提交 |
| OpenSSL、libbpf、elfutils 或 zlib 有影响本项目的安全问题 | 修改 `deps.sh` 中的版本并重新编译 |
| 服务器使用了新的 Shadowsocks 2022 协议 | 拣选对应的提交，或合并 `main` |
| 发布了新的 Android 或内核大版本 | 检查[依赖的 Android 实现](#依赖的-android-实现)，运行全部测试 |
| 需要 `main` 的新功能 | 合并 `main` |

### 拣选提交

```bash
git switch android
git cherry-pick -x 提交号
```

`-x` 在提交说明中记录原提交。拣选后编译并运行相关的测试。

### 合并 main

使用 `git merge`，不使用 `git rebase`，以免重复解决冲突和改写已推送的历史：

```bash
git switch android
git merge main
make check check-plan
make -C android NDK=… DEPS=… module test
```

- **有冲突**：保留 `main` 的写法，将 Android 的不同之处移到 `android/`。
- **编译失败**：通常是使用了内核 6.6 没有的接口，在 `android/bpf/older.h` 或 `android/older.h` 中补充。
- **`main` 增加了配置项或条件**：不适用于 Android 的加入 `android/platform.c`，适用的在 `android/` 中实现。

发布前按[测试矩阵](test-plan.md)运行全部测试，包括 Wi‑Fi 和移动数据。

### 对共用代码的修改

为减少合并时的冲突，尽量不修改 `src/`，也不将其中的文件复制到 `android/`。编译时先包含 `older.h` 和 `paths.h`，补充缺少的接口并替换路径，使 `src/` 的大部分文件无需修改。

查看当前的修改：

```bash
git diff --stat $(git merge-base main android) android -- src
```

| 文件 | 修改 | 原因 |
| --- | --- | --- |
| `net.c` | 拆分出 `routing`、`addrs` 和 `nl` | Android 只使用其中的策略路由、地址和 netlink 部分 |
| `dns.c` | 拆分出 `relay` | 接收查询和识别来源的方式不同 |
| `fill.c` | 拆分出 `dest` | 目的地的表相同，来源的表不同 |
| `reject.h` | 部分移到 `lan.bpf.c` | 拒绝包的内容相同，接收方不同 |
| `conf`、`rule`、`lex`、`value` | 增加 `platform` | Android 特有的配置项和条件，以及不支持的配置项 |
| `cache` | 按网络分别缓存 | `dns = original` 在不同网络中的结果不同 |
| `child` | 可以重启子进程，被终止的子进程立即重启 | 运行中重新加载配置；系统可能随时终止进程 |
| `shadowsocks`、`ss/conf` | 由守护进程提供服务器地址 | 域名由守护进程通过系统或指定的 DNS 解析 |
| `shadowsocks`、`ss/expect`、`ss/tcp` | 应用的连接到达之前先连接服务器 | 见[代理连接何时建立](#代理连接何时建立) |
| `ss/tcp` | 数据 100 秒未得到确认时断开连接 | 见[服务器没有响应](#服务器没有响应) |
| `ss/confine.c` | 不使用 Landlock，允许 `mprotect()` | 内核没有启用 Landlock；Bionic 退出时调用 `mprotect()` |

前四项只移动代码。

## 设计

### 代理连接何时建立

应用的连接在客户端连上服务器之后才建立，BPF 模式和 VPN 模式相同。应用根据连接是否建立判断网络是否可用，如果提前建立，服务器无法连接时应用仍显示已连接。

BPF 模式下，内核收到 SYN 后会立即代替监听的套接字完成握手，因此需要在 SYN 到达之前连接服务器：

1. 应用发送 SYN，`announce()` 将其复制到环形缓冲区，原来的包在 `lo` 上丢弃。
2. 守护进程（`handshake.c`）保存 SYN，并通知客户端。
3. 客户端连接服务器，并返回结果。
4. 守护进程按结果处理：
   - 已连接：在 `lo` 上发送保存的 SYN，内核完成握手，客户端将该连接与已连上服务器的连接对应。
   - 被拒绝：向应用发送 RST，应用收到 `ECONNREFUSED`。
   - 没有响应：不处理。应用按内核的间隔重传 SYN，每次重传都重复以上步骤，与直接连接没有响应的主机相同。

丢失通知或保存的 SYN 被覆盖时，由下一次重传恢复，因此各步骤都不需要确认。

首批数据到达服务器的时间不变：原来由客户端等待与服务器的连接，现在由应用等待。实测在往返时间为 50 毫秒的链路上，应用从发起连接到收到首字节，改动前后均约为 110 毫秒，直连为 106 毫秒。

Shadowsocks 2022 的服务器不返回是否已连上目的地，因此连接建立只表示服务器可用，不表示目的地可用。

### 服务器没有响应

已建立的连接中，数据 100 秒没有得到服务器的确认时断开，应用重新连接。100 秒是 RFC 9293 3.8.3 建议的最短时间，短于此值时，经过隧道或电梯等短暂没有信号的情况会断开正常的连接。内核的默认值约为 15 分钟。

该限制只在有未确认的数据时设置，因为它也作用于保活包，否则空闲的连接丢失一个保活包就会断开（`tcp_keepalive_timer()`）。

没有数据的连接在空闲 600 秒后每 30 秒检查一次，连续 4 次没有响应时断开。更短的间隔可以更早发现，但会定期唤醒移动网络的射频模块，增加耗电。

直连的连接由应用自己的套接字建立，行为由系统决定。

## 编译

### 模块

需要 Android NDK r30、`bpftool`、`zip`、JDK 27，以及 Android SDK 的 `platforms;android-37.2` 和 `build-tools;37.0.0`。NDK 不在 SDK 的目录中时，通过 `SDK=…` 指定 SDK。首次编译时先编译依赖的库：

```bash
android/deps.sh NDK aarch64 SOURCES DEPS
```

然后编译模块：

```bash
make -C android NDK=… DEPS=… module
```

生成 `android/out/aarch64/module.zip`，编译 App 时包含在安装包中。

检查代码，内容与 [`make check-style`](../doc/conventions.md#提交前的检查) 相同，例外在 `android/test/style/exceptions` 中：

```bash
make -C android NDK=… DEPS=… check-style
```

### App

需要 JDK 27、Gradle 9.9.4、Android SDK 37.2、NDK 30.0.16248370 和 Rust，`ANDROID_HOME` 设置为 SDK 的目录：

```bash
rustup target add aarch64-linux-android
gradle -p android/app testDebugUnitTest lintRelease assembleRelease
```

生成 `android/app/build/outputs/apk/release/approuting-release-unsigned.apk`，用 `apksigner` 签名后才能安装。

### 逐个检查提交

推送前逐个编译提交，并运行不需要手机的测试，遇到第一个失败的提交时停止。引擎的测试需要 root 权限：

```bash
NDK=… DEPS=… android/test/commits.sh origin/android..android
```

### 版本号

版本号由 [`version.sh`](version.sh) 根据 Git 标签 `android-v…` 生成，例如 `0.1.0-12-g7730ec7` 表示 0.1.0 之后的第 12 个提交。不存在标签时为提交号。模块和 App 的 `versionCode` 为提交总数。

两者都需要完整的历史和标签，浅克隆需要先执行：

```bash
git fetch --unshallow --tags
```

## 自动构建

推送 `android` 分支时，[`android.yml`](../.github/workflows/android.yml) 编译模块和 App，运行 App 的单元测试和 lint，并生成签名的 `approuting-<版本>.apk`。文件在该次运行页面的底部下载，保留 90 天。Gradle 依赖有新版本时，该次运行会显示警告，但不影响编译。模块的测试需要 Android 内核，由 `test/run.py` 单独运行。

编译和签名是两个独立的任务，只有签名任务可以访问签名密钥，避免依赖中的代码在编译时读取它。密钥保存在仓库的 `signing` 环境中，只允许 `android` 分支和发布标签使用。

### 配置签名密钥

1. 生成密钥：

   ```bash
   (umask 077 && mkdir ~/approuting-key && cd ~/approuting-key &&
   	openssl rand -hex 32 > password &&
   	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 36500 \
   		-subj '/CN=App Routing' -noenc -keyout key.pem -out cert.pem &&
   	openssl pkcs12 -export -name approuting -inkey key.pem -in cert.pem \
   		-passout file:password -out key.p12 &&
   	rm key.pem)
   ```

2. 在 GitHub 仓库的 Settings → Environments 中新建环境 `signing`。
3. 在 Deployment branches and tags 中选择 Selected branches and tags，添加 Branch 规则 `android` 和 Tag 规则 `android-v*`。
4. 在 Environment secrets 中添加：

   | 名称 | 内容 |
   | --- | --- |
   | `KEYSTORE` | `base64 -w0 ~/approuting-key/key.p12` 的输出 |
   | `KEYSTORE_PASSWORD` | `~/approuting-key/password` 的内容 |

请另行备份 `~/approuting-key`，GitHub 中的 secret 无法读出。更换密钥后，已安装的 App 无法更新，只能卸载后重新安装。

## 发布

Android 版和 Linux 版使用不同的标签，版本号互不相关：

| | Linux 版 | Android 版 |
| --- | --- | --- |
| 分支 | `main` | `android` |
| 标签 | `v0.2.0` | `android-v0.2.0` |
| 显示的版本 | `v0.2.0` | `0.2.0` |

只包含修复时增加第三位，增加功能或修改配置语法时增加第二位。

Android 版在正式发布前先发布预发布版，在手机上试用。版本号为将要发布的版本加上 `-beta` 和编号，如 `0.2.0-beta1`，标签为 `android-v0.2.0-beta1`。发现问题时，修改后发布 `0.2.0-beta2`。没有问题，并且[测试矩阵](test-plan.md)中的测试全部通过时，在同一个提交上发布 `0.2.0`。

两种版本的发布步骤相同：

1. 推送 `android`。
2. 将发布说明写入一个 Markdown 文件。第一行为产品名和版本号，如 `App Routing 0.2.0`，用作 Releases 页面的标题，空一行后为正文。
3. 创建并推送标签。不指定 `--cleanup=whitespace` 时，Git 会删除以 `#` 开头的标题：

   ```bash
   git switch android
   git tag -a --cleanup=whitespace -F 发布说明.md android-v0.2.0
   git push origin android-v0.2.0
   ```

推送标签后，[`android.yml`](../.github/workflows/android.yml) 重新编译、测试和签名，并将 APK 发布到 [Releases](https://github.com/aliothlab/bpfroute/releases) 页面。预发布版标有 Pre-release，Latest 标记留给 Linux 版。

因网络问题失败时，在运行页面点击 Re-run failed jobs。需要修改代码时，使用新的版本号，不移动已推送的标签。

不再需要的预发布版连同标签一起删除：

```bash
gh release delete android-v0.2.0-beta1 --cleanup-tag
```

已删除的编号不再使用，否则 Obtainium 不会向装过该版本的手机提示更新。删除后，手机上的 App 保持不变，直到安装更新的版本。

## 修改 App 接口

模块由 App 安装和更新，两者版本始终相同，因此可以同时修改 [App 接口](interface.md)的两端，不保留旧格式。

修改 App 写入的配置时，增加 `managed.c` 中的格式编号，并在 `managed_renewed()` 中转换上一个版本写入的文件。

模块更新失败时，新版 App 通过 `bpfroute app state` 识别旧版模块，因此不能改变字段 `v`、`version`、`run` 和 `module` 的含义。

## 界面文字

KernelSU 模块列表中的说明（`shown.c` 和 `module/customize.sh`）有简体中文和英文，其他界面文字都在 App 中，模块只提供错误代码。日志和命令行只使用英文。

术语与 App 保持一致：代理、直连、仅局域网、禁止联网、出站、运行中。

## 依赖的 Android 实现

Android 发布新的大版本时，逐项对照源代码：

### 网络和标记

| 依赖 | 使用位置 | 来源 |
| --- | --- | --- |
| 标记 `0x200000` 未使用 | `bpf/android.h` 的 `MARK` | `system/netd` 的 `Fwmark.h` |
| `netd` 的策略路由优先级从 10000 开始 | `PRIORITY` | `RouteController.h` |
| 每个网络有一条优先级 16000 的规则，标记为网络编号加 `0x10000`，仅供系统使用的网络再加 `0xc0000`。默认网络另有一条优先级 31000 的规则。路由表编号为接口编号加 1000 | `nets.c`、`bpf/android.h` 的 `MARK_CHOSEN` 等 | `Fwmark.h`；`RouteController.cpp` 的 `modifyExplicitNetworkRule()`、`modifyDefaultNetwork()` |
| 通话、短信和 XCAP 的网络仅供系统使用。网络连接检查使用 UID 1073，464XLAT 使用 UID 1029 | `platform.c` 的 `essential`、`for_other_network()` | `NetworkCapabilities.java` 的 `RESTRICTED_CAPABILITIES`；`android_filesystem_config.h` |
| 高通平台在移动数据接口上修改包的标记（`qcom_qos_reset_POSTROUTING`、`qcom_qos_filter_POSTROUTING`），因此根据套接字的标记确定所属网络 | `bpf/android.bpf.c` 的 `network_of()`、`test/qos.bpf.c` | 小米 15 上 `iptables -t mangle -S` 的输出 |
| 地址消失时，`netd` 断开使用该地址的连接 | `test-plan.md` 的 F6 | `NetlinkHandler.cpp` |
| 没有权限的 UID 不能访问局域网，以及例外表的键 | `local.c`、`test/local.bpf.c` | `Connectivity` 的 `bpf/progs/netd.c`、`netd.h` |
| 系统在网络可用之前清空例外表，只删除有接口编号的记录 | `local.c` | `BpfNetMaps.java` |
| 小于 10000 的 UID 使用回环接口不需要权限。源代码中的 `USE_LOOPBACK_INTERFACE` 预计从 27Q2 开始生效，届时客户端也需要该权限 | `CLIENT_USER` | `netd.c` 的 `uids_have_loopback_permissions()` |
| 目的 MAC 地址不是本接口的包被忽略，不通知发送方 | `bpf/android.bpf.c` 的 `lose()` | 内核 `net/ethernet/eth.c` 的 `eth_type_trans()`、`net/ipv4/ip_input.c` 的 `ip_rcv_core()` |
| FIN 计入 `bytes_received`，且在状态改变之前更新。`SOCK_DONE` 只在收到 FIN 时设置 | `bpf/android.bpf.c` 的 `answered()` | 内核 `net/ipv4/tcp_input.c` 的 `tcp_data_queue()`、`tcp_fin()` |
| `netd` 占用 cgroup 的 `connect`、`sendmsg` 等挂载点，且不允许附加其他程序 | `bpf/android.bpf.c` | `Connectivity` 的 `BpfHandler.cpp` |
| 应用只能使用 VPN 时，由优先级 12000 的策略路由规则阻止。内核先匹配优先级 0 的规则，查询本机地址的路由表 | `bpf/android.bpf.c` 的 `note_blocked()` | `RouteController.cpp` 的 `modifyRejectNonSecureNetworkRule()`；内核的跟踪点 `fib_table_lookup` 和 `fib6_table_lookup` |
| 解析域名时，用到端口 0 的 UDP 连接检测本机有没有 IPv4 和 IPv6 地址，不发送包 | `bpf/android.bpf.c` 的 `note_blocked()` | `DnsResolver` 的 `getaddrinfo.cpp` 中的 `have_ipv4_connectivity()` |

### DNS

| 依赖 | 使用位置 | 来源 |
| --- | --- | --- |
| `netd` 发送查询时，套接字属于发起查询的应用 | `test-plan.md` 的 D1 | `resolv` 的 `res_send.cpp` |
| `netd` 不缓存 TTL 为 0 的响应 | `relay.c` | `resolv` 的 `res_cache.cpp` |
| 域名解析完成或失败后，通过 `IDnsResolver.registerEventListener()` 注册的监听者收到域名和 UID。允许多个监听者，其进程结束后自动移除。系统限制应用的后台网络时可能不通知。调用者需要网络栈的权限，root 具有所有权限 | `lookups.c` | `packages/modules/DnsResolver` 的 `IDnsResolver.aidl`、`INetdEventListener.aidl`、`DnsResolverService.cpp` |
| `libbinder_ndk.so` 中 `AServiceManager_*` 和 `ABinderProcess_*` 的函数稳定，但不在 NDK 中 | `lookups.c` 的 `system_function()` | `frameworks/native/libs/binder/ndk` 的 `libbinder_ndk.map.txt` |
| 在 AOSP 中，屏蔽打开时仍会发送 VPN 之外的应用的查询，因为 `getNetworkForDnsLocked()` 总是设置 `protectedFromVpn`。小米 15 的 HyperOS 相同。GrapheneOS 已改为由 `canProtectLocked()` 决定 | `app` 的 `Vpn.kt` 的 `denial()` | `system/netd` 的 `NetworkController.cpp` |
| GrapheneOS 仍会发送可以绕过 VPN 的应用的查询：UID 小于 10000，或允许使用受限网络 | `app` 的 `GrapheneOs.kt` 的 `privileged()` | `NetworkController.cpp` 的 `getPermissionForUserLocked()`；`Connectivity` 的 `PermissionMonitor.java` 的 `hasRestrictedNetworkPermission()` |
| 使用 DNS over HTTPS 时，所有应用的查询共用系统的连接，不受屏蔽限制，GrapheneOS 相同 | `app` 的 `Vpn.kt` 的 `denial()` | `resolv` 的 `ResolverController.cpp`、`res_send.cpp` 的 `res_doh_send()` |

AOSP 修复 `getNetworkForDnsLocked()`，并且 HyperOS 等系统也包含该修复后，VPN 模式的禁止联网可以统一由系统阻止，不再判断 `isGrapheneOs`。确认方法：打开屏蔽，强行停止 App，将另一个应用保持在前台，以它的 UID 查询从未用过的域名。`ping` 使用的查询不检查应用能否联网，浏览器等使用 `AI_ADDRCONFIG` 的应用在不能联网时不查询，因此不能用来确认。输出中没有 `1.2.3.4` 时，表示已修复：

```bash
adb shell 'su -g 3003 <UID> -c "ping -c 1 -W 2 -I 127.0.0.1 <随机名称>.1-2-3-4.sslip.io"'
```

### 应用和系统

| 依赖 | 使用位置 | 来源 |
| --- | --- | --- |
| UID 在用户、应用和沙盒之间的分配 | `PER_USER` 等 | `UserHandle.java`、`Process.java` |
| `packages.list` 每行的第 6 项为权限组，联网权限为 3003 | `apps.c`、`packages.c` | `Settings.java` 的 `writePackageListLPrInternal()` |
| `cmd package list packages -f -U` 的输出格式。不带 `--user` 时，`uid:` 之后为安装了该应用的各个用户的 UID | `packages.c` | `PackageManagerShellCommand.java` |
| 已卸载的应用不在 `packages.list` 中，也不在 `cmd package list packages -u` 的输出中 | `remove.c` | `Settings.java`；`PackageManagerShellCommand.java` 的 `runListPackages()` |
| 手机解锁后，`sys.user.0.ce_available` 变为 `true` | `unlocked.c` | `StorageManagerService.java` |
| `cmd locale get-app-locales` 返回应用单独设置的语言 | `language.c` | `LocaleManagerShellCommand.java` |
| 应用只能使用 VPN，而没有可用的 VPN 时，系统报告无网络。`setRequireVpnForUids()` 阻止联网，`setVpnDefaultForUids()` 使应用没有默认网络，两者仅供系统和 Connectivity 模块使用，不在 SDK 中。使用前先检测，不可用时应用仅被拒绝。两者都接受 UID 区间，不同名称的区间可以重叠。前者对重复的区间计数，后者按名称覆盖，`system_server` 重启后都失效 | `NoNetwork.java`、`no_network.c` | `ConnectivityManager.java`；`ConnectivityService.java` 的 `handleSetRequireVpnForUids()` 和 `handleSetVpnNetworkPreference()` |
| 只有手机的网络改变时，系统才发送 `CONNECTIVITY_ACTION`。该广播只能由系统和 root 发送 | `NoNetwork.java` | `ConnectivityService.java` 的 `makeGeneralIntent()`；`BroadcastController.java` |
| `system_server` 每次启动时增加 `sys.system_server.start_count`，然后重新写入 `packages.list` | `no_network.c` | `SystemServer.java`；`PackageManagerService.java` |
| 系统应用“始终开启的 VPN”和屏蔽的更改后，才写入 `always_on_vpn_app` 和 `always_on_vpn_lockdown` | `app` 的 `Vpn.kt` | `Vpn.java` 的 `setAlwaysOnPackage()` |
| 系统语言改变时更新 `persist.sys.locale` | `language.c`、`module/initrc/language.rc` | `ActivityTaskManagerService.java` |
| 模块的安装、更新和移除 | `module/`、`service.c` 的 `service_module()`、`test/run.py` 的 `ksud_install()` | KernelSU 的 `installer.sh`、`module.rs`、`hot_install.rs` |
