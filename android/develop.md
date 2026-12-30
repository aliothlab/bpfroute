# 手机版怎样开发

## 两个分支

| 分支 | 是什么 | 按什么写 |
| --- | --- | --- |
| `main` | Arch 版。没有一行是为手机写的，也不用知道有手机版 | 最新的 Linux，随时改 |
| `android` | 停在某个 `main` 上的长期分支，加上 `android/` 和下面列出的几处改动 | 手机的内核，现在是 6.6 |

`main` 怎么改，`android` 都不受影响：它有自己的一份 `src/`，照样能编译，装好的模块照样能用。安卓的通用内核和上游 Linux 也是这个关系。

它停在哪里：

```bash
git merge-base main android
```

方向只有一个，从 `main` 到 `android`。在 `android` 上发现共用的代码有错，先在 `main` 改好，再挑过来。

## 什么时候才要动手机版

| 情况 | 做什么 |
| --- | --- |
| 共用的代码有安全问题，或者手机上会遇到的严重错误 | 只挑那一个提交 |
| 打包进去的 OpenSSL、libbpf、elfutils、zlib 有影响到这里的安全问题 | 改 `deps.sh` 里的版本，重新编译 |
| Shadowsocks 2022 协议变了，并且服务端已经换了 | 挑那几个提交，或者合并 |
| Android 出了新的大版本，或者手机换了内核的大版本 | 先看下面“依赖 Android 的地方”，再跑一遍全部测试 |
| 想要 `main` 上的某个新功能 | 合并 |

别的都不用动，包括 Arch 换了内核、`main` 用上了新的内核接口、`main` 改了和手机无关的东西。

## 新旧混用

- 手机和服务端之间只有 Shadowsocks 2022 协议。协议不变，旧的手机版可以一直连新的服务端，反过来也一样。
- 手机上的守护进程、内核里的程序、客户端都在同一个模块里，一起换，不会互相不认识。钉在内核里的东西重启就没有了。
- 配置各写各的。把 `main` 上新的写法抄到旧的手机版，`check` 会指出那一行，`reload` 会继续用原来的。
- `cn.ip`、`cn.domain` 只是每行一项的列表，随时可以换新的。

## 挑一个修复

```bash
git switch android
git cherry-pick -x 提交号
```

然后编译，跑相关的测试。`-x` 会记下它是 `main` 上的哪一个。以后合并时两边改得一样，不会冲突。

## 合并一次 main

```bash
git switch android
git merge main
make check check-plan
make -C android NDK=… DEPS=… module test
```

1. 有冲突时先看 `main` 为什么改。`main` 的写法不动，手机要的不同放进 `android/`。
2. 编译不过，多半是 `main` 用了 6.6 没有的东西，补在 `android/bpf/older.h` 或 `android/older.h`。
3. `main` 加了新的配置项或条件时，手机上没有意义的写进 `android/platform.c`，有意义的在 `android/` 里实现。
4. 在手机的内核上按 [test-plan.md](test-plan.md) 全部跑一遍，Wi‑Fi 和蜂窝各一遍，再发布。

合并用 `merge`，不用 `rebase`：解决过的冲突下次不用再解决，已经推上去的历史也不变。

## 少冲突

冲突只会出在 `android` 改过的 `src/` 里。现在改了哪些：

```bash
git diff --stat $(git merge-base main android) android -- src
```

所以在 `android` 上：

- 能不改 `src/` 就不改。编译时 `older.h`、`paths.h` 排在最前面，把旧系统没有的补上，把路径换掉，`src/` 的文件原样使用。`flows.c` 直接包含 `src/show.c`，用它的打印。
- 非改不可时只改几行，不顺手整理。
- 不把 `src/` 的文件复制一份到 `android/`：复制的那份得不到 `main` 的修复，也没有人提醒。改在原处，`git merge` 会把两边合起来，合不了就停下来问。

不得不改的有这些：

| 在 `src/` 里 | 为什么 |
| --- | --- |
| `net.c` 分出 `routing` `addrs`，一部分移到 `nl` | 手机只用路由规则、地址和 netlink，自己决定哪些接口挂程序 |
| `dns.c` 分出 `relay` | 查询怎样到转发器、怎样知道是谁问的，两边完全不同；问什么、答什么一样 |
| `fill.c` 分出 `dest` | 目的地的表一样，来源的表不一样 |
| `reject.h` 的一部分移到 `lan.bpf.c` | 拒绝的包怎样写一样，送给谁不一样 |
| `conf` `rule` `lex` `value` 加 `platform` | `app()` 和放在文件里的名单、`uid()`、`system(essential)`、`uplink`、`dns = original`，以及哪些写法在这个系统没有；密钥可以是 App 的文件，手机解锁之前读不到时先不服务走代理的 |
| `cache` | `dns = original` 时，不同网络的回答分开放 |
| `child` `shadowsocks` `ss/conf` | 重新加载不等待；服务器的地址由守护进程告诉客户端 |
| `ss/confine.c` | 手机的内核没有 landlock；它的 C 库退出时要 `mprotect` |

前四行只是把代码移到别的文件，内容不变。它们对 Arch 版没有坏处，也没有必须要的好处，所以不放进 `main`。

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

得到没有签名的 `android/app/build/outputs/apk/release/approuting-release-unsigned.apk`，用 `apksigner` 签名后才能安装。推送 `android` 分支时，GitHub Actions 也按上面的步骤做一遍并签好名，见 [develop.md](#自动构建)；正式版在 GitHub 的 Releases 页面，见 [发版](#发版)。

[test-plan.md](test-plan.md) 是每一种情况和预期的结果，`test/run.py` 按它的编号在手机的内核上检查。

## 自动构建

推送 `android` 分支时，[.github/workflows/android.yml](../.github/workflows/android.yml) 编译模块和 App，跑 App 的单元测试和 lint，签名，得到 `approuting-<版本>.apk`，在那一次运行的页面最下面下载，保留 90 天。模块的测试要手机的内核，不在里面，照旧用 `test/run.py`。

编译会执行依赖里的代码，所以和签名分成两个任务，密钥只给签名的那个。它在仓库的 `signing` 环境里，只有 `android` 分支和正式版的标签能用：

| 名称 | 种类 | 内容 |
| --- | --- | --- |
| `KEYSTORE` | secret | PKCS#12 文件，base64 |
| `KEYSTORE_PASSWORD` | secret | 它的密码 |

密钥只要生成一次：

```bash
(umask 077 && mkdir ~/approuting-key && cd ~/approuting-key &&
	openssl rand -hex 32 > password &&
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 36500 \
		-subj '/CN=App Routing' -noenc -keyout key.pem -out cert.pem &&
	openssl pkcs12 -export -name approuting -inkey key.pem -in cert.pem \
		-passout file:password -out key.p12 &&
	rm key.pem)
```

然后在 GitHub 仓库的网页上设置：

1. Settings → Environments → New environment，名称 `signing`。
2. Deployment branches and tags 选 Selected branches and tags，加两条 Add deployment branch or tag rule：Ref type 选 Branch，填 `android`；Ref type 选 Tag，填 `android-v*`。
3. Environment secrets → Add environment secret，加两个：`KEYSTORE` 填 `base64 -w0 ~/approuting-key/key.p12` 的输出，`KEYSTORE_PASSWORD` 填 `cat ~/approuting-key/password` 的输出。

没有密钥时签名的任务报错，不会给出装不上的 APK。密钥丢了或者换了，装着的 App 就不能再更新，只能卸载重装：在 GitHub 以外另存一份，GitHub 里的读不出来。

## 发版

两个分支各发各的版，号码互不相干：

| | Arch 版 | 手机版 |
| --- | --- | --- |
| 打在 | `main` | `android` |
| 标签 | `v0.2.0` | `android-v0.2.0` |
| 显示的版本 | `v0.2.0` | `v0.2.0` |

平时的版本是 `v0.1.0-276-g77cea2a` 这样：0.1.0 之后的第 276 个提交，比 0.1.0 新，正在做的是下一版。所以下一版的号码一定比 0.1.0 大：只有修复是 0.1.1，有新功能或者配置的写法变了是 0.2.0。号码只在标签里，不写进任何文件。手机版的由 [version.sh](version.sh) 算出来，只认 `android-v…`，合并 `main` 时带过来的标签不影响它。

1. [test-plan.md](test-plan.md) 全部通过，推送 `android`，等自动构建成功，把那个 APK 装到手机上用过。
2. 在同一个提交上打标签，推送。下面以 0.2.0 为例，换成这一版的号码。编辑器里第一行是 Releases 页面上的标题，空一行，后面是说明：

```bash
git switch android
git tag -a android-v0.2.0
git push origin android-v0.2.0
```

推送 `android-v数字.数字.数字` 的标签时，同一个 [android.yml](../.github/workflows/android.yml) 从头编译、测试、签名，得到 `approuting-v0.2.0.apk`，放到 GitHub 的 Releases 页面。

中途因为网络失败时，在那次运行的页面上点 Re-run failed jobs。要改代码才能好的，改好以后用下一个号码：推送过的标签不移动。

## 改给 App 的接口

模块在 App 的 APK 里，由 App 安装和更新，两边总是同一个版本（`app state` 的 `version` 和包里 `module.prop` 的相同），所以 [interface.md](interface.md) 两边一起改，不留旧的写法。只有更新失败时，新的 App 会遇到旧的模块：它靠 `app state` 认出来，这几个字段不能改变含义：`v`、`version`、`run`、`module`。

## 给人看的文字

KernelSU 模块列表里的说明（`shown.c`、`module/customize.sh`）有简体中文和英文，其余给人看的文字都在 App 里，模块只给它 `code`。用词和写法以 App 的术语表为准：代理、直连、仅局域网、拒绝，出站，运行中，和 sing-box、v2rayNG、Clash Meta、Android 设置的官方译法一致，不用口语。日志和命令行只有英文，和 `main` 一样。

## 依赖 Android 的地方

Android 升级大版本时逐条对照新的源码：

| 依赖 | 在哪里 | Android 的源码 |
| --- | --- | --- |
| 标记的 21 位没有人用 | `bpf/android.h` 的 `MARK` | `system/netd` 的 `Fwmark.h` |
| `netd` 的规则从 10000 开始 | `PRIORITY` | `RouteController.h` |
| 每个网络一条优先级 16000 的规则，标记是网络编号加 0x10000，只许系统用的再加 0xc0000；默认网络另有一条 31000 的；路由表是接口号加 1000 | `nets.c`、`bpf/android.h` 的 `MARK_CHOSEN` 等 | `Fwmark.h`、`RouteController.cpp` 的 `modifyExplicitNetworkRule()`、`modifyDefaultNetwork()` |
| 通话、短信、XCAP 用的网络只许系统使用；检查网络的进程是UID 1073，464XLAT 是 1029 | `platform.c` 的 `essential`、`for_other_network()` | `NetworkCapabilities.java` 的 `RESTRICTED_CAPABILITIES`、`android_filesystem_config.h` |
| 对方结束连接的 FIN 也算进 `bytes_received`，而且在状态改变之前；`SOCK_DONE` 只由它设置 | `bpf/android.bpf.c` 的 `answered()` | 内核 `net/ipv4/tcp_input.c` 的 `tcp_data_queue()`、`tcp_fin()` |
| UID 怎样分给用户、应用、沙盒 | `PER_USER` 等 | `UserHandle.java`、`Process.java` |
| `netd` 发出查询时，套接字算在应用名下 | `test-plan.md` D1 | `resolv` 的 `res_send.cpp` |
| 移动数据的网卡上，高通的 `qcom_qos_reset_POSTROUTING`、`qcom_qos_filter_POSTROUTING` 把数据包的标记改成 0 或承载的编号，所以属于哪个网络要看套接字的标记 | `bpf/android.bpf.c` 的 `network_of()`、`test/qos.bpf.c` | 小米 15 的 `iptables -t mangle -S` |
| `netd` 不缓存 TTL 为 0 的回答 | `relay.c` | `resolv` 的 `res_cache.cpp` |
| 地址消失时 `netd` 断开用它的连接 | `test-plan.md` F6 | `NetlinkHandler.cpp` |
| UID 没有权限时不能访问局域网，例外的表的键 | `local.c`、`test/local.bpf.c` | `Connectivity` 的 `bpf/progs/netd.c`、`netd.h` |
| 系统在有网络之前清空例外的表，只删有接口号的 | `local.c` | `BpfNetMaps.java` |
| 小于 10000 的 UID 经回环收发不需要权限。源码里已经有 `USE_LOOPBACK_INTERFACE`，注释说 27Q2 开始执行：那时客户端也要有 | `CLIENT_USER` | `netd.c` 的 `uids_have_loopback_permissions()` |
| 手机解锁后 `sys.user.0.ce_available` 变成 `true` | `unlocked.c` | `StorageManagerService.java` |
| App 单独设置的语言由 `cmd locale get-app-locales` 给出 | `language.c` | `LocaleManagerShellCommand.java` |
| 系统语言改变时写入 `persist.sys.locale` | `language.c`、`module/initrc/language.rc` | `ActivityTaskManagerService.java` |
| App 不在 `packages.list` 里，也不在 `cmd package list packages -u` 里，就是被卸载了 | `remove.c` | `Settings.java`、`PackageManagerShellCommand.java` 的 `runListPackages()` |
| 模块怎样安装、更新、标记移除 | `module/`、`service.c` 的 `service_module()`、`test/run.py` 的 `ksud_install()` | KernelSU 的 `installer.sh`、`module.rs`、`hot_install.rs` |
| 已安装应用的列表，每行第 6 项是权限组，联网的是 3003 | `apps.c`、`packages.c` | `Settings.java` 的 `writePackageListLPrInternal()` |
| `cmd package list packages -f -U` 每行的写法；不带 `--user` 时包括每个用户，`uid:` 后面是装了它的各个用户的 UID，没有装的不列 | `packages.c` | `PackageManagerShellCommand.java` |
