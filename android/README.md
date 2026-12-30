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

## 使用

见 [operation.md](operation.md)。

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
