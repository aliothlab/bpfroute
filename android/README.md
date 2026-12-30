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

见 [develop.md](develop.md#编译)。
