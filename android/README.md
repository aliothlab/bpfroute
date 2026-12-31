# 分流（App Routing）

Android App，按应用为每条连接选择出站：代理、直连、仅局域网或禁止联网。代理使用内置的 Shadowsocks 2022 客户端。

## 运行模式

| 模式 | 分流方式 | root 权限 |
| --- | --- | --- |
| BPF | 由 bpfroute 模块在内核中分流。直连流量不经过代理程序，也不占用系统的 VPN | 需要 KernelSU |
| VPN | 由 App 通过系统的 VPN 分流 | 不需要 |

切换模式时，服务器和各应用的设置保持不变。以下设置只在 BPF 模式中有效：

- “仅局域网”：在 VPN 模式中按禁止联网处理。
- “允许访问局域网”：走代理的应用默认不能访问局域网，可以按应用允许。

## 系统要求

| 项目 | BPF 模式 | VPN 模式 |
| --- | --- | --- |
| 系统 | Android 17 | Android 17 |
| 处理器 | arm64 | arm64 |
| 内核 | 6.6 或更新版本的通用内核（GKI） | 无额外要求 |
| KernelSU | 3.3.2 或更新版本，不支持越狱模式（late-load） | 不需要 |

## 安装

在 [Releases](https://github.com/aliothlab/bpfroute/releases) 页面下载并安装 APK。开发版在 [Actions](https://github.com/aliothlab/bpfroute/actions/workflows/android.yml) 中下载，需要登录 GitHub。

使用 Obtainium 更新时，将版本的正则表达式（Version regex）设为 `\d+\.\d+\.\d+$`，因为 Android 版的标签带有 `android-` 前缀。

### BPF 模式

安装包中已包含模块，由 App 安装和更新：

1. 在 KernelSU 中授予 App 超级用户权限。
2. 打开 App，选择 BPF 模式，填写服务器并设置各应用的出站。
3. 首次安装后重启手机。

| 操作 | 结果 |
| --- | --- |
| 更新 App | 同时更新模块，立即生效。代理连接短暂中断后恢复，直连连接不中断。新版本无法运行时，原版本继续运行 |
| 在 KernelSU 中停用或移除模块 | 重启手机后生效 |
| 卸载 App | 立即停止分流，并删除由 App 写入的配置。模块在重启手机后移除 |

### VPN 模式

1. 打开 App，选择 VPN 模式，填写服务器并设置各应用的出站。
2. 启动，并允许系统的 VPN 连接请求。
3. 在系统的 VPN 设置中打开“始终开启的 VPN”和“屏蔽未使用 VPN 的所有连接”，可以从 App 的设置中进入。GrapheneOS 默认打开这两项。
4. 小米手机还需要[允许 App 自启动](app/README.md#小米-hyperos)。

各项设置的作用和适用范围见 [VPN 模式](app/README.md)。

## bpfroute 模块

模块也可以不通过 App，单独安装和配置。除了应用，还可以按域名和 IP 分流，规则语法与 [Linux 版](../README.md)相同。以后安装 App 时，可以由 App [接管配置](operation.md#由-app-管理)。

### 单独安装

从源码[编译模块](develop.md#编译)，然后安装并重启：

```bash
adb push android/out/aarch64/module.zip /data/local/tmp/
adb shell "su -c 'ksud module install /data/local/tmp/module.zip'"
adb reboot
```

[写入配置](configuration.md#写入配置)后启动：

```bash
adb shell "su -c 'bpfroute check && bpfroute start'"
```

### 常用命令

所有命令都需要 root 权限：

| 命令 | 作用 |
| --- | --- |
| `bpfroute check` | 检查配置 |
| `bpfroute start` | 启动，并在手机启动时自动启动 |
| `bpfroute stop` | 停止，所有流量恢复直连，重启手机后也不会启动 |
| `bpfroute reload` | 应用新配置 |
| `bpfroute flows` | 查看最近的连接及其应用和出站 |
| `bpfroute stat` | 查看[错误统计](../doc/stat.md) |
| `bpfroute flush` | 清空 DNS 缓存和域名映射 |
| `bpfroute log` | 查看日志，其中的地址和服务器名称已隐去 |

## 文档

| 文档 | 内容 |
| --- | --- |
| [VPN 模式](app/README.md) | 屏蔽、局域网、DNS、后台运行 |
| [配置参考](configuration.md) | 模块的示例配置、Android 版特有的配置项、DNS、按应用和按国家分流 |
| [运行与维护](operation.md) | 模块的应用列表、由 App 管理、日志、已知限制 |

参与开发请先阅读[开发说明](develop.md)、[App 接口](interface.md)和[测试矩阵](test-plan.md)。
