# bpfroute Android 版

bpfroute 的 Android 版，按应用、域名或 IP 为每条连接选择出站：直连、代理、仅局域网或拒绝。规则在内核中匹配，直连流量不经过代理程序，也不占用系统的 VPN。

规则语法和内置的 Shadowsocks 2022 客户端与 [Linux 版](../README.md)相同。

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 处理器 | arm64 |
| 内核 | 6.6 或更新版本的通用内核（GKI） |
| KernelSU | 3.3.2 或更新版本，在手机启动时加载，不支持 late-load 模式 |
| “分流”App | Android 17 |

## 安装

### 通过 App 安装

1. 在 [Releases](https://github.com/aliothlab/bpfroute/releases) 页面下载并安装“分流”App，安装包中已包含模块。开发版在 [Actions](https://github.com/aliothlab/bpfroute/actions/workflows/android.yml) 中下载，需要登录 GitHub。
2. 在 KernelSU 中授予 App 超级用户权限。
3. 打开 App，选择 BPF 模式，填写服务器并设置各应用的出站。
4. 首次安装后重启手机。

| 操作 | 结果 |
| --- | --- |
| 更新 App | 同时更新模块，立即生效。代理连接短暂中断后恢复，直连连接不中断。新版本无法运行时，原版本继续运行 |
| 在 KernelSU 中停用或移除模块 | 重启手机后生效 |
| 卸载 App | 立即停止分流，并删除由 App 写入的配置。模块在重启手机后移除 |

不使用 root 时，App 可以改用 [VPN 模式](app/README.md)。

### 单独安装模块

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

以后安装 App 时，可以由 App [接管配置](operation.md#由-app-管理)。

## 常用命令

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
| [配置参考](configuration.md) | 示例配置、Android 版特有的配置项、DNS、按应用和按国家分流 |
| [运行与维护](operation.md) | 应用列表、由 App 管理、日志、已知限制 |
| [VPN 模式](app/README.md) | App 在没有 root 权限时的工作方式 |

参与开发请先阅读[开发说明](develop.md)、[App 接口](interface.md)和[测试矩阵](test-plan.md)。
