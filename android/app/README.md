# 分流

按应用分流的 Android App，要 Android 17。两种运行模式的界面相同，应用的出站和服务器在切换时一起带过去：

| 模式 | 分流由谁做 | 要求 |
| --- | --- | --- |
| BPF | [bpfroute 模块](../README.md)，在内核里。模块在 APK 里，由 App 安装和更新 | root、KernelSU |
| VPN | App 自己，经系统的 `VpnService` | 没有 |

下面说的都是 VPN 模式。

## 安装和设置

1. 安装，打开，选择 VPN，填写服务器：Shadowsocks 2022，`2022-blake3-aes-256-gcm`。
2. 开启。系统会问一次是否允许。
3. 在系统设置的 VPN 里打开“始终开启的 VPN”和“屏蔽未使用 VPN 的所有连接”。App 的设置里有入口。GrapheneOS 在第一次添加 VPN 时已经打开这两项。

默认所有应用走代理。每个应用可以另选直连、拒绝或仅局域网。“仅局域网”只在 BPF 模式有。

服务器在局域网里时，App 要有“附近的设备”权限才能连接（Android 17 的 `ACCESS_LOCAL_NETWORK`）。只在这时申请，没有允许时首页和服务器页写明原因。BPF 模式不需要。

## 什么走，什么不走

“屏蔽”是系统的 `lockdown`：不经过 VPN 的连接由内核拒绝，App 没有运行时也一样。

| | 屏蔽打开 | 屏蔽关闭 |
| --- | --- | --- |
| 代理的应用 | 经过服务器 | 经过服务器 |
| 直连的应用 | 进入 VPN，由 App 转发到当时的网络 | 不进入 VPN |
| 拒绝的应用 | 立即得到“拒绝连接”，局域网也不通 | 立即得到“拒绝连接”，局域网除外 |
| 局域网 | 都不通 | 都直连 |
| App 没有运行 | 都不通 | 都直连 |
| 应用自己指定网卡或网络 | 不通 | 有办法绕过 |

- 屏蔽打开时局域网不通，是有意的。Android 17 由用户决定哪个应用可以访问局域网；App 替它们转发，就绕过了这项权限。
- 系统自己选物理网络的流量不进任何 VPN：检查网络能不能用、运营商的通话专用网络、热点。它们有系统才有的权限。
- 别的用户、工作资料和应用分身不在这个 VPN 里。要在每个用户里各装一次。
- 一个数据包至多 9000 字节。分片的和更大的 UDP 丢弃。

### DNS

每种查询问谁是固定的，都不回答就是失败，不改问别的 DNS：

| 查询 | 问谁 | 何时换下一个 |
| --- | --- | --- |
| 走代理的应用 | 经服务器问设置里的“远程 DNS”，默认 1.1.1.1 | 只有一个。UDP 问两次，每次 1 秒，再用 TCP |
| 直连的应用 | 网络默认 DNS | 由系统决定，见下 |
| 拒绝的应用 | 不问，立即没有答案 | |
| 服务器的域名，选“网络默认 DNS” | 网络默认 DNS，直连 | 由系统决定，见下，共等 10 秒 |
| 服务器的域名，选“自定义 DNS” | 只问填写的那个，直连 | 只有一个。至多 7 秒。IP 地址用 UDP 问两次，1 秒和 1.5 秒，再用 TCP |
| 自定义 DNS 自己的域名 | 网络默认 DNS，或者另外填写的一个 IP 地址，直连 | 同上两行 |

“自定义 DNS”可以是 IP 地址、`tls://主机[:端口]`（DoT，默认 853）或 `https://主机[:端口]/路径`（DoH，默认 443），见 [resolver](../resolver/README.md)。加密的不通，或者证书不对，不改用不加密的。解析失败时，服务器页和首页说明断在哪一步、是哪个 DNS、什么原因。

“远程 DNS”的查询在代理的加密里面，所以只用普通的 DNS。改了以后清空已有的答案。

“网络默认 DNS”是系统在当时的网络里问的：WLAN 由路由器告诉手机（DHCP、IPv6 的路由器通告），蜂窝由运营商告诉手机，所以两边不同。App 显示的就是它们。Android 17 按给的次序问其中前 4 个，不分 IPv4 和 IPv6；一个大约 5 秒没有回答就问下一个，两轮为止；回答成功的不到四分之一时，半小时内跳过它。系统没有内置备用的 DNS，网络没有给就立即失败。

“私人 DNS”（AOSP 里叫“专用 DNS”）是“自动”时，系统先对同样这几个 DNS 试加密，不行就用普通的；其中 Google 和 Cloudflare 的用 DoH。填了主机名时只问那个主机名，不回答就是失败；系统替所有应用查询，分不出是谁问的，都按默认出站走，App 在首页说明。

依据是 `DnsResolver` 的 `res_send.cpp`、`res_cache.cpp`、`PrivateDnsConfiguration.h`，`Connectivity` 的 `DnsManager.java`。

### 系统的漏洞

AOSP 里，VPN 还没有连上时，应用请系统解析的域名会直接发给当时网络的 DNS，屏蔽打开也一样；连接本身仍然不通。GrapheneOS 从 2024080200 起堵住了，也堵住了指定网卡（`SO_BINDTODEVICE`）的绕过。别的系统上 App 补不了，只能让没有连上的时间尽量短。

## 一直运行

前台服务，类型 `systemExempted`。进程被终止后由系统重新启动；手机重启、App 更新以后自己恢复。虚拟网卡随进程消失，系统先看到这一点时会解绑 VPN 服务，出错后忘记重新启动它（`ActiveServices.serviceProcessGoneLocked()`），所以旁边另有一个没有人绑定的服务（`Keeper.kt`），由它再开启一次。连续几次被终止时，系统把间隔从 1 秒起每次加到 4 倍，运行 60 秒以上再回到 1 秒。

小米 HyperOS 上，在最近任务里一键清理会终止进程（`dumpsys activity exit-info` 里是 `OneKeyClean`）。要在系统里允许自启动，偶尔清理一次几秒后恢复，连续清理时按上面的间隔变长。在最近任务里锁定 App 就不会被清理。中断期间，打开了“屏蔽未使用 VPN 的连接”的手机不能联网，没有打开的不经过代理直接联网。

强行停止、清除数据、撤销 VPN 权限以后不会自己恢复。

密钥用 Android Keystore 里的密钥加密，不进备份，手机重启后第一次解锁之前读不到。

## 构建

先编译模块，得到 `../out/aarch64/module.zip`，见[模块的说明](../README.md)的“编译”。然后要 JDK 21、Android SDK 37.2、NDK 30.0.16248370，和有 `aarch64-linux-android` 的稳定版 Rust：

```
rustup target add aarch64-linux-android
gradle assembleRelease
```

`engine/` 是转发的部分，Rust 写的，构建时由 Gradle 编译成 `libengine.so`。许可的清单由 `Cargo.lock` 生成。

```
gradle testDebugUnitTest lintRelease
cargo test --manifest-path engine/Cargo.toml
```

`engine/tests/wire.rs` 要 root 和 `ssserver`：它建立自己的网络命名空间和 TUN，和真正的服务器收发。

每种情况的预期在 [test-plan.md](test-plan.md)。
