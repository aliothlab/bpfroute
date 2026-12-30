# 服务器域名解析

解析代理服务器的域名，支持普通 DNS、DNS over TLS 和 DNS over HTTPS。VPN 模式的引擎将其作为库使用，模块将其编译为 `bin/resolve`。

格式和所有情况的预期结果见[测试矩阵](test-plan.md)。

## 结构

| 文件 | 职责 |
| --- | --- |
| `endpoint.rs` | 解析服务器地址的格式 |
| `lookup.rs` | 使用哪些 DNS 服务器、顺序和总时间 |
| `transport/` | 各种协议：`plain`（UDP）、`stream`（TCP，DoT 也使用）、`tls`、`https` |
| `dial.rs` | 建立直连连接 |
| `query.rs` | 合并 A 和 AAAA 的结果 |
| `message.rs` | DNS 报文 |
| `fault.rs` | 失败的原因 |
| `main.rs` | 模块使用的命令 |

结果由调用方缓存：引擎在 `server.rs` 中，模块在守护进程写入的 hosts 文件中。

增加协议时，在 `transport/` 中增加一个文件，在 `Protocol` 中增加一项，在 `endpoint.rs` 中解析其格式，并在 `transport::exchange()` 中调用。

## 设计

- 证书始终验证，不能跳过。与应用相同，使用系统的根证书 `/apex/com.android.conscrypt/cacerts`。
- 失败时不改用不加密的协议或其他 DNS 服务器。
- 不支持 DNS over QUIC 和 HTTP/3，因为主要的公共 DNS 都支持 DoT 或 DoH。

## 编译和测试

```bash
make NDK=… ARCH=aarch64   # 编译模块使用的 resolve
cargo test                # 安装了 unbound 时，同时测试与它的兼容性
```
