# 解析代理服务器的域名

VPN 模式的引擎把它当作库，模块把它编译成 `bin/resolve`。写法、每种情况的预期见 [test-plan.md](test-plan.md)。

| 文件 | 只管 |
| --- | --- |
| `endpoint.rs` | 用户写的是什么意思。写法只在这里解析 |
| `lookup.rs` | 问谁，按什么次序，总共多久 |
| `transport/` | 怎样问，每种协议一个文件：`plain`（UDP）、`stream`（TCP，也是 DoT 的内层）、`tls`、`https` |
| `dial.rs` | 建立连接，直连 |
| `query.rs` | 两个问题，它们的答案合起来说明什么 |
| `message.rs` | DNS 报文 |
| `fault.rs` | 失败的原因，每种一个固定的词 |
| `main.rs` | 模块用的命令 |

缓存不在这里：引擎的在 `server.rs`，模块的是守护进程写的 hosts 文件。

加一种协议：`transport/` 里一个文件，`Protocol` 里一项，`endpoint.rs` 认得它的写法，`transport::exchange()` 里一行。

- 证书必须有效，信任的机构和应用一样，是系统的 `/apex/com.android.conscrypt/cacerts`。没有跳过的选项。
- 失败就是失败，不改用明文，不改问别人。
- 没有做 QUIC（DoQ、HTTP/3）：常用的公共 DNS 都有 DoT 或 DoH，多一套协议栈只是更大。

```
make NDK=… ARCH=aarch64           # 模块用的 resolve
cargo test                        # 装了 unbound 就也和它对测
```
