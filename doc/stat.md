# 错误统计

```bash
sudo bpfroute stat
```

每行为一项统计：名称、次数和说明。各项的名称和顺序固定，可供脚本使用。被 `reject` 规则拒绝的流量不计入。

统计从 bpfroute 启动时开始，重启服务后继续累计，停止服务或重启系统后清零。正常情况下各项为 0 或很少变化，持续增长的项表示存在问题。

| 名称 | 说明 | 常见原因 |
| --- | --- | --- |
| `insert_failed` | 内核表无法插入记录，相应的包或连接被拒绝 | 表已满（65536 条，日志中有表名）；内存不足；外部代理使用了 MPTCP 监听 |
| `no_storage` | 无法为套接字分配存储，该套接字不能发起连接 | 内存不足；为服务设置了 `MemoryMax=` |
| `no_flow` | 包不属于任何已知连接，被拒绝或丢弃 | 局域网设备的连接在 bpfroute 启动前建立、空闲超过 5 天，或因数量达到上限被淘汰；连接关闭后到达的包 |
| `rp_filter` | 局域网设备的来源地址与接口的路由不符，包被丢弃 | 设备的 IP 地址配置错误；伪造来源地址 |
| `malformed` | 包无法解析，被丢弃 | 包被截断；IPv6 扩展头超过 8 层；VLAN 标签超过两层 |
| `frag_no_first` | 收到后续分片，但没有收到第一个分片，包被丢弃 | 分片乱序或丢失 |
| `no_proxy` | 代理未监听，连接失败 | 代理未运行；监听端口或运行用户与配置不符 |
| `no_rule` | 发往代理的 UDP 包未匹配策略路由，被丢弃 | 策略路由规则被其他程序删除，尚未恢复 |
| `oif_down` | 指定的网卡不可用，连接失败 | 网卡不存在或未启用；网卡没有对应协议的 IP 地址 |
| `oif_wrong` | 包将从指定网卡以外的接口发出，被丢弃 | 策略路由规则或路由被其他程序删除，尚未恢复；程序修改了套接字标记 |
| `query_dropped` | DNS 查询无法接管，被丢弃 | 查询被分片；接口没有对应协议的 IP 地址 |
| `event_lost` | 监控未收到连接事件 | 监控进程处理过慢或未运行 |
| `answer_lost` | 监控未收到 DNS 响应 | 同上 |
| `relay_unknown` | 无法确定 DNS 查询的来源，不响应 | bpfroute 停止较长时间后，收到了超过 120 秒的查询 |
| `relay_busy` | 等待响应的 DNS 查询达到上限，不响应新的查询。上限为 UDP 256 个、TCP 32 个，局域网设备最多使用一半 | DNS 服务器无响应；局域网设备发送了大量查询 |
| `relay_failed` | 查询无法发送到 DNS 服务器 | 代理未运行；DNS 服务器拒绝连接 |
| `relay_timeout` | DNS 服务器未在时限内响应 | DNS 服务器或代理不可用 |
| `domain_conflict` | DNS 响应中的 IP 地址已对应另一个匹配不同规则的域名 | 多个网站使用同一 CDN 地址，参见 [`must`](configuration.md#must) |

查看具体的 DNS 服务器和错误原因（`relay_failed`、`relay_timeout`）：

```bash
journalctl -t bpfroute -g resolver
```

查看冲突的域名（`domain_conflict`）：

```bash
journalctl -t bpfroute -g 'domain conflict'
```

`no_proxy` 和 `oif_down` 的具体原因见 `sudo bpfroute route 地址` 输出中的 `unreachable`。
