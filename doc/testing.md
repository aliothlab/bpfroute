# 开发和测试

## 用编辑器打开

编辑器里的 clangd 要知道每个文件怎样编译，还要有从内核程序生成的头文件，这两样都不在仓库里。克隆之后运行一次，新加了文件或者 `make clean` 之后再运行一次：

```bash
make compile_commands.json
```

没有它，clangd 会对没有错的代码报错，例如找不到 `bpfroute.skel.h`。内核也是这样，见它的 `scripts/clang-tools/`。

## 测试

先有 `doc/test-plan.md` 里的表，测试按表里的编号报告，格式是 KTAP。`make check-plan KERNEL_SOURCE=内核源码目录` 检查表和测试一一对应，表里引用的每个内核函数都在源码里，`doc/log.md` 和源码里的日志也一一对应，每一条 `#include` 都是 `doc/architecture.md` 的分层允许的。

| | 测什么 | 在哪里跑 |
| --- | --- | --- |
| `make check` | 配置语言、地址表、缓存、DNS 报文的解析、日志的格式，包括随机改坏的输入 | 任何机器，不需要 root |
| `make check-clangd` | 用 clangd 打开 `src/` 和 `test/` 里的每一个 C 文件和头文件，和编辑器一样；有一条报错或警告就不过 | 有 python3 的机器，不需要 root |
| `make check-style` | 内核自己的检查：`checkpatch.pl --strict`、sparse、内核用 `W=1` 和 `W=2` 编译时的告警、clang-tidy 的 `linuxkernel-*` 和 clang 静态分析器，还有函数长度、排版、没有推送的提交的说明。例外都在 `test/style/exceptions` 里，每条写着原因；多出一条就不过，用不到的例外也不过 | 有 clang、sparse、linux-headers 的机器，不需要 root |
| `make check-page` | 网页拿到一份事件之后显示了什么；同一份事件换掉所有程序名再比一遍 | 有 python3 和 chromium 的机器，不需要 root |
| `make check-completion` | 装到一个空目录，在终端里对着每个 shell 按 Tab，看最后运行的是什么 | 装了 bash 和 bash-completion、zsh、fish 的机器，缺哪个跳过哪个；不需要 root |
| `make check-bpf` | 装入每个内核程序，用 `BPF_PROG_TEST_RUN` 喂构造好的包，逐字节看结果 | root；自己建网络命名空间，不碰这台机器的网络 |
| `make fuzz-shadowsocks` | 随机的报文喂给 Shadowsocks 的解析，`FUZZ_SECONDS=` 改时间 | 有 clang 的机器，不需要 root |
| `make check-shadowsocks` | 服务端和客户端单独跑：按规范另写的一份实现、shadowsocks-rust、sing-box 对着它；`check-shadowsocks-san` 用能发现内存错误的版本 | 用完就扔的虚拟机 |
| `test/net/run.py` | 外面的世界实际收到了什么。搭环境时 `OWN=1`，服务端和客户端换成自带的 | 用完就扔的虚拟机 |

内存和未定义行为的检查：

```bash
make clean check SANITIZE=address,undefined
```

`test/net/` 以 root 改写所在机器的网络配置、防火墙和 `/etc/bpfroute/`，所以只在虚拟机里跑。`test/vm/mkimage.sh` 用 pacstrap 做一个镜像，`test/vm/run.sh` 启动它、搭好环境、跑一条命令、把输出留在给它的目录里；内核日志里有任何抱怨都算失败：

```bash
sudo test/vm/mkimage.sh vm
```

```bash
make && test/vm/run.sh vm/guest.img vm/vmlinuz out 'python3 test/net/run.py'
```

内核自己的检查（KASAN、lockdep、kmemleak 等）要换一个内核：在 Arch 的内核源码里，把 `test/vm/debug.config` 加到现在这份配置上，编译，模块装进镜像的目录，再做一次镜像。它慢好几倍，跑的时候设 `KSFT_MACHINE_SLOW=yes`：

```bash
zcat /proc/config.gz > .config && scripts/kconfig/merge_config.sh .config ~/bpfroute/test/vm/debug.config && make -j"$(nproc)" bzImage modules
```

`run.py` 后面可以跟段名只跑几段，`-v` 打印每一次检查。`test/net/laptop.py test/net/laptop.conf` 在同一个环境上跑一份只有两个出站、没有热点的配置。`test/net/wifi.sh up` 把上联和热点换成模拟无线网卡（WPA2），之后照常跑 `run.py`。`test/net/bench.py` 量内核程序的耗时。
