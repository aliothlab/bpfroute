# 开发和测试

## 编译和编辑器

```bash
make
```

clangd 需要编译数据库和生成的头文件（如 `bpfroute.skel.h`）。首次克隆、增加源文件或执行 `make clean` 后运行：

```bash
make compile_commands.json
```

## 测试

测试用例和预期结果在[测试矩阵](test-plan.md)中定义，内置 Shadowsocks 的用例在[单独的文档](shadowsocks-test-plan.md)中。测试输出为 KTAP 格式，使用相同的编号。

| 命令 | 内容 | 环境 |
| --- | --- | --- |
| `make check` | 单元测试：配置解析、IP 集合、缓存、DNS 报文、日志，包括随机生成的错误输入 | 任意 |
| `make check-plan` | 文档与代码、测试是否一致。用 `KERNEL_SOURCE=` 指定内核源代码时，还检查引用的内核函数是否存在 | python3 |
| `make check-clangd` | clangd 的错误和警告 | python3 |
| `make check-style` | `checkpatch.pl --strict`、sparse、内核的 `W=1` 和 `W=2` 警告、clang-tidy 和静态分析、函数长度、提交说明。允许的例外列在 `test/style/exceptions` 中 | clang、sparse、linux-headers |
| `make check-page` | 监控页面显示的内容 | python3、chromium |
| `make check-completion` | bash、zsh 和 fish 的命令补全，跳过未安装的 shell | bash-completion、zsh、fish |
| `make check-bpf` | 加载 eBPF 程序，用 `BPF_PROG_TEST_RUN` 检查对包的处理结果 | root，使用单独的网络命名空间 |
| `make fuzz-shadowsocks` | Shadowsocks 报文解析的模糊测试，用 `FUZZ_SECONDS=` 指定时间 | clang |
| `make check-shadowsocks` | 内置服务端和客户端，以及与其他实现的互通。`check-shadowsocks-san` 使用 AddressSanitizer 和 UndefinedBehaviorSanitizer | 虚拟机 |
| `test/net/run.py` | 完整的网络测试 | 虚拟机 |

单元测试也可以检查内存错误和未定义行为：

```bash
make clean check SANITIZE=address,undefined
```

### 网络测试

`test/net/` 会修改网络配置、防火墙和 `/etc/bpfroute/`，只能在虚拟机中运行。

1. 用 pacstrap 创建虚拟机镜像：

   ```bash
   sudo test/vm/mkimage.sh vm
   ```

2. 编译，并在虚拟机中运行测试：

   ```bash
   make && test/vm/run.sh vm/guest.img vm/vmlinuz out 'python3 test/net/run.py'
   ```

输出保存在 `out` 目录中。内核日志中出现警告或错误时，测试失败。

| 命令 | 内容 |
| --- | --- |
| `run.py 名称…` | 只运行指定的部分。`-v` 显示每项检查 |
| `OWN=1` | 使用内置的服务端和客户端，默认使用外部代理。在搭建环境时设置 |
| `laptop.py laptop.conf` | 只有两个出站、没有局域网设备的配置 |
| `wifi.sh up` | 将外网和热点接口换为模拟的无线网卡，之后运行 `run.py` |
| `bench.py` | 测量 eBPF 程序的指令数 |

### 使用内核调试选项

KASAN、lockdep、kmemleak 等需要重新编译内核。在 Arch Linux 的内核源代码中合并 `test/vm/debug.config`：

```bash
zcat /proc/config.gz > .config && scripts/kconfig/merge_config.sh .config ~/bpfroute/test/vm/debug.config && make -j"$(nproc)" bzImage modules
```

将模块安装到镜像目录后重新创建镜像。调试内核的速度较慢，运行测试时设置 `KSFT_MACHINE_SLOW=yes`。
