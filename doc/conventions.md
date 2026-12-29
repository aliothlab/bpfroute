# 开发规范

以内核的 [coding-style](https://docs.kernel.org/process/coding-style.html) 和 [submitting-patches](https://docs.kernel.org/process/submitting-patches.html) 为基础，本文只列出补充和不同之处。

## 提交

- 每个提交只做一件事。如果提交说明中需要“另外”“同时”，应拆分为多个提交。
- 每个提交都能单独编译并通过测试，以便使用 `git bisect`。
- 需要调整结构才能增加功能时，先提交不改变行为的调整，再提交功能。
- 移动和重命名单独提交，不修改内容，以便使用 `git log --follow`。
- 一项功能修改 8 个以上的源文件，或测试以外超过 300 行时，先检查是否重复定义了同一信息，或缺少[扩展方式](architecture.md#增加功能)。确有必要时在提交说明中解释。
- 不提交暂时用不到的代码，包括没有调用者的函数、总是相同的参数和未使用的字段。
- 不保留兼容旧版本的代码。
- 改动后不再需要的代码、注释和文档一并删除。

### 增加功能的步骤

1. 需求有变化时，修改[需求](requirements.md)。
2. 在[测试矩阵](test-plan.md)中列出所有情况和预期结果。依据来自规范或内核源代码，而不是程序当前的行为。
3. 提交必要的结构调整。
4. 提交功能，以及对应的测试和文档。

### 提交说明

```
子系统: 用祈使句概括改动

现有的问题，以及对用户的影响。
修改的原因，以及考虑过的其他方案。
```

- 使用英文，标题不超过 72 个字符，结尾没有句号。标题描述改动本身，例如 `lan: ignore looped-back multicast`。
- 子系统为源文件或目录名：`conf`、`net`、`load`、`dns`、`monitor`、`page`、`bpf`、`ss`、`log`、`lib`、`test`、`doc`。
- 正文每行不超过 75 个字符。性能数据注明测量方法。修复错误时添加 `Fixes: 提交号 ("标题")`。
- 作者和提交者使用仓库历史中的身份，不添加工具的署名。

## 命名

- 公开的函数命名为 `模块_动词_对象`，如 `net_watch()`、`state_write()`。模块名即文件名。
- 文件内部的函数可以较短，但应能单独理解：可以用 `parse_port()`，不用 `failed()`、`again()`、`put()`。
- 回调函数命名为 `on_事件`，如 `on_link()`。返回布尔值的函数以 `is_`、`has_` 开头，或使用形容词。
- 变量使用名词。`i`、`err`、`fd` 等惯用名称除外。单位不明显时写入名称，如 `timeout_ms`。
- 枚举和宏使用共同的前缀，如 `REFUSAL_NOT_AUTHENTIC`、`STAT_NO_RULE`。
- 同一概念在配置、代码、日志和文档中使用相同的名称，优先采用规范或内核中的术语：

| 使用 | 不使用 | 来源 |
| --- | --- | --- |
| connection、packet | one、thing | |
| peer、neighbour | somebody、who | 内核 |
| request、response | question、answer（DNS 除外） | SIP022 |
| salt、session ID、packet ID | number | SIP022 |
| timestamp | time | SIP022 |
| authentication failed | wrong key、damaged | AEAD 只能确定这一点 |
| resolve、resolver | find out where | RFC 9499 |
| evict、expire | give way、over | 内核 |

## 函数

- 不超过 50 行，局部变量不超过 10 个，缩进不超过三层，由 `make check-style` 检查。测试函数除外。
- 先处理错误并返回，正常流程不缩进。
- 参数超过五个，或相邻的同类型参数容易混淆时，使用结构体。
- 需要清理时使用 `goto`，标签说明清理的内容，如 `close_fd:`、`free_buffer:`。
- 被调用的函数在前，公开的函数在最后，避免前置声明。

## 数据表

三个以上相似的 `if`、`else if`，或需要重复的一组名称，应改用表。需要同时生成枚举和文字时，使用只包含列表的头文件，与内核的 `include/linux/cgroup_subsys.h` 相同：

```c
/* src/ss/refusal_list.h */
REFUSAL(TRUNCATED, LOG_INFO, "truncated header")
REFUSAL(NOT_AUTHENTIC, LOG_INFO, "authentication failed")

/* src/ss/refusal.h */
enum refusal_reason {
	REFUSAL_NONE,
#define REFUSAL(name, ...) REFUSAL_##name,
#include "refusal_list.h"
	REFUSAL_MAX
};
```

## 错误处理

| 情况 | 处理 |
| --- | --- |
| 启动时出错，无法正确分流 | `die()`，说明步骤和原因。已挂载的程序继续工作 |
| 运行时出错，可以重试 | 记录一次 `warning`，定时重试，恢复时记录一次 `info` |
| 单条连接或查询出错 | 只影响该连接，增加统计或限制频率写日志 |
| 网络数据错误 | 返回原因，不使用 `die()` 或 `assert()` |
| 不应发生的情况 | 优先使用 `static_assert()`，否则使用 `die()` |

- 函数写日志或返回原因，两者只选其一，避免重复记录。
- 检查所有返回值。可以忽略时写 `(void)`，并用注释说明原因。
- 内存不足与其他错误同样处理，不归因于对端。
- 在下一次库调用之前保存 `errno`。
- 无法确定如何处理流量时，拒绝并计数。

## 注释

- 使用英文，说明原因，不重复代码已经表达的内容。需要注释才能看懂的代码，应先改写代码。
- 引用可以查证的依据，如 `RFC 5382 REQ-5`、`net/ipv4/tcp.c:tcp_reset()`、`SIP022 3.1.3`。
- 头文件中说明公开函数的作用、返回值、失败时的行为和资源的所有权。
- 用词平实准确，不使用比喻和拟人。

```c
/* finds out about phones that have left without a word */     不推荐
/* Detect peers that vanished without FIN or RST. */           推荐
```

## 头文件

- 直接包含所需的头文件，不依赖间接包含，也不包含不需要的头文件。
- 每个头文件都能单独编译。
- 例外用 `IWYU pragma` 标记并说明原因。

## eBPF 程序

- 只使用稳定的接口，不使用 kfunc。
- 循环必须有编译时可以确定的上限。
- 不输出日志。出错时增加统计；需要守护进程处理时调用 `wake()`。待处理的事项保存在标志位中，环形缓冲区只用于唤醒，因此缓冲区已满时不会丢失。
- 共享数据注明写入者、读取者和同步方法，见[并发](design.md#并发)。
- 跨重启使用的结构只在 `abi.h` 中定义。

## 日志

格式见[设计](design.md#日志)。对象在前，原因在后，只陈述事实。由网络数据触发的日志最高为 `notice`。

## 测试

- 编写代码之前，在[测试矩阵](test-plan.md)中确定预期结果和依据。
- 测试失败时，先检查程序。只有证明预期不符合规范或需求时才能修改预期，并单独提交，说明依据。
- 不通过放宽时限、增加重试、跳过测试或减少次数来使测试通过。
- 修复错误时，先添加能够重现错误的测试。
- 测试使用 KTAP 格式输出，编号与测试矩阵相同。
- 错误配置的每个用例只包含一处错误，预期的错误信息写在该行之后，见 `test/unit/bad.conf`。
- 开发时运行相关的测试，合并前运行全部测试。

## 文档

- 只写必要的信息，不解释读者不会提出的问题。
- 根据内容选择组织方式：并列的选项用表格，有顺序的步骤用编号列表，其余用短段落。
- 使用中英文技术社区通用的术语，不自造词语。
- 同一信息只写在一处，其他位置使用链接。
- 描述当前的行为，不描述历史。
- 涉及内核或规范的行为时，注明版本和位置。
- 与代码在同一个提交中修改。

## 提交前的检查

| 命令 | 检查内容 |
| --- | --- |
| `git clang-format` | 代码格式 |
| `make` | 编译，没有警告 |
| `make check` | 单元测试 |
| `make check-clangd` | clangd 没有错误和警告，没有多余的 `#include` |
| `make check-style` | `checkpatch.pl`、sparse、静态分析、函数长度、提交说明 |
| `make clean check SANITIZE=address,undefined` | 内存错误和未定义行为 |
| `make check-plan` | 文档与代码、测试是否一致 |
| `make check-bpf` | eBPF 程序能否加载，以及对包的处理结果 |

`make check-style` 报告问题时，应先修改代码。只有检查本身有误，或内核的 `tools/` 和 `samples/` 也不遵守时，才能添加到 `test/style/exceptions`，并注明原因。
