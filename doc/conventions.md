# 规范

写给每一个改动这个仓库的人。底子是内核的 [coding-style](https://docs.kernel.org/process/coding-style.html) 和 [submitting-patches](https://docs.kernel.org/process/submitting-patches.html)，这里只写本项目怎样取舍、补充了什么；没有写到的照内核的做。

能由工具检查的都标了“查”，不靠人记。

## 改动

- 一次提交只做一件事。说明里需要写“另外”“同时”，就是两次提交。
- 每次提交单独编译得过、测试得过，历史可以二分。
- 加功能之前先看现有的结构接不接得住。接不住就先提交一次只调整结构、不改变行为的，再提交功能。两者不混在一起，因为看的人要问的问题不同：前者问“行为真的没变吗”，后者问“行为对吗”。
- 移动和改名单独提交，内容一字不改，`git log --follow` 才跟得上。
- 一项功能碰到 8 个以上的源文件，或者测试以外超过 300 行，先停下来找原因：多半是同一个事实写了好几遍，或者少了一个[扩展点](architecture.md#扩展点)。有正当理由就写进提交说明。
- 不为将来可能用到的写代码。没有调用者的函数、永远传同一个值的参数、没人读的字段都不留。
- 不留旧版本的兼容代码。

### 一项功能的次序

1. [requirements.md](requirements.md)：需求变了才改，用使用者的话。
2. [test-plan.md](test-plan.md)：列出全部情况和每一步的预期。依据来自规范或内核源码，不来自本程序现在的行为。
3. 必要的结构调整，一次或几次提交。
4. 功能，连同它的测试和文档，一次提交。

### 提交说明

```
子系统: 用祈使句说做了什么

现在是什么情况，有什么问题，使用者会看到什么。
为什么这样改，还考虑过什么。
```

- 标题英文，不超过 72 个字符，结尾没有句号。写做了什么，不写后来是什么样：`lan: ignore looped-back multicast`，不写 `lan: leave alone what this host hears of its own multicast`。
- 子系统是源文件或目录的名字：`conf`、`net`、`load`、`dns`、`monitor`、`page`、`bpf`、`ss`、`log`、`lib`、`test`、`doc`。
- 正文每行不超过 75 个字符。数字写明怎样量的。修一个错误时写 `Fixes: 提交号 ("标题")`。
- 作者和提交者用仓库历史里的身份。不带生成工具的署名。

## 命名

- 对外的函数叫 `模块_动词_对象`：`net_watch()`、`state_write()`、`child_start()`。模块就是文件名。
- 只在本文件用的可以短，但单独看要懂：`parse_port()` 可以，`failed()`、`moved()`、`again()`、`put()` 不可以。
- 回调叫 `on_事件`：`on_link()`、`on_reply()`。返回真假的叫 `is_`、`has_`，或者本身就是形容词、断言。
- 变量用名词。循环变量 `i`、错误码 `err`、描述符 `fd` 这样的惯用名照旧。单位不明显时写进名字：`timeout_ms`、`age_s`。
- 枚举值和宏带共同的前缀：`REFUSAL_NOT_AUTHENTIC`、`STAT_NO_RULE`。
- 一个概念只有一个名字，配置、代码、日志、文档都一样，取自规范或内核。

| 用 | 不用 | 出处 |
| --- | --- | --- |
| connection；packet（UDP 数据报） | one, thing | |
| peer | somebody, who | 内核 |
| request，response | question，answer（DNS 除外） | SIP022 |
| salt，session ID，packet ID | number | SIP022 |
| authentication failed | wrong key, damaged | AEAD 只能说明这一点 |
| timestamp | time | SIP022 |
| resolve，resolver | find out where | RFC 9499 |
| evict，expire | give way, over | 内核 |
| neighbour | who is near | 内核 |

## 函数

- 只做一件事。不超过 50 行，局部变量不超过 10 个，`make check-style` 会查。一长串同样结构的 `case` 先想它是不是该写成表。测试可以长：从上到下一步一步，每一步写明预期。
- 先处理错误并返回，正常的路径不缩进。缩进不超过三层，`make check-style` 会查。
- 参数超过五个，或者连着两个同类型的参数容易写反，用结构体。
- 需要清理的用 `goto`，标签写要做什么：`close_fd:`、`free_buffer:`。不需要清理的直接返回。
- 文件里从低到高：先被调用的，后调用者；对外的在最后。不为此写前置声明。

## 数据优先于代码

同样的 `if`、`else if` 超过三个，或者同一串名字要写第二遍，就改成一张表。枚举、名字、说明要对应的，写成一个只有列表的文件，用到的地方先定义每一行变成什么，再包含它，像内核的 `include/linux/cgroup_subsys.h`：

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

表的每一行是一个事实。需要一点计算才能得到的，写成函数，不塞进表里。

## 错误处理

| 情况 | 做法 |
| --- | --- |
| 启动时，缺了它就不能正确分流 | `die()`，说明哪一步、什么原因。钉住的程序仍在，流量不会漏 |
| 运行时，可以重试 | 写一次 `warning`，按定时器重试，恢复时写一次 `info` |
| 运行时，一条连接、一个查询的事 | 只让它失败，计数或限速写日志 |
| 来自网络的数据不对 | 返回原因，不 `die()`，不 `assert()` |
| 绝不该发生的 | 能在编译时查的用 `static_assert()`；不能的 `die()` |

- 函数要么写日志，要么把原因交给调用者，不两样都做，否则一件事写两遍（systemd 的 `CODING_STYLE.md` 有同样的规定）。
- 每个返回值都看。确实不用看的写成 `(void)`，注释说明为什么。
- 分不到内存和别的错误一样处理，不能当作对方的错。
- `errno` 在下一次库调用之前用掉或存下来。
- 判定拿不准时拒绝，不放行，并且计数。

## 注释

- 英文，完整的句子，说为什么；代码已经说了的不写。需要注释才看得懂在做什么，先改代码。
- 依据要能查：`RFC 5382 REQ-5`、`net/ipv4/tcp.c:tcp_reset()`、`SIP022 3.1.3`。
- 头文件里每个对外的函数写明：做什么、返回什么、失败时怎样、谁释放。
- 用词平实专业，不拟人，不用比喻。

```c
/* finds out about phones that have left without a word */     不好
/* Detect peers that vanished without FIN or RST. */           好
```

## 头文件

- 用到什么就包含声明它的那个头文件，不靠别的头文件顺带包含进来；不用的不包含（内核 `Documentation/process/submit-checklist.rst` 的第一条）。
- 每个头文件单独拿出来也编译得过。
- 例外写成 `IWYU pragma` 并说明理由：`src/bpf/kernel.h` 替所有内核程序带来的那几个，只有宏或生成的代码用到的。

## 内核里的程序

- 只用稳定的接口，不用 kfunc。
- 循环有编译时看得见的上限。
- 不打印。出了错加一个计数；要守护进程马上做事的，用 `wake()` 叫醒它：要做的事记在字里，环只管叫醒，满了也不丢。
- 共用的数据写明谁写、谁读、怎样保证读到完整的，见[设计](design.md)的“并发和抢占”。
- 跨越重启的布局只在 `abi.h`。

## 日志

见[日志](log.md)。要点：说看到了什么，不替使用者下结论；对象在前，原因在后；原因取自表；来自网络的内容最高到 `notice`。

## 测试

- 预期在写代码之前就定下，写在 [test-plan.md](test-plan.md) 里，带依据。
- 测试不过，先当作程序有错来查。只有证明预期和规范或需求不符，才能改预期；改预期单独提交，说明里写出依据。不能和让它通过的代码在同一次提交里。
- 不为了通过而放宽时限、加重试、跳过、减少次数。
- 修一个错误先有一个因它而失败的测试。
- 输出是 KTAP，编号和 [test-plan.md](test-plan.md) 相同。
- 错误的输入一份只有一处错，整句报错写在出错的那一行后面，见 `test/unit/bad.conf`；一样的部分由运行它的脚本补上，不复制。
- 跑和改动有关的测试；合并之前全部跑一遍。

## 文档

- 一个事实只写在一处，别处链接过去，见[架构](architecture.md#一个事实只写一处)。
- 中文，完整的句子。写现在是什么样；以前是什么样在提交历史里。
- 和代码在同一次提交里改。
- 写到内核或规范的行为，注明版本和位置。

## 提交之前

| | 查 |
| --- | --- |
| 格式 | `git clang-format`，用仓库里的 `.clang-format` |
| 编译没有警告 | `make` |
| 编辑器里没有报错和警告，没有多余的 `#include` | `make check-clangd` |
| 合内核的规矩：`checkpatch.pl --strict`、sparse、`W=1`、静态分析、函数长度、排版、提交说明 | `make check-style` |
| 内存和未定义行为 | `make clean check SANITIZE=address,undefined` |
| 分层、配置项、日志、计数、测试编号 | `make check-plan` |
| 内核里的程序装得上 | `make check-bpf` |
| 说明里没有不该有的署名 | `git log -1 --format='%an <%ae>%n%B'`；`make check-style` 只查没有推送的 |

`make check-style` 报出来的，先改代码。检查本身错了，或者内核自己在 `tools/`、`samples/` 里也不这样做，才写进 `test/style/exceptions`，上面写明原因和依据。
