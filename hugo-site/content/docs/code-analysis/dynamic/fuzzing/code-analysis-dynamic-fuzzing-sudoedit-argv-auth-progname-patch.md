---
id: code-analysis-dynamic-fuzzing-sudoedit-argv-auth-progname-patch
title: 对 sudo/sudoedit 做命令行参数 fuzz：patch 密码验证与 progname 后用 AFL++ argv_fuzz 挖提权漏洞
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: sudo-argv-fuzz-auth-progname-patch
tags:
- fuzzing
- aflplusplus
- argv
- sudo
- setuid
- asan
- privilege-escalation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:07:59+08:00'
  notes: '已对照原文及关键图（02/03/05）核对：verify_user 返回0、initprogname2 的 __progname 分支 #if 0、AFL_INIT_ARGV/AFL_INIT_SET0 种子 echo -ne、CFLAGS=-fsanitize=address,undefined+AFL_USE_ASAN=1、afl-fuzz -M/-S 并行、sudoedit -s 反斜杠+长串触发 sudoers.c:868 set_cmnd 堆溢出，均与原文一致；图02为 AFL++4.32a 运行界面、图05 NewArgv 显示 sudoedit/\ /81个1。未实际重编译或跑 fuzz；通用 argv-fuzz 机制已有独立卡，本卡为 sudo 特有 patch 前置，非同链重复。'
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-sudoedit-argv-auth-progname-patch/
draft: false
kb_aliases:
- sudo fuzz
- sudoedit 参数模糊测试
- AFL_INIT_ARGV sudo
- verify_user patch
- initprogname2 patch
- setuid 程序 fuzz
---

## 一句话结论

sudo 的可攻击面主要在命令行参数（且 sudo/sudoedit 共用一份代码、靠启动名分流），但直接 fuzz 会被密码输入挂起、progname 被改写；做法是把 `verify_user()` 改为直接返回 0（永远密码错误、不进入交互）、注释掉 `initprogname2()` 里用 `__progname` 覆盖程序名的分支、在 `main` 开头用 `AFL_INIT_ARGV()`/`AFL_INIT_SET0("sudoedit")` 从 stdin 构造 argv，再用 ASan + AFL++（argv 种子以 NUL 分隔）并行 fuzz，即可稳定复现 `sudoedit -s '\' <长串>` 这类堆溢出崩溃。

## 原理

- **为什么普通 fuzz 跑不起来**：sudo 执行需要终端输入密码，无人值守 fuzz 会挂起；sudo 与 sudoedit 是同一二进制的软链接，`initprogname2` 会依据 `__progname` 改写内部程序名，导致以 sudoedit 模式启动的路径被改回 sudo，测不到 sudoedit 分支。
- **认证 patch**：`plugins/sudoers/auth/sudo_auth.c` 的 `verify_user()` 在函数开头 `return 0`（表示验证失败但不阻塞、不读终端），让 fuzz 进程始终走"密码错误"分支继续解析参数。
- **progname patch**：`lib/util/progname.c` 的 `initprogname2()` 中把读取 `__progname` 的分支 `#if 0` 掉（或用 `AFL_INIT_SET0("sudoedit")` 固定 argv[0]），保证启动名可控、sudoedit 模式可达。
- **argv 覆盖**：包含 `argv-fuzz-inl.h` 并在 `main` 开头调用 `AFL_INIT_ARGV()`，AFL++ 从 stdin 读取字节、按空白切分成伪造 argv；种子用 NUL 结尾（如 `echo -ne 'sudoedit\0-s\0aaaaaaa\0\0'`）。
- **插桩与复现**：`CFLAGS/LDFLAGS=-fsanitize=address,undefined` + `AFL_USE_ASAN=1` 编译，`afl-fuzz -M/-S` 多实例并行；崩溃时 ASan 直接给出 heap-buffer-overflow 的写入地址与源码行（如 sudoers.c `set_cmnd` 第 868 行），再用 pwndbg 按调用栈 `main → policy_check → sudoers_policy_main → set_cmnd` 复现定位。

## 触发条件

- 目标为可获取源码的 setuid/特权 CLI 程序（案例 sudo 1.8.31/1.9.5p1），待测逻辑由命令行参数驱动。
- 能修改源码并重新编译：patch 认证函数避免交互、固定 progname、加入 argv fuzz 头文件；用 AFL++ 编译器包装器插桩并开启 ASan。
- 种子格式符合 argv fuzz 约定（NUL 结尾、参数间空白分隔），AFL++ 容器/环境可运行（必要时调整 core_pattern）。

## 利用步骤

1. 下载 sudo 源码，`verify_user()` 首行加 `return 0`；`initprogname2()` 的 `__progname` 分支用 `#if 0` 禁用；`sudo.c` 的 `main` 开头加入 `#include "argv-fuzz-inl.h"` 与 `AFL_INIT_ARGV()`（或 `AFL_INIT_SET0("sudoedit")`）。
2. 用 `CC=afl-clang-fast`、`CFLAGS="-fsanitize=address,undefined -g"`、`AFL_USE_ASAN=1` 配置编译并安装到独立 prefix（`--disable-shared` 静态链接）。
3. 准备种子：`sudo\0ls\0\0`、`sudoedit\0test\0\0`、`sudoedit\0-s\0aaaaaaa\0\0` 等，覆盖 -s/-u/-e 等参数形态。
4. `afl-fuzz -i input -o output -M m -- ./sudo_install/bin/sudo`，再起 `-S s0/s1/...` 并行实例；观察 total crashes，从 `crashes/` 取样本。
5. 用 ASan 报告 + pwndbg 复现：`sudoedit -s '\' 111...`，断点 `set_cmnd`，跟踪 `NewArgv` 与 `user_args` 的 malloc 大小，定位越界写（反斜杠转义逻辑把 NUL 之后的 envp/下一参数继续拷入）。

## PoC

```c
/* 1) 去掉密码交互：plugins/sudoers/auth/sudo_auth.c */
int verify_user(struct passwd *pw, char *prompt, int validated,
    struct sudo_conv_callback *callback) {
    return 0;   // 始终失败但不阻塞
}

/* 2) 固定 progname：lib/util/progname.c 中禁用 __progname 分支 */
void initprogname2(const char *name, const char * const *allowed) {
#if 0
    extern const char *__progname;
    if (__progname != NULL && *__progname != '\0') progname = __progname; else
#endif
    ...
}

/* 3) main 入口接管 argv：src/sudo.c */
#include "argv-fuzz-inl.h"
int main(int argc, char *argv[], char *envp[]) {
    AFL_INIT_ARGV();   // 或 AFL_INIT_SET0("sudoedit");
    ...
}
```

```text
# 种子与编译
echo -ne 'sudoedit\0-s\0aaaaaaa\0\0' > case3
CFLAGS="-fsanitize=address,undefined -g" LDFLAGS="-fsanitize=address,undefined -g" \
  CC=afl-clang-fast ./configure --disable-shared --prefix=/tmp/sudo_install
AFL_USE_ASAN=1 make -j && make install
afl-fuzz -i input -o output -M m -- /tmp/sudo_install/bin/sudo
```

## 变体与关联

- 通用 argv fuzz 机制（argv-fuzz-inl.h、NUL 种子、插桩、多实例）已有独立卡；本卡补充的是"特权/需认证 CLI 程序"的前置改造：认证函数短路 + progname 固定，这是让 sudo 类目标可 fuzz 的关键。
- 同思路适用于其他 setuid CLI（passwd、mount、pkexec 等）：先消除交互与身份切换，再对参数面做覆盖率 fuzz。
- 崩溃样本的可利用性评估（堆操作筛选、NSS 结构体覆盖）见 CVE-2021-3156 相关卡与 setlocale 堆布局卡。

## 检测与防御

- 防御方：对 sudo 保持最新版本；监控异常的 `sudoedit -s` 参数（大量反斜杠/超长参数）与崩溃日志。
- 开发方：对参数拼接逻辑做边界测试；开启 ASan/UBSan 与 fuzz CI，把认证/交互路径用 mock 短路以便持续 fuzz。
- fuzz 环境：容器内运行、限制资源，崩溃样本不直接在宿主执行。
