---
id: code-analysis-reverse-anti-debug-linux-alarm-timer-exit
title: Linux 构造函数 alarm 定时 + SIGALRM 退出反调试：限制调试时长，patch alarm 或信号处理即可绕过
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: linux-alarm-timer-antidebug
tags:
- anti-debug
- linux
- alarm
- signal
- reverse
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:19:12+08:00'
  notes: 已对照原文 0x04 设置时间间隔一节核对：__attribute__((constructor)) 中 signal(SIGALRM, alarmHandler)+alarm(3)、handler 打印 don't debug me 后 exit(1)、main 中 getchar 等待，与原文代码一致（原文 void__attribute__ 缺空格笔误卡内已修正）。原文自述该手法较容易绕过、未给运行截图；绕过步骤（改参数/NOP/patch handler）属合理延伸，卡内已标注。dedup 重跑 top 候选均 new/related，非同链。未标注受影响版本，未设 versions。frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-linux-alarm-timer-exit/
draft: false
kb_aliases:
- alarm 反调试
- SIGALRM 定时退出
- 构造函数定时
- 调试时间限制
- setitimer 反调试
---

## 一句话结论

程序用 `__attribute__((constructor))` 在 `main` 之前设置 `SIGALRM` 处理函数并 `alarm(N)`，N 秒后无条件打印提示并 `exit`，让单步/断点停留时间超过阈值的调试者拿不到完整分析过程；把 `alarm` 调用 NOP 掉、改大参数或改写信号处理函数即可绕过。

## 原理

- `__attribute__((constructor))` 标注的函数在 `main` 之前（ELF 的 `.init_array`）执行，因此定时器在程序主逻辑开始前就已启动，静态分析时容易漏看。
- `signal(SIGALRM, handler)` 注册处理器；`alarm(3)` 让内核在 3 秒后向进程发送 `SIGALRM`；handler 里调用 `exit(1)`，进程直接终止。
- 对调试的影响：正常运行时程序瞬间结束，不会触发；一旦在调试器里单步、下断或停留超过 N 秒，定时器到期，进程被终止，分析被迫中断。它是“时间预算”型反调试，不检测调试器本身。
- 绕过之所以简单：定时器是进程内的普通信号机制，patch `alarm` 参数/NOP 调用、把 handler 改成 `ret`、或在调试器里拦截/延迟信号都能解除；没有与校验数据强耦合。

## 触发条件

- Linux ELF 在构造函数/入口调用 `alarm`/`setitimer`/`ualarm` 并注册 `SIGALRM` 处理函数；
- 处理函数在超时后 `exit`/`abort`/跳转错误路径，且没有其他恢复机制；
- 调试分析耗时超过设定秒数（常见 3–10 秒）。

## 利用步骤

1. 静态搜索 `alarm`、`setitimer`、`ualarm`、`SIGALRM`、`signal`/`sigaction`，注意 `.init_array`/constructor 中的调用；
2. 定位 handler 行为（打印并退出、清空数据还是跳转）；
3. 绕过：把 `alarm(N)` 的 N 改大或 NOP 掉调用；或把 handler 首字节改为 `ret`；
4. 也可在 gdb 中在 `alarm` 返回后改参数/跳过 handler：`handle SIGALRM nostop noprint pass` 只解决“停不停”，若 handler 仍会 `exit` 还需 patch handler 或提前 `return` 到主逻辑；
5. 动态验证程序不再因停留超时退出。

## PoC

```c
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>

void alarmHandler(int sig) {
    printf("don't debug me");
    exit(1);
}

void __attribute__((constructor)) setupSig(void) {  // main 之前执行
    signal(SIGALRM, alarmHandler);
    alarm(3);
}

int main(int argc, char *argv[]) {
    getchar();
    puts("hello!");
    return 0;
}
```

绕过示例（gdb）：

```text
b alarm          # 或 b *setupSig 中的 alarm 调用点
run
# 断下后跳过调用或改参数：
jump *$pc+5      # 跳过 call alarm（按实际指令长度调整）
# 或在 handler 处直接 return：
b alarmHandler
commands
silent
return
continue
end
```

## 变体与关联

- **同机制变体**：`setitimer(ITIMER_REAL)`、`ualarm`、`timer_create` + `SIGALRM`/自定义信号，绕过思路相同；
- **时间型反调试**：与外部时间 API 差值、固定时间戳比较、RDTSC 时序等属同类“时间预算/时间环境”检查（Windows 对应见 [[code-analysis-reverse-anti-debug-external-time-api-delta-sandbox-check]]、[[code-analysis-reverse-anti-debug-fixed-timestamp-difftime-exit]]）；
- **与其他检查组合**：常与 ptrace/TracerPid 等检查叠加（见 [[code-analysis-reverse-anti-debug-linux-sandbox-environment-probes]]、[[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]）。

## 检测与防御

- **检测（分析视角）**：构造函数/`.init_array` 中出现 `alarm`/`setitimer` + `SIGALRM` 注册是首要信号；运行后数秒内异常退出且无崩溃迹象。
- **分析策略**：先解除定时器再深入调试（patch 调用/参数或 handler），避免分析窗口被截断。
- **防御（实现视角）**：时间限制只提高分析成本、可被 patch，不能作为安全边界；需要更强保护时结合完整性校验、代码虚拟化或服务端校验。
