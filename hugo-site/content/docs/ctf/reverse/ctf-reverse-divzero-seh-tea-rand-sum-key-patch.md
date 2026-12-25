---
id: ctf-reverse-divzero-seh-tea-rand-sum-key-patch
title: 除零异常处理器劫持 TEA：idiv 触发 SEH 把 sum 增量改为 rand() 并按上下文改 key
type: scenario
domain: ctf
path: ctf/reverse
technique: divide-by-zero-seh-tea-rand-sum-keypatch
tags:
- ctf
- reverse
- seh
- exception-handler
- tea
- rand
- anti-analysis
- windows
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:27:32+08:00'
  notes: 已对照原文全文与30张图核对：tea+0x8的xor ecx,ecx/mov eax,10h/idiv ecx除零、sub_401020按0xC0000005写rand到ContextRecord->Esp+96栈槽/0xC0000094执行srand(0)+sub_401000并写2到Esp+84、Eip+=2跳过idiv、首次sum=0x26等于首个rand、key由1,2,3,4变为2,2,3,3、main校验长度38与flag{头尾、Detea脚本输出d555ce75均与图文一致；已按截图像素级修正原卡中关于CONTEXT寄存器字段的两处表述；卡内无比赛名；未在本机执行样本
url: /docs/ctf/reverse/ctf-reverse-divzero-seh-tea-rand-sum-key-patch/
draft: false
kb_aliases:
- SEH 修改算法参数
- 除零异常劫持 TEA
- idiv ecx 除零
- CONTEXT 改 key
- sum += rand()
- 异常驱动加密
---

## 一句话结论

样本把 TEA 轮函数里的 `sum -= delta` 换成一条故意的 `xor ecx,ecx; idiv ecx` 除零指令，用 SEH 异常处理器改写 `CONTEXT` 中的寄存器/指令指针与栈上的 `sum`、`key`：首次除零执行 `srand(0)` 初始化，之后每次异常把 `rand()` 写入 `sum`，同时把 key 从 `{1,2,3,4}` 改成 `{2,2,3,3}`；逆向必须按"每轮 `sum += rand()`"的等价算法重写解密，而不是套标准 TEA 的 `sum -= delta`。

## 原理

- **故意的除零**：反编译 TEA 函数可见 `_try { ... } __except(filter)` 结构，轮循环里出现 `xor ecx,ecx; mov eax,10h; idiv ecx`——`ecx=0` 必然触发 `STATUS_INTEGER_DIVIDE_BY_ZERO`（0xC0000094）。这条指令不是算法的一部分，而是跳进异常处理器的开关。
- **异常过滤器按异常码分支**（示例 `sub_401020`）：
  - 访问违例 `0xC0000005`：取 `ExceptionRecord->ContextRecord` 的 `Esp` 值作为栈指针，把 `rand()` 的返回值写入 `Esp+96` 指向的栈槽（对应 `sum`），并把 `CONTEXT` 的 `Eip` `+= 2` 跳过触发异常的 `idiv ecx`（2 字节）继续执行；
  - 除零 `0xC0000094`：执行 `srand(0)` 与初始化函数，把 `2` 写入 `ContextRecord->Esp+84` 指向的栈槽（与 key 修改相关），同样 `Eip += 2` 跳过 `idiv`；结合动调观测，首次异常后 `sum=0x26`（等于 `srand(0)` 后首个 `rand()`），两次 idiv 流程后 key 从 `{1,2,3,4}` 变成 `{2,2,3,3}`；
  - 返回值让异常被"处理掉"（如 `EXCEPTION_CONTINUE_EXECUTION`/`EXCEPTION_EXECUTE_HANDLER`），程序带着被篡改的上下文继续跑，算法参数就在异常里被悄悄改掉。
- **等价算法**：原本 TEA 每轮 `sum -= delta`，现在 `sum` 的增量来自 `rand()`（`srand(0)` 固定种子，序列确定）。动调可验证：第一次异常后 `sum` 的值等于 `0x26`，与 `srand(0)` 后的第一个 `rand()` 一致；之后每轮异常都把新的 `rand()` 写进 `sum`。因此加密可等价为 `sum = 0; 每轮: sum += rand(); 用 sum 做 TEA 轮`，共 32 轮，key `{2,2,3,3}`。
- **解密**：`srand(0)` 预生成 32 个 `rand()`；从最后一轮往前解时，当前轮的 `sum` 是 `Σ rand[0..31]`，每解完一轮减去本轮对应的 `rand()`（即 `sum -= randNum[31 - i]`）。TEA 轮公式本身不变（`delta` 字段为 `0x61C88647` 时按实际轮函数方向取反）。
- **为什么必须动调**：异常处理器是通过修改 `CONTEXT` 来影响执行的，静态反编译只能看到异常的抛出点与过滤器入口，key/sum 的最终取值、`rand()` 注入的时机要靠断点观察；这也是该题的主要考点。
- **输入校验**：main 检查输入长度 38、以 `flag{` 开头、以 `}` 结尾，取花括号内 32 字节分 4 组、每组 8 字节做上述加密后与常量 `memcmp`。

## 触发条件

- Windows PE（32 位为主），目标函数含 `__try/__except` 或手工 SEH 链，轮循环中存在故意的 `idiv 0`、访问违例等异常触发指令。
- 异常过滤器引用了 `ExceptionRecord`/`CONTEXT` 并改写寄存器或栈内容；`CONTEXT` 偏移对应 Eip/Ebx 等寄存器。
- 初始化包含固定种子的 `srand(0)`，随机数序列可复现。
- 加密为 TEA 家族（delta 常量、`<<4`/`>>5` 与加和异或结构），但 `sum` 更新方式与标准不同。

## 利用步骤

1. 定位加密函数，识别 `_try/__except` 与轮循环里的 `idiv ecx`（或访问空指针）异常触发点。
2. 在异常过滤器入口下断点，分别触发除零与访问违例，观察 `ExceptionRecord->ExceptionCode` 分支、对 `CONTEXT` 偏移的写入以及 `sum`/`key` 的变化；确认 `srand(0)` 只执行一次。
3. 记录 `rand()` 序列：在 `sub_401020`（或 `rand` 调用处）断点，收集 32 个返回值，确认 `sum` 等于累计和。
4. 按等价算法重写解密：预生成 `rand` 数组，`sum=Σrand`，32 轮倒序用当前 `sum` 解，再 `sum -= randNum[31-i]`；key 用观测到的 `{2,2,3,3}`（或按过滤器修改后的实际值）。
5. 对 main 中的密文分组解密、拼接，套入 `flag{...}` 后回填样本验证。

## PoC

```c
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#define delta 0x61C88647

void Detea(uint32_t *e, int *key) {
    uint32_t v1, v2;
    int sum = 0;
    uint32_t randNum[32] = {0};

    srand(0);
    for (int i = 0; i < 32; i++) randNum[i] = rand();   // 与样本 srand(0) 序列一致
    v1 = e[0]; v2 = e[1];
    for (int i = 0; i < 32; i++) sum += randNum[i];     // 加密等价于每轮 sum += rand()

    for (int i = 0; i < 32; ++i) {
        v2 -= (key[3] + (v1 >> 5)) ^ (sum + v1) ^ (key[2] + 16 * v1);
        v1 -= (key[1] + (v2 >> 5)) ^ (sum + v2) ^ (key[0] + 16 * v2);
        sum -= randNum[32 - i - 1];                     // 倒序扣除对应 rand
    }
    e[0] = v1; e[1] = v2;
}

int main(void) {
    uint32_t enc[] = { /* main 中 memcmp 的 8 个 dword 常量 */ 0 };
    int key[] = {2, 2, 3, 3};
    srand(0);
    for (int i = 0; i < 4; i++) Detea(&enc[i * 2], key);
    puts((char *)&enc);
    return 0;
}
```

## 变体与关联

- 异常触发方式可换成空指针写/读、`int 3`、非法指令等，过滤器同样通过 `CONTEXT` 改 Eip/寄存器；逆向方法一致：断在过滤器，记录对上下文的每一次写入。
- `rand()` 可被换成 `GetTickCount`、`QueryPerformanceCounter` 等环境值（需固定/爆破），或自定义 PRNG。
- 关联：[[ctf-reverse-tls-callback-exception-vm-sm3-maze]]（TLS + 异常分发 VM）、[[ctf-reverse-vm-tea-interpreter-recovery]]（TEA 轮函数从 VM 中还原）、[[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]]（delta/key 被魔改的 TEA 解密）。
- 边界：过滤器只在异常时改写参数、静态无法看出最终值，必须动调；若 `srand` 种子来自时间/输入，需要先确定种子再复现序列。

## 检测与防御

- 检测（分析视角）：TEA/加密循环中出现 `idiv 0`、`__except` 或 SEH 链、过滤器引用 `CONTEXT` 偏移，优先怀疑"异常改算法参数"。
- 防御（实现视角）：不要用可逆自定义算法 + 环境随机数作为校验；使用标准密码学 MAC/签名，并让密钥不依赖可预测种子。
- 安全注意：异常驱动逻辑可能通过 `CONTEXT` 跳转到隐藏代码，动调时关注过滤器返回值和 Eip 修改，避免被反调试逻辑误导。
