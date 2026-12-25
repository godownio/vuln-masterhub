---
id: ctf-crypto-xalan-math-random-time-seed-predict
title: XSLT math:random() 时间种子可预测：Xalan 底层用 C rand() 且 srand(time)，同秒复现或 log 读值后立即构造输入
type: scenario
domain: ctf
path: ctf/crypto
technique: xalan-math-random-time-seed-predict
tags:
- ctf
- crypto
- xslt
- xalan
- prng
- time-seed
- predict
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:59:49+08:00'
  notes: 已对照原文核对：math:random() 由 Xalan 解释执行、种子为当前时间且底层用 C rand()、round(math:random()*4294967296) 生成 5 个秘密、两种非预期做法（srand(time)+rand 本地复现；log 指令读值后同秒提交）均与原文一致。dedup 复查：与 srand(time) 族卡（2FA 预测、猜数、RC4 等）为同族不同环境/触发，非同一链，dedup_review 理由成立。domain==path 首段（ctf）；无受影响版本；无 CVE；未执行 PoC。
url: /docs/ctf/crypto/ctf-crypto-xalan-math-random-time-seed-predict/
draft: false
kb_aliases:
- Xalan math:random 可预测
- XSLT 随机数预测
- math:random() 时间种子
- XSLT 时间种子 rand
---

## 一句话结论

XSLT 的 `math:random()` 在 Xalan 里不是 CSPRNG：它底层就是 C 标准 `rand()`，种子取当前时间（`srand(time())`）。题目用 `round(math:random() * 4294967296)` 连生成 5 个 `chef-drinks` 秘密值时，攻击者有两种方式预测：一是按时间种子在本地复现 C 的 `srand(time)+rand()` 序列（或枚举当前秒附近的时间戳）；二是先用能打印栈/秘密的 log 指令读出本次会话的 5 个随机数，在同一秒内立即提交猜中的输入——只要时间没跨秒，重新生成的秘密序列相同。

## 原理

- Xalan 对 XSLT 1.0 的 `math:random()` 的实现直接调用 C 库 `rand()`，并以当前时间为种子（`srand(time(NULL))` 一类），不是密码学随机源。
- 题目挑战里 `chef-drinks` 的 5 个值都由 `round(math:random() * 4294967296)` 依次生成（32bit 数）作为秘密；攻击目标是用 VM 的 `Борщ` 指令把这 5 个数逐一猜中删掉。
- **方式一（时间种子复现）**：知道/猜中服务器生成秘密的时刻 t → 本地 `srand(t); rand()` 得到同序列；t 可在一小段范围内枚举并与观察值比对。
- **方式二（同秒 oracle）**：VM 有一条能打印 `drinks` 与 `chef-drinks` 的 log 指令（原文的 `宫保鸡丁` 分支）；先提交只含 log 的输入读出当前会话的 5 个秘密，随后在同一秒内马上提交「逐一猜中」的输入（`Борщ` 相等则 pop `chef-drinks[1]`），5 个全删光即满足读 flag 条件。
- **为什么可行**：种子只有秒级熵，进程/请求同一秒内重复取到的 `rand()` 序列是确定的；XSLT 转换按请求重新执行 `math:random()` 时序列可复现。
- 验证手段：连续两次运行程序比较随机数即可发现输出随时间重复；或直接研究 Xalan 源码/调用 C 的 `rand()`。

## 触发条件

- XSLT 引擎是 Xalan（或用 C `rand()`/时间种子的实现），`math:random()` 被用于生成安全相关的秘密值。
- 攻击者能多次提交输入（重复触发转换），或有办法读出当前随机值（log/回显分支）。
- 种子按秒（时间）设置、可预测或可枚举。

## 利用步骤

1. 确认 XSLT 中的秘密来自 `math:random()`，且引擎为 Xalan（题目 Dockerfile 用的是 xalan）。
2. 方式一：写 C 程序 `srand(t); rand()`（或 python ctypes 调 libc）按候选时间 t 复现 `round(rand()/RAND_MAX * 4294967296)` 序列；t 枚举当前秒附近，匹配得到 5 个数后直接用 VM 指令猜中。
3. 方式二：构造只含 log 分支（`宫保鸡丁`）的 XML 输入提交，读出本次会话的 5 个 `chef-drinks`；同一秒内立刻提交含 5 次 `Борщ` 猜数的输入（必要时附 VM 的栈操作），把秘密全删光。
4. 满足 `count($chef-drinks)=0` 后触发 `document('/flag')` 分支拿到 flag。

## PoC

```c
/* Xalan 的 math:random() 等价于 C rand()/RAND_MAX（srand(time) 播种） */
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    unsigned long t = strtoul(argv[1], 0, 10);   /* 枚举当前秒附近的 time(NULL) */
    srand((unsigned)t);
    for (int i = 0; i < 5; i++)
        printf("%u ", (unsigned)(rand() / (double)RAND_MAX * 4294967296.0 + 0.5));
    puts("");
}
```

方式二（同秒 oracle）：先提交含 log 指令的输入读 5 个秘密 → 同一秒内提交逐次 `Борщ` 猜中的输入。

## 变体与关联

- 关联：[[ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset]]（C 程序 `srand(time(0))` 预测的同族手法）。
- 关联：[[ctf-reverse-sm4-srand-seed-key-schedule]]（srand/rand 派生 SM4 密钥）。
- 关联：[[ctf-reverse-xslt-xalan-stack-vm-isa-binary-search]]（本题预期解：在 XSLT VM 里写二分查找；本卡为绕过它的非预期解 2）。
- 变体：其它弱 PRNG（Java `Random`、PHP `mt_rand`、Python MT19937、PHP `rand` 时间种子）同理；判定关键看是否“时间种子 + 非密码学算法”。
- 边界：若引擎改用 CSPRNG 的随机源，本攻击失效。

## 检测与防御

- 不要用 `math:random()`/`rand()` 生成安全秘密、token、nonce；改用操作系统 CSPRNG。
- 若必须在 XSLT 中取随机，至少加不可预测的熵（高精度时间 + 进程随机混合），避免秒级种子。
- 审计/检测信号：XSLT 里 `math:random()` 直接绑定安全值；同一秒内可重复的“随机”输出；用 log 类指令把秘密回显给输入的接口。
