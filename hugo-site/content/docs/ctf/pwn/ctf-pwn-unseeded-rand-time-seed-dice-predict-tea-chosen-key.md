---
id: ctf-pwn-unseeded-rand-time-seed-dice-predict-tea-chosen-key
title: 骰子猜数游戏 PRNG 预测：未调用 srand 的 rand() 初始序列固定（等同 srand(0/1)）、srand(time(0)) 用本地 libc 同步复算；自选 4 字节口令被当 TEA 密钥加密 flag，自解可得
type: scenario
domain: ctf
path: ctf/pwn
technique: unseeded-rand-and-time-seed-dice-predict-tea-chosen-key
tags:
- ctf
- pwn
- prng
- rand
- srand
- time-seed
- prediction
- tea
- ctypes
- awd
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:48:56+08:00'
  notes: 已对照原文及图片核对（Double Dice 两次 rand()%6、Triple Dice srand(time(0)) 字母/骰子、/flag 读取与 TEA、/tmp/qualiii 逻辑、Combination rand()%362779 第 30 个实例、PoC 偏移 -20）；未实测
url: /docs/ctf/pwn/ctf-pwn-unseeded-rand-time-seed-dice-predict-tea-chosen-key/
draft: false
kb_aliases:
- 骰子游戏 rand 预测
- 未播种 rand 固定序列
- srand(time(0)) 本地同步
- libc ctypes rand 复算
- TEA 自选口令 解密
- 猜骰子游戏绕过
- /tmp/qualiii
---

## 一句话结论

三个小游戏全靠 `rand()` 出题：直接进 Double Dice Game 时程序尚未调用 `srand`，`rand()%6` 的初始序列固定（glibc 默认等同 `srand(1)`，原文称 `srand(0)`），照本地复算答案即可过；Triple Dice Game 先 `srand(time(0))` 再 `rand()%26+65` 出 3 个字母、`rand()%3` 出 3 个骰子数，用同版本 libc 以本地 `time(0)`（偏移可枚举，原文远程用 -20 秒）同步 `srand` 后顺序复算即可；过关后程序读 `/flag` 并用你输入的 4 字节口令作 TEA 密钥加密输出，自选密钥（如全 0）即可用同 key 解出明文。

## 原理

- **未播种 rand 固定**：glibc 中不调用 `srand` 时 `rand()` 等价 `srand(1)` 的固定序列；Double Dice 在进入第三个功能前没有 `srand`，`rand()%6` 两次结果每次都一样（原文：没进第三个功能，一开始就是 `srand(0)`，三个数固定）。
- **srand(time(0)) 同步**：Triple Dice 的首个子函数 `srand(time(0))` 再 `rand()%26+65` 生成 3 个字母并打印；输入匹配后继续 `rand()%3` 三次让你猜。攻击者本地 `ctypes.CDLL('libc.so.6')` 调 `srand(time(0)-offset)`（原文远程用 -20 秒偏移，可枚举偏移）即可复算字母与随后的 `rand()%3`；该种子后的 rand 流继续被 Double Dice 的 `rand()%6` 使用，可一并顺序预测。
- **TEA 自选密钥**：「Set your pass:」读 5 字节（实际 4 字节）口令作 TEA 密钥，`fopen("/flag")` + `fscanf` 读 flag 后 TEA 加密（`sub_235A`）再输出十六进制串。密钥由攻击者给出，送 `'\x00'*5` 即 key=[0,0,0,0]，用同样 key 的 TEA 解密（32 轮、delta=0x9e3779b9）即可得到明文。
- **/tmp/qualiii 多队约定**：Double Dice 加密后检查 `/tmp/qualiii`，不存在则创建写入 flag 并 sleep、仍存在才打印加密 flag；Triple Dice 成功后能删除 `/tmp/qualiii`；Combination Game（`srand(time(0)); rand()%362779` 之后第 30 个实例，同样可预测）成功后可打印其内容——AWD 中多队在同一靶机共享该文件，互相删/占（原文所提「搅屎与反搅屎」）。

## 触发条件

- 目标程序的「随机」判定（骰子/猜数）由 C `rand()` 生成，且未播种或只用 `time(0)` 秒级种子。
- 本地能加载与目标同版本 libc 并调用 srand/rand 复算；时间偏移可枚举/可同秒。
- 加密口令由用户输入（服务端把用户口令当密钥）。
- AWD/共享环境：可直连服务；/tmp 文件在队伍间共享（非必需）。

## 利用步骤

1. 反编译确认 `rand()`/`srand()` 调用点：Triple Dice 的 `srand(time(0))` + `rand()%26+65`、`rand()%3`；Double Dice 的 `rand()%6`；口令作 TEA key。
2. `ctypes.CDLL(libc)` 载入同版本 libc；计算 `srand(time(0)-offset)`（offset 从 0 起试，原文用 20）。
3. 进 Triple Dice：本地算 3 个 `rand()%26+65` 字母发送，再依次发送 3 个 `rand()%3` 数字。
4. 进 Double Dice：继续用同一 rand 流算 `rand()%6` 两次发送；提示「Set your pass:」时发 `'\x00'*5`。
5. 读取「Here is your gift:」的十六进制密文，用 TEA（key 全 0）解密得明文。
6. 备选：若直接进 Double Dice（未进第三功能），本地 `srand(0)`/`srand(1)` 复算固定序列；Combination Game 则按 `srand(time(0))` 复算 `rand()%362779` 并取第 30 个实例。

## PoC

```python
import ctypes
LIBC = ctypes.cdll.LoadLibrary('/lib/x86_64-linux-gnu/libc.so.6')
LIBC.srand(LIBC.time(0) - 20)                  # 原文远程用 -20s 偏移（可枚举）

# 1) Triple Dice Game：字母 + 3 个 rand()%3
w = ''.join(chr(LIBC.rand() % 26 + 65) for _ in range(3)) + '\x00'
# 发送 w，随后依次发送 str(LIBC.rand() % 3) 三次

# 2) Double Dice Game：两次 rand()%6，然后口令给全 0
# 发送 str(LIBC.rand() % 6) 两次；"Set your pass:" 时发送 '\x00' * 5

# 3) 取回 "Here is your gift:" 的十六进制密文，用 TEA key=[0,0,0,0] 解密
def decipher(v, k):   # 原文 TEA 解密（32 轮，delta=0x9e3779b9）
    y, z, s = ctypes.c_uint32(v[0]), ctypes.c_uint32(v[1]), ctypes.c_uint32(0xc6ef3720)
    for _ in range(32):
        z.value -= ((y.value << 4) + k[2]) ^ (y.value + s.value) ^ ((y.value >> 5) + k[3])
        y.value -= ((z.value << 4) + k[0]) ^ (z.value + s.value) ^ ((z.value >> 5) + k[1])
        s.value -= 0x9e3779b9
    return [y.value, z.value]
```

## 变体与关联

- 关联：[[ctf-pwn-srand-time-rand-sequence-prediction]]（同类 `srand(time(0))` 同秒复算连过 99 轮猜数；本卡差异在未播种固定序列分支、骰子多局、同流续算与 TEA 自选密钥）、[[ctf-pwn-unseeded-rand-array-oob-bound-overwrite-ret2win]]（未播种 rand 门控的 OOB 利用）、[[crypto-prng-urandom-open-fail-fixed-srand-sequence]]（随机源失败退化为固定种子）、[[crypto-prng-time-seeded-rand-rc4-auth-forge]]（time 种子 rand 预测伪造认证）。
- 变体：时间偏移可枚举或通过同秒重连；`rand()%N` 结果可预处理；组合游戏预测第 k 次 rand；若加密口令来自用户输入，任何自选 key（全 0）都可往返。
- 边界：若目标使用 `getrandom`/`/dev/urandom` 或 `srand(不可预测种子)` 则不成立；若服务端时间与本地差超出枚举范围需先测时；/tmp 共享文件属于 AWD 多队环境特性，单机不适用。

## 检测与防御

- 审计：grep `srand(`/`rand()` 的调用点，缺少 `srand` 或用 `time(0)` 种子即为可预测；不要把用户输入当加密密钥。
- 防御：安全相关随机用 `getrandom(2)`/`/dev/urandom` 或 CSPRNG（`RAND_bytes`）；flag 用固定服务端密钥或 KMS 加密，禁止用户口令作密钥；不要将敏感文件写到共享 `/tmp` 且命名可预测。
- 检测：同一服务短时间内大量按时间顺序成功的猜数请求；请求携带全 0 口令；对 `/tmp/qualiii` 的创建/删除/读取异常。
