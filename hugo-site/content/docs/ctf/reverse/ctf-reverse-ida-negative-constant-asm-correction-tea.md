---
id: ctf-reverse-ida-negative-constant-asm-correction-tea
title: IDA 反编译硬编码常量失真时以汇编立即数修正：负常量/符号扩展导致 TEA 密钥错误的重写解密
type: scenario
domain: ctf
path: ctf/reverse
technique: ida-decompiler-negative-constant-asm-correction-tea
tags:
- ctf
- reverse
- ida
- decompiler
- constant
- assembly
- tea
- sign-extension
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T04:04:15+08:00'
  notes: 已对照原文核对：main 汇编 mov 0ABCDEF98h/98FEDCBAh 与 IDA C 伪代码负数 -1412567144/-1728127814 不一致、以汇编为准修正 TEA 密钥 {0x12345678,0x87654321,0xABCDEF98,0x98FEDCBA}、32 轮 sum=0xC6EF3720/delta=0x9E3779B9、sub_102 因 movsx 符号扩展计算 a1[-9] 实际不修改数据、sub_100 与 0x16 逐字节异或、密文 7f1f...f2d1，均与原文一致。未验证点：未实际解密复算 flag（未运行 PoC）；反编译常量失真成因为推断性描述。CTF 题无组件版本，未设 affected_versions。
url: /docs/ctf/reverse/ctf-reverse-ida-negative-constant-asm-correction-tea/
draft: false
kb_aliases:
- IDA 常量反编译错误
- 负数常量失真
- 汇编立即数修正密钥
- TEA 密钥对不上
- movsx 符号扩展 UB
- 反编译与汇编不一致
---

## 一句话结论

逆向中按 IDA 反编译出的 C 代码复现 TEA 解密却解不出明文时，要回到汇编核对常量：某些立即数（如 `0ABCDEF98h`/`98FEDCBAh`）被反编译器错误地表示成十进制负数，与真实加载值不一致；以汇编 `mov` 立即数为准重写密钥与流程（本题 32 轮 TEA 后 `sub_100` 按字节异或 0x16，中间的 `sub_102` 因符号扩展计算出非法地址实际不修改数据），即可恢复 flag。

## 原理

- **反编译常量可能失真**：Hex-Rays 在还原 32 位立即数到 C 的 `int` 常量时，对高位为 1 的值可能生成错误的负数（或符号/截断不一致）。本题 main 中 `mov [rbp+..], 0ABCDEF98h` 与 `mov [rbp+..], 98FEDCBAh` 被反编译成 `-1412567144` 与 `-1728127814`，与汇编实际值（0xABCDEF98、0x98FEDCBA）不符；用它做 TEA 密钥自然解不出明文。
- **以汇编为准的判定**：对每个「作为密钥/魔数/校验值」的常量，回到汇编查看 `mov reg, imm` 的实际立即数；反编译与汇编冲突时一律以汇编为准。TEA 类算法对密钥极敏感，错一个字节即全盘乱码，因此解密失败常是密钥常量问题而非算法问题。
- **符号扩展陷阱**：`sub_102` 的汇编为 `movzx eax, byte ptr [rax]`（零扩展）后 `movsx eax, al`（再符号扩展），再 `sub eax, len` 计算写 NUL 的地址。当末字节 ≥ 0x80 时结果为负偏移，写 `a1[-9]` 属未定义行为；本题末字节 0x29 仍导致负偏移，该函数调用实际不修改数据。反编译 C 对 `char` 有无符号的隐含假设可能与之不同，分析时需按汇编语义判断该步是否生效。
- **完整解密流程**（按汇编重写）：hex 字符串 → 32 字节二进制 → 按 8 字节分组做 32 轮 TEA 解密（`sum=0xC6EF3720`，`delta=0x9E3779B9`，`v1 -= ...`、`v0 -= ...`）→ `sub_102` 无实际写入 → 全 32 字节与 0x16 逐字节异或 → 明文。
- **为什么值得单列**：这类「反编译常量偏差」在魔改 TEA/XXTEA、CRC 表、S-box 等硬编码数据题中反复出现；只信 C 伪代码会浪费时间怀疑算法实现，而对照汇编 1–2 个 `mov` 立即数即可定位。

## 触发条件

- 逆向目标含硬编码密钥/常量的对称加密（TEA/XXTEA/自定义分组）或校验表；
- 按反编译 C 复现解密结果全错，算法结构（轮数、delta、移位）看起来正确；
- 二进制的常量以 `mov reg, imm32/imm64` 或 `qword` 立即数形式写入栈/全局；
- 允许查看汇编与调试（IDA/Ghidra 均可）。

## 利用步骤

1. 按反编译 C 先实现解密；若结果不可读，标记所有作为密钥/魔数的常量。
2. 逐个回到汇编定位常量加载指令（`mov [rbp+x], imm`、`movabs`、`.data` 中的 qword），记录真实立即数（注意小端字节序）。
3. 用汇编值替换反编译中的负数/疑似错误常量，重新解密；仍失败则核对轮数、sum 初值、移位方向与分组边界。
4. 对反编译中存在符号扩展/未定义行为的辅助函数（如写终止符、修长度），按汇编语义判断其是否实际修改缓冲区，避免把副作用算进去。
5. 解密得到明文后按题目格式提取 flag。

## PoC

```c
// 按汇编修正后的 TEA 解密（本题 32 字节、密钥来自汇编 mov 立即数）
#include <stdint.h>
#include <string.h>
void tea_decrypt(uint32_t *v, const uint32_t *k) {
    uint32_t v0 = v[0], v1 = v[1], sum = 0xC6EF3720, delta = 0x9E3779B9;
    for (int i = 0; i < 32; i++) {
        v1 -= (((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]));
        v0 -= (((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]));
        sum -= delta;
    }
    v[0] = v0; v[1] = v1;
}

int main(void) {
    // 十六进制密文 -> 32 字节
    uint8_t buf[32];
    const char *hex = "7f1f17fd8e51aa660b8036914a4950e8fa8078a2ef33608650fb7a845226f2d1";
    for (int i = 0; i < 32; i++) sscanf(hex + 2*i, "%2hhx", &buf[i]);
    // 关键：密钥取汇编 mov 立即数，而不是反编译出的负数
    const uint32_t key[4] = {0x12345678, 0x87654321, 0xABCDEF98, 0x98FEDCBA};
    for (int i = 0; i < 32; i += 8) tea_decrypt((uint32_t *)&buf[i], key);
    // sub_102 按汇编语义不修改数据；最后逐字节异或 0x16
    for (int i = 0; i < 32; i++) buf[i] ^= 0x16;
    printf("%.32s\n", buf);
}
```

```text
核对要点：
mov [rbp+60h+var_68], 0ABCDEF98h   -> key[2] = 0xABCDEF98（反编译显示 -1412567144 为错误值）
mov [rbp+60h+var_64], 98FEDCBAh     -> key[3] = 0x98FEDCBA（反编译显示 -1728127814 为错误值）
```

## 变体与关联

- [[ctf-reverse-modified-tea-custom-delta-little-endian-decrypt]] 是自定义 delta/密钥的 TEA 逆向；本卡关注「反编译器把正确汇编常量呈现成错误值」这一分析陷阱，可与任何魔改分组密码题组合。
- [[tools-ida-positive-sp-stack-imbalance-altk]] 是 IDA 栈指针分析问题；本卡是常量还原问题，同属「不要盲信反编译视图」。
- 变体：Ghidra 也可能出现常量符号/宽度问题；`movabs` 64 位立即数、`.rodata` 中的常量表需按小端拼接；若常量被拆成多条 `mov` 写入同一 qword，需按写入顺序组合。
- 边界：有些负数表示其实是正确的符号语义（如 `int` 比较），要结合指令用法判断；TEA 系算法还需核对轮数（16/32）与 sum 初值。

## 检测与防御

- 该卡是逆向分析方法，对应防守点是提高逆向成本：常量拆分/运行时计算、密钥从外部输入派生、控制流混淆；但无法阻止有汇编级分析能力的攻击者。
- 对分析者：建立「反编译与汇编交叉核对」流程，重点核对密钥、魔数、长度与边界常量；用动态调试在密钥写入后断点读取真实内存值最可靠。
