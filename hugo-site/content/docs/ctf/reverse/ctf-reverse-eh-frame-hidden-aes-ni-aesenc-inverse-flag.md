---
id: ctf-reverse-eh-frame-hidden-aes-ni-aesenc-inverse-flag
title: .eh_frame 藏可执行代码 + AES-NI 轮函数：追踪发现逻辑落在 .eh_frame，逆向 aesenc 8 轮（无末轮特例）用 InvSubBytes/InvShiftRows/InvMixColumns 逆序 AddRoundKey 还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: eh-frame-hidden-code-aesenc-inverse-round-key
tags:
- reverse
- elf
- eh-frame
- aes-ni
- aesenc
- aesdec
- anti-disassembly
- obfuscation
- hidden-code
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:20+08:00'
  notes: 已对照原文反汇编与逆轮代码核对 aesenc 8 轮逆序解密；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-eh-frame-hidden-aes-ni-aesenc-inverse-flag/
draft: false
kb_aliases:
- eh_frame 藏代码
- .eh_frame 可执行校验
- AES-NI 加密校验逆向
- aesenc 自实现解密
- 隐藏代码节逆向
- InvMixColumns 逆序轮密钥
- 非代码节藏逻辑
---

## 一句话结论

校验逻辑不在正常函数体里，而是被放进 ELF 的 `.eh_frame` 节（原文 `0x400790` 的 `sub_400790`）：pin 追踪发现执行流落到 `.eh_frame`，强行按代码反汇编可见它把 32 字节 flag 分两组 `xmm0/xmm1`，各自依次与 4 个从相邻代码/数据地址 `movaps` 载入的 16 字节轮密钥做 `aesenc`，再与 32 字节常量逐字节比较。标准 `aesdec` 加 key schedule 逆不出来，需按每轮完整 `aesenc`（SubBytes→ShiftRows→MixColumns→AddRoundKey）自实现逆轮（逆序 AddRoundKey→InvMixColumns→InvShiftRows→InvSubBytes）解密得 flag。

## 原理

- **藏逻辑于 `.eh_frame`**：`.eh_frame` 通常是 C++ unwind 元数据，IDA 默认不当代码反汇编；出题者把校验函数塞在该节（该节在此样本中可执行/被跨段调用），静态分析容易漏掉，需运行/追踪（pin、调试器）看到 PC 落在 `0x400790` 附近的 `.eh_frame` 才发现。
- **加密流程**（按反汇编）：`movaps xmm0, cs:flag`、`movaps xmm1, cs:flag+10h` 载入 32 字节；`movaps xmm2..xmm9` 从 `_start`、`unk_400540`、`deregister_tm_clones`、`loc_400570/580/590`、`register_tm_clones` 等相邻地址各取 16 字节当 8 个轮密钥；`aesenc xmm0, xmm2..xmm5` 做 4 轮，`aesenc xmm1, xmm6..xmm9` 做 4 轮；写回 `flag` 后与 `byte_400840` 的 32 字节常量逐字节比较，相等则 `flag_correct`。
- **`aesenc` 语义**：一条 `aesenc xmm, m128` 等价于一轮 AES：`SubBytes → ShiftRows → MixColumns → AddRoundKey(roundkey)`。本处 8 轮全部是完整 `aesenc`，没有标准 AES 末轮"不做 MixColumns"的特例。
- **为什么直接 `aesdec` 不对**：`aesdec` 的逆轮是 `InvShiftRows → InvSubBytes → InvMixColumns → AddRoundKey`，且标准 key schedule 的末轮省略 InvMixColumns；这里轮密钥是任意 `movaps` 借来的 16 字节、每轮都含 MixColumns，所以必须把 `aesenc` 组合逐步取逆：对第 7..0 轮依次 `AddRoundKey(ekey[i]) → InvMixColumns → InvShiftRows → InvSubBytes`。原文实测正向 `AES_SubBytes; AES_ShiftRows; AES_MixColumns; AES_AddRoundKey(ekey+i*16)` 与 `aesenc` 一致，再按上述逆序解出 flag。
- **轮密钥来源**：8 个 16 字节轮密钥可直接从反汇编 `movaps` 指令的源地址（`.text`/数据段字节）读取，无需推 key schedule。
- **边界**：需能拿到 8 个轮密钥与 32 字节目标常量；两块 16 字节各用自己的 4 个轮密钥，互不混用。

## 触发条件

- 逆向题 ELF 的普通函数体里找不到校验逻辑；
- pin/调试追踪显示执行流进入 `.eh_frame` 等非代码节；
- 对可疑节按代码反汇编能看到 `aesenc`（或 `aesdec`）指令序列与逐字节比较。

## 利用步骤

1. 运行/追踪（pin、gdb）或用可疑节起始地址在 IDA 中强行反汇编，找到 `.eh_frame` 里的校验函数。
2. 从 `movaps` 源地址读出 8 个 16 字节轮密钥与 32 字节比较常量。
3. 按 `aesenc` 一轮 = `SubBytes → ShiftRows → MixColumns → AddRoundKey`，自实现逆轮并按轮逆序（第 3→0 轮）对两组 16 字节分别做 `AddRoundKey → InvMixColumns → InvShiftRows → InvSubBytes`。
4. 解出 32 字节 flag；可用正向实现与 `aesenc` 结果对比验证。

## PoC

```python
# 正向一轮 aesenc： state = AddRoundKey(MixColumns(ShiftRows(SubBytes(state))), rk[i])
# 逆向：对每块 16 字节，轮序 3..0： state = InvSubBytes(InvShiftRows(InvMixColumns(AddRoundKey(state, rk[i]))))
def dec(block, rks):
    s = block
    for i in range(len(rks) - 1, -1, -1):
        s = inv_sub_bytes(inv_shift_rows(inv_mix_columns(add_round_key(s, rks[i]))))
    return s

# 两块 16 字节各用 4 个轮密钥（rks 为 8 个 16 字节轮密钥：xmm2..xmm9）
flag = dec(ct[:16], rks[0:4]) + dec(ct[16:32], rks[4:8])
```

## 变体与关联

- 同族"加密校验逆运算"卡：[[ctf-reverse-rc4-inverted-sbox-add-xor-oracle-keystream]]。
- 变体：其它非代码节藏逻辑（`.init_array`、`.data` 函数指针、overlay 数据段、`.rela.plt` 改写）；AES-NI 变体（`aesdec`/`aesimc` 混淆、带末轮特例）；自实现 AES T-table 或 bitsliced 版本；密钥动态生成而非静态 `movaps`。
- pin 追踪工具的用法可参考 [[ctf-reverse-vm-instrumentation-instruction-count-bruteforce]]（同类动态追踪思路）。

## 检测与防御

- 分析/检测：用 pin/DynamoRIO 记录执行地址范围，对落点节做代码反汇编；检查是否有可执行且非 `.text` 的节（`readelf -S` 看 W+X）；对异常 `aesenc` 指令交叉引用。
- 出题/防护侧：可把轮密钥动态派生并加末轮特例提高难度；或对字节码做多轮混合。
- 原文未给出受影响版本，未设 `affected_versions`。
