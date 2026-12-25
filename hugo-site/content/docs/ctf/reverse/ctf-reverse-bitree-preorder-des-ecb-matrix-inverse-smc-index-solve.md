---
id: ctf-reverse-bitree-preorder-des-ecb-matrix-inverse-smc-index-solve
title: 二叉树建树+先序遍历、DES-ECB(fa1conn) 与 6×6 常量矩阵乘法校验：逆矩阵还原密文、DES 解密得先序明文，再按先序值作 seed 解 SMC 补全下标
type: scenario
domain: ctf
path: ctf/reverse
technique: bitree-preorder-des-ecb-matrix-inverse-smc-index-solve
tags:
- ctf
- reverse
- binary-tree
- preorder
- des
- matrix
- smc
- python
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:46+08:00'
  notes: 已对照原文脚本与说明核对二叉树先序、DES-ECB 与 6×6 矩阵求逆、SMC 下标；原文 36 字节口径与脚本 40 字节差异已在卡内注明；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-bitree-preorder-des-ecb-matrix-inverse-smc-index-solve/
draft: false
kb_aliases:
- 二叉树先序遍历逆向
- 6x6 矩阵乘法求逆还原密文
- DES ECB fa1conn
- 前序值作 seed 解 SMC
- 下标比对还原 flag
- 树结构体建树逆向
---

## 一句话结论

一道逆向题的校验分两段：先把输入建二叉树（`struct Bitree{int data; int subscript; Bitree *lchild,*rchild;}`，大于节点走右、小于走左，递归插入），取先序遍历结果（值存 0x40B610、下标存 0x40B640）；加密函数把先序结果按位展开、做 swap/xor 后按 DES-ECB（key=`fa1conn`）得到 36 字节密文，再作为 6×6 矩阵与一个 6×6 常量矩阵相乘后与比对矩阵比较。解出先序明文只需 `密文矩阵 = 比对矩阵 × 乘数矩阵⁻¹` 求逆再 DES 解密；随后按 0x401ACC 的下标比对得前半段，另一半用先序值当 seed 解 SMC 得到下标补全。

## 原理

- **数据与流程**：建树函数 0x40174C（`data` 大的作右孩子、小的作左孩子，孩子已存在则以它继续递归）；先序函数 0x4017DD 输出值（0x40B610）与对应下标（0x40B640）。
- **加密**：sub_401D6E 把先序结果转成二进制（每字节展开 8 位）→ swap/xor 混淆（即 DES 的初始置换/轮函数形态）→ key=`fa1conn` 的 DES-ECB → 36 字节密文 → 组成 6×6 矩阵，与另一 6×6 常量矩阵相乘（矩阵乘）→ 与常量矩阵比对。
- **求逆**：设乘数矩阵为 A（原文脚本 `mA=matrix(A)`）、比对矩阵为 B（`mB=matrix(B)`），则密文矩阵 `X = B·A⁻¹`；取整后逐元素转 2 位 hex 拼出密文（原文脚本再在尾部补 8 个 hex 字符 `733CF57C`），DES-ECB 解密（key 用 `fa1conn\x00` 补齐 8 字节）得到可见明文 `LC-+)=1234@AFETRS{the^VYXZfislrvxyz}`（即先序的字符池/排列）。
  - 注：原文正文写「DES 之后得到 36 字节密文」，但脚本 6×6 取整后为 36 字节又追加了 `733CF57C`（共 40 字节）才 DES 解密，两者口径略有出入，以脚本为准。
- **下标与 SMC**：0x4017DD/0x40B640 的先序下标与 0x401ACC 比对给出前半段顺序；随后一段 SMC（自修改代码）以先序遍历数值作为 seed 解密，得到后半段下标，合并即完整 flag。

## 触发条件

- 逆向题：校验函数先建树取先序，再对先序做对称加密 + 线性矩阵变换后与常量比较；
- 可定位建树/先序/加密函数与存放先序结果、下标的全局地址（原文 0x40174C、0x4017DD、0x40B610、0x40B640、0x401ACC、sub_401D6E）；
- 能识别 DES（固定 key、swap/xor 常量）与 6×6 矩阵乘（coefficients 可读）。

## 利用步骤

1. 静态看 0x40174C 与 Bitree 结构，确认建树规则；0x4017DD 取先序与下标数组。
2. 进 sub_401D6E 识别「转二进制→swap/xor→DES→矩阵乘→比对」，从常量区取 A、B 两个 6×6 矩阵与 key `fa1conn`。
3. 脚本用 numpy 求 `B·A⁻¹`、取整转 hex（原文追加 `733CF57C`）、DES-ECB 解密，得先序明文与字符池。
4. 在 0x401ACC 处对比下标得前半段；以先序值为 seed 跑 SMC 解码逻辑得后半段下标，拼出完整 flag。

## PoC

```python
from numpy import *
from Crypto.Cipher import DES

A = [[0x17,0x41,0x18,0x4E,0x2B,0x38],[0x3B,0x43,0x15,0x2B,0x2D,0x4C],[0x17,0x36,0x4C,0x0C,0x41,0x2B],
     [0x59,0x28,0x20,0x43,0x49,0x39],[0x17,0x2D,0x1F,0x36,0x1F,0x34],[0x0D,0x18,0x36,0x41,0x22,0x18]]
B = [[0x0AA92,0x0C006,0x0A815,0x0C920,0x0D095,0x0CAD1],[0x7004,0x9B3C,0x68A1,0x0A2C1,0x8B5B,0x9EB5],
     [0x7E37,0x7AA2,0x4F95,0x0A344,0x82AC,0x8C00],[0x432B,0x71F7,0x732D,0x6E76,0x70A1,0x6F34],
     [0x0B465,0x0E401,0x0AF37,0x0DAD2,0x0DF89,0x0ECFA],[0x657D,0x6838,0x5FCE,0x977C,0x71F4,0x759E]]

X = matrix.tolist(matrix(B) * matrix(A).I)
cipher = ''
for i in range(6):
    for j in range(6):
        cipher += hex(int(round(X[i][j])))[2:].zfill(2)
cipher += '733CF57C'
plain = DES.new(b'fa1conn\x00', DES.MODE_ECB).decrypt(bytes.fromhex(cipher))
print(plain)
```

```text
# 输出（可见部分）：LC-+)=1234@AFETRS{the^VYXZfislrvxyz}
# 后续：0x401ACC 下标比对得前半；先序值作 seed 解 SMC 得后半下标
```

## 变体与关联

- 关联：[[ctf-reverse-aes-cbc-roundkey-swap-per-block]]、[[ctf-reverse-des-round-keys-known-round-state-substitution-bruteforce]]（对称加密逆向族）。
- 变体：校验若把 DES 换 AES/RC4，矩阵若换成仿射/多项式，思路仍是「先解线性层再解对称层」；树先序也可换中序/后序。

## 检测与防御

- **出题/防护**：把密钥和常量矩阵直接内嵌在可执行文件里只能提高门槛——用白盒/动态派生密钥、混淆先序结构、把 SMC 的 seed 与多段校验耦合；或改用非对称签名校验。
- **分析侧**：先看常量区找 6×6 规模的系数矩阵与 DES 特征常量；取整误差用 round 对齐；原文脚本的尾补 `733CF57C` 属题目数据的补齐，换题需核对。
