---
id: ctf-reverse-pyd-export-xor-oracle-key-bruteforce
title: pyd 原生扩展当解密 oracle：import 后直接调用导出的 xor_crypt，遍历 0..2e6 整数密钥用明文前缀 flag 筛选
type: scenario
domain: ctf
path: ctf/reverse
technique: pyd-export-xor-oracle-bounded-key-bruteforce
tags:
- ctf
- reverse
- python
- pyd
- cython
- oracle
- brute-force
- known-plaintext
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:08:29+08:00'
  notes: 已对照原文核对：pyd 定位密文 426b87abd0ceaa3c…06a2f7、import moon 后直接调用导出 xor_crypt、range(2000000) 整数密钥、以明文前缀 flag 筛选与原文 PoC 一致；原理边界（CPython 版本/ABI 匹配、密钥空间有界）表述合理。已修正一处表述：原文未说 xor_crypt 不是纯 XOR，改为按 0..2e6 整数 key 推断非单字节 XOR。wikilink 目标存在，dedup 与 symbol-eq oracle 卡仅 related（调用导出函数搜索 vs __eq__ 劫持比较），非同链。未验证点：未加载赛题 pyd 复跑。
url: /docs/ctf/reverse/ctf-reverse-pyd-export-xor-oracle-key-bruteforce/
draft: false
kb_aliases:
- moon.pyd 逆向
- pyd 导出函数爆破密钥
- 直接调用 pyd 加密函数
- 已知明文头 flag 筛密钥
---

## 一句话结论

当 `.pyd`（Cython/原生扩展）里实现了 `xor_crypt(key, data)` 这类导出函数、而逆向 native 代码成本高时，可以在匹配的 Python 环境里直接 `import` 该模块，把它当作黑盒解密 oracle：题目密钥是小范围整数（本例 0..2,000,000），对每个 key 调用 `xor_crypt(i, cipher)`，检查结果前 4 字节是否为 `flag`，命中即恢复明文。

## 原理

- **pyd 的本质与调用面**：`.pyd` 是 Python 的原生扩展动态库（Windows 下为 DLL，导出 `PyInit_<module>`），模块里用 C/Cython 实现的函数通过标准 CPython API 暴露给 Python。只要 Python 版本、位数、ABI 匹配，`import moon` 就能像普通模块一样调用其导出函数——native 层无从下手的加密逻辑，从 Python 层看就是一个普通可调用对象。
- **已知明文 + 小密钥空间**：flag 格式固定以 `flag` 开头，密文由 `xor_crypt(key, 数据)` 产生；密钥是可控范围内的整数，逐一调用并用明文头筛选，等价于已知明文攻击。名称虽为 `xor_crypt`，但文中以 0..2e6 的整数作 key，显然不是单字节 XOR；不过对每个候选 key 的确定性变换结果都能直接检查，无需理解具体算法。
- **为什么可以“不逆向”**：分析目标只是恢复明文，而不是复刻算法；oracle 调用把逆向问题转成搜索问题。总调用量 2e6 次、每次处理约 40 字节，本地秒级完成。若密钥空间更大，可先定位 key 的位宽/来源缩小范围，或收集多组已知明文做更高效的筛选。
- **边界**：模块必须能在本地导入（CPython 版本/架构/依赖匹配，必要时用题目同版本 Python）；函数签名与参数顺序要从字符串/符号或试调用确认；密钥空间大或每 key 计算昂贵时暴力不成立。

## 触发条件

- 赛题给出 `.pyd` 及其配套的 Python 版本线索；字符串里能定位密文（十六进制/字节串）。
- 加密函数被导出且可在本地 import 调用；密钥为有限范围整数（有界或可枚举）。
- 明文含固定前缀（如 `flag{`）可作筛选条件。

## 利用步骤

1. `strings`/IDA 查看 pyd，定位密文常量与导出函数名（如 `xor_crypt`）。
2. 用与题目一致的 Python 版本 `import` 模块，试调用 `xor_crypt(0, b'\x00'*4)` 确认参数形式与返回类型。
3. 在密钥范围内循环调用，检查返回前 4 字节是否为 `flag`（或 `flag{`）。
4. 命中后打印完整明文并验证格式；必要时扩大/调整密钥范围与比较长度。
5. 若无法 import（ABI 不匹配），退回 native 逆向或按函数语义重实现。

## PoC

```python
import moon  # 赛题提供的 pyd，需匹配 Python 版本

cipher = b'Bk\x87\xab\xd0\xce\xaa<Xv\x1b\xbb\x01r`m\xd8\xab\x06D\x91\xa2\xa7j\xf9\xa9>\x1a\xe5o\xa8B\x06\xa2\xf7'
for i in range(2_000_000):
    out = moon.xor_crypt(i, cipher)
    if out[:4] == b'flag':
        print(i, out)
        break
```

说明：密文来自题目十六进制串；密钥上界按题目提示/试跑调整。该调用式爆破按文章代码还原，未在本机复跑。

## 变体与关联

- 同类 pyd 黑盒思路：[[ctf-reverse-pyd-symbol-eq-oracle-masked-permutation-enumeration]] 用 Symbol 对象劫持 `__eq__` 做比较 oracle，本卡是直接调用导出解密函数做密钥搜索。
- 已知前缀爆破的其它形态：[[ctf-reverse-base58-xor-key-bruteforce]]。
- native 扩展本身的静态逆向（不依赖调用）见 code-analysis 下 cython-pyd 系列卡。
- 边界：pyd 无法导入、函数导出被裁剪、密钥空间过大或每候选计算量大时需换思路。

## 检测与防御

- CTF 场景，无直接攻击面。对真实产品：不要把可逆加密函数作为 Python 可调用接口暴露，密钥空间不宜可枚举；校验逻辑应放服务端或使用不可导出的实现。
