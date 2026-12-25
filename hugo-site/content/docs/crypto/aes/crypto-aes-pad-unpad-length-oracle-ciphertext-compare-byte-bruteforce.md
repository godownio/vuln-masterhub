---
id: crypto-aes-pad-unpad-length-oracle-ciphertext-compare-byte-bruteforce
title: AES-CBC 服务的 pad/unpad 长度操纵：设置尾部字节可让 flag 缩短或加长，截断 1 字节后枚举追加字节比较密文，逐字节向前爆破出完整 flag
type: scenario
domain: crypto
path: crypto/aes
technique: aes-pad-unpad-length-oracle-ciphertext-equal-bruteforce
tags:
- crypto
- aes
- cbc
- pad-unpad
- oracle
- brute-force
- chosen-plaintext
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1403
  verified_at: '2026-12-20T02:57:41+08:00'
  notes: 已对照原文核对：选项 1/2/3 对应 getflagenc/setflag/getenc、sha256 POW（string.printable[:-3]、4 字符）、reduceflag/changeflag 控制串构造、plain='}' 起 i=33 递减逐字节向前比较密文的爆破脚本均与原文一致；原文未给服务端 pad/unpad 源码、控制串构造未展开，卡内 confidence=low 且已注明。未实际复现。
url: /docs/crypto/aes/crypto-aes-pad-unpad-length-oracle-ciphertext-compare-byte-bruteforce/
draft: false
kb_aliases:
- pad unpad 长度操纵
- 截断 flag 枚举字节比较密文
- AES 密文比对爆破
- setflag 长度 oracle
- pad/unpad 漏洞
- 逐字节向前爆破 flag
---

## 一句话结论

一个可交互的 AES 服务（选项 1 取 flag 密文、2 设置 flag/控制串、3 加密任意串）的 `pad/unpad` 实现有缺陷：提交特定控制串设置最后一个字节，就能让内部保存的 flag 变短或变长。利用方式是把服务当选择明文 oracle：先记录原 flag 的密文；再把它截短 1 字节，遍历所有可见字符在截短后的末尾补 1 字节、逐个取密文与原密文比对，相同即命中原最后 1 字节；随后逐字节向前重复，恢复完整 flag。

## 原理

- **服务交互（原文脚本）**：`choice=1` 取 flag 密文（getflagenc）、`choice=2` 提交 something 设 flag（setflag）、`choice=3` 提交消息加密（getenc）；开头有 sha256 的 4 字符 POW（`sha256(x+msg)==dig`）。
- **缺陷**：问题出在 pad 以及 unpad 的过程——通过提交「设置最后一个字节」的控制串，可以让内部 flag 缩短或者加长（原文：「通过设置最后一个字节，可以缩短或者加长原来的flag」）。脚本里的 reduceflag(i) / changeflag(char, i-1) 用形如 `(256-i-1)*"\x00"+chr(256-i+1)`、`(256-i+1)*chr(256-i+1)`、`char+(256-i)*chr(256-i)` 的串去改写尾部。
- **爆破算法（原文三步）**：① 记录原 flag 的密文；② 把原 flag 截断最后一个字节；③ 遍历所有可见字符，在截断后的 flag 末尾增加一个字节并取对应密文，与①的密文逐一对比，相同即得原最后 1 字节。然后 i 从 33 递减（`while i>1`）依此逐个字节向前爆破，用命中的字符 `plain = char + plain` 拼回完整 flag。
- **本质**：能任意改写 flag 尾部 + 能拿到「当前 flag」的密文，等于一个逐位置比较的 oracle——只要构造出与真 flag 等价的输入就得到相同密文（固定 key/IV 的确定性 AES：同明文 → 同密文）。
- **说明**：原文未给出服务端 pad/unpad 源码，控制串的具体构造（为何这些 chr(256-i) 串能缩短/加长 flag）未展开，本卡只复述原文结论与脚本流程，故 confidence 标 low。

## 触发条件

- 交互式 AES 服务同时暴露「加密任意串」+「设置/影响 flag 内容（尾部）」+「取 flag 密文」，并用固定 key/IV 的确定性 AES（CBC/ECB）加密。
- pad/unpad 实现可被「设置最后一个字节」的输入影响，从而缩短或加长内部 flag（长度可控）。
- 可见字符集有限，可逐字节枚举。

## 利用步骤

1. 解 POW（sha256，charset `string.printable[:-3]`、4 字符）。
2. `choice=1` 取原 flag 密文记下；初始化 `plain="}"`（已知末字符）与 `i=33`。
3. 循环：`reduceflag(i)` 截短 1 字节后取密文 flag；对 `string.printable[:-4]` 每个字符 `changeflag(char, i-1)` 后取密文 `m`，若 `m==flag` → `plain = char + plain`，`i -= 1`。
4. i 减到 1 后 `plain` 即完整 flag。

## PoC

```python
# 原文脚本骨架（POW/remote 初始化与 getflagenc/setflag/getenc 封装略，见原文）
plain = "}"
flag = getflagenc()

i = 33
while i > 1:
    reduceflag(i)
    flag = getflagenc()
    for char in string.printable[:-4]:
        changeflag(char, i-1)
        m = getflagenc()
        if m == flag:
            plain = char + plain
            i -= 1
            success(plain)
            break
print(plain)

# 两个控制串构造（原文）
def reduceflag(index):
    setflag((256-index-1) * "\x00" + chr(256-index+1))
    setflag((256-index+1) * chr(256-index+1))
def changeflag(char, index):
    setflag((256-index-1) * "\x00" + chr(256-index+1))
    setflag(char + (256-index) * chr(256-index))
```

## 变体与关联

- 关联：[[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]、[[crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery]]、[[crypto-aes-ecb-byte-at-a-time-hidden-suffix-oracle]]（其它「加密/解码 oracle 逐字节恢复」的 AES 卡）。
- 变体：只要能改写明文尾部并能取密文，也可用「前缀相同比较块」思路；CBC 下 key/IV 固定时重构出与原 flag 完全相同的明文即得相同密文。
- 边界：原文未给服务端源码，控制串细节未验证；若服务每次随机 IV 或加随机 padding，密文比对失效；可见字符集外的字节需扩 charset。

## 检测与防御

- 防御：pad/unpad 严格实现（PKCS#7 校验、长度边界检查），不信任用户可控的 padding 控制；不要同时暴露「设置明文」与「加密 flag」两个能力；每次加密用随机 IV/随机化。
- 检测：服务端出现大量只差 1 字节密文比对型的 getflagenc 请求（逐字符枚举）与异常长控制串（含 chr(256-i) 等重复字节）。
