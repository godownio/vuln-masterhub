---
id: ctf-reverse-exec-multilayer-base-segmented-rc4-keystream-plus2
title: exec 多层 base 编码源码还原 + 分段 RC4：密钥流先加 2 再异或且每段重置状态
type: scenario
domain: ctf
path: ctf/reverse
technique: exec-multilayer-base-segmented-rc4-plus2
tags:
- ctf
- reverse
- python
- exec
- base-encoding
- rc4
- stream-cipher
- segmentation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:27:35+08:00'
  notes: 已对照原文全文与30张图核对：多层b85/a85/b32/b64手工解码脚本、最终源码KSA/PRGA标准而合并为k^(keystream+2)、输入偶数长度断言后E(L,2)分两段各建RC4加密、两段hex密文分别解出flag前后半段并拼接，均与图文一致；卡内无比赛名与原始flag；未在本机执行样本
url: /docs/ctf/reverse/ctf-reverse-exec-multilayer-base-segmented-rc4-keystream-plus2/
draft: false
kb_aliases:
- 多层 base 编码 exec
- RC4 密钥流加 2
- 分段 RC4
- 每段重置 keystream
- b85 a85 b32 b64 链
---

## 一句话结论

样本把 Python 校验源码经过多层不同的 base 编码（base64/base85/base32 等）后交给 `exec`，当最终源码过大导致 `exec` 实际跑不起来时，按层手工解码即可拿到源码；源码里是 RC4 变体——PRGA 输出先加 2 再与明文异或（`c = p ^ (k + 2)`），且输入被切成两段、每段独立初始化 RC4 加密，所以解密必须对每段重置一次 keystream 再逐段解。

## 原理

- **多层 base + exec**：外层程序把一段字符串逐层用不同 base 编码后 `exec`（或逐层 `exec(baseXXdecode(...))`）。不同层的编码器不同（示例链里出现 b64、b85/a85、b32），解码顺序必须由外向内、且要选中正确的解码器——上一层解码结果若不是下一层的合法编码（报错/不可打印），说明层序或解码器选错了。
- **最终源码过大**：多层编码后字符串体积膨胀，最终源码的长度超过解释器/样本处理能力时，程序本身走不到正常校验分支；这也提示分析者不要执着于动态跑通，直接手工逐层解码拿源码更快。
- **RC4 变体**：最终源码实现标准 KSA（`S=range(256)`、`j=(j+S[i]+key[i%len])%256` 交换）与标准 PRGA（`i=(i+1)%256`、`j=(j+S[i])%256`、输出 `S[(S[i]+S[j])%256]`），唯一魔改在合并步骤：`n.append(k ^ next(z) + 2)`。按 Python 运算符优先级等价于 `k ^ (next(z) + 2)`，即密文 = 明文 ^ (密钥流字节 + 2)；解密只需重复同一运算（异或自逆），但必须先把密钥流字节加 2。
- **分段且重置**：输入 `L` 先断言长度为偶数，再 `E(L, 2)` 均分成两段；对每段分别调用 `N(key, part)`。`N` 内部重新做 KSA 并新建 PRGA 生成器，因此两段共用同一 key 但**各自从 `i=j=0` 重新生成密钥流**。比较值是两段密文的 hex 字符串。若解密时用一个 RC4 实例连续处理两段（不重置），第二段的密钥流会错位，解不出明文。
- **为什么容易踩坑**：把 `k ^ next(z) + 2` 误读成 `(k ^ next(z)) + 2` 会得到乱码；用标准 RC4 解密（不 +2）同样乱码；忽略分段重置则会只解对第一段；从外层往里解码时若跳过一层，最终源码就不完整。

## 触发条件

- 样本入口对字符串执行 `exec`/`eval`，字符串由多层 base 编码构成（可通过特征字符集判断：base64 的 `+/=`、base85 的 `~!@` 等）。
- 层层解码后得到可读的 Python 源码；若样本因源码过大无法正常执行，需要纯手工解码。
- 源码中的流密码具备 RC4 KSA/PRGA 结构，但合并步骤是加法/减法/异或常量的变体。
- 输入被分段处理，每段独立加密（比较两个独立的密文/hex 常量）。

## 利用步骤

1. 从二进制/脚本中提取最外层的编码字符串，按字符集和长度判断编码类型（b64/b85/a85/b32）。
2. 逐层解码：每解一层检查结果是否是下一层的合法编码/可打印源码；直到出现 `def`/`import`/`assert` 等 Python 语法结构。
3. 审阅最终源码：识别 RC4 的 KSA/PRGA，记录合并步骤的变体（本例 `^ (keystream + 2)`）、key、分段方式和两段密文。
4. 按源码等价实现解密：每段新建 RC4（重新 KSA、PRGA 从零开始），逐字节 `p = c ^ (k + 2)`；两段结果拼接。
5. 按源码中的长度/前缀断言（如偶数长度、`flag{` 前缀）验证明文。

## PoC

```python
class RC4:
    def __init__(self, key):
        self.key = key
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + self.key[i % len(self.key)]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]

    def keystream(self):
        i = j = 0
        while True:
            i = (i + 1) % 256
            j = (j + self.S[i]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]
            yield self.S[(self.S[i] + self.S[j]) % 256]

    def decrypt(self, ciphertext: bytes) -> bytes:
        ks = self.keystream()
        return bytes(c ^ (next(ks) + 2) for c in ciphertext)  # 与源码 k ^ (next(z)+2) 等价

key = b"v3ry_s3cr3t_p@ssw0rd"
part1 = bytes.fromhex("<第一段 hex 密文>")
part2 = bytes.fromhex("<第二段 hex 密文>")

# 每段都用新的 RC4 实例（重新 KSA，PRGA 归零）
plain = RC4(key).decrypt(part1) + RC4(key).decrypt(part2)
print(plain)
```

多层 base 解码示意（顺序以实际层为准）：

```python
import base64
data = open("challN.txt", "rb").read()
data = base64.b85decode(data)   # 外到内逐层替换为实际编码器
data = base64.a85decode(data)
data = base64.b32decode(data)
print(data.decode())
```

## 变体与关联

- 合并步骤变体：`c = p ^ (k + const)`（本卡）、`c = (p - k) & 0xFF`（加法 RC4）、`c = p ^ (k ^ const)`（密钥流异或常量）等，互逆方式各不相同，见 [[ctf-reverse-upx-magic-rc4-addition-decrypt]]、[[ctf-reverse-modified-rc4-keytable-subtract-xor]]、[[ctf-reverse-modified-rc4-const-xor-pcap-key-multifile]]。
- 分段变体：按长度均分、按固定块长分段、每段独立 KSA（本卡）或连续复用同一密钥流；判断依据是加密函数是否在每段调用时重建状态。
- 载体变体：多层 base 编码后可换成 marshal/zip/pyarmor 等打包，参见 [[ctf-reverse-pyinstaller-marshal-btea-xxtea-decrypt]]、[[ctf-reverse-brotli-embedded-js-rc4-xtea-xor]]。
- 边界：若合并步骤含不可逆运算（取模丢位、压缩），需爆破或约束求解；若分段间存在链式依赖（前段密文参与后段密钥），不能独立解密。

## 检测与防御

- 检测（分析视角）：入口 `exec`/`eval` + 多层 base 字符串、RC4 结构中合并步骤为非异或变体、两段独立密文，是典型特征；优先纯静态逐层解码，避免触发样本逻辑。
- 防御（实现视角）：不要用可逆流密码变体 + 分段比较代替签名；使用标准算法与密钥派生，密钥不要硬编码在源码中。
- 安全注意：解析不可信样本的编码字符串时，在隔离环境进行，不要直接 `exec` 解出的源码。
