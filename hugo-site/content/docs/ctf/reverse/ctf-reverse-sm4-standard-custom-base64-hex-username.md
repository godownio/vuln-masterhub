---
id: ctf-reverse-sm4-standard-custom-base64-hex-username
title: ELF 登录校验 SM4 加密链逆向：用户名转 hex → 标准 SM4（FK/CK 密钥扩展、硬编码 key）→ 大写 hex → 换表 Base64 比较，逆序解出用户名
type: scenario
domain: ctf
path: ctf/reverse
technique: sm4-standard-fk-ck-custom-base64-hex-username-decrypt
tags:
- ctf
- reverse
- sm4
- base64
- custom-alphabet
- hex-encoding
- block-cipher
- elf
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1318
  verified_at: '2026-12-16T01:33:56+08:00'
  notes: 已对照原文与 2 张图核对：sub_4066C0 用户名 8 字节转 16 字符 hex、sub_4018C4 a2=1 分支异或全 0 v15 后调 sub_401362 单块 SM4（CBC 零 IV 单块等价 ECB）、sub_401063 FK=0xA3B1BAC6/0x56AA3350/0x677D9197/0xB27022DC 及 CK 表 qword_406D80、key=0xDA98F1DA312AB753A5703A0BFD290DD6（v17..v32 立即数）、sub_400D87 S-box byte_406C60 与 rol 2/10/18/24 线性变换、sub_4067BD %02X 大写 hex、sub_400AA6 换表 base64 字母表 IJLMNOPKABDEFGHCQRTUVWXSYZbcdefa45789+/6ghjklmnioprstuvqwxz0123y、目标串 RVYtG85NQ9OPHU4uQ8AuFM+MHVVrFMJMR8FuF8WJQ8Y= 均与原文一致；pysm4 截图 num=0xEF468DBAF985B2509C9E200CF3525AB6→0x36323631363437323635373233313332→badrer12 已本地复算链路（hex 解两层的逻辑正确）。dedup 重跑 top 均为 related（最大 0.8861/0.8826），dedup_review 理由成立；无 sources 字段、domain=ctf 与 path 首段一致、无比赛名。原文为 CTF crackme 无组件版本，不设 affected_versions。未验证点：未在本机实跑 pysm4。
url: /docs/ctf/reverse/ctf-reverse-sm4-standard-custom-base64-hex-username/
draft: false
kb_aliases:
- SM4 + 换表 Base64
- 标准 SM4 换表 base64 用户名
- SM4 密钥硬编码 crackme
- 换表 base64 包裹 hex 密文
- SM4 FK CK Sbox 识别
- SM4 逆序解码
---

## 一句话结论

64 位 ELF 的用户名校验链是：8 字节用户名先被转成 16 字符 hex 文本 → 与全 0 向量异或后做标准 SM4 加密（FK/CK/S-box 都是标准表，硬编码 key `0xDA98F1DA312AB753A5703A0BFD290DD6`）→ 密文按 `%02X` 转成 32 字符大写 hex → 再经一张换表 Base64 与常量 `RVYtG85NQ9OPHU4uQ8AuFM+MHVVrFMJMR8FuF8WJQ8Y=` 比较。逆向按「换表 Base64 解码 → hex 解码 → SM4 解密 → 再 hex 解码」顺序求逆，得到用户名 `badrer12`。

## 原理

- **用户名预处理（byte → 2 个 hex 字符）**：`sub_4066C0` 对 8 字节 `username` 取每个字节的高、低 nibble 各转一个 ASCII hex 字符（高 nibble 大于 9 时 `+55` 得大写 `A-F`，低 nibble 大于 9 时 `+7` 得小写 `a-f`），输出 16 字节到 `v13`。所以 SM4 真正的 16 字节明文是用户名的 hex 文本。
- **单块加密调用**：`sub_4018C4(&ctx, 1, 16, &v15, &v13, &v33)` 的 `a2=1` 分支：`out[i] = in[i] ^ prev[i]`（`prev` 即 `v15`，在 main 里被清 0），随后 `sub_401362` 对 16 字节就地做 SM4 块加密，再把 `prev` 更新为密文——CBC 形态，本题只有一块（初始向量全 0）。
- **SM4 轮函数特征（识别依据）**：`sub_401362` 按大端把 16 字节装成 4 个 32 位字，循环 32 轮 `X[i+4] = X[i] ^ T(X[i+1]^X[i+2]^X[i+3]^rk[i])`；`sub_400EE2` 做三轮异或，`sub_400D87` 做 `T = L(tau(x))`：4 次 `sub_400D38` S-box 查表（`byte_406C60`，IDA 里呈现为一张 256 字节「字母表」）后做线性变换 `x ^ rol(x,2) ^ rol(x,10) ^ rol(x,18) ^ rol(x,24)`（反编译里表现为 `<<18|>>14`、`4*x|>>30`、`<<10|>>22`、`<<24|>>8` 四个移位的组合）。
- **密钥扩展**：`sub_401738` → `sub_401063`：`K[0..3] = MK ^ FK`，FK 为 `0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC`（标准 SM4 FK）；再循环 32 轮，用 `qword_406D80` 的 CK 表生成轮密钥。`MK` 来自 main 里逐字节压栈初始化的 16 字节常量（`v17..v32`）：`DA 98 F1 DA 31 2A B7 53 A5 70 3A 0B FD 29 0D D6`，即 `key = 0xDA98F1DA312AB753A5703A0BFD290DD6`。
- **外层两道编码**：
  1. `sub_4067BD` 把 16 字节密文按 `sprintf("%02X", byte)` 转成 32 字符大写 hex 串；
  2. `sub_400AA6` 对 hex 串按标准 Base64 的 4→3 位分组做编码，但索引→字符映射换成 `byte_406C20` 的自定义 64 字符表：`IJLMNOPKABDEFGHCQRTUVWXSYZbcdefa45789+/6ghjklmnioprstuvqwxz0123y`（只有换表，没有索引变换）。输出与常量串 `strcmp`。
- **为什么可逆**：四步都是确定可逆映射：换表 Base64 解码得 32 字符 hex `EF468DBAF985B2509C9E200CF3525AB6` → hex 解码得 16 字节 SM4 密文 → SM4 解密（逆序轮密钥）得 ASCII 串 `6261647265723132` → 再 hex 解码得 `badrer12`。注意明文本身仍是 hex 文本，需要「多解一层 hex」。

## 触发条件

- CTF reverse crackme：程序读取定长用户名（此处 `scanf("%9s")` 取 8 字节）与密码，登录校验用硬编码 key 加密输入并与硬编码密文比较。
- 二进制中存在 SM4 的 FK/CK/S-box 常量（`a3b1bac6 56aa3350 677d9197 b27022dc`、`d6 90 e9 fe ...`），或可见 32 轮、4 字状态、`rol 2/10/18/24` 结构。
- 密文外层不是裸 hex/base64：待比较串含 `=`（换表 Base64 特征）且程序里有一张 64 字符的「字母表」，其中不含按标准顺序排列的 `A-Za-z0-9+/`。
- 密钥以 16 个立即数/栈字节形式硬编码在调用加密前（不是从文件/环境读取）。

## 分析步骤

1. IDA 看 main：定位 16 字节 key 数组、目标串 `RVYtG85N...=`、调用序 `sub_401738 → sub_4018C4 → sub_4067BD → sub_400AA6 → strcmp`。
2. `sub_401063` 里认 FK 常量（`0xA3B1BAC6` 等）与 CK 表 → 标准 SM4 密钥扩展；`sub_400D87` 里认 `rol 2/10/18/24` 与 `byte_406C60` S-box → 标准 SM4 轮函数。确认装字为大端（与标准一致），无需像小端变体那样改写。
3. `sub_4066C0`：确认输入 8 字节 → 16 字符 hex 文本（高 nibble 大写、低 nibble 小写）；这是牌面明文长度 16 的来源。
4. `sub_4018C4`：`a2=1` 分支为「异或上一块 + 块加密」，初始 `v15` 全 0，长度 16 只做一块——等价 ECB、IV=0，直接调用 SM4 解密即可。
5. `sub_4067BD` 确认密文转成大写 hex；`sub_400AA6` 提取换表 Base64 的 64 字符字母表并确认位分组逻辑标准。
6. 写逆序脚本：换表 Base64 解码 → hex 解码 → SM4 解密（key 用第 1 步的 16 字节）→ 得到的 ASCII 串再 hex 解码 → 用户名。
7. 用户名与另一路 VM 校验出的密码一起输入，完成登录。

## PoC

```python
# 1) 换表 Base64 解码：位分组同标准 Base64，仅索引->字符映射换成题目字母表
tab = 'IJLMNOPKABDEFGHCQRTUVWXSYZbcdefa45789+/6ghjklmnioprstuvqwxz0123y'
s = 'RVYtG85NQ9OPHU4uQ8AuFM+MHVVrFMJMR8FuF8WJQ8Y='
idx = [tab.find(c) for c in s if c != '=']
bits = ''.join(format(i, '06b') for i in idx)
ct_hex = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)//8*8, 8)).decode()
print(ct_hex)          # EF468DBAF985B2509C9E200CF3525AB6

# 2) hex 解码 -> SM4 解密（pysm4：num 为密文大端整数，key 为 16 字节大端整数）
from pysm4 import decrypt
key = 0xDA98F1DA312AB753A5703A0BFD290DD6
num = 0xEF468DBAF985B2509C9E200CF3525AB6
a = decrypt(num, key)                     # 0x36323631363437323635373233313332
mid = bytes.fromhex(hex(a)[2:]).decode()  # '6261647265723132'（SM4 明文是用户名的 hex 文本）
print(bytes.fromhex(mid))                 # b'badrer12'
```

## 变体与关联

- **标准 SM4 识别**：[[ctf-reverse-sm4-constant-recognition-little-endian-decrypt]]（同为 FK/CK/Sbox 常量定位；那题的坑是小端装字，本题是标准大端装字）。本题还多出「hex 文本当明文」和「换表 Base64 外层」两处四级解码。
- **换表 Base64**：[[ctf-reverse-base64-table-index-mutation]]（换表 + 索引变换的通用解法）；本题只有换表、无索引变换，直接在题目表里 `find` 索引即可。
- **魔改 SM4 变体**：[[ctf-reverse-custom-sm4-24round-native-so-decrypt]]（24 轮 + 自定义表）、[[ctf-reverse-sm4-round-extra-xor-tea-delta-rawfile-image]]（轮函数额外异或 delta）、[[ctf-reverse-go-modified-sm4-fk-mask-key-derivation]]（FK 被掩码）、[[ctf-reverse-sm4-masked-sbox-ck-xor-mask-native-so-decrypt]]（S-box/CK 整体 XOR 掩码）；本题全部为标准表，套公开库即可。
- **外层编码变体**：hex→base64 两层以上时容易漏掉「解出的明文仍是 hex 字符串」这一步，可用可打印性/再次 `bytes.fromhex` 快速判断。
- **同题密码部分**：[[ctf-reverse-vm-bytecode-push-pop-xor-accumulator-password]]（自定义 VM 对 6 字节密码做 XOR 累加器判零）。

## 检测与防御

- **CTF/分析侧**：看到 256 字节 S 盒 + 32 轮 + `rol 2/10/18/24` 即按 SM4 处理；先剥离外层编码（hex / base64 / 换表 base64）再解块加密，并逐层确认是否还有二次 hex。
- **真实产品侧**：源码中硬编码对称密钥（固定 key 的 SM4、ECB/CBC 零 IV）属密钥管理缺陷，二进制泄露即全量离线可解；应使用 KDF 按设备/会话派生密钥、AEAD 模式校验完整性。
- **代码特征**：`a3b1bac6`、`00070e15`、S-box 首字节 `d6 90 e9 fe` 是 SM4 的静态指纹；换表 Base64 的 64 字符表是「自定义字母表」静态特征，但只是编码混淆、并非安全边界。
