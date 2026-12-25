---
id: crypto-aes-cfb-token-bitflip-null-truncate-admin-forge
title: AES-CFB 加密 token 的比特翻转 + NUL 截断伪造：把 admim 改成 admin、让密码段被 \x00 截成 123456 登录管理员
type: scenario
domain: crypto
path: crypto/aes
technique: aes-cfb-token-bitflip-null-truncation-forge
tags:
- crypto
- aes
- cfb
- bit-flip
- token-forgery
- null-byte
- auth-bypass
- stream-cipher
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:43:24+08:00'
  notes: 已对照原文（含 CFB 明文=密文异或伪随机流 图）与源码核对：全局固定 key/iv 的 AES-CFB、username\0password\x01\x02\x03 格式、admim→admin 翻转、NUL 截断构造 123456、restart 重置与 500 次窗口均与 exp 一致；无比赛名与 source 字段
url: /docs/crypto/aes/crypto-aes-cfb-token-bitflip-null-truncate-admin-forge/
draft: false
kb_aliases:
- CFB 密文翻转伪造 token
- CFB 流模式比特翻转
- \x00 截断伪造 admin
- 加密 token NUL 截断
- Flask 加密 token 伪造
- admim 改 admin
---

## 一句话结论

服务端把 `username\x00password\x01\x02\x03` 用 AES-CFB（全局固定 key/iv）加密成 token 发给客户端，登录时解密、按 `\x00` 分割、检查末尾 `\x01\x02\x03` 后比对用户名密码；由于 CFB 是流模式，翻转密文字节会等量翻转对应明文字节，于是可以把注册用户名 `admim` 翻转成 `admin`，并把密码段某个字节翻成 `\x00` 让分割只保留 `123456`，从而在不知道 key 的情况下伪造出 admin/123456 的合法 token。

## 原理

- **CFB 的流密码性质**：CFB 中每个明文块满足 `P_i = C_i XOR E_K(前一个密文块)`，对密文块内某一字节翻转任意比特，解密后对应明文同一字节的同一比特随之翻转，其余字节不变；代价是同一密文块作为下一块的反馈输入，导致下一块明文变成不可预测的“垃圾”。因此攻击者可以对第一块（或任意块）内明文的任意字节做精确改写。
- **本题的解析结构可被 NUL 利用**：明文格式为 `username\x00password\x01\x02\x03`，服务端 `decrypted.split(b'\x00')` 取第一个字段为用户名、最后一个字段为密码（去掉末 3 字节后缀校验）。注册时用户名禁止包含 `admin`，密码至少 8 位；但 token 明文里用户名/密码只是字节串。
- **伪造用户名**：注册用户名 `admim` + 填充，使第 5 个明文字节 `m` 位于第一块内；翻转对应密文字节，把 `m` 改成 `n`，用户名即变成 `admin`。
- **伪造密码**：密码注册为 `1`*17 + `123456`，登录却要求 `123456`。把密码段中某个 `1` 对应的明文字节翻转成 `\x00`（对控制该字节的密文字节爆破/计算），`split(b'\x00')` 后最后一段就只剩 `123456`；中间的垃圾段落入 `*_` 被丢弃。第一块翻转造成的下一块垃圾字符也可能恰好含 `\x00`，进一步帮助截断——这解释了为何要对相邻字节做 256 次枚举找“能走到 admin 密码校验”的组合。
- **为什么要循环 restart**：服务端注册只开放一次、登录尝试 500 次后耗尽；提供 `restart` 会重置 key/iv/计数。攻击者每轮注册-爆破，失败就 `restart` 再来，直到命中。
- **根因**：加密不等于完整性——没有 MAC/AEAD 的流模式密文可塑；再把可塑明文交给带分隔符的弱解析逻辑，就形成“合法密文下的字段注入”。

## 触发条件

- 会话/令牌使用无认证的流模式加密（CFB/OFB/CTR）或可预测反馈的结构，攻击者能提交任意密文并观察解密后的行为差异。
- 明文使用 `\x00` 等分隔符拼接字段，服务端分割后只对部分字段做校验（如用户名相等、密码相等、后缀固定）。
- 存在多次尝试/重置机制（如本题的 restart 与 500 次窗口），允许对字节做枚举。
- 服务端错误提示可区分（如“Admin login failed” vs “Login failed”），作为爆破 oracle。
- 仅用于授权测试。

## 利用步骤

1. 注册唯一账号，拿到 token；结合响应/源码确认算法为 AES-CFB、key/iv 全局复用、明文格式与分割逻辑。
2. 构造注册用户名（目标名少一个字符 + 填充）与密码（填充 + 目标密码），使目标字段位于可控密文块内。
3. 翻转用户名关键字节：`int(token[2i:2i+2],16) ^ ord(old) ^ ord(new)`，把 `admim` 改成 `admin`。
4. 对密码段目标位置对应字节做 0–255 枚举，观察响应是否从 “Login failed” 变为 “Admin login failed”（说明用户名/后缀已通过），再继续枚举到返回 flag 的组合。
5. 若尝试次数耗尽或 key 刷新，调用 restart 重新开始；重复直到拿到 flag。
6. 记录成功 token 的构造方式，作为“加密无完整性 + NUL 解析”的证据。

## PoC

```python
# 核心字节翻转（偏移按实际明文布局计算）
def flip(token_hex: str, pos: int, old: str, new: str) -> str:
    b = bytes.fromhex(token_hex)
    b = b[:pos] + bytes([b[pos] ^ ord(old) ^ ord(new)]) + b[pos + 1:]
    return b.hex()

# 1) 用户名 admim -> admin（pos 为 m 在明文中的位置，需落在可控块内）
tok = flip(token, 4, 'm', 'n')
# 2) 对密码段目标字节枚举 0..255，使解密后该位置变成 \x00，截断后只保留 123456
for guess in range(256):
    cand = tok[:OFF] + bytes([guess]) + tok[OFF + 1:]
    resp = login(cand.hex(), "123456")
    if "Admin login failed" in resp or "flag" in resp:
        print(guess, resp)
```

原文示例中：`hex(int(token[8:10],16) ^ ord('m') ^ ord('n'))[2:].zfill(2)` 完成 `m→n`；随后对两个位置的字节各枚举 256 次，命中后向服务端提交 `admin`/`123456` 登录拿到 flag。

## 变体与关联

- **CBC 位翻转**：改 IV 控制首块明文，见 [[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]；ECB 分块拼接见 [[crypto-aes-ecb-block-splice-admin-cookie-forgery]]。
- **CFB 无认证延展的另一路线**：已知明文首块时可求出密钥流直接构造任意前缀，见 [[crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect]]；本卡是在“不知道密钥流”的情况下靠比特翻转 + 解析截断伪造，两条路线互补。
- **同族流模式**：CTR/OFB 同样“翻转密文=翻转明文”，但无反馈垃圾块，伪造更直接；若明文按 JSON 解析而非 `\x00` 分割，则需注意引号/括号等结构字符的翻转。
- **NUL 截断类缺陷**：类似字符串截断绕过（如 PHP 空字节、C 字符串截断）本质都是“解析器与校验器对同一字节串的理解不一致”。
- **边界**：如 token 带 HMAC 或使用 GCM/CCM 等 AEAD，本手法不成立；若服务端对明文做长度/结构严格校验，翻转产生的垃圾块也会被发现。

## 检测与防御

- **修复**：令牌改用 AEAD（AES-GCM）或 Encrypt-then-MAC；禁止把可塑密文直接交给分隔符解析；解析时校验字段数量、长度与完整结构，不只检查后缀。
- **检测**：登录接口对同一账号高频提交长度相同但个别字节变化的 token；响应在“用户名错误/密码错误/admin 密码错误”间切换（爆破 oracle）；短时间内多次调用 restart。
- **加固**：令牌一次性、绑定会话与过期时间；限制登录尝试且不区分失败细节；密钥定期轮换并在令牌中带版本。
