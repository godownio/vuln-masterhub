---
id: ctf-crypto-custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce
title: 自定义 S 盒分组密码 unpad 只按末字节切片且不验填充：追加到 256 字节免填充控末字节截断状态，再用加密预言机从尾到头逐字节密文比对爆破 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce
tags:
- ctf
- crypto
- custom-cipher
- sbox
- padding
- unpadding
- oracle
- bruteforce
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:51:19+08:00'
  notes: 已对照原文代码与截图 img/03 核对：pad/unpad 源码、256 字节免填充、unpad 仅按末字节切片、choice1/choice2 状态机、a=222 个 a+chr(224+i)、逐字节密文比对爆破、i=32 时 chr(256) ValueError 中断与 success 输出均与原文一致；卡片不含赛事名/题名/flag 内容。
url: /docs/ctf/crypto/ctf-crypto-custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce/
draft: false
kb_aliases:
- unpad 不校验填充
- 末字节决定截断长度
- 追加到 256 字节免 padding
- 加密当前 flag 预言机
- 密文一致逐字节爆破 flag
- 自定义 256 字节 S 盒
- chr(256-len(s)) padding
---

## 一句话结论

一个自定义的 256 字节 S 盒置换“分组密码”中，`pad` 在输入恰好 256 字节时不补任何字节，而 `unpad` 只用最后一个字节 `ord(ret[-1])` 作切片长度、不校验填充：向服务端“给当前 flag 追加数据”的接口先追加 223 字节凑满 256（控制末字节为 224+i）再追加一次，就能让状态被截成真正 flag 的前缀；随后用“加密当前 flag”接口与原 flag 密文逐字节比对，从尾到头恢复完整 flag。

## 原理

- **题目的 pad/unpad**（原文代码）：
  ```python
  def pad(self, s):
      s += (256 - len(s)) * chr(256 - len(s))   # 恰好 256 字节时 0 填充，不补任何字节
      ret = ['\x00'] * 256
      for index, pos in enumerate(self.s_box):
          ret[pos] = s[index]
      return ''.join(ret)                        # 256 字节 S 盒置换块

  def unpad(self, s):
      ret = ['\x00'] * 256
      for index, pos in enumerate(self.invs_box):
          ret[pos] = s[index]                    # 逆 S 盒还原 256 字节
      return ''.join(ret[0:-ord(ret[-1])])       # 只看末字节，不校验填充字节是否全等
  ```
- **缺陷一**：正常 `PKCS#7` 式填充会永远追加 1..block 字节；这里 `len(s)==256` 时追加 0 字节，末字节变成攻击者可控的数据字节。
- **缺陷二**：`unpad` 不做合法性检查（不看 `1 <= k <= 256`、不验证前 k 字节都等于 k），切片长度完全由（攻击者可控的）末字节决定，可以截掉任意 1..255 字节，得到任意前缀。
- **状态机**：服务端维护“当前 flag 状态” = `pad(明文) ` 经 S 盒后的 256 字节块，并暴露两类操作：`choice1` 加密当前状态（固定未知密钥的“加密预言机”，可与初始 `flag_enc` 比较密文）、`choice2(x)` 先 `unpad` 当前状态还原明文、追加 `x`、再 `pad` + S 盒存回。
- **利用**：初始明文 `flag` 长 33 字节。`choice2(a)`，`a` 为 222 个 `a` + `chr(224)`（共 223 字节）：`unpad(原状态)=flag`（33 字节），`flag + a` 恰为 256 字节 → 不填充，末字节为 `chr(224)`。接着 `choice2(c)`：`unpad` 去掉 224 字节 → 明文只剩前 32 字节 `flag[:32]`，追加候选字符 `c` 后 `pad` 回 256 字节状态。此时 `choice1()` 与最初的 `flag_enc` 相等，当且仅当 `c == flag[32]`。
- **迭代**：下一轮 `a` 末字节改为 `chr(225)`，`unpad` 去掉 225 字节 → 剩 31 字节 `flag[:31]`，再追加 `c + 已恢复的后缀` 凑足 33 字节，密文相同即候选正确。截断长度 224+i、剩余前缀 32−i，每轮从右向左多恢复 1 字节。

## 触发条件

- 服务端暴露“加密当前 flag 状态”的接口（`choice1`）和“把用户输入追加到当前 flag 后面并重走 逆S盒/unpad/追加/pad/S盒”的接口（`choice2`）；
- `pad` 在长度恰为 256 时不再补填充字节；`unpad` 只按末字节切片、不验证填充；
- 加密为确定性（固定密钥/无随机 IV），同一明文块密文可比较；
- 攻击者知道 flag 总长度（原文 33 字节）。

## 利用步骤

1. 取 `flag_enc = choice1()` 作为目标密文（初始状态的加密）。
2. `flag = ""`；对 `i = 0..31`：
   - `a = 'a'*222 + chr(224 + i)`（223 字节，末字节 `224+i`）；
   - 对候选 `c ∈ string.printable`：`choice2(a)` → `choice2(c + flag)` → 若 `choice1() == flag_enc`，则 `flag = c + flag`，跳出；否则继续枚举。
3. 循环结束后 `flag` 为原 flag 的后 32 字节（`i=32` 时需 `chr(256)` 越界，故最后一字节需按已知前缀如 `flag{` 补全/猜测）。
4. 原文实测逐字节恢复成功，得到除首字符外的 32 字节（`flag{…}` 去掉开头的 `f`），首字符按已知格式前缀补全即完整 flag。

## PoC

```python
# 服务端状态: self.flag = pad(明文) 经 S 盒后的 256 字节块
# choice1(): 加密当前 self.flag  -> 密文
# choice2(x): self.flag = 经S盒(pad(unpad(逆S盒(self.flag)) + x))
flag_enc = choice1()                 # 初始 flag 的加密结果
flag = ""
for i in range(32):                  # 原文 range(33)：第 33 轮 chr(256) 越界
    a = 'a' * 222 + chr(224 + i)     # 223 字节，凑满 256 并控制 unpad 截断长度=224+i
    for c in string.printable:
        choice2(a)                   # 免填充，状态末字节=chr(224+i)
        choice2(c + flag)            # unpad 截掉 224+i 字节 -> 剩 flag[:32-i]，追加 候选+已恢复后缀
        if choice1() == flag_enc:    # 密文与原 flag 相同 -> c 正确
            flag = c + flag
            break
```

（脚本共 33 个字符的 flag 在 `i=0` 时恢复最后 1 字节，`i=31` 时恢复 `flag[1]`，`i=32` 需截 256 字节不可行而中断。）

## 变体与关联

- **变体**：若 `unpad` 校验了 `k` 的范围但仍不校验填充字节，可构造“填充字节部分相等”的截断；若 `pad` 正常总补填充块，则改用“错位/长度字段”类缺陷；若加密带随机 IV/随机密钥，则把“密文相等”改为“解密后明文结构/长度可区分”的 oracle。
- **关联**：[[crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery]]（同为“加密当前状态”预言机类块密码题目）；[[ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse]]（同为加密/解密 oracle 泄露状态的 CTF 密码题）。

## 检测与防御

- `unpad` 必须校验 `1 <= k <= block_size` 且所有 `k` 个填充字节都等于 `k`（常量时间比较更好）；不要仅凭末字节切片。
- `pad` 应总是追加一整块填充（如 PKCS#7 至少 1 字节，`k = block_size - len(s) % block_size`），杜绝“满块不填充”。
- 不要向攻击者暴露“加密/追加当前秘密状态”的预言机；如需加密比较，使用带认证的加密（AEAD）并加随机化，防止密文等值比较与状态可被可控截断。
