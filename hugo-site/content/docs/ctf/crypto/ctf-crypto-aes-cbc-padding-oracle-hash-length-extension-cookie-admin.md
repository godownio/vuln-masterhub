---
id: ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin
title: AES-CBC 密钥哈希 cookie 服务：padding oracle 区分 Invalid padding/Invalid hash + hashpump 长度扩展追加 ;admin:1，借重复键后者覆盖前者伪造管理员
type: scenario
domain: ctf
path: ctf/crypto
technique: cbc-padding-oracle-hash-length-extension-duplicate-key-cookie
tags:
- ctf
- crypto
- aes-cbc
- padding-oracle
- hash-length-extension
- sha1
- hashpump
- cookie
- duplicate-key
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1319
  verified_at: '2026-12-16T13:42:52+08:00'
  notes: 已对照原文全文与3张截图核对：服务端解密→unpad(Invalid padding)→is_valid_hash(Invalid hash)→kv 解析重复键后者覆盖前者流程、hashpumpy 长度扩展追加 ;admin:1、padding oracle 以响应是否含 Invalid padding 判命中、脚本 pos/currIndex 循环与 midval=(16-currIndex)^iv[currIndex] 逻辑均与原文一致。原文未点名哈希算法，卡片按 hv_hex_len=40(20字节) 推断 SHA1 并已注明；原文脚本远程地址已去标识化；未复测。
url: /docs/ctf/crypto/ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin/
draft: false
kb_aliases:
- padding oracle + 长度扩展组合
- hashpump 伪造 cookie
- hashpumpy 长度扩展
- CBC padding oracle 加密伪造
- 重复键覆盖 admin
- cookie 哈希长度扩展
---

## 一句话结论

服务端把 AES-CBC 加密的登录 cookie 与一段哈希一起交给用户：输入 hex → 解密 → 去填充（失败打印 `Invalid padding`）→ 校验哈希（失败打印 `Invalid hash`）→ 按 `k:v;` 解析 cookie 且**重复键后者覆盖前者**（`info[b"admin"] == b"1"` 即出 flag）。攻击者先用 hashpump 对哈希做长度扩展，在已知明文 cookie 后追加 `;admin:1` 得到合法新哈希；再用 padding oracle（`Invalid padding` 与其他错误可区分）逐块恢复 `D_K(C)` 并重加密出「明文为扩展后 cookie」的伪造密文（未知 key 也可），最后提交伪造 cookie 通过校验拿到 admin。

## 原理

- **服务端流程**：`data = unhexlify(输入)` 切成 `iv(16) || cookie_padded_encrypted || hv(40 hex 字符 = 20 字节)`；`Cipher(AES(key), CBC(iv))` 解密后 `unpad(cookie_padded)`，失败打印 `Invalid padding`；`is_valid_hash(cookie, hv)` 失败打印 `Invalid hash`；随后 `for _ in cookie.split(b";"): k, v = _.split(b":")` 填 dict `info[k] = v`，`info[b"admin"] == b"1"` 时打印 flag。两处错误提示不同 → 经典 padding oracle：只要 unpad 通过，哈希对错不影响判据。
- **哈希可长度扩展**：`is_valid_hash` 是 secret 前缀哈希（对 `cookie` 的带密钥摘要，20 字节 → SHA1 类；原文未点名算法，由 hv 为 40 hex 推断）。攻击者不知道 secret，但可用 `hashpump/hashpumpy` 以原哈希为初始状态、按 `key_len + len(cookie)` 构造 SHA1 glue padding 并追加 `;admin:1`，得到对 `secret || cookie || glue_padding || ;admin:1` 的合法摘要（脚本里 key_len 传 `iv_len=16`，即猜 secret 长 16 字节）。
- **重复键覆盖**：原 cookie 为 `admin:0;username:abcde;password:abcde`，扩展后在末尾追加 `;admin:1`；中间夹着 SHA1 padding 的 `\x80\x00...` 字节，被 `split(b";")` 归入前一段 value，不影响解析；dict 赋值后出现的 `admin:1` 覆盖前面的 `admin:0`，满足 `info[b"admin"] == b"1"`。
- **为什么还需要 padding oracle**：长度扩展改的是明文（cookie），密文仍需能被服务端解成新明文。攻击者不知道 key，但可令新密文块的「前一块 = midval XOR 目标明文块」从后往前拼出任意明文的密文：先逐字节爆破得到每块的中间值 `midval = D_K(C)`（unpad 能通过时 `midval[i] = (pad_len) XOR iv[i]`，用 `Invalid padding` 与否做判断），再合成新密文（首块即新 IV）。
- **脚本要点**：先连服务端用 `abcde/abcde` 注册拿到真实 cookie 的 hex（按 `iv_len=16`、`hv_hex_len=40` 切片，已知明文格式）；`hashpumpy.hashpump(hv_hex, orgCookie, ';admin:1', iv_len)` 得 fakeHash/fakeCookie（unhexlify 后 padding 到 64 字节）；随后 `for pos in range(64+16, 16, -16)` 从最后一块往前，每块从 `currIndex=15` 到 0 爆破 `iv[currIndex]` 0..255，发送 `hexlify(iv + curr + fakeHash)`，响应不含 `Invalid padding` 即命中，`midval[currIndex] = (16 - currIndex) ^ iv[currIndex]`，整块解完后 `dummy[上一块] = midval XOR 目标明文块`；最终发 `hexlify(dummy + fakeHash)`。

## 触发条件

- 服务端对同一份 AES-CBC 密文的解密错误可区分：padding 非法 与 哈希/内容非法 给出不同提示（或时序/计数差异）；
- 完整性校验为「secret 前缀哈希（`H(secret || data)`）」且哈希随数据一起提交，允许长度扩展；
- cookie/参数解析不校验重复键、后者覆盖前者；
- 攻击者能获得一份合法的「已知明文结构」cookie（如注册后服务端回显的 cookie 十六进制）。

## 利用步骤

1. 正常注册/登录获取一份 cookie hex，摸清切分与明文格式（`admin:0;username:...;password:...`，`;`/`:` 分隔）。
2. 用 `hashpumpy.hashpump(hv_hex, orgCookie, ';admin:1', key_len)` 做长度扩展，得到 fakeHash（新摘要）与 fakeCookie（含 glue padding 与追加字段的扩展明文；key_len 可试常见值，本例 16）。
3. 把 fakeCookie 补到 16 字节边界，用 padding oracle 对其逐块求 `D_K(C)`（从最后一块往前，每块从末字节往前爆破 256 次，以响应是否 `Invalid padding` 判命中，`midval[i] = pad_len XOR iv[i]`）。
4. 从后往前合成新密文：`新前一块 = midval XOR 该位置期望明文块`（首块即新 IV），拼出完整伪造密文 + fakeHash。
5. 提交 `hexlify(伪造密文 + fakeHash)`，服务端解密、unpad 通过、哈希通过，解析到 `admin:1` → 打印 flag。
6. 原文脚本用 `remotecli` 远程逐次喂 oracle，耗时约 `字节数 × 256` 次请求（import tqdm 显示进度）。

## PoC

```python
# 原文脚本关键调用（地址已去标识化）
orgCookie = 'admin:0;username:abcde;password:abcde'
fakeHash, fakeCookie = hashpumpy.hashpump(hv_hex, orgCookie, ';admin:1', iv_len)
fakeHash = bytearray(unhexlify(fakeHash)); fakeCookie = padding(fakeCookie)
dummy = bytearray(len(fakeCookie) + 16)            # iv + cookie + 预留
for pos in range(64 + 16, 16, -iv_len):            # 从最后一块向前逐块求解
    curr = dummy[pos - iv_len:pos]
    for currIndex in range(0, iv_len)[::-1]:       # 每块从末字节向前
        for i in range(0, 256):
            iv[currIndex] = i
            cli.sendLine(hexlify(iv + curr + fakeHash))
            res = cli.recvline(); cli.recvline()
            if "Invalid padding" not in res:
                midval[currIndex] = (16 - currIndex) ^ iv[currIndex]
                if currIndex == 0:
                    tmp = xor(midval, fakeCookie[pos - iv_len*2:pos - iv_len])
                    dummy[pos - iv_len*2:pos - iv_len] = tmp
                iv = addIvLastByte(iv, currIndex, midval)
                break
cli.sendLine(hexlify(dummy + fakeHash))
```

说明：PoC 按原文脚本整理（远程地址、flag 等已去除）；原文在真实服务上跑通并打印 flag，本会话未复测。哈希算法原文未点名，按 40 hex=20 字节推断为 SHA1。

## 变体与关联

- 关联卡：[[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]（padding oracle 当加密机逐块反推中间值）、[[crypto-aes-cbc-padding-oracle-certificate-service]]、[[crypto-hash-sha256-length-extension-append-field]] / [[crypto-hash-md5-length-extension-password-forge-admin]]（secret 前缀哈希长度扩展）。
- 本卡新意：**长度扩展 + padding oracle 串联** 且借解析层「重复键后者覆盖前者」把扩展内容变成 admin:1；两处缺陷缺一不可（不扩展哈希不过、不 oracle 密文伪造不出）。
- 变体：若哈希改为 HMAC 或先加密再 MAC（Encrypt-then-MAC）则长度扩展不成立；若服务端校验重复键或统一错误提示则此链断。

## 检测与防御

- 用 AEAD（AES-GCM）或 Encrypt-then-MAC（HMAC-SHA256）替代「CBC + secret 前缀哈希」；
- padding 错误与其他校验错误统一提示、常量时间处理，消除 padding oracle；
- 解析 cookie/参数时拒绝重复键或明确报错；
- 不要用 `H(secret || message)` 作为完整性校验。
