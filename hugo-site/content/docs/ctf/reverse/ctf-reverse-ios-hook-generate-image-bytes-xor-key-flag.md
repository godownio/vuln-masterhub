---
id: ctf-reverse-ios-hook-generate-image-bytes-xor-key-flag
title: iOS CrackMe：deb 内 dylib Hook generate 生成比较串，静态还原「图片字节→奇数位十六进制→XOR 表」，再按逐字符异或+5 反推 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: ios-hook-generate-image-xor-flag-recover
tags:
- ctf
- reverse
- ios
- macho
- dylib
- hook
- xor
- crackme
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:36:22+08:00'
  notes: 已对照原文与图23/24/25/26/27/28/29/30/31/32核对：viewDidLoad 中 self->pd=[Hang generate] 且 fg=[pd isEqualToString:2333333333333]^1；deb 内 tweak.dylib 以 MSHookMessageEx 替换 Hang.generate；hook 实现读 flag_in_secret_.jpg 前32字节取奇数位16字节转hex、前16 hex字符 XOR byte_7FA0（0x06,0x41,0x3A,0x07,0x59,0x55,0x04,0x45,0x6B,0x5E,0x5F,0x01,0x5B,0x6E,0x58,0x4B）、后16字符拼接；LLDB 实测 pd=by_7he0s_ho0k_ls4800e1647866004d；key 数组 16 值与图31/原文一致（112,16,86,72,33,115,9,12,9,16,10,10,8,8,19,82）；按 (pd^input)+5==key 反推得 by_7he0s_ho0k_ls_3asy_23333333:) 并 flag{} 包裹，与原文最终 flag 一致；无 sources/URL/作者残留，path ctf/reverse 合法，无版本区间未设 affected_versions 正确。未实机运行 dylib。
url: /docs/ctf/reverse/ctf-reverse-ios-hook-generate-image-bytes-xor-key-flag/
draft: false
kb_aliases:
- generate 方法 Hook
- MSHookMessageEx dylib
- flag_in_secret_.jpg
- byte_7FA0 XOR 表
- password/plain/pd 校验
---

## 一句话结论

iOS CrackMe 的校验函数比较 `self->password`（输入，32 位）与 `self->plain`，并要求 `self->fg=1`；正常路径里 `self->pd` 被 `viewDidLoad` 置成短串无法满足前 16 位比较，而 deb 包里的 dylib 用 `MSHookMessageEx` 改写了 `generate` 方法——静态分析该 dylib 的 hook 逻辑：读图片 `flag_in_secret_.jpg` 前 32 字节、取奇数位 16 字节转十六进制，前 16 个 hex 字符与固定表 `byte_7FA0` 逐字节 XOR、后 16 字符原样拼接，得到比较串 `by_7he0s_ho0k_ls` + `4800e1647866004d`；再按校验规则 `(pd[i] XOR input[i]) + 5 == key[i]` 反推，即可还原 `flag{by_7he0s_ho0k_ls_3asy_23333333:)}`。

## 原理

- **入口定位**：ipa 改后缀解压，取 `Payload/*.app` 下 Mach-O 二进制进 IDA；`main` 通常无信息，按字符串（"flag{"、错误提示等）交叉引用定位关键校验函数。
- **校验逻辑**：函数先比较输入 `password` 与 `plain`，二者相等且 `fg==0` 时提示 "Sorry, you missed the flag!"；`plain` 在 `init/viewDidLoad` 中从 `secret.txt` 读出并 base64 解码。`fg` 为真后进入两段检查：输入的**前 16 位**必须与 `self->pd` 的前 16 位相同；**后 16 位**满足 `((pd[i] ^ input[i]) + 5) == key[i]`（`key` 为对象数组的 intValue）。
- **矛盾点**：要让 `fg=1`，`viewDidLoad` 里 `self->pd` 只能等于 `2333333333333`（不足 16 位），与校验要求冲突——说明 `pd` 在运行时由别处改写。
- **dylib Hook**：deb 包里的动态库 hook 了 `generate` 方法（`MSHookMessageEx` 替换 IMP），`pd` 由 `generate` 生成；有越狱环境可把 dylib 放到 `/Library/MobileSubstrate/DynamicLibraries/` 让进程加载，否则直接静态分析 dylib 中的 `generate`。
- **generate 算法（本题核心）**：读取图片 `flag_in_secret_.jpg` 前 32 字节，取**下标为奇数**的 16 个字节转成 32 字符十六进制串；前 16 个 hex 字符逐位与固定表 `byte_7FA0` XOR 得到变换串，后 16 个 hex 字符原样保留，拼接后即为 `pd`（前 16 位 `by_7he0s_ho0k_ls`、后 16 位 `4800e1647866004d`）。
- **反推 flag**：对后 16 位，由 `(pd[i] ^ input[i]) + 5 = key[i]` 得 `input[i] = (key[i] - 5) ^ pd[i]`；`key` 数组直接从二进制/转储中读出（本题 16 个值：112,16,86,72,33,115,9,12,9,16,10,10,8,8,19,82），逐位还原后与第 1 段拼接即得 flag。

## 触发条件

- 目标为 iOS crackme/CTF 题，校验逻辑位于 Mach-O 二进制的 Objective-C 方法中，比较串由 deb 内 dylib hook 的方法生成。
- 无越狱环境时需具备 dylib 静态分析能力（IDA/Hopper 反编译 ARM64）。
- 能从题面/二进制拿到 `flag_in_secret_.jpg` 等资源文件、`byte_7FA0` 表与 `key` 数组。

## 利用步骤

1. ipa 解压取 `Payload/*.app` 二进制，strings + 交叉引用定位校验函数，识别 `password/plain/pd/fg` 的判定逻辑。
2. 在 `viewDidLoad/init` 找到 `plain` 来源（`secret.txt` → base64），确认前 16 位与后 16 位两段校验及 `(pd[i]^input[i])+5==key[i]` 规则。
3. 发现正常路径无法令 `fg=1` 后，检查 deb 的 dylib：定位 `MSHookMessageEx` 与 `generate` 的替换实现。
4. 静态还原 `generate`：读图片前 32 字节 → 奇数下标 16 字节 → hex 串 → 前 16 hex 字符 XOR `byte_7FA0` → 拼后 16 hex 字符，得到 `pd`。
5. 按 `input[i]=(key[i]-5)^pd[i]` 反推后 16 位，与前 16 位拼接、套上 `flag{}`。

## PoC

```python
# 1) 还原 generate 生成的比较串 pd
byte_7FA0 = [0x06,0x41,0x3A,0x07,0x59,0x55,0x04,0x45,
             0x6B,0x5E,0x5F,0x01,0x5B,0x6E,0x58,0x4B]
def generate_custom_string(path):
    data = open(path, "rb").read(32)
    filtered = [data[i] for i in range(1, 32, 2)]
    hex_str = ''.join(f'{b:02x}' for b in filtered)
    transformed = ''.join(chr(byte_7FA0[i] ^ ord(hex_str[i])) for i in range(16))
    return transformed + hex_str[16:]
print(generate_custom_string("flag_in_secret_.jpg"))
# by_7he0s_ho0k_ls4800e1647866004d

# 2) 按 (pd[i]^input[i])+5==key[i] 反推后 16 位
p1 = 'by_7he0s_ho0k_ls'
pd = '4800e1647866004d'
key = [112,16,86,72,33,115,9,12,9,16,10,10,8,8,19,82]
tmp = ''.join(chr((key[i]-5) ^ ord(pd[i])) for i in range(len(key)))
print(p1 + tmp)
# by_7he0s_ho0k_ls_3asy_23333333:)
# flag{by_7he0s_ho0k_ls_3asy_23333333:)}
```

## 变体与关联

- 变体：有越狱环境时可把 deb 内 dylib 放入 `/Library/MobileSubstrate/DynamicLibraries/` 直接让程序加载，动态调试 hook 后的 `generate` 返回值，省去静态还原。
- 变体：资源文件不一定是 jpg，凡「读固定偏移字节 + 位运算/查表」生成比较串的 hook 均可按同一思路（先还原生成算法，再逆校验规则）。
- 关联：[[ctf-reverse-ios-cccrypt-aes-xor-masked-key-iv]]（iOS CrackMe 中 CCCrypt + key/iv XOR 掩码的另一条还原链）；[[ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip]]（Android 侧资源字节派生密钥的同类思路）。
- 边界：dylib 被加壳/混淆、`byte_7FA0` 或 `key` 数组运行时才解密、或校验依赖设备环境时，需要动态调试配合。

## 检测与防御

- 检测（出题/防护视角）：比较串不要由可静态还原的资源字节派生；hook 生成逻辑需配合加壳/混淆或运行时解密，避免仅靠静态分析即可还原；关键常量（XOR 表/key 数组）应运行时生成。
- 防御：iOS 应用对敏感校验使用服务端验证或 Secure Enclave/Keychain，避免本地硬编码比较串；对 dylib 注入（MobileSubstrate）做越狱检测与完整性校验。
