---
id: mobile-harmony-hap-resources-index-secret-md5
title: 鸿蒙 HAP 逆向：resources.index 明文资源串提取 secret 哈希，MD5 反查与拼接校验还原 Flag
type: scenario
domain: mobile
path: mobile/harmony
technique: harmony-resources-index-secret-md5
tags:
- harmonyos
- hap
- resources-index
- restool
- secret
- md5
- reverse
- credential
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:23:30+08:00'
  notes: 已对照原文与图 42-44 核对：aboutToAppear 中 resourceManager.getStringSync 取 storedHash、resources.index 明文中可见 16f85293e920fd49eda6bf0df98bfd33 与 secret 字段、cmd5 反查 goodgood、Flag{md5(goodgood+hash)} 得 ee51e080d1db85f9927fe87aa92267bb 均与原文一致；与既有 HAP ABC/SM4 类卡载体与算法不同，独立成立。
url: /docs/mobile/harmony/mobile-harmony-hap-resources-index-secret-md5/
draft: false
kb_aliases:
- HarmonyOS resources.index 提取
- 鸿蒙 HAP secret 字段
- resourceManager.getStringSync 逆向
- 鸿蒙 MD5 校验口令
- resources.index 明文哈希
---

## 一句话结论

鸿蒙（HarmonyOS）HAP 包的 `resources.index` 是 restool 生成的二进制资源索引，其中的字符串资源以明文形式存储在字符串池里；逆向 `entry/ets/pages.Index#aboutToAppear` 可看到程序用 `context.resourceManager.getStringSync` 读取一个资源作为 `storedHash`，`checkPassword` 把 `MD5(用户输入)` 与它比较，匹配后用 `MD5(输入 + storedHash)` 拼出 Flag——直接从 `resources.index` 里 strings 出 `secret` 字段的值（`16f85293e920fd49eda6bf0df98bfd33`），cmd5 反查为 `goodgood`，再算 MD5 拼接即得 `Flag{ee51e080d1db85f9927fe87aa92267bb}`。

## 原理

- HAP 是 zip 容器，`resources.index` 由 restool 编译生成，内部是资源表 + 字符串池；资源名（如 `secret`）与字符串值在池中以 UTF-8/UTF-16 明文相邻存放，`strings`、十六进制编辑器或 Restool 反编译都能直接读出，不需要解密。
- ArkTS 代码 `this.context.resourceManager.getStringSync($r('app.string.secret'))` 把这个资源值读入 `storedHash`；`checkPassword(input)` 先 `MD5(input) == storedHash` 判断口令，再 `examFlag = "Flag{" + MD5(input + storedHash) + "}"` 生成最终 Flag。
- 因此攻击链是：从资源文件拿 `storedHash` → 对常见口令做 MD5 反查/字典（本案 `goodgood`）→ 把输入与哈希拼接再 MD5 → 还原 Flag。两条 MD5 都无盐、可离线完成。
- **为什么成立**：客户端校验所需的"秘密"必须存在于客户端可读资源里；MD5 无盐且口令弱，公开反查库即可还原。把哈希放 resources.index 只是提高了查找门槛（需要逆向资源格式），并未提供任何密码学保护。

## 触发条件

- 目标为 HarmonyOS HAP，口令校验在客户端完成（ArkTS/ABC）。
- 校验值取自资源（`resourceManager`/`$r('app.string.*')`）或硬编码字符串。
- 使用无盐 MD5（或类似快速哈希）比较口令。
- storedHash 可被字典/公开反查库还原（弱口令）。

## 利用步骤

1. 解包 HAP（本质 zip），定位 `resources.index`、`ets/modules.abc`、`module.json` 等。
2. 对 `resources.index` 执行 `strings`/十六进制查看，搜索资源名 `secret` 及其附近字符串，读取哈希值（本案 `16f85293e920fd49eda6bf0df98bfd33`）。
3. 反编译 ABC（如 `abc-decompiler`/sourceMaps 泄露的 ArkTS 源码），确认 `checkPassword` 的比较与 Flag 拼接逻辑。
4. 把哈希提交 MD5 反查库/字典，得到明文 `goodgood`。
5. 复现最终计算：`MD5(输入 + storedHash)` 拼进 Flag 格式提交。

## PoC

```bash
# 1) 解包并查看资源索引中的明文字符串
unzip app.hap -d app_unpacked
strings app_unpacked/resources.index | grep -A2 -B2 -i secret
# 16f85293e920fd49eda6bf0df98bfd33   secret
```

```python
import hashlib

stored_hash = "16f85293e920fd49eda6bf0df98bfd33"
password    = "goodgood"          # MD5 反查得到，满足 md5(password) == stored_hash

assert hashlib.md5(password.encode()).hexdigest() == stored_hash
flag = "Flag{" + hashlib.md5((password + stored_hash).encode()).hexdigest() + "}"
print(flag)   # Flag{ee51e080d1db85f9927fe87aa92267bb}
```

## 变体与关联

- 资源格式变体：Android 的对应物是 `resources.arsc` 中的明文资源；鸿蒙的 `resources.index` 与 `module.json5`/`resources/base/element/*.json` 都可能藏字符串。
- 校验变体：`MD5(input+storedHash)` 这种"哈希再拼接"常用于生成 Flag/许可证，核心仍是可离线复算；若哈希有盐但盐也在资源里，同样可复算。
- 关联：鸿蒙 HAP 的 ABC 反编译与硬编码密钥见 [[mobile-harmony-hap-abc-xor-hardcoded-secrets]] 与 [[mobile-harmony-hap-abc-reverse-sourcemaps-workflow]]；ArkTS 计算逻辑逆向见 [[ctf-reverse-arkts-abc-two-part-flag-string-transform]]。
- 局限：若客户端仅做本地预校验、真正 Flag 由服务端按强口令/KDF 签发，资源泄露不足以直接得到 Flag。

## 检测与防御

- 检测（审计）：HAP 资源中是否出现哈希/口令/密钥；客户端是否以无盐 MD5 校验口令。
- 防御：不要在客户端资源中存放口令哈希或秘密；敏感校验放服务端，客户端仅提交；必须本地校验时使用加盐慢哈希（PBKDF2/Argon2）并存于安全存储，Flag/许可证由服务端按会话签发。
