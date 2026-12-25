---
id: code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20
title: Sage 2.0 勒索三方 curve25519 密钥协商：共享密钥1 复用为 s_secret2，ChaCha20 逐文件加密，f_public 存文件尾
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sage-ransomware-three-party-curve25519-chacha20-encryption
tags:
- windows
- ransomware
- curve25519
- x25519
- chacha20
- ecc
- key-exchange
- file-encryption
- malware-analysis
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1528
  verified_at: '2026-12-22T12:03:37+08:00'
  notes: 已对照原文与 30 张本地图核对：三方 curve25519 两次协商、共享密钥1 复用为 s_secret2、临时文件 0x40 字节 s_public1||s_public2、f_public 存文件尾、chacha20 加密与 %s.sega 改名（已按图25 将 wsprintf 格式串由 %.%s.sega 修正为 %s.sega）均与原文/图一致；dedup 复核非同链；未执行样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20/
draft: false
kb_aliases:
- Sage 2.0 勒索
- .sega 勒索
- 三方 curve25519 协商
- 共享密钥1 复用 s_secret2
- 勒索 curve25519 两次协商
- f_public 文件尾
- 入侵者-系统-文件 密钥模型
---

## 一句话结论

Sage 2.0 勒索软件（加密后缀 `.sega`）用 curve25519 做两次密钥协商、把"入侵者-系统"共享密钥1 直接复用为"系统-文件"协商的私钥 s_secret2，最终每个文件用 ChaCha20 加密并把文件方公钥 f_public 追加到加密文件尾部；s_secret1/s_secret2 均不落盘，只有持有硬编码公钥 i_public 对应私钥 i_secret 的攻击者才能从临时文件里的 s_public1 与文件尾 f_public 还原每个文件的 ChaCha20 密钥。

## 原理

- **三方角色**：原文把加密涉及的角色称为入侵者（攻击者）、系统（受害机）、文件。系统侧在内存/临时文件中只保存公钥与公开中间值，私钥算完即弃。
- **第一次协商（入侵者-系统）**：程序内硬编码攻击者公钥 `i_public`；系统调用 `NewGenRandom` 生成随机私钥 `s_secret1`，与 `i_public` 做 curve25519 得到共享密钥1；系统方公钥 `s_public1` 写入临时文件前 0x20 字节。
- **第二次协商（系统-文件）**：把共享密钥1 直接当作系统方私钥 `s_secret2`（原文：将共享密钥1 做为 s_secret2 使用），由 `Gen_Mypublic` 生成 `s_public2` 写入临时文件后 0x20 字节（临时文件共 0x40 字节：`s_public1 || s_public2`）。对每个文件：`NewGenRandom` 生成 `f_secret`，`Gen_Mypublic` 算出 `f_public`，`Gen_ShareKey(f_secret, s_public2)` 得到共享密钥2（等价于 `curve25519(s_secret2, f_public)`）。
- **文件加密**：共享密钥2 作为 ChaCha20 密钥加密文件内容（反编译中 `chacha20` 调用），`f_public` 保存在每个加密文件的尾部（每个文件不同），随后 `wsprintf("%s.sega")` + `MoveFileExW` 改名为 `.sega` 后缀。
- **为什么只有攻击者能解**：解密需要共享密钥2；它由 `s_secret2`（= 共享密钥1）与 `f_public` 算出，而共享密钥1 = `curve25519(s_secret1, i_public)`，只有持有 `i_secret` 的攻击者能用 `curve25519(i_secret, s_public1)` 复算共享密钥1，再用 `curve25519(共享密钥1, f_public)` 得到每个文件的 ChaCha20 密钥；受害机上 s_secret1/s_secret2 未保存，无法自行解密。
- **旁证**：原文加密示例为 `curve25519` + `chacha20`；样本同时用 murmurhash 解析 API、IPGA 动态 IP、SHA1(machine_id+str_id) 的 `GenStrByID` 生成字符串等（各自另述）。

## 触发条件

- 受害机运行 Sage 2.0 样本（Windows），样本对目标目录有读写/改名权限。
- 样本可生成/读写临时文件（保存 0x40 字节 `s_public1 || s_public2`）并遍历文件（原文用 `ZwQueryDirectoryFile`，跳过 `thumbs.db|desktop.ini|ntuser.dat|ntuser.dat.log` 与 `Application Data/AppData/Program Files/Program Files (x86)/$Recycle.Bin/System Volume Information` 等目录）。
- 分析/取证侧要解密需拿到攻击者私钥 `i_secret`（本卡只做方案分析，不提供解密能力）。

## 利用步骤

1. 定位密钥生成函数（原文：`NewGenRandom` 生成随机私钥、`Gen_Mypublic` 由私钥算公钥、`Gen_ShareKey` 做 curve25519 共享密钥、`chacha20` 加密）。
2. 确认硬编码 `i_public`（样本数据段）与临时文件布局：前 0x20 `s_public1`、后 0x20 `s_public2`。
3. 逐文件流程：生成 `f_secret` → `f_public = Gen_Mypublic(f_secret)` → `共享密钥2 = Gen_ShareKey(f_secret, s_public2)` → ChaCha20 加密 → 文件尾追加 `f_public` → 改名 `%s.sega`。
4. 攻击者侧解密：用 `i_secret` 与 `s_public1` 算共享密钥1（= s_secret2），再对每个文件的 `f_public` 算共享密钥2 作 ChaCha20 密钥。
5. 取证侧确认样本是否丢弃了 s_secret1/s_secret2（仅临时文件保留公钥），以判断能否离线解密。

## PoC

原文为样本逆向分析，无武器化 PoC。按截图重建的密钥流程（函数名为原文反编译名）：

```text
# 系统侧（受害机）
i_public  = hardcoded_attacker_public_key           # 样本内嵌
s_secret1 = NewGenRandom()
share_key1 = Gen_ShareKey(s_secret1, i_public)       # 共享密钥1
s_public1  = Gen_Mypublic(s_secret1)                 # -> 临时文件[0x00:0x20]
s_secret2  = share_key1                              # 共享密钥1 复用为 s_secret2
s_public2  = Gen_Mypublic(s_secret2)                 # -> 临时文件[0x20:0x40]

# 逐文件
f_secret = NewGenRandom()
f_public = Gen_Mypublic(f_secret)
share_key2 = Gen_ShareKey(f_secret, s_public2)       # = curve25519(s_secret2, f_public)
ciphertext = chacha20(file_data, key=share_key2)
write(ciphertext + f_public); rename(target, target + ".sega")

# 攻击者侧（持有 i_secret）
share_key1 = curve25519(i_secret, s_public1)
share_key2 = curve25519(share_key1, f_public)        # 每文件不同
plaintext  = chacha20_decrypt(ciphertext, key=share_key2)
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-swift-ransomware-x25519-xchacha20-file-encryption]]——同为 curve25519/X25519 + ChaCha20 系勒索（SWIFT 用 XChaCha20，密钥存注册表、尾部为 X25519 封装）；本卡特点是两次协商 + 共享密钥1 复用为 s_secret2 的三方结构。
- 关联：[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]、[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]] 等其他勒索密钥模型卡（RSA/AES 体系）。
- 变体：同类"每文件随机对称密钥 + 非对称封装"设计的其他家族；本卡中攻击者只需 `i_secret` + 临时文件 `s_public1` + 文件尾 `f_public` 即可逐文件解密（前提是临时文件仍在）。
- 边界：s_secret1/s_secret2 若被样本安全擦除且临时文件被删，受害者无法自解；本卡是算法分析，不含实际解密工具。

## 检测与防御

- 检测：文件后缀 `.sega`、勒索信 `!Recovery_*.html`/`!Recovery_Ews.html`、启动目录快捷方式（指向 `%APPDATA%` 下的随机名 exe）、`vssadmin delete shadows /all /quiet`、`__config*.bat` 自删除批处理；临时文件中出现 0x40 字节 `s_public1||s_public2`；进程调用 curve25519/ChaCha20 相关常量与 `MoveFileExW` 改名。
- 防御：离线/不可变备份；限制普通用户对启动目录与卷影服务的权限；EDR 监控批量改名与卷影删除；原文提到的免疫方式：样本会检测 `C:\Temp\lol.txt` 是否存在，创建该文件可使其退出（属样本自身开关，非通用防御）。
- 取证：文件尾 `f_public`（32 字节）与临时文件 0x40 字节公钥是密钥模型指纹；若无 `i_secret` 无法解密。
