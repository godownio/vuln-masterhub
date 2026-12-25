---
id: ctf-reverse-android-native-vm-z3-ticket-hkdf-aes-gcm-vault
title: Android native 自定义字节码 VM 反推：以 out16(ticket)==field 建约束 + ticket 结构（10 格手势/时长分桶/4 个 LE16 校验和/CRC16）→ Z3 位向量求解 32 字节 ticket，再按 SHA-256/HMAC/HKDF 派生 key 做 AES-256-GCM 解密
type: scenario
domain: ctf
path: ctf/reverse
technique: android-native-vm-z3-ticket-hkdf-aes-gcm
tags:
- ctf
- reverse
- android
- apk
- jni
- native
- vm
- z3
- aes-gcm
- hkdf
- sha256
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/reverse/ctf-reverse-android-native-vm-z3-ticket-hkdf-aes-gcm-vault/
draft: false
kb_aliases:
- Android native 字节码 VM Z3 求解
- 手势 ticket 恢复
- out16(ticket) == field 约束
- JNI_OnLoad RegisterNatives VM
- AES-GCM recovery record 解密
- 手势 ticket 结构 校验和 CRC16
- 4 个 16 字节寄存器 VM
---

## 一句话结论

Android APK 把「手势 → 32 字节 ticket → 16 字节 field」的校验放进 native 自定义字节码 VM：`field` 就是正确 ticket 经 VM 后的 `out16`（`out16(ticket) == field`），而 ticket 的格式（前缀 0x51A6、10 个互异格子、9 段 2bit 弯曲标记、9 段时长分桶、4 个 LE16 校验和、CRC16-CCITT）把候选空间压到约 2^71 仍不可枚举——把 22 条 VM 指令与 ticket 结构一起转成 Z3 位向量即可解出 ticket；再用解出的 ticket 参与 salt 计算，按 `SHA256 → HMAC-SHA256 → HKDF` 派生 32 字节 key，AES-256-GCM 解密 Recovery 记录拿到 JSON 与 flag。

## 原理

- **Java 侧流程**：`MainActivity` 提供 4×4 手势网格，经 Messenger 与 `VaultService` 通信（`what=71` 上报、`what=82` 回执）。`VaultService` 从 `raw/blob_a`、`raw/blob_b`（aapt 里名字被随机化，实际是 `res/ez.dat`、`res/ss.dat`）读两个 blob，按 `ByteBuffer.allocateDirect(len_a + 40 + len_b)` 布局 `ticket(32) | u32 len_a | u32 len_b | profile blob | recovery blob`，调 native 方法 `N.a(ByteBuffer)`，返回以 `GTK1` 开头的数据；再用返回的 salt 经 SHA-256 与 HMAC/HKDF 派生 32 字节 AES key，`AES/GCM/NoPadding` 解密 Recovery。
- **blob 格式**：`blob := magic(4) | count(1) | 保留(3) | record*`，`record := u16le len | content(len)`。`ez.dat` magic `GPB0`，3 条 Profile 各 116 字节；`ss.dat` magic `GRB0`，3 条 Recovery。native 用 `idx = 0x143234de % count` 选记录，选中第 3 对（`id2 = b8421e35`）。
- **Profile 布局**：`+0 id2(4)`；`+4 u16 = 0x58`（程序长度 88，强校验）；`+6 u8 = 0x10, +7 = 0`（field 长度 16，强校验）；`+8 field[16]`；`+24 TLV[22]`（88 字节，每条 4 字节，`byte0 ^= 0xA7` 后是一条 VM 指令）；`+112 u32 crc32`。
- **native 入口**：`libvault.so` 没有 `Java_` 导出，从 `JNI_OnLoad`（0x17640）跟进 `RegisterNatives` 找到注册函数 0x176f0；它检查缓冲区 `+0x20`、`+0x24` 两个长度与 `+0x28` 处的 `GPB0`（0x30425047），与 Java 侧布局一致。
- **0x17d30 字节码 VM**：4 个 16 字节寄存器 R0..R3，输入 32 字节 ticket，输出 16 字节 `out16`；8 种指令每条 4 字节：
  - `11 p1 m p3`：`R[p1][j] = ticket[(p3 + j*m) & 31]`
  - `23 p1 m`：`R[p1][j] = rotl(R[p1][j], ((m + j) % 7) + 1)`
  - `35 p1 m`：`R[p1] ^= R[m]`；`47 p1 m`：`R[p1] += C[m]`（rodata 0xF474 的 4×16 常量块，按 lane 模 2^8）；`59 p1 m`：`R[p1] ^= C[m]`；`6b p1 m`：`R[p1] = R[m]`
  - `7d p1 m`：按 rodata 0xF4B4/0xF4C4 两张置换表重排；`8f p1`：`out16 = R[p1]`
  - 22 条指令来自 Profile `+24`：先按 rodata 0xF45E 置换表重排，再对每条 `byte0 ^= 0xA7`。
- **0x18590 计算 32 字节 salt**：`salt[n] = rotl(field[(n-1)&15] ^ out16[(n-1)&15] ^ p5[n] ^ ticket[(7+9n)&31] ^ byte_n(id2) ^ tbl[(n>>4)&3][n&15], r) + p5[n+0x11] (mod 2^8)`；旋转量 `r` 涉及用魔数 `0x2492492492492493` 实现的除 7 运算（从 `(37·n)>>8` 起算，需保留汇编位宽/移位/截断顺序）；`p5` 的混合是先 XOR 再相加，不能交换。
- **关键约束**：把 native 逻辑翻成 Python 并用 `dlopen` 加载 so（Bionic 版本化符号用声明 `LIBC{global:*;}` 的 stub 处理）对照输出可确认 `field` 就是对应 ticket 的 VM 输出 `out16`；正确 ticket 的 salt 计算里 `field ^ out16` 会抵消。于是可建立 `out16(ticket) == field`。
- **ticket 结构**：`[0]=0x51 [1]=0xA6`；`[2..11]` 10 个互异格子编号（0..15）；`[12..14]` 9 段 2bit 弯曲标记；`[15,16]=0`；`[17..19]` 9 段时长分桶（<800→0，<1800→1，<3200→2，否则 3）；`[20,21]=0`；`[22..29]` 4 个 LE16 校验和 S1~S4（加权求和）；`[30..31]` CRC16-CCITT over [0..29]。候选空间 `P(16,10) × 4^9 × 4^9 ≈ 2^71`。
- **解密**：`digest = SHA256(profile ‖ IV(12) ‖ LE32(ctlen))`；`PRK = HMAC-SHA256(key=digest, msg=ticket ‖ salt32)`；`key = HMAC-SHA256(key=PRK, msg="vault-ticket-v1" ‖ 0x01)`；`pt = AES-256-GCM-Decrypt(key, IV, AAD=profile, ct‖tag)` → 106 字节 JSON（`record` 为 OWNER RECOVERY RECORD，`status` 为 UNSEALED），含 flag。
- **CRC 细节**：Profile 末尾 CRC32 满足 `stored ^ crc32(content[0:112]) = 0xe4415242`，不能直接与 zlib 结果比较。

## 触发条件

- Android APK 有 native so（无 `Java_` 导出、经 `JNI_OnLoad` → `RegisterNatives` 注册），校验逻辑在自定义字节码 VM 里，输入为固定长度结构（如手势生成的 32 字节 ticket）。
- APK 内带可解析的自定义数据 blob（Profile/Recovery），且 Profile 中保存的 16 字节 field 与 VM 输出存在确定性关系。
- 输入空间大（2^71 级）但有明确结构约束（格式、校验和、CRC），可用 SMT 求解。
- 最终密文用可从程序还原的 KDF/AEAD 解密（key 由 ticket/salt 派生）。

## 利用步骤

1. 用 JADX 看 Java 层：手势 → ticket 的构造；`ByteBuffer` 布局；`N.a(ByteBuffer)` 返回 `GTK1` 与 salt 的用法；AES/GCM 参数。
2. 解析 `res/ez.dat`/`res/ss.dat`（magic GPB0/GRB0、record 长度前缀），按 `0x143234de % count` 取第 3 对记录，读出 `id2`、field[16]、22 条 TLV 指令、CRC。
3. 在 `libvault.so` 里从 `JNI_OnLoad` → `RegisterNatives` 找注册函数（0x176f0），再跟到 VM（0x17d30）与 salt（0x18590）；把 VM 指令（含 0xF45E 置换与 `^0xA7`）与 salt 公式翻成 Python。
4. 用 `dlopen` 加载 so（处理 Bionic 版本化符号）对照 Python 实现，确认 `out16(ticket) == field`。
5. 把 22 条 VM 指令（旋转量只依赖指令序号与 lane、p5 索引可预计算）与 ticket 结构约束（前缀、互异格子、2bit 标记/时长、S1~S4 加权和、CRC16-CCITT）转成 Z3 位向量求解，得到 ticket：`51a60d02 0700050e 09040b01 271b0200 008db101 00005f01 a503b501 8a0128fe`（cells 13 2 7 0 5 14 9 4 11 1；cat 3,1,2,0,3,2,1,0,2；dur 1,3,0,2,1,0,3,2,1）。
6. 用 ticket 计算 salt32，按 `SHA256 → HMAC → HKDF` 派生 key，AES-256-GCM 解密 Recovery 得到 106 字节 JSON 与 flag。

## PoC

原文未给完整脚本，以下为关键约束与已求出的 ticket（来自原文）：

```text
ticket = 51a60d02 0700050e 09040b01 271b0200
         008db101 00005f01 a503b501 8a0128fe
cells  = 13 2 7 0 5 14 9 4 11 1
cat    = 3,1,2,0,3,2,1,0,2
dur    = 1,3,0,2,1,0,3,2,1
```

```python
# 解密（原文公式）
digest = sha256(profile + iv + p32(len(ct))).digest()
prk    = hmac_sha256(key=digest, msg=ticket + salt32)
key    = hmac_sha256(key=prk, msg=b"vault-ticket-v1" + b"\x01")
pt     = AESGCM(key).decrypt(iv, ct + tag, profile)   # AAD = 整条 profile
```

```text
# Z3 建模要点
f00..f31 为 8-bit BitVec（ticket 字节）；
22 条 VM 指令逐条符号执行（op 11/23/35/47/59/6b/7d/8f）；
out16(ticket) == field 的 16 字节等式；
ticket[0]=0x51, ticket[1]=0xA6；cells 互异；S1~S4 加权和；CRC16-CCITT over [0..29]；
```

## 变体与关联

- **变体**：`field` 也可以当作普通 salt 值误用；正确理解是「`field` 是 VM 对正确 ticket 的输出」，`field ^ out16` 在正确 ticket 时抵消。
- **关联**：[[ctf-reverse-android-kotlin-native-jni-xor-aes-gcm]]（Android native/JNI + AES-GCM 解密）、[[ctf-reverse-android-pattern-sha256-jni-arx-aes-cbc-chain]]（手势密码 + JNI 可逆变换 + AES-CBC）、[[ctf-reverse-self-modifying-vm-bytecode-z3-symbolic-execution]]（VM 字节码 Z3 符号执行）、[[ctf-reverse-android-so-linux-dlopen-differential-probe-operator-inverse]]（同篇另一 Android so 的 Linux dlopen 分析卡）。
- **边界**：需要 so 可加载或可静态还原；VM 指令 8 种、寄存器/常量表结构须按原样翻译；CRC32 的 `0xe4415242` 异或常量与 CRC16 参数要按原程序；ticket 依赖手势格子语义（cells/cat/dur 的编码规则）从 Java 层还原。

## 检测与防御

- 防御：native 校验不要只依赖「输入经 VM 输出 == 保存的 field」这种可约束关系，可加入服务端随机盐或每设备密钥；不要把可验证的中间值明文存进 Profile。
- 检测：APK 中同时存在自定义 blob 与 native VM、JNI 自注册（无 Java_ 导出）时，视为高复杂度校验，逆向优先级提高。
