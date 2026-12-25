---
id: ctf-reverse-android-so-linux-dlopen-differential-probe-operator-inverse
title: Android so 移植到 Linux dlopen 做差分探测：Bionic 版本化符号置 0 + patchelf 去 DT_VERNEED/libandroid/liblog + Bionic 符号 shim + RegisterNatives 桩类，还原 native 算子后逐关求逆 12 关拼账单
type: scenario
domain: ctf
path: ctf/reverse
technique: android-so-linux-dlopen-differential-probe-operator-inverse
tags:
- ctf
- reverse
- android
- so
- bionic
- patchelf
- differential-probing
- jni
- inverse
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/reverse/ctf-reverse-android-so-linux-dlopen-differential-probe-operator-inverse/
draft: false
kb_aliases:
- Android so Linux dlopen 移植
- Bionic 版本化符号 patchelf
- libshim.so android_set_abort_message
- RegisterNatives 桩类
- 差分探测 还原 native 算子
- 逐关逆推 12 关
- 算子链 求逆 拼账单
---

## 一句话结论

Android 逆向题的四套 so 不必在真机/模拟器里调：把 so 放到 Linux 上 `dlopen` 直接调 native 算子即可——先处理 Bionic 版本化符号（`.gnu.version` 表项置 0、`patchelf` 清 `DT_VERNEED` 与 `libandroid.so`/`liblog.so` 依赖）、补 `shim.c` 的 Bionic 专有符号编译成 `libshim.so`、补 `RegisterNatives` 需要的空桩类；然后按「单字节扰动 → 换 key 对照 → 枚举 1..0x7f 输入」的差分探测还原三个 native 算子（XOR、对合置换、rotl 混合），把每关的算子链从 token 逆序求逆恢复 12 个暗号，再按 native 给出的排序标记取每关两位拼成 24 字符账单。

## 原理

- **关卡与校验**：共 12 关，每关输入一份暗号，经该关算子链后与 APK 中保存的 token 比较；全部通过后按 native 给出的顺序从每关暗号中取两个字符，拼成 24 字符账单；账单经两次 SHA-256 需与 native 中的目标哈希一致（`equalsIgnoreCase`）。关卡数据在混淆后的 R0、R1 两个类里，六个算子对应 O0–O5。
- **Java 层可直接还原的三个算子**：
  - `D = AES/CBC/PKCS5Padding`，key=`N0.f1()`，iv=`N0.f2()`，输出 HEX 大写；
  - `E = b ^= (v0^v1)[i%8] → 整体反转 → b ^= N0.f3()[i%8] → HEX 大写`（`v0^v1 = "SoftFork"`）；
  - `F = 以 CRC32("moe-kitchen-2026") 为种子做置换 → 逐字节 ^= ((i+seed)&255) → Base64（去 =）`。
- **native 三个算子**（`libshop.so` 的 `N0.f5`、`N0.f6`、`N0.f0`，差分探测还原）：
  - `A = f5(data, key) = hex_lower(data XOR key)`，key = `"MoeSugar"`（`res/raw/sugar.key`）；
  - `B = f6(s)`：反转后 `out[i] = rev[i] ^ ((rev[i] ^ rev[n-1-i]) & 0x70)`（对合，逆 = 自己）；
  - `C = f0(data, key)`：`out[i] = rotl(data[i] ^ key[i%7], R[i%8])`，`R = [0,3,6,1,4,7,2,5]`，末尾追加 1 字节 `sum(out) & 0xff`，输出 HEX 大写，key = `"MoeMilk"`（`res/raw/milk.key`）。
- **Linux dlopen 三个障碍**：① Bionic 版本化符号——把 `.gnu.version` 表项置 0，用 `patchelf` 清理 `DT_VERNEED` 及 `libandroid.so`、`liblog.so` 依赖；② Bionic 专有符号——在 `shim.c` 补 `android_set_abort_message`、`__assert2`、`__errno`、`__sF` 等，编译为 `libshim.so`；③ `RegisterNatives` 需要的类——补 `com/example/shop/MainActivity` 与 `.../jni/N0` 的空桩类。
- **差分探测顺序**：① 以一串 `A` 为基准，每次只改一个输入字节，看受影响输出位置判断有无跨字节依赖；② 固定输入、更换 key，看输出与 key 的关系（输入和 key 都为 `A` 时出现全零输出 → XOR 混合）；③ 每个位置遍历 1..0x7f 的输入值收集 `(in, out)`，逐一检查 XOR、ADD、ROT、半字节交换、位反转等候选运算。
- **读出的常量**：`f1 = "ShopKey2026!@#"`、`f2 = "MoeKitchen2026!?"`、`f3 = "CuteCafe"`、`f9 = "ReceiptMreod"`、`f10 = 1889fda412fc0920896909a74fc23e57063099563290e1a3bc3fb5d93cc3b954`；`f4(1..6) = [0,3,8] [1,2,6] [2,1,10] [3,4,9] [0,5,11] [1,3,7]`；`f8(7..12) = [2,2,12] [3,1,5] [0,6,10] [1,4,8] [2,7,11] [3,3,9]`；`f7(1..12) = 4 9 2 7 12 11 5 1 8 10 3 6`。`f4`/`f8` 三元组第一位等于对应桌的 `bell-1`（Mint0/Cream1/Peach2/Lemon3）用于校验，后两位是取字符位置；`f7` 决定各关片段在账单中的顺序。
- **逆推**：每关校验为 `Op_k(...Op_1(暗号)...) == token`，从 token 开始按相反顺序执行逆运算：A⁻¹ = unhex 后 XOR key；B⁻¹ = B（对合）；C⁻¹ = unhex、分离末尾校验字节并核对 sum、rotr 后 XOR；D⁻¹ = AES 解密去填充；E⁻¹ = unhex → XOR `CuteCafe` → 反转 → XOR `SoftFork`；F⁻¹ = 补齐 Base64 的 `=`、解码、去逐字节 XOR、逆置换。
- **拼账单**：按 `f7` 标记升序排列关卡，从每关取 `code[p1-1] + code[p2-1]`，依次拼接后两次 SHA-256 与 `N0.f10()` 一致。
- **坑**：第 6 关和第 9 关的 token 有公共片段，复制易混（恢复暗号后重算 token 可发现）；`R3` 中的 `6e37d7a9…a1c7` 是 A5 的诱饵哈希，匹配后进入失败分支；会员券支线不参与最终校验。

## 触发条件

- Android APK 的校验在 native so 中，Java 层只有算子调用；so 依赖 Bionic（`libandroid.so`/`liblog.so`、版本化符号）。
- 攻击/分析环境为 Linux，可安装 `patchelf`、编译 shim，并可用 `dlopen` 加载 so。
- 每关校验是「输入 → 若干可逆算子 → 常量 token」，可逐关从 token 反推。
- 常量表/密钥在 so 或资源文件中可读取。

## 利用步骤

1. 用 JADX 看 Java 层：还原 D/E/F 三个算子与常量（key/iv/`SoftFork`/`CuteCafe`），找到 native 入口 `N0.f0/f5/f6`。
2. 处理 so：`.gnu.version` 置 0；`patchelf --clear-symbol-version`/清理 `DT_VERNEED` 并去掉 `libandroid.so`、`liblog.so` 依赖；`shim.c` 补 Bionic 符号编译 `libshim.so`；补 `com/example/shop/MainActivity`、`.../jni/N0` 桩类。
3. 在 Linux `dlopen` 加载 so，读取密钥与参数：`f1/f2/f3/f9/f10`、`f4/f8` 三元组、`f7` 排序表。
4. 差分探测还原 A/B/C：单字节扰动看跨字节依赖 → 换 key 看关系（全零 → XOR）→ 逐位置枚举 1..0x7f 并匹配 XOR/ADD/ROT/半字节交换/位反转。
5. 对 12 关 token 逐关逆序求逆，恢复 12 个暗号；重算 token 校验（排除第 6/9 关复制错误）。
6. 按 `f7` 升序、用 `f4/f8` 的取位从各关暗号取两位拼成 24 字符账单；两次 SHA-256 与 `f10` 比对（`equalsIgnoreCase`）确认。

## PoC

```text
12 关明文（原文）
 1 ehh|f%z+z~s   2 @Sruss-57j[K   3 Z!mm;LibDClj   4 j)k_sih/Tnf%
 5 (0=yqZAV!K^#   6 ,s7!SQ7}rs{&   7 |wV7/|H{dq4@   8 ![~~V/?]g$B*
 9 z$3;:Pit.7_I  10 ;UtLs##K*2*W  11 Nq~@xTZ7*:W-  12 k>b~3B(Y.9fR

按 f7 标记升序取位拼接
 1: 关 8 取 1,5 -> !V      2: 关 3 取 1,10 -> ZC   3: 关 11 取 7,11 -> ZW
 4: 关 1 取 3,8 -> hz      5: 关 7 取 2,12 -> w@   6: 关 12 取 3,9 -> b.
 7: 关 4 取 4,9 -> _T      8: 关 9 取 6,10 -> P7   9: 关 2 取 2,6 -> Ss
10: 关 10 取 4,8 -> LK    11: 关 6 取 3,7 -> 77   12: 关 5 取 5,11 -> q^
```

```text
# 差分探测判据（原文）
- 基准 "A"*n，每次改一个字节 → 观察受影响输出位置（跨字节依赖？）
- 输入=key="A" → 输出全零 → XOR 混合
- 逐位置枚举 1..0x7f 收集 (in,out) → 匹配 XOR / ADD / ROT / 半字节交换 / 位反转

# 还原出的 native 算子
A = f5(data,key) = hex_lower(data XOR key)                    key="MoeSugar"
B = f6(s): rev=reverse(s); out[i]=rev[i]^((rev[i]^rev[n-1-i])&0x70)   # 对合
C = f0(data,key): out[i]=rotl(data[i]^key[i%7], R[i%8]), R=[0,3,6,1,4,7,2,5],
                 末尾 sum(out)&0xff，HEX 大写                     key="MoeMilk"
```

## 变体与关联

- **变体**：Java 层与 native 层可以混搭（D/E/F 在 Java、A/B/C 在 so）；也可用 Unicorn/Qiling 模拟代替 Linux dlopen；差分探测同样适用于「没有符号、只有 .text」的 native 算子。
- **关联**：[[ctf-reverse-android-native-vm-z3-ticket-hkdf-aes-gcm-vault]]（同篇另一 Android so 的 native VM + Z3 卡）、[[ctf-reverse-android-kotlin-native-jni-xor-aes-gcm]]、[[ctf-reverse-android-pattern-sha256-jni-arx-aes-cbc-chain]]、[[mobile-android-apk-native-modified-rc4-custom-base64-eq-reverse]]。
- **边界**：依赖 so 的导出/注册方式与 Bionic 符号集合；`RegisterNatives` 需要真实类名/方法签名桩；对合算子的「逆=自己」要验证（B 的 `(rev[i]^rev[n-1-i]) & 0x70` 对换两两对称）。

## 检测与防御

- 防御：native 校验函数可做控制流平坦化/符号剥离/反调试；敏感常量不落明文（分片 XOR/运行时拼）。
- 检测：APK 内 so 依赖 libandroid/liblog 且无导出符号时，可判定为典型 Bionic native 校验，优先做差分探测。
