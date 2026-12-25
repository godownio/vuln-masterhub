---
id: mobile-android-so-init-array-xor-decode-registernatives-name-sig
title: SO .init_array 构造函数 XOR 解密数据段：JNI RegisterNatives 表项 name/signature 指针静态看似乱码，JNI_OnLoad 运行时已解出 eq 与 (Ljava/lang/String;)Z
type: scenario
domain: mobile
path: mobile/android
technique: so-init-array-xor-decode-registernatives-name-sig
tags:
- mobile
- android
- native
- so
- jni
- register-natives
- jni-onload
- init-array
- xor
- reverse
- ida
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1341
  verified_at: '2026-12-17T02:23:25+08:00'
  notes: 已对照原文全文与 31 张图片核对：JNI_OnLoad 改 JNIEnv* 类型前后对照、off_CC0DA014 表项 name/sig 乱码与 fnPtr、.init_array 0x3E78 指向 datadiv_decode 函数、各段 XOR 密钥 0xA5/0x84/0xFC/0x62 及长度、运行时解出 tActivity.eq 与 (Ljava/lang/String;)Z 均与原文截图一致
url: /docs/mobile/android/mobile-android-so-init-array-xor-decode-registernatives-name-sig/
draft: false
kb_aliases:
- .init_array 解密数据段
- RegisterNatives 表项乱码
- JNINativeMethod name/signature 解密
- datadiv_decode 构造函数
- JNI_OnLoad 前解密
- init_array XOR 解密
---

## 一句话结论

`JNI_OnLoad` 里 `RegisterNatives(cls, off_XX, 1)` 的 `JNINativeMethod` 数组，若 `name`/`signature` 指针静态指向看似乱码的数据、只有 `fnPtr` 正常，多半是 `.init_array` 里有个构造函数（形如 `datadiv_decode...`）在 `JNI_OnLoad` 之前用简单 XOR（本例 0xA5/0x84/0xFC/0x62）把这些字符串就地在内存里解密：抓住 `.init_array` 表项 → 看构造函数里的循环异或 → 断在该函数即可看到解密后的 `...Activity.eq` 与 `(Ljava/lang/String;)Z`。

## 原理

- **时机**：linker 在加载 so 时先跑 `.init_array` 里的构造函数，再调用 `JNI_OnLoad`；`JNI_OnLoad` 里才 `RegisterNatives`。若 `.init_array` 函数把 `.data` 里的字符串就地 XOR 解密，那么静态看 `.data` 是密文、运行时 `RegisterNatives` 拿到的已是明文——并不矛盾。
- **静态现场**：`JNI_OnLoad` 反编译出 `RegisterNatives(v3, v4, off_CC0DA014, 1)`；`off_CC0DA014` 处三项：`DCD byte_CC0DA0CA`（name 指针）、`DCD byte_CC0DA0D0`（signature 指针）、`DCD sub_CC0D6784+1`（fnPtr，Thumb 置低位 +1）。只有 fnPtr 看着正常，前两个指针指向的数据是乱码。
- **`.init_array` 定位**：ELF 的 `.init_array` 段（本例 `0x3E78`）只有一个表项 `DCD .datadiv_decode5009363700628197108+1` —— 名字就提示在 decode 数据。IDA 里找 `.init_array` / `__init_array_start` 泛指到该函数。
- **构造函数逻辑**（伪代码）：多段就地 XOR —— `byte_CC0D4020[i] ^= 0xA5`（37 字节）、`byte_CC0D4050[i] ^= 0xA5`（66 字节）、`aAndroidSupport[i] ^= 0x84`（42 字节）、`byte_40CA..CC ^= 0xFC`（3 字节）、`byte_40D0... ^= 0x62`、以及 `word_40D6` 的高低字节分别 XOR 0x62（`__PAIR__(HIBYTE(w), (uint8)(w ^ 0x62)) ^ 0x6200`）。不同段用不同单字节密钥，都是简单的 for 循环 XOR。
- **动态验证**：程序跑起来后（attach / 断在 JNI_OnLoad）看 `byte_CC0DA0CA`/`byte_CC0DA0D0` 指向的内存，已经是 `...tActivity.eq` 与 `(Ljava/lang/String;)Z`（即 `AppCompiatActivity.eq`、`(Ljava/lang/String;)Z`），与静态的乱码形成对照。
- **IDA 类型修正**：`JNI_OnLoad(int a1)` 要先改成 `JNIEnv *a1`（导入 `jni.h` 结构/用 IDA 的 JNI 类型），否则 `(*a1 + 24)` 这类调用不会显示成 `FindClass`，`(*v3 + 860)` 也不会显示成 `RegisterNatives`；改完后 `RegisterNatives(v3, v4, off_CC0DA014, 1)` 一目了然，第三个参数就是 `JNINativeMethod` 数组。
- **为什么可恢复**：单字节 XOR 自逆；也可以直接在 `.init_array` 函数下断，命中时数据刚被解完（或在其返回处 dump）。

## 触发条件

- 目标 so 未加壳，能静态反汇编；`JNI_OnLoad` 用 `RegisterNatives` 动态注册 JNI 方法。
- `JNINativeMethod` 的 `name`/`signature` 指针静态指向非字符串数据（乱码/不可读），`fnPtr` 指向 `.text` 合法代码。
- so 的 `.init_array`（或 `.init`、`JNI_OnLoad` 早期代码）里有对 `.data` 的 XOR/解密循环。

## 利用步骤

1. IDA 打开 so：`JNI_OnLoad` → 改 `a1` 为 `JNIEnv *` → 看到 `RegisterNatives(..., off_XXX, 1)`。
2. 读 `off_XXX` 处三项：name 指针、signature 指针、fnPtr。发现前两者指向的数据读不出字符串。
3. 打开 `.init_array` 段（ELF section），取表项函数（如 `.datadiv_decode...`），F5 看其循环异或的段地址与密钥。
4. 按地址与密钥把对应段静态 XOR 回明文，或动态断在 `.init_array` 函数执行后/`JNI_OnLoad` 入口读内存。
5. 得到 `name`（如 `AppCompiatActivity.eq`）与 `signature`（`(Ljava/lang/String;)Z`），确认 Java 声明的 native 方法与真实 fnPtr 的对应关系，再进 fnPtr 分析算法。

## PoC

```python
# 静态还原 .init_array 构造函数里的就地 XOR（按文中地址/密钥示例）
def xor_inplace(buf: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in buf)

# 例：name 段 ^0xA5（37 字节）、另一段 ^0xA5（66 字节）、^0x84（42 字节）、^0xFC（3 字节）、^0x62
# 实际使用时用 IDA 里读出的字节与各段长度
```

动态：`adb shell am start -D ...` + IDA attach 后在 `.init_array` 函数/`JNI_OnLoad` 下断，读 `byte_CC0DA0CA`、`byte_CC0DA0D0` 两处内存即为明文。

## 变体与关联

- 静态定位 RegisterNatives 真实函数：[[mobile-android-jni-registernatives-static-real-function-locate]]
- so 壳的 `.init_array` 自解密（按页 mprotect + 流密码）：[[mobile-android-so-shell-init-array-jni-onload-decrypt]]
- 动态调试时机（先 attach 再 jdb 恢复）：[[mobile-android-so-jni-onload-ida-attach-jdb-socketattach-8700-resume]]
- 变体：`.init_array` 里做字符串解密/反调试检测是壳与 crackme 常见套路；若构造函数本身被混淆，可在 `JNI_OnLoad` 入口断点后读内存，或 Frida hook `RegisterNatives` 拿 `JNINativeMethod*` 参数。

## 检测与防御

- 逆向侧：`.data` 中 `JNINativeMethod` 表项 name/signature 不可读时，先查 `.init_array`/`.init` 的构造函数与字符串引用；XOR 循环本身即线索。
- 防护侧：字符串加密/延迟解密只能提高静态分析成本，dump 或动态断点即可还原；可叠加签名校验、反调试。
- 检测：so 的 `.init_array` 存在非框架构造且对 `.data` 段做批量 XOR，属典型加固/混淆特征。
