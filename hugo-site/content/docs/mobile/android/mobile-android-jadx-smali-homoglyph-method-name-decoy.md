---
id: mobile-android-jadx-smali-homoglyph-method-name-decoy
title: Android crackme 同形字符方法名陷阱：Java 视图的 getKey（U+212A）与诱饵 getKey 视觉相同，实为父类继承的真方法，需看 smali invoke 描述符
type: scenario
domain: mobile
path: mobile/android
technique: android-homoglyph-method-name-smali-diff
tags:
- mobile
- android
- reverse
- smali
- jadx
- unicode
- homoglyph
- crackme
- apk
- deobfuscation
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1303
  verified_at: '2026-12-15T12:14:37+08:00'
  notes: 已对照原文与全部 2 张图核对：getKey（U+212A）同形方法名与诱饵 getKey、smali invoke 描述符方框显示、check 长度 16 + XOR iArr 逻辑及解密结果 blow,in the winD 均与原文一致；原文为安卓逆向入门教程，未标组件版本，无 CVE。
url: /docs/mobile/android/mobile-android-jadx-smali-homoglyph-method-name-decoy/
draft: false
kb_aliases:
- getKey 同形字
- Kelvin sign 方法名
- Java smali 方法名不一致
- 反编译方法名乱码
- crackme 诱饵方法
- Unicode 同形方法名
---

## 一句话结论

Android crackme 可用 Unicode 同形字符伪装方法名：Java 反编译视图显示 `getKey()`（K 是 U+212A KELVIN SIGN，与 ASCII `getKey()` 肉眼无差别），类里同名 ASCII 的 `getKey()` 是诱饵（返回错误 key），而字节码 `invoke-virtual ...->getKey()` 实际调用的是父类继承的同形方法并返回真 key——照着 Java 源码写解密脚本会算错，需回 smali 看 invoke 的真实方法描述符（smali 工具里该字符常显示成方框/乱码）。

## 原理

- Java/Dalvik 允许标识符含 Unicode 字母：`K`（U+212A KELVIN SIGN）在 Java 语法里是合法标识符字符，多数字体下与 ASCII `K` 字形相同（小字号/终端里可能显示成方框）。
- 因此 `getKey` 与 `getKey` 是两个不同方法：Jadx 的 Java 视图（及原文贴出的代码）几乎看不出区别，且 M 类里确实有一个 `getKey()` 返回诱饵值（原文为 "bobbydylan"）；而 check() 的 try 块里 `invoke-virtual {p0}, Lctf/bobbydylan/M;->getKey()Ljava/lang/String;` 调的是含 Kelvin 的同形方法，M 类没有该方法 → Dalvik 沿继承链解析到父类中继承的同形方法（原文：不是调用 M 类中的方法，是个乱码，实际调用了父类中继承的方法），它返回的才是真 key（由最终结果反推为 "bobdylan"）。
- 结果：按 Java 源码用 `getKey()` 的诱饵值写脚本得不出正确 flag；回 smali/dex 对照 invoke 的方法描述符（并核对父类是否定义同名同形方法）后才拿到真 key。
- 原文 check 逻辑：输入长度必须 16；逐位 `(iArr[i] & 255) == ((str.charAt(i) ^ key.charAt(i % key.length())) & 255)`，`iArr = [0,3,13,19,85,5,15,78,22,7,7,68,14,5,15,42]`；用真 key 逐位 XOR 得 16 字符答案。

## 触发条件

- 目标 APK 的 Java 代码含 Unicode 同形/形似字符的标识符（方法/字段/类名），并存在名称形似的诱饵成员。
- 分析工具的字体/渲染无法区分同形字符，或渲染成方框；反编译结果与预期不符时分析者需回 smali 核对。
- 能用 apktool/AndroidKiller 等查看 smali 字节码与父类方法。

## 利用步骤

1. 按 Jadx 反编译的 Java 代码分析 crackme 逻辑（check、XOR 循环、iArr）。
2. 按 Java 源码拿 `getKey()` 返回值写解密脚本 → 结果不是可读文本。
3. 用 apktool/AndroidKiller 看 check 的 smali：`invoke-virtual {p0}, Lctf/bobbydylan/M;->getKey()Ljava/lang/String;` 方法名处出现方框/乱码 → 复制到编辑器/hex 看码点（U+212A）。
4. 在 M 的父类找同形方法（或 dex 里搜同形名），取它返回的真 key。
5. 用真 key 做 XOR：`chr(iArr[i] ^ ord(key[i % len(key)]))` 还原 16 字符。

## PoC

```python
iArr = [0, 3, 13, 19, 85, 5, 15, 78, 22, 7, 7, 68, 14, 5, 15, 42]
key = "bobdylan"   # 父类同形 getKey() 的真 key（诱饵 getKey() 返回 bobbydylan）
print(''.join(chr(iArr[i] ^ ord(key[i % len(key)])) for i in range(len(iArr))))
# blow,in the winD
```

```smali
# check() 里实际调用的同形方法（K 为 U+212A，工具中显示为方框）
invoke-virtual {p0}, Lctf/bobbydylan/M;->getKey()Ljava/lang/String;
```

## 变体与关联

- 同类 Unicode 迷惑手法：[[ctf-web-unicode-ligature-uppercase-collision]]（连字大写碰撞）、[[ctf-web-proton-cyrillic-homoglyph-admin-prototype-pollution]]（西里尔同形字 admin）。
- Java 字节码隐藏成员：[[code-analysis-reverse-obfuscation-java-hidden-members-methodparameters]]（ACC_SYNTHETIC/BRIDGE/伪造 MethodParameters）。
- 变体：同形字符可用于方法名、字段名、类名、资源名（如西里尔 а 替 a）；可配合继承/重载制造「看起来调 A 实际调 B」。
- 边界：部分工具/设置下原字符可复制，查码点即可发现；只有不核对 smali 时才成为陷阱。

## 检测与防御

- 分析方法：Java 反编译结果与预期不符（脚本算不出、异常）时回 smali/字节码核对方法描述符与调用目标；复制方法名查 Unicode 码点。
- 自动检查：正则搜非 ASCII 标识符（`[^\x00-\x7F]`）与 NFKC 归一化后的重名冲突。
- 对抗 crackme：不要只信反编译器渲染的标识符，以字节码描述符为准。
