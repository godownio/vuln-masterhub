---
id: code-analysis-reverse-unpacking-java-defineclass-base85-nested-class-unpack
title: Java 动态加载类嵌套保护：ClassLoader.defineClass 解码 Base85 字符串为 CAFEBABE 类字节，递归提取常量池 Base85 串自动脱壳
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: java-defineclass-base85-nested-class-unpack
tags:
- reverse
- java
- classloader
- unpacking
- base85
- bytecode
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1350
  verified_at: '2026-12-17T07:26:20+08:00'
  notes: 已对照原文与图01-09核对：入口 StringTokenizer 按 _ 拆8段 Verifier0~7、jBaseZ85.decode 常量串→defineClass 加载、解码以 CAFEBABE 开头、约3MB多层嵌套、+kO# 与 13/3 间隔、8 个 Verifier 校验（异或0x42、逆序、hashCode+foo 爆破、凯撒12、c*27+568、MD5、SHA1、明文）均与原文及截图一致；原文未给完整脚本，卡片 PoC 已标注为思路骨架；原文未写受影响版本，未设；无 CVE；无比赛名/题目名/flag 原值。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-java-defineclass-base85-nested-class-unpack/
draft: false
kb_aliases:
- Java 动态加载类脱壳
- ClassLoader defineClass 逆向
- defineClass Base85 脱壳
- 嵌套 defineClass 类保护
- Java class Base85 多层
- Java 动态类加载保护
---

## 一句话结论

Java 校验类把真正的逻辑编译成 class 字节再 Base85 编码成字符串常量存放，运行时通过 `ClassLoader.defineClass(name, bytes, 0, len)` 解码并加载（解码结果以 `CAFEBABE` 开头）；保护是多层的——解出的 class 里又藏着下一层的 Base85 串。由于每层都是「常量池里的 Base85 串 → class 字节」的固定模式，脚本按 `+kO#`（CAFEBABE 的 Base85 编码）前缀定位各串段、跳过固定间隔拼接、解码并递归，即可自动脱到最内层，再逐个还原各 Verifier 的简单校验。

## 原理

- **动态加载类保护**：反编译入口类可见 flag 被 `StringTokenizer` 按 `_` 拆成 8 段，分别交给 `Verifier0`~`Verifier7` 的 `verifyFlag` 校验。点开 Verifier 类，其逻辑是：
  ```java
  private static byte[] arr = jBaseZ85.decode(new String("+kO#..."));
  public static boolean verifyFlag(String paramString) {
      Verifier0 localVerifier0 = new Verifier0();
      Class localClass = localVerifier0.defineClass("Verifier0", arr, 0, arr.length);
      Object localObject = localClass.getMethod("verifyFlag", new Class[] { String.class })
                                       .invoke(null, new Object[] { paramString });
      return ((Boolean) localObject).booleanValue();
  }
  ```
  `defineClass` 是 `ClassLoader` 的 protected 方法，Verifier 类继承 ClassLoader 后可直接把任意字节数组定义为类；真正的校验代码不在编译产物里，而藏在字符串常量中。
- **Base85 → class 字节**：把常量串用 `jBaseZ85.decode` 解码（直接在 IDE 里执行，或按实现自写解码），输出开头即 `CAFEBABE`，是合法 Java class 文件；存成 `.class` 用 jd-gui 打开可看到下一层代码。样本解出的 class 有约 3MB，说明层数很多，必须自动化。
- **嵌套与自动提取**：解出的 class 里再次出现 `new String("+kO#...")` 形式的 Base85 串。因为 `+kO#` 正是 `CAFEBABE` 四字节的 Base85 编码，可以用该前缀在 class 字节中定位每段串的起点。
- **常量池中字符串被拆段**：源码里是多个 `new String("...") + new String("...") + ...` 拼接，体现在 class 常量池里各段字符串之间夹着无关数据；实测第一段之后间隔 13 字节、其后每段间隔 3 字节，写脚本时按固定间隔过滤即可（或更稳妥地逐段按前缀定位、按字符串长度截取）。
- **最内层是简单校验**：8 个 Verifier 分别做 XOR 0x42、字符串逆序、`(c + "foo").hashCode()` 比较（字符 32..126 直接爆破）、凯撒移位 12、`c * 27 + 568` 算术、MD5、SHA1、明文比较——都是可逆变换或可查表的哈希，逐段还原后按 `_` 拼接即得 flag。
- **为什么成立**：`defineClass` 只要求字节是合法 class 格式，不做签名验证；反射 `getMethod("verifyFlag").invoke` 让外层类无需在编译期知道被加载类的类型。任何「字节数组 → defineClass」的保护都可以离线还原：要么静态提取常量串逐层解码，要么运行时在 defineClass 处 dump。

## 触发条件

- 目标 Java 类中出现 `defineClass(` 调用，且参数字节数组来自 `Base85`/`Base64`/XOR 等解码的字符串常量（或静态字段）。
- 解码后的字节以 `CAFEBABE` 开头（是 class 文件）。
- jd-gui/CFR 等反编译只能看到编码串，看不到实际校验逻辑。
- 有可运行该 Java 代码的 JRE（或自写解码器）与反编译器。

## 利用步骤

1. 用 jd-gui 打开入口类，定位 `defineClass` 调用与 Base85 解码串（如 `jBaseZ85.decode(new String("+kO#..."))`）。
2. 在 IDE 中执行解码（或按实现自写 Base85 解码），确认输出以 `CAFEBABE` 开头，落盘为 `.class`。
3. 用 jd-gui 打开解出的 class；若仍含 `new String("+kO#...")` 串，说明还有下一层。
4. 写自动化脚本：读 class 字节，按 `+kO#` 前缀定位各段 Base85 串，提取每段（首段后跳过 13 字节、其余段间跳过 3 字节），拼接后解码得到下一层 class 字节。
5. 循环执行第 4 步直到解出的 class 不再含编码串（最终解出 8 个 Verifier 类；原文件约 3MB 说明层数不少），得到 Verifier0..Verifier7。
6. 逐层还原校验：XOR/逆序/凯撒/线性算术直接逆运算；`hashCode` 用 Java 对 32..126 爆破；MD5/SHA1 到在线哈希站查表。
7. 8 段按 `_` 拼接并套上 flag 前后缀，得到完整 flag。

## PoC

```python
# 思路骨架（原文未给完整脚本，仅描述特征与间隔）
# 1) 读 class 字节；2) 按 CAFEBABE 的 Base85 编码前缀定位各串段；
# 3) 跳过段间固定间隔（首段后 13 字节、其后 3 字节）拼接；4) 用 jBaseZ85 同款解码器解码 → 下一层 class
import re

MARK = b"+kO#"   # CAFEBABE 的 Base85 编码

def next_layer(class_bytes: bytes, decode_z85) -> bytes:
    chunks, pos = [], 0
    while True:
        i = class_bytes.find(MARK, pos)
        if i < 0:
            break
        # 段尾：class 常量池中字符串后的结构字节；按样本可写死间隔过滤
        j = i
        while j < len(class_bytes) and 33 <= class_bytes[j] < 127:
            j += 1
        chunks.append(class_bytes[i:j])
        pos = j + 3
    return decode_z85(b"".join(chunks))
```

```java
// 最内层校验之一：hashCode 比较，直接对可打印字符爆破
for (int i = 0; i < encrypted.length; i++)
    for (char c = 32; c < 127; c++)
        if (encrypted[i] == (c + "foo").hashCode())
            System.out.print(c);
```

## 变体与关联

- **其它编码**：Base85 换成 Base64/XOR/AES 同样成立，核心是 `defineClass` 的参数是运行时解码的字节数组。
- **多层嵌套**：同一模式层层包裹（原文件约 3MB、层数不少；最终解出 8 个 Verifier 类）；自动化循环比手工逐层快。
- **运行时 dump 替代静态提取**：在 `defineClass` 下断点 / hook（JVMTI、Java agent）可 dump 解码后的类字节；参见 [[code-analysis-reverse-unpacking-classfinal-javaagent-runtime-class-dump]]、[[code-analysis-reverse-unpacking-jvmti-classfileloadhook-frida-dump]]、[[code-analysis-reverse-unpacking-xjar-encrypted-class-heap-key]]。
- **hashCode 爆破**：Java `String.hashCode` 是确定算法、字符集小，可直接枚举；参见 [[ctf-reverse-java-string-hash-8digit-bruteforce]]。
- **哈希查表**：MD5/SHA1 短串可到在线哈希库反查。

## 检测与防御

- 这是逆向分析场景，不针对生产系统。
- 对软件保护方：`defineClass` + 字符串编码只提高逆向成本，不是安全边界；关键校验应放在服务端或做签名校验。
- 检测（蓝队/恶意样本）：Java 类中调用 `defineClass`/自定义 ClassLoader 加载解码字节数组，是内存马/loader 的典型特征，可静态扫描 `defineClass(` 与 `decode(` 的组合。
