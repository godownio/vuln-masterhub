---
id: ctf-reverse-java-charset-reader-binary-fffd-65533
title: Java 字符流（InputStreamReader/FileReader）读二进制时非法序列被替换为 U+FFFD(65533)：逆向复现校验算法须按解码后 char 值计算
type: scenario
domain: ctf
path: ctf/reverse
technique: java-charset-reader-binary-replacement-char-reproduce
tags:
- java
- android
- reverse
- charset
- encoding
- inputstreamreader
- filereader
- reproduction
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1232
  verified_at: '2026-12-14T08:01:53+08:00'
  notes: 已对照原文全文核对：调试观察到非法字节解码为65533、0xFFFD解释、InputStreamReader字符流与字节流差异及取模参与运算的复现要点均与原文一致；卡片对原文所有大于127字节均变65533的表述补充了按字符集与序列合法性的边界修正，成立。原文6张外链截图未随抓取落盘，结论不依赖截图
url: /docs/ctf/reverse/ctf-reverse-java-charset-reader-binary-fffd-65533/
draft: false
kb_aliases:
- InputStreamReader 65533
- FileReader 读图片乱码
- 字符流读二进制
- U+FFFD 替换字符
- 字节流与字符流差异
- Java 解码替换行为
---

## 一句话结论

Java/Android 程序若用字符流（`FileReader`、`new InputStreamReader(InputStream)`、`BufferedReader` 等）按默认字符集读取二进制文件，解码器会把无法映射的字节序列替换为 U+FFFD（十进制 65533），程序内存中的 `char` 值与文件原始字节不同；逆向复现这类校验/派生算法时，必须按解码后的 char 值（非法序列=65533）计算，直接用原始字节算会得到错误结果。

## 原理

- **字符流是字节→字符的桥梁**：`InputStreamReader` 内部用 `StreamDecoder` 按指定或平台默认字符集把字节解码成 Unicode 字符；Java 内部一律用 Unicode 表示字符，读入时存在本地字符集到 Unicode 的转换过程。
- **解码失败默认替换**：字符集解码遇到非法/不完整序列时，默认 CodingErrorAction 为 REPLACE，输出 Unicode 替换字符 U+FFFD（"�"，码点 0xFFFD = 65533），而不是抛异常或保留原始字节。这就是调试器里看到 65533 的原因。
- **与字节流的区别**：`FileInputStream.read()`/`RandomAccessFile.read()` 返回 0–255 的原始字节；字符流返回的是解码后的字符码点，二者对同一文件可能完全不同。
- **为何出现该现象**：案例中 APK 用字符流读取 assets 里 jpg 的前 1024 字节，JPEG 文件头 `0xFF 0xD8` 等高位字节在默认字符集下构成非法序列，被替换为 65533；随后算法对该 char 值取模（65533 % 10 = 3）参与 key 计算。用原始字节复现（如按 0xFF=255 计算）会得到错误字符——案例里错误结果与正确结果仅差一位（`...AmZB...` vs `...CmZB...`），因为 65533%10 恰好与某字节运算巧合接近。
- **边界**：并非“所有 ≥0x80 的字节都变 65533”——合法的多字节序列（如 UTF-8 三字节汉字、GBK 双字节）会被解码为对应字符；只有该字符集下非法/不可映射的序列才变成 U+FFFD。具体替换粒度（每字节一个还是每序列一个）取决于解码器实现，复现时应用相同字符集解码。

## 触发条件

- 被逆向的程序用字符流 API（`FileReader`、`InputStreamReader`、`BufferedReader.readLine` 等）读取二进制数据（图片、压缩包、加密块）；
- 使用默认字符集或非二进制安全字符集（UTF-8/GBK 等），且数据中存在非法序列；
- 程序对读入的 char 值做算术/查表参与校验或密钥派生。

## 利用步骤

1. jadx/jd-gui 反编译，定位读取文件与校验/派生逻辑，确认读入 API 是字符流还是字节流（`FileReader`/`InputStreamReader` 即字符流）。
2. 动态确认：给 APK 加 `android:debuggable="true"`，用 Android Studio「Profile or Debug APK」加载（需匹配 SDK 与 USB 调试设备），在 smali 断点处看变量窗口中的 char 数组值；或直接在 PC 上写等价 Java 片段打印读取结果。
3. 观察非法字节（如 JPEG 头 `0xFF 0xD8`）在内存中变为 65533。
4. 写 exp 时按解码语义复现：用与目标相同的字符集解码后取码点，而不是直接使用原始字节；对 65533 参与取模/加减。
5. 用本地 Java 片段与 Python 解码结果交叉验证后再提交/还原输入。

## PoC

```java
// 目标程序的读法（问题根源）：字符流 + 默认字符集
try (Reader r = new FileReader("src.jpg")) { // 等价 new InputStreamReader(new FileInputStream(...), 默认字符集)
    int c;
    int i = 0;
    while ((c = r.read()) != -1 && i < 8) {
        System.out.println(i + ": " + c); // 0xFF 0xD8 等非法序列 -> 65533
        i++;
    }
}
```

```python
# 复现：用与目标相同的字符集解码，非法序列得到 U+FFFD
data = open('src.jpg', 'rb').read()
chars = [ord(ch) for ch in data.decode('utf-8', errors='replace')]  # 目标为 GBK 时换 'gbk'
print(chars[:8])  # 非法序列位置为 65533
```

## 变体与关联

- 字符集差异：`ISO-8859-1` 把每个字节一一映射为 0–255，不会产生替换字符，常用于“按字节读但用字符流”的规避写法；UTF-8/GBK 下非法序列才变 65533；复现前先用目标环境的 `file.encoding`/显式 charset 确认。
- API 变体：`BufferedReader.readLine()` 同样经过解码，换行切分与替换行为会同时影响结果；`Scanner` 也基于字符解码。
- 关联逆向陷阱：字符串比较/校验前若经过 `String` 构造（`new String(bytes)` 或 `new String(bytes, charset)`），同样按字符集解码，可能产生替换字符；跨语言复现（Java 目标用 Python 写 exp）时优先模拟解码而非字节运算。

## 检测与防御

- 逆向侧：结果与预期只差个别字符时，优先怀疑字符流解码替换/字符集不一致，而不是有符号与无符号转换。
- 开发侧：二进制数据必须用字节流读取；确需字符流时显式指定 `ISO-8859-1` 或用 `CharsetDecoder` 设置 REPORT 以暴露数据问题；不要用 `FileReader` 处理图片/压缩包等二进制。
