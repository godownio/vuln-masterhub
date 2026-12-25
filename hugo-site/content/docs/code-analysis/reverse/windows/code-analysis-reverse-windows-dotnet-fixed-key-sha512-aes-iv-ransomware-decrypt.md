---
id: code-analysis-reverse-windows-dotnet-fixed-key-sha512-aes-iv-ransomware-decrypt
title: 固定密钥 .NET 勒索软件分析与解密（.fucking 后缀）：AES key/IV 取自 SHA512(硬编码串) 的前 0x20 字节与 0x20-0x30 字节，Form2 用字符串表偏移 1124 的固定密码比对，输入密码或按派生 key 即可还原文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: dotnet-ransomware-fixed-sha512-derived-aes-key-iv-decrypt
tags:
- windows
- ransomware
- dotnet
- csharp
- aes
- sha512
- decrypt
- malware-analysis
- fixed-key
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1517
  verified_at: '2026-12-22T08:37:35+08:00'
  notes: 已对照原文与本地图 01-20 核对：.fucking 后缀、Form1 隐藏/Timer 100ms、AES key=前0x20 字节 IV=0x20-0x30（图10 SHA512 十六进制一致）、Form2 CompareString(TextBox1.Text, iAGT7PZUW(1124)) 与 Form3 解密、密码 maaf saya lupa passnya 均与原文一致；无真实联系/钱包 IOC 入卡；未设 affected_versions；未实机复跑解密。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-dotnet-fixed-key-sha512-aes-iv-ransomware-decrypt/
draft: false
kb_aliases:
- Fucking 勒索软件
- .fucking 后缀勒索
- 固定密钥勒索解密
- SHA512 派生 AES key IV
- madafakah 勒索
- Form1 ListBox Timer 加密
- AES 固定 key IV 解密
- 一机同密 勒索
---

## 一句话结论

一个 .NET（C#）勒索样本把用户文件用 AES 加密并追加 `.fucking` 后缀：三个窗体里 Form1 隐藏运行（遍历目录→把非 `.fucking` 文件放进 ListBox1→100ms 定时器逐个 `EncryptOrDecryptFile(..., ActionEncrypt)` 并改名），Form2 只要求输入一个固定密码，Form3 在密码正确后逐个解密还原；它没有 AES+RSA 的一机一密设计——AES key/IV 由硬编码串的 SHA512 哈希切段（前 0x20 字节为 key、0x20–0x30 字节为 IV），固定密码也是从内置字符串表偏移 1124 处取出的 `maaf saya lupa passnya`，因此只要拿到密码（输入 Form2）或按同一派生关系复算 key/IV 写脚本，就能解开所有受害机器的 `.fucking` 文件。

## 原理

- **样本形态**：`aa.exe`/`madafakah.exe`，125,952 字节（属性对话框显示 123 KB），C#/.NET 程序集 madafakah（1.0.0.0），文件说明/产品名 `madafakah`，版权栏伪装 `Copyright © Microsoft 2017`。dnSpy 反编译树可见随机类名（`m4bpguG5abU260W8Ln`、`fSxStKlmqHyEdGRUYu`、`XI7o9RRkw1l6Plj98o`、`YbuW0BdYSdQF3JlbsC` 等）——做了轻度混淆。
- **三个 Form 分工**：Form1 加密（Load 里先 `this.Hide()` 隐藏，代码含 `while (false) { object arg_0A_0 = null[0]; }` 这类死码）；Form2 提示输入解密密码（窗口文字 `waduuh,, filenya terEncrypt niih`、按钮 `Decrypt`、`Don't close before Decrypted`）；Form3 只在密码正确时显示并解密文件。
- **加密流程（Form1）**：枚举文件（原文遍历根目录到 Z 盘）；对每个 `current3.EndsWith(m4bpguG5abU260W8Ln.iAGT7PZUW(322))` 为 false 的文件（322 偏移的串即 `.fucking`）加入 `ListBox1`；`Timer1` 间隔 100（ms）的 Tick 调用加密：`CreateKey(m4bpguG5abU260W8Ln.iAGT7PZUW(804))`、`CreateIV(同一个实参)`，`EncryptOrDecryptFile(filename2, filename2 + iAGT7PZUW(322), byte_0, byte_1, Form1.CryptoAction.ActionEncrypt)`；调试时可见 `C:\Users\forrest\Documents\desktop.ini` → `desktop.ini.fucking`。
- **key/IV 派生**：`CreateKey(string strPassword)` 把口令 `ToCharArray()` 后逐字符 `Strings.Asc` 转 byte 数组，用 `SHA512Managed.ComputeHash` 求 SHA512，取哈希前 32 字节（`byte[] array4 = new byte[32]`）作为 AES key；`CreateIV` 同法取同一哈希偏移 0x20–0x30 的 16 字节作为 IV。原文列出 `SHA512("FucktheSystem")` 的十六进制：`DB 5D 07 9E FA 07 AE A3 EE 81 64 DB 76 D9 6A BE EB BE 3E 71 8F 36 B1 E7 E0 DA 94 16 90 C8 18 84 62 F1 01 62 03 F2 D1 89 E6 39 34 6B 5B 24 35 D3 72 1F ED 11 C7 0C 3C 29 0F 7F 72 EE F5 1B 64 62`——前 32 字节（0x00–0x20，图中绿色）为 key，接着 16 字节（0x20–0x30，红色）为 IV。
- **AES 加解密**：`EncryptOrDecryptFile` 里按 `CryptoAction` 分支：`case ActionEncrypt: CryptoStream = new CryptoStream(this.fsOutput, rijndaelManaged.CreateEncryptor(byteKey, byteIV), CryptoStreamMode.Write)`；`ActionDecrypt` 用 `CreateDecryptor(byteKey, byteIV)`（RijndaelManaged = AES）。
- **密码校验（Form2）**：`bool flag = Operators.CompareString(this.TextBox1.Text, m4bpguG5abU260W8Ln.iAGT7PZUW(1124), false) == 0; if (flag) { MyProject.Forms.Form3.Show(); this.Hide(); }`，不相等则弹框 `hmmm,,Jangan Asal Wooy`。`iAGT7PZUW(int)` 是作者自定义字符串取值方法，内部经 `aMDjge9fDvHIartRnZ(object obj, object bytes, int index, int count)` 调 `obj.GetString(bytes, index, count)` 从内置字符串表按偏移取串；所以从调试器 dump 这张表即可静态读出密码：表里每项前 4 字节是长度（示例 `2C 00 00 00` = 0x2c = 44 字节，即 22 个 UTF-16 字符），偏移 1124（0x464）处取 0x2c 字节得到 `maaf saya lupa passnya`。
- **为什么可解**：对照主流勒索（AES 加密文件 + RSA 包裹 per-victim AES key）本样本是"全机同密"：key/IV 由固定串派生、密码固定写在字符串表里。原文点评：设计简单，面向的不是大众而是特定人群/渠道传播。输入密码后 Form3 遍历文件名逐个 AES 解密，最终弹窗 `Done — Your All Files Are Decrypted Enjoy Guys`。
- **解密注意**：RijndaelManaged 默认 CBC + PKCS7，`CryptoStream` 写入即按此加密；若写脚本解密需用同一 key/IV 做 AES-CBC/PKCS7（原文未明说模式，但 .NET 默认如此）。

## 触发条件

- 拿到加密样本（`aa.exe`/`madafakah.exe`，.NET）或仅拿到被加密的 `.fucking` 文件。
- 样本为本文这一版（硬编码串 `FucktheSystem` 派生 key/IV、固定密码 `maaf saya lupa passnya`）；作者升级更换常量后需重新分析。
- 有 .NET 反编译/调试工具（dnSpy 之类）或能按算法复算 key/IV。

## 利用步骤

1. 识别：文件后缀被追加 `.fucking`（如 `test1.txt.fucking`…`UpDate.exe.fucking`）；样本属性 madafakah / 1.0.0.0；PE 头判断为 .NET。
2. 反编译样本，看三个 Form：Form1（`Form1_Load` 里 `this.Hide()`；枚举文件→`EndsWith(iAGT7PZUW(322))` 判断不看后缀；`Timer1`（Interval 100）到点调 `EncryptOrDecryptFile`）、Form2（密码框）、Form3（解密并弹 Done）。
3. 找密钥：看 `CreateKey`/`CreateIV`——AES key = SHA512(参数字符串) 前 0x20 字节，IV = 哈希 0x20–0x30 字节；参数是字符串表里偏移 804 的串（原文指出即 `FucktheSystem`）。按原文给出的 SHA512 十六进制直接切段即可。
4. 找密码：看 Form2 的比较逻辑 → `iAGT7PZUW(1124)`；dump 内置字符串表（前 4 字节为长度 DWORD（0x2c），偏移 1124/0x464 处取 0x2c 字节的 UTF-16）得到 `maaf saya lupa passnya`。
5. 还原：把密码填进 Form2 点 Decrypt，Form3 解密每个 `.fucking` 文件；或写脚本用 key/IV 做 AES-CBC/PKCS7 解密（去掉 .fucking 后缀回到原名）。
6. 验证：原文在 Form3 看到文件列表与 `Done — Your All Files Are Decrypted Enjoy Guys`。

## PoC

```python
# 按原文算法复算 key/IV 并解密单个 .fucking 文件
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

H = hashlib.sha512(b"FucktheSystem").digest()
key, iv = H[:0x20], H[0x20:0x30]          # key=前 32 字节, IV=0x20..0x30

for src in ["test1.txt.fucking", "UpDate.exe.fucking"]:
    data = open(src, "rb").read()
    pt = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)  # RijndaelManaged 默认 CBC+PKCS7
    open(src[:-8], "wb").write(pt)          # 去掉 ".fucking"
```

```text
# 从字符串表取固定密码（原文调试器 dump 的结果）
偏移 1124 (0x464) 前 4 字节: 2C 00 00 00  -> 长度 0x2c
其后的 UTF-16 串: "maaf saya lupa passnya"
```

## 变体与关联

- 对照（一机一密勒索，key 需从样本/C2 取）：[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]（C2 下发 RSA 私钥与加密 AES key，文件头存 IV）、[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]、[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]、[[code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption]]；本卡是固定派生密钥、无 RSA、无赎金说明文件的简单样本。
- 关联 [[code-analysis-reverse-windows-cobain-ransomware-tls-callback-api-table-aes-encryption]]、[[code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap]]：其它 .NET/勒索样本的密钥与加密流程分析。
- 关联字符串表取串方法卡：[[code-analysis-reverse-obfuscation-dotnet-string-table-getstring-offset]]（本卡 Form2 密码提取的通用化）。
- 变体：若作者换掉硬编码串 → key/IV 随之变（重新算 SHA512 切段）；若把 CreateKey/CreateIV 的参数由同一串改为两个串需分别看调用；若密码也在字符串表别的偏移，同法 dump 后按偏移取；脚本解密需确认 padding/mode（原文样本默认 CBC/PKCS7）。
- 原文提到同作者此前分析过的 CryptoShield、sega 等家族作对比（CryptoShield 至少一机一密）。

## 检测与防御

- 检测：批量出现 `*.fucking` 后缀文件；可疑 .NET 进程隐藏窗体（Form1 Hide）并高频改写/重命名用户文件；进程属性伪装 Microsoft 版权但与签名不符（madafakah）。
- 防御：离线备份/快照；最小权限与 AppLocker/WDAC 限制未知 .NET 程序；EDR 监控大规模文件改名/加密行为（100ms 定时器循环）；邮件/共享渠道投递的木马拦截。
- 应急：拿本文密码 `maaf saya lupa passnya` 尝试解密（若样本未升级）；或按 SHA512 派生 key/IV 写脚本批量解密；清样本、断网、恢复备份。
- 备注：原文无 CVE 且未给受影响系统，affected_versions 未填；样本常量随时可能变化，解密前先核对样本哈希/函数名是否与本卡描述一致。
