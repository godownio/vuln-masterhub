---
id: code-analysis-reverse-windows-chainshot-flash-downloader-rsa512-aes-cbc-iv-zlib-decrypt
title: CHAINSHOT Flash 下载器动态 RSA-512 加密 payload 解密：POST 中的模数 n 分解出私钥 → RSA 解出 AES key → 偏移 0x44 处 16 字节 IV 做 AES-128-CBC → 0x789c zlib 用 offzip 解压
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: chainshot-flash-rsa512-modulus-aes-iv-zlib-payload-decrypt
tags:
- malware-analysis
- cve-2018-5002
- chainshot
- flash
- rsa-512
- factoring
- aes-cbc
- zlib
- offzip
- payload-decrypt
- windows
cve:
- CVE-2018-5002
affected_versions: Adobe Flash Player <= 29.0.0.171（原文：影响 Adobe Flash Player 29.0.0.171 及所有之前的版本）
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:04:17+08:00'
  notes: 已对照原文与图1/图2核对：RSA-512 模数分解、p/q、IV 位于 0x44、AES-128-CBC 与 0x789c zlib/offzip 流程及数值均与原文一致；未复跑解密
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-chainshot-flash-downloader-rsa512-aes-cbc-iv-zlib-decrypt/
draft: false
kb_aliases:
- CHAINSHOT payload 解密
- CVE-2018-5002 payload 解密
- Flash 下载器 RSA-512
- 512 位 RSA 模数分解
- FlashVars encKeyUrl
- stabUrl FlashVars
- AES-128-CBC IV 0x44
- offzip 解压 shellcode
- Factoring as a Service
---

## 一句话结论

采用“每次感染在内存中现生成 512 位 RSA 密钥对、把公钥模数 n 发给 C2 加密 128 位 AES key、再用 AES 加密漏洞利用/shellcode payload”的 Flash 下载器（CVE-2018-5002 攻击链，CHAINSHOT），可在抓包拿到模数 n 后用 512 位整数分解（如 Factoring as a Service）求出 p、q 并构造私钥：先用 `openssl rsautl -decrypt` 解出 AES key，再取密文偏移 0x44 处的 16 字节作 IV、用解出的 16 字节 key 做 `openssl enc -aes-128-cbc -d`，明文开头为 0x789c 的 zlib 流，用 offzip 解压即得 shellcode payload。

## 原理

- **投递入口**：恶意 Excel 文档内置 Shockwave Flash ActiveX 对象。`Movie` 属性是 Flash 应用的 URL（Flash 应用以明文下载并执行）；`FlashVars` 是含 4 个 URL 的长字符串（如 `stabUrl=http://.../stab/<id>&encKeyUrl=http://...`），会传给下载的 Flash 应用。
- **动态密钥交换**：Flash 应用是混淆的下载器，启动后在内存中创建一个随机的 512 位 RSA 密钥对，私钥保留在内存中，公钥模数 n 发送给攻击者服务器；服务器用 n 与硬编码的 e=`0x10001` 加密 128 位 AES key（该 key 之前被用来加密漏洞利用和 shellcode payload），把加密的 AES key 与 AES 加密的 payload 发回；下载器用内存中的私钥解开 AES key，再解 payload。
- **为什么可破解**：512 位 RSA 不够安全，且公钥模数 n 就在 HTTP POST 请求里（抓包可得），配合硬编码的 e 就得到完整公钥；n 可分解为 p、q，从而算出私钥。
- **原文给出的解密参数与数值**（按原文顺序）：
  - POST 请求含模数 n 并返回加密 shellcode payload；原文称前两个字节用于提取 32 位版本 shellcode payload，去掉这两个字节后，十六进制模数 n 为 `0x7df305d5bcc659e5497e482bd0b507c44808deee8525f24b2712dc4a29f5c44e1e08c889a64521bbc67136ced11ace55b9bc2c1c7c96630aa515896b2f7341fd`。
  - 因子分解得到 p、q（原文数值）：p = `58243340170108004196473690380684093596548916771782361843168584750033311384553`，q = `113257592704268871468251608331599268987586668983037892662393533567233998824693`。
  - 用公开工具以 p、q 生成 PEM 格式私钥（原文给出 `-----BEGIN RSA PRIVATE KEY-----` 块）。
  - `openssl rsautl -decrypt -in enc_aes.bin -out dec_aes.bin -inkey private_key.pem` 解密；原文称解密的 AES 密钥位于 0x4 处、长度 0x40 字节，并给出 0x40 字节数据 `0x5BC64C5D...B501A` 与 `-K` 实际使用的 16 字节 AES 密钥 `0xE4DF3353FD6D213E7400EEDA8B164FC0`（原文两处“解密的 AES 密钥”表述并存，此处以 `-K` 取值为准）。
  - **AES**：Flash 下载器使用的 AES 有定制的初始向量——IV 位于加密点偏移 0x44 处，16 字节：`0xCC6FC77B877584121AEBCBFD4C23B67C`。
  - `openssl enc -nosalt -aes-128-cbc -d -in payload.bin -out decrypted_payload -K E4DF3353FD6D213E7400EEDA8B164FC0 -iv CC6FC77B877584121AEBCBFD4C23B67C`。
  - 解出的 shellcode payload 经 zlib 压缩（头部字节 0x789c），用 offzip 解压即得明文 shellcode；Flash 漏洞利用的解密相同（除 zlib 压缩/解压环节外）。
- **边界**：该路线成立的前提是下载器使用弱 RSA（512 位）且模数能在流量中抓到；若改用足够长的 RSA 或本地固定密钥则无法这样解。原文未展开 0x40 字节块与 16 字节 AES key 的关系（原文表述重复），相关数值以原文为准。

## 触发条件

- 捕获到该 Flash 下载器的流量（HTTP POST 中含十六进制模数 n，或从文档的 FlashVars 获取 `stabUrl`/`encKeyUrl` 等 URL）。
- RSA 密钥长度可分解（本例 512 位）。
- 手上有加密的 AES key 密文与 AES 加密的 payload（二者都由服务器返回）。

## 利用步骤

1. 从恶意 Excel 内嵌的 Shockwave Flash ActiveX 对象读取 `Movie`（Flash 应用 URL）与 `FlashVars`（4 个 URL，含 stabUrl/encKeyUrl）。
2. 抓包取 HTTP POST 中的十六进制模数 n（按原文去掉前导 2 字节）。
3. 分解 n 得到 p、q，用公开工具构造 PEM 私钥。
4. `openssl rsautl -decrypt` 解出 AES 密钥数据，取 16 字节 AES key。
5. 取密文偏移 0x44 处 16 字节为 IV，`openssl enc -nosalt -aes-128-cbc -d` 解密 payload。
6. 明文头为 0x789c（zlib），用 offzip 解压得到 shellcode payload。

## PoC

```bash
# 1) 分解模数 n（原文用 Factoring as a Service 之类的公开服务）得到 p、q，生成 private_key.pem

# 2) RSA 解出 AES 密钥
openssl rsautl -decrypt -in enc_aes.bin -out dec_aes.bin -inkey private_key.pem

# 3) AES-128-CBC 解 payload（IV 位于密文偏移 0x44 处，16 字节）
openssl enc -nosalt -aes-128-cbc -d -in payload.bin -out decrypted_payload \
  -K E4DF3353FD6D213E7400EEDA8B164FC0 \
  -iv CC6FC77B877584121AEBCBFD4C23B67C
```

```text
# 4) 明文头为 78 9c（zlib），用 offzip 解压得到 shellcode payload（原文：用 offzip 进行解压）
```

说明：以上命令与数值均来自原文的案例分析；本卡未在本机复跑，仅用于已授权样本分析。

## 变体与关联

- [[code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode]]（解出的 shellcode payload 之后的 FirstStageDropper/SecondStageDropper 多阶段链）。
- [[binary-pwn-browser-flash-exploit-shellcode-template-ntdll-midcall-ntprotectvirtualmemory]]（同一 payload 的 Flash 漏洞利用侧：shellcode 模板与 NtProtectVirtualMemory 调用）。
- 同类“RSA 包裹 AES key + 自定义 IV”的分析卡：[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]、[[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]。
- 变体：Flash 漏洞利用与 shellcode payload 的加密方式相同（原文：Flash 漏洞利用的解密在 zlib 压缩环节之外相同）。

## 检测与防御

- 检测：邮件/文档网关拦截带 Shockwave Flash ActiveX 对象（含 `Movie`/`FlashVars`）的 Excel 附件；IDS 识别 Host 上出现的 `encKeyUrl`/`stabUrl` 类 URL 模式与 POST 十六进制模数体；出站到可疑域名（原文列出的 C2 域名，见 staging 记录，未写入卡片）的 HTTP。
- 防御：及时升级/禁用 Adobe Flash Player（CVE-2018-5002 影响 29.0.0.171 及更早版本）；限制 Office 加载 ActiveX/Flash 控件；对可执行内容做沙箱动态分析；拦截外联。
