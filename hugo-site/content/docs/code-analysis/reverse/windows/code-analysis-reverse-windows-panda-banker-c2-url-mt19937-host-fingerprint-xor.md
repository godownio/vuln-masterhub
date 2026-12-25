---
id: code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor
title: Panda Banker C2 URL 生成算法：Mersenne Twister 随机路径段 + 主机指纹（计算机名/InstallDate/DigitalProductId CRC/OSVERSIONINFOEX CRC）SHA256 前 16 字节循环 XOR，base64 变体替换并随机追加 /
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: panda-banker-c2-url-mt19937-host-fingerprint-xor
tags:
- windows
- malware-analysis
- reverse-engineering
- c2
- url-generation
- mersenne-twister
- host-fingerprint
- base64
- panda-banker
- zeus
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1420
  verified_at: '2026-12-20T11:27:30+08:00'
  notes: 已对照原文与图09等核对：URL 第一段 MT 伪随机、第二段主机指纹 SHA256 前16字节 XOR 与 base64 变体替换一致；原文伪代码逐字节/整体 base64 歧义已在卡内注明，未实测样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor/
draft: false
kb_aliases:
- Panda Banker C2 URL
- C2 URL 生成算法
- 主机指纹 URL
- Mersenne Twister 随机路径
- URL 第一段 第二段
- base64 变体 - _ 替换
- Zeus URL 生成
---

## 一句话结论

Panda Banker（Zeus 源码系银行木马）访问 C2 的 URL 由「配置里内嵌的 C2 域名 + 第一段随机路径 + 第二段主机绑定路径」拼成：第一段用 Mersenne Twister 随机数决定长度（2~10）并从 62 字符集（`qwerty…QWERTY…1234567890`）随机取字符；第二段取 4 项主机指纹——`GetComputerNameW` 的计算机名、注册表 `InstallDate`、`DigitalProductId` 的 CRC、`OSVERSIONINFOEX` 的 CRC——打包求 SHA256 取前 16 字节并与第一段循环 XOR，再把结果 base64 编码并替换 `+→-`、`/→_`、`=→删除`，最后以 `mt_rand() % 100 < 20` 的概率追加 `/`。URL 看起来是一串随机字符，但对同一受害者主机可稳定复算，可用于流量归类、检测规则与 C2 仿真。

## 原理

- **第一段（随机长度 2~10 的随机字符串）**：
  1. 长度 `len = (Mersenne Twister 随机值 % 9) + 2`，落在 2~10；
  2. 字符集为 `qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890`（62 个）；
  3. 每个字符取 `idx = (Mersenne Twister 随机值 % 62)` 索引该字符集，重复 `len` 次。
- **第二段（16 字节主机指纹异或结果）**：
  4. 收集 4 个值：`GetComputerNameW` 取计算机名；`HKLM\software\microsoft\windows nt\currentversion` 的 `InstallDate`；同键 `DigitalProductId` 的 CRC 值；`GetVersionEx` 得到的 `OSVERSIONINFOEX` 的 CRC 值；
  5. 将 4 个值打包后计算 SHA256，取前 16 字节；
  6. 与第一段循环 XOR：`out[i] = sha16[i] ^ part1[i % len(part1)]`（i=0..15）；
  7. 对结果做 base64 编码，字符替换 `+ → -`、`/ → _`、`= → 删除`；再按 `mt_rand() % 100 < 20` 随机在第二段末尾追加 `/`。
- **拼接**：`C2 域名 + "/" + 第一段 + "/" + 第二段`。原文示例 URL：`hXXps://mystratustore[.]xyz/e9FvqEZ5E3/A4J/YLI/F99Yw/nn6Ve-te-RA/`（图中标注 C2 域名来自 payload 内嵌配置，后面两段分别为 1st part 与 2nd part；可见随机段与 base64 变体段混在路径里）。
- **为什么这样设计**：URL 路径每次看似随机（第一段来自 MT PRNG），静态 IOC 只留下域名；第二段绑定主机指纹（计算机名、安装日期、产品 ID、系统版本），同一受害者可复算、换台主机就变，C2 可借此识别 bot 并把配置与主机绑定；主机指纹本身也起到画像作用。
- **与 DGA 的区别**：域名固定（来自配置），随机化的只是路径；不依赖时间种子，而依赖 MT PRNG 与主机 4 项指纹。
- **难点**：要完整复算/预测随机段，需要知道样本的 MT 种子/状态（同版本 CRT 的 `mt_rand` 或抓包对齐）；第二段只要知道 4 项主机值即可离线复算（与 PRNG 无关）。

## 触发条件

- 分析/取证场景：拿到 Panda Banker 样本与其内嵌配置（含 C2 域名），并掌握受害者主机的 4 项指纹（或可在主机上读取注册表/版本信息）。
- 复现随机段需与样本一致的 Mersenne Twister 序列或抓一次 URL 来对齐；「利用方法」不涉及对真实目标的破坏。
- 若要做流量归类，只需 URL 形态特征（域名 + 随机大小写字母数字路径 + 含 `-`/`_` 的 base64 变体段）。

## 利用（分析）步骤

1. 从样本内嵌配置中取出 C2 域名（配置经 AES 加密，解密后可见 RC4 加密的 URL 列表与 RSA 公钥，见关联卡）。
2. 按上节算法实现 `gen_part1()`（MT19937 + 62 字符集）与 `gen_part2(machine_name, install_date, digital_product_id_crc, osversioninfoex_crc)`。
3. 在沙箱/样本运行中抓一次 C2 请求 URL：用抓到的第一段与本地 MT 序列对齐（或直接取随机段长度 2~10 的特征），再用主机 4 项指纹复算第二段，与抓包一致即验证算法。
4. 得到生成器后可离线复算/预测该主机的后续 URL、对日志中的 URL 按形态聚类（Panda Banker 流量识别），或构造 C2 仿真返回响应。

## PoC

```python
# 按原文步骤还原的 URL 生成示意（MT 部分需替换为与样本一致的 mt_rand 序列）
CHARSET = "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890"

def gen_part1(mt_next):
    n = mt_next() % 9 + 2                      # 2..10
    return "".join(CHARSET[mt_next() % 62] for _ in range(n))

import hashlib, base64
def gen_part2(mt_next, part1, computer_name, install_date, dpid_crc, osvi_crc):
    raw = f"{computer_name}|{install_date}|{dpid_crc}|{osvi_crc}".encode()
    sha16 = hashlib.sha256(raw).digest()[:16]  # 前 16 字节
    out = bytes(b ^ ord(part1[i % len(part1)]) for i, b in enumerate(sha16))
    s = base64.b64encode(out).decode().replace("+", "-").replace("/", "_").replace("=", "")
    return s + ("/" if mt_next() % 100 < 20 else "")   # 20% 概率追加 /

# url = f"https://{c2_domain}/{part1}/{part2}"
```

（原文伪代码写“resultlist 中每个值都用 base64 编码并替换 + / =”，可理解为对 16 字节结果整体 base64；逐字节 base64 时以样本实测为准。）

## 变体与关联

- 变体：只需 URL 形态即可做检测规则（固定域名 + 变长随机段 + 含 `-`/`_` 的 base64 变体段 + 末尾可能带 `/`）。
- 关联：[[defense-forensics-panda-banker-c2-aes-rsa-sha256-two-layer-protocol]]（同一样本的 C2 请求/响应加密结构与配置字段）、[[pentest-c2-panda-banker-browser-api-hook-webinject-csp-strip-mitb]]（同一样本的浏览器注入）、[[code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol]]（另一 RAT 的 C2 协议）、[[code-analysis-reverse-windows-rootkit-dga-date-seed-chrfun]]（另一种 URL 生成：日期种子 DGA）、[[code-analysis-reverse-windows-wikiloader-c2-url-odd-index-cookie-profile]]（C2 URL 重建）。
- 边界：MT 随机段需与样本 PRNG 状态一致才能预测；4 项指纹的取值格式（DigitalProductId 为 REG_BINARY、InstallDate 为 DWORD 文本、OSVERSIONINFOEX 字段组合）影响哈希结果，需按样本实际实现核对；域名固定，封域名仍然有效。

## 检测与防御

- 检测：外部请求 URL 形态异常（固定域名 + 2~10 位随机字母数字段 + 带 `-`/`_` 的类 base64 段 + 可能尾随 `/`）；同一主机第二段 URL 稳定不变；请求体非明文（见 C2 协议卡）；样本进程注入浏览器。
- 防御：基于域名 + URL 形态的出网规则；出网白名单/代理审计；EDR 监控浏览器进程被注入与 WinINet/NSPR/Winsock hook；域名被动 DNS 与证书情报（原文 C2 域名示例 mystratustore[.]xyz）。
