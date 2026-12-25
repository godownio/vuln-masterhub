---
id: defense-detection-behinder-no-file-fixed-prefix-traffic
title: 无马文件时识别冰蝎流量：同马请求前置字节固定（PHP assert|eval(base64_decode( / Java class 头 / C# DLL 头）、ASP 异或密钥恢复与命令执行父子双进程
type: scenario
domain: defense
path: defense/detection
technique: behinder-no-file-fixed-prefix-traffic-identification
tags:
- defense
- detection
- traffic-analysis
- webshell
- behinder
- xor
- aes
- process
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V924
  verified_at: '2026-11-17T20:28:53+08:00'
  notes: 已对照原文与32张图核对：原文第212行明确 3.0 去掉协商后密钥全程不变、同一 WebShell 每个流前置字节相同，php 为 assert|eval(base64_decode(、csharp 为 DLL 头、java 为 class 头，ASP 及无 openssl 的 PHP 用异或且密文前 16 字节与原始 payload 前 16 字节异或可得密钥；img15/16 为冰蝎加密 POST 与 64 字节响应，img17 ps -ef 显示 sh -c sleep 10 与 sleep 10 父子进程、img18 虚拟终端 sh -c /bin/bash 与 /bin/bash，双进程旁证成立。dedup 对 defense-detection-behinder-v2-v3-v4-key-mechanism-traffic 为 related：后者讲 V2/V3/V4 密钥协商与版本流量差异，本卡专讲无马文件时的固定前缀指纹、按语言明文头、ASP 异或密钥恢复与主机双进程，非同一清单；与 behinder40 会话命令明文卡（有密钥解密后）为关联不重复。路径 defense/detection 与既有冰蝎密钥机制卡同层，合理。未验证点：V3 密钥 md5(密码)[:16] 为原理性补充（原文只说密钥不变），PoC 为伪代码、异或索引方式以马源码为准且未本机验证；原文未提供可执行 pcap。
url: /docs/defense/detection/defense-detection-behinder-no-file-fixed-prefix-traffic/
draft: false
kb_aliases:
- 冰蝎无马文件识别
- 冰蝎固定前缀
- assert|eval(base64_decode(
- 冰蝎 ASP 异或密钥恢复
- 冰蝎流量弱特征
- Behinder 流量识别
---

## 一句话结论

拿不到冰蝎马文件、无法从马中取 AES 密钥时，仍可凭加密流量的固定结构识别：V3 起密钥由连接密码固定派生，同一 WebShell 的每条请求解密后都以同样明文开头，加密后前置字节恒定——PHP 载荷明文以 `assert|eval(base64_decode(` 开头、C# 载荷是 DLL 文件头（`MZ`）、Java 载荷是 class 文件头（`cafebabe`）；ASP（以及未启用 openssl 的 PHP）走异或时，利用异或自反性可用已知明文前缀恢复 16 字节密钥再解全量；主机侧命令执行与虚拟终端会形成 `sh -c <命令>` → 实际命令的父子双进程，可作旁证。

## 原理

- **固定密钥导致固定前缀**：冰蝎 V3 去掉密钥协商，密钥直接由连接密码派生（`md5(密码)[:16]` 一类），同一 WebShell 的所有会话共用该密钥；对称加密对相同明文前缀输出相同密文前缀，因此请求体的前若干字节在同一马的所有流量中恒定，可与背景 HTTP 流量区分。
- **明文前缀按语言固定**：冰蝎生成的载荷模板按语言有固定头部——PHP 插件代码以 `assert|eval(base64_decode(` 一类结构开头；C# 载荷本身是 DLL 文件（明文头 `MZ`/PE 结构）；Java 载荷是 class 文件（魔数 `cafebabe`）。加密后的密文前缀因此也按语言呈现为固定串，可作为“这是冰蝎”的弱指纹——反过来说，解密后看到这些头就能确认载荷语言与工具族。
- **异或情形可逆推密钥**：ASP 与部分 PHP 马在无 openssl 时对 payload 用 16 字节密钥做循环异或。异或自反：`密文 XOR 明文 = 密钥`。只要能获得/推测出原始载荷的前 16 字节（同语言插件模板的固定开头，或同版本工具的已知样本），把密文前 16 字节与之异或即得密钥，再用该密钥解全部流量。
- **主机侧旁证**：冰蝎执行命令/虚拟终端时，Web 进程会派生一个 shell 包装进程再派生实际命令（如 `sh -c sleep 10` → `sleep 10`），这种“父 shell + 子命令”的双进程链与单次业务进程差异明显，可结合进程树审计发现。
- **边界与误报**：V4 起允许自定义加解密算法与编码，固定前缀可能被破坏；HTTPS 流量需解密后才能分析；双进程链在正常业务（计划任务、系统调用）中也存在，只能作旁证；固定前缀只证明“同一密钥族”，最终确认仍需解密或主机侧证据。

## 触发条件

- 蓝队/NTA/应急场景，可获取 HTTP 层流量（HTTPS 需解密或旁路解析）。
- 攻击者使用未魔改或轻度魔改的冰蝎 V3/V4（默认 AES）客户端与对应马；ASP 场景使用异或。
- 没有马文件或马内密钥；仅凭流量做识别与弱解密。

## 利用步骤

1. 筛出对同一脚本路径的 POST；请求体多为 base64 文本或二进制、响应高熵，Content-Type 常为 `application/x-www-form-urlencoded` 或 `application/octet-stream`。
2. 取同一 URI 的前若干请求，比较请求体前 16/32 字节：若高度一致且不是常见表单前缀，则可能是固定密钥加密马（冰蝎 V3 特征）。
3. 记录固定前缀，与已知语言头比对：PHP 解密后应为 `assert|eval(base64_decode(` 一类；C# 为 DLL 头；Java 为 `cafebabe`。若已有历史样本或工具默认插件，可据此判断载荷语言。
4. ASP/异或场景：用推测出的明文前缀与密文前缀异或，得到 16 字节密钥（或 `key[i+1 & 15]` 循环序列），再解全部请求与响应验证明文是否成句（`|` 分隔功能名与参数）。
5. 主机侧用 `ps -ef`/进程树审计检查 Web 进程是否派生 `sh -c` → 命令的双进程，与流量时间对齐。
6. 取得马文件后按对应版本密钥机制正式解密，把弱识别升级为确定性证据。

## PoC

同马前缀比对与异或恢复的最小思路（Python 伪代码）：

```python
# 1) 同一 URI 的多个请求体，观察固定前缀
prefixes = [post_body[:32] for post_body in bodies]
print(set(prefixes))          # 若长度为 1，说明同一固定密钥加密

# 2) ASP/异或：已知明文前缀 -> 恢复密钥
known = b"assert|eval(base64_decode("   # 需按工具版本/样本确认
key = bytes(c ^ p for c, p in zip(cipher[:16], known[:16]))
plain = bytes(c ^ key[i % 16] for i, c in enumerate(cipher))  # 具体索引方式按马源码

# 3) 主机侧旁证
# ps -ef | grep -E "sh -c|/bin/bash"  查看 Web 进程的父子命令链
```

# 说明：原文仅给出固定前缀与异或恢复的思路，未提供可执行 PoC；已知明文前缀的可得性取决于是否有同工具样本，未在本机验证。

## 变体与关联

- 关联：[[defense-detection-behinder-v2-v3-v4-key-mechanism-traffic]]（版本与密钥机制演进、V2/V3/V4 流量差异）、[[defense-forensics-behinder-php-webshell-traffic-decrypt]]（拿到马文件后 AES-CBC 解密）、[[defense-detection-behinder40-client-traffic-fingerprint]]（4.0 客户端指纹）。
- 变体：V4 自定义算法/编码后固定前缀失效，需按客户端配置或样本逆向；PHP 未加载 openssl 时的异或与 AES 需分开处理。
- 边界：固定前缀只能证明同一密钥/同一马族；HTTPS 未解密时不可用；父子双进程误报需结合命令行内容与时间关联。

## 检测与防御

- 检测：同一 URI 的 POST 请求体前段字节高度一致且非正常表单；响应高熵且无 HTML 结构；反向代理/WAF 记录到对同一脚本的高频 POST；主机侧 Web 进程派生 shell 包装进程再执行命令。
- 防御：上传目录禁止脚本执行、修复上传与 RCE 入口；Web 进程最小权限并启用命令审计；WAF/IDS 部署对加密 Webshell 的行为与统计检测（流特征、包长、字节分布）；确认入侵后按冰蝎密钥机制解密流量，还原操作范围。
