---
id: code-analysis-reverse-windows-emotet-variant-anti-analysis-cookie-c2
title: Emotet 变种反分析与 C2 协议：函数切分多段 jmp、字符串/API 加密运行时解密；C2 数据加密 Base64 伪装 Cookie 头，PEB+0x1D4 Session ID
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: emotet-variant-function-split-string-encrypt-cookie-c2-protocol
tags:
- windows
- malware-analysis
- emotet
- anti-analysis
- c2
- protocol
- cookie
- obfuscation
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:31+08:00'
  notes: 已对照原文与图核对：函数 7 段 jmp 切分、unk_3031F0 解密 user32.dll + LoadLibraryW（图4 decrypt_fun）、字符串/API 加密运行时解密、PEB+0x1D4 Session ID、类型标签 12/18/20/2D/32、Base64 伪装 Cookie 头（图7 GET /、Cookie 26478+…、HTTP/1.1 200 OK nginx Content-Length 133988）、检测 Wireshark/调试器不返回明文、62 个 C2 均与原文/截图一致；无 CVE/版本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-emotet-variant-anti-analysis-cookie-c2/
draft: false
kb_aliases:
- Emotet C2 Cookie 头
- Emotet 反分析
- Emotet 函数切分
- 字符串 API 加密 运行时解密
- Emotet Session ID PEB
- Emotet 类型标签 C2 数据结构
- Emotet 62 个 C2
---

## 一句话结论

该 Emotet 变种用一系列反分析手法隐藏行为：普通函数被拆成多段（原文示例 7 段）用 `jmp` 串起来；所有字符串和导入 API 名都加密、使用时才解密（如 `unk_3031F0` 解密为 `user32.dll` 后 `LoadLibraryW` 再按解密出的 API 信息找导出）；C2 通信时把受害者数据按“类型字节 + 长度 + UTF-8”的结构（12 计算机名、18 本机系统信息、20 来自 PEB 偏移 0x1D4 的 Session ID、2D EXE 的 CRC32、32 进程列表）整体加密再 Base64，伪装成 HTTP `Cookie` 头发送；C2 检测到 Wireshark/调试器等分析工具时不会返回明文响应；硬编码 62 个 C2 IP:port（每对 8 字节）。

## 原理

- **函数切分**：大多数函数被分为多个部分，用 `jmp` 指令相互连接（图3 显示一个普通函数被切成 7 段），增加静态/反编译分析的难度。
- **字符串与 API 加密**：所有字符串都加密、使用前解密；所有导入的 API 也都加密、调用前解密。图4 示例：把 `unk_3031F0` 解密成 `user32.dll`（调用 `decrypt_fun`），随后 `LoadLibraryW` 加载 `user32.dll`，再使用解密后的 API 信息在该模块中定位导出 API 地址。
- **系统/进程信息收集**：`RtlGetVersion` 取 Windows 版本；`GetNativeSystemInfo` 取系统与 CPU 信息；从 PEB 偏移 `0x1D4` 取一个 DWORD 作为 Session ID；用 `CreateToolhelp32Snapshot` + `Process32FirstW`/`Process32NextW` 持续收集正在运行的进程名。
- **C2 数据打包格式**：把所有收集的数据放进一个数据结构并整体加密；结构内每个字段 = 类型字节 + 长度 + UTF-8 数据（图6）：
  - `12` 计算机名；`18` 本机系统信息；`20` PEB 生成的 Session ID；`2D` Emotet 文件的 CRC32；`32` 收集到的进程列表。
- **C2 传输伪装**：加密后的数据用 Base64 编码，作为 HTTP 报头的 `Cookie` 值发送（图7：`GET / HTTP/1.1` + `Cookie: 26478+…` 长串；响应 `HTTP/1.1 200 OK`、nginx、`Content-Length: 133988`，正文是加密数据）。
- **C2 侧对抗**：C&C 服务器可检查受害者机器上是否运行分析工具（Wireshark、调试器等），若检测到就不返回明文（原文引用作者此前博客）。
- **硬编码 C2 列表**：C&C 服务器 IP 列表硬编码在内存全局变量中，每个 IP+端口对占 8 字节，共 62 个服务器（端口混杂 20/21/22/53/80/143/443/993/995/7080/8080/50000 等）。

## 触发条件

- 分析/检测对象为 Emotet 该变种样本（Word 宏投递、`culturesource.exe`）。
- 样本能运行到与 C2 通信阶段（C2 可达）。

## 利用步骤

样本反分析/协议还原步骤（分析视角）：

1. 识别被 `jmp` 串联的函数分段，恢复完整函数逻辑（处理函数切分混淆）。
2. 定位字符串解密函数（图4 中 `decrypt_fun`）：对形如 `unk_3031F0` 的密文调用它还原 `user32.dll` 等字符串，再用 `LoadLibraryW` + 解密出的 API 信息定位各导出 API。
3. 抓包（如 Wireshark Follow TCP Stream）看 `GET /` 请求的 `Cookie` 值：Base64 解码 → 解密得到结构化的受害者数据（类型标签 12/18/20/2D/32）。
4. 解密响应体（首个响应可解出另一个 Emotet PE，用于自升级）。
5. 提取内存中的 C2 列表（每 8 字节一个 IP:port，共 62 个）。

## PoC

无独立 PoC（原文为样本分析报告）。原文核心字段表：

```text
12 计算机名
18 本机系统信息
20 PEB+0x1D4 的 Session ID
2D DWORD EXE CRC32
32 进程列表（UTF-8）
全部字段加密后 Base64，放入 HTTP Cookie 头
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-emotet-macro-culturesource-service-run-persistence]]（同一样本变种的投递、自迁移、Timer 状态机与双持久化）、[[code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve]]（Emotet API 哈希导出解析，另一种 API 隐藏方式）。
- 边界：C2 不可达/已被下线时抓不到请求；样本被查杀；C2 检测到分析环境时只返回非明文。

## 检测与防御

- 检测：HTTP `GET /` 请求携带超长 Base64 `Cookie` 且 User-Agent 非浏览器（图7 UA 为 Windows 7/IE 11 形态但路径为 `/`）；解密后含类型标签 12/18/20/2D/32 的结构；向非标准端口（20/21/22/53/995/993/143/7080 等）的 HTTP 出站；样本内存中硬编码 62 个 IP:port。
- 防御：封锁 IoC/C2 IP 与下载 URL；出口过滤非常规端口 HTTP；用网络态势（长 Cookie、`GET /`）检测；FortiGuard 已发布 Emotet.Botnet IPS 特征检测 C&C 流量。
