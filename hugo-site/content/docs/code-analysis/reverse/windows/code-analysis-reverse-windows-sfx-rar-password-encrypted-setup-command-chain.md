---
id: code-analysis-reverse-windows-sfx-rar-password-encrypted-setup-command-chain
title: WinRAR SFX 加密自解压包做恶意打包：带密码 SFX + 注释 Setup 命令链（Setup=nl.exe / backdoor-reg-nl-restart、Overwrite=1、Silent=1）运行即静默释放执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sfx-rar-password-encrypted-setup-command-chain
tags:
- windows
- malware
- sfx
- winrar
- self-extracting
- packing
- anti-analysis
- defense-evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:26:22+08:00'
  notes: 已对照原文 SFX 注释（Path、Setup=nl.exe、Setup=backdoor-reg-nl-restart、Overwrite=1、Silent=1）与截图核对；dedup 仅自身重复，related 的 SFX 图标伪装/WinRAR 解压 CVE/命令行感染非同链
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sfx-rar-password-encrypted-setup-command-chain/
draft: false
kb_aliases:
- SFX RAR 恶意打包
- 加密自解压包
- SFX 注释 Setup 命令
- Silent=1 SFX
- 密码保护自解压
- WinRAR SFX 免杀
---

## 一句话结论

恶意样本可全部用**带密码的 WinRAR SFX（自解压）包**打包：SFX 注释里的 `Setup=` 命令在解压后按序自动运行（可放程序/批处理多个）、`Path=` 指定解压目录、`Overwrite=1` 覆盖、`Silent=1` 静默；密码让静态扫描/沙箱必须先解密才能看到原件，运行时才落盘并执行——原文的 RDPMiner 就把 `nl.exe`（NLBrute 爆破器）和 `backdoor-reg-nl-restart` 清理脚本包进 `A-C-M.exe` 等文件，运行时先弹口令框或由工具包解密再自解压执行。

## 原理

- **WinRAR SFX 结构**：SFX = WinRAR 自解压 stub（PE）+ 压缩数据 + 可选注释脚本。注释区以 `;The comment below contains SFX script commands` 开头，后面是 SFX 指令：`Path=` 解压路径、`Setup=` 解压后要运行的程序/脚本、`Overwrite=` 是否覆盖、`Silent=` 是否静默。
- **`Setup=` 可多次出现且按序执行**：原文的 A-C-M.exe 注释里写了两个 Setup，先 `nl.exe` 再 `backdoor-reg-nl-restart`——解压完立即跑爆破器，然后跑清理脚本。
- **密码加密**：压缩包设密码（SFX 运行弹 `Enter password for the encrypted file: C:\Windows\debug\c-f.exe` 或工具包先要求口令解密 c-f.exe），静态特征、字符串扫不到原始载荷；只有运行/持有密码时才能解出。原文攻击者「对全部文件进行了 SFX 加密并且都设置了密码，通过运行时自解压将文件释放出并运行相关的脚本文件」。
- **与自删配合**：Setup 里的清理脚本最后 `DEL "%~f0"` 自删，连同解压出来的样本、IP 表一起删，主机上难以留证。

## 触发条件

- Windows 主机可运行 PE（SFX stub）；构造侧需 WinRAR 的 SFX 与注释脚本（`-sfx`、`-z<commentfile>`、`-p<password>`）。
- 分析侧：样本为带密码的 SFX，需口令/内存 dump/沙箱行为才能取到真实载荷。

## 利用步骤

1. 准备要释放的文件（如 `nl.exe`、`backdoor-reg-nl-restart.bat`）与 SFX 注释文件 `sfx.txt`。
2. 用 WinRAR 打包并生成 SFX（命令行示例：`WinRAR a -sfx -p<pwd> -zsfx.txt payload.exe nl.exe backdoor-reg-nl-restart.bat`）。
3. 投递后运行：输入密码（或由上一级工具包解密）→ 按 `Path=` 解压 → 按 `Setup=` 顺序静默执行。
4. 清理脚本收尾自删，减少留痕。

## PoC

原文中的 SFX 注释脚本原样：

```
;The comment below contains SFX script commands

Path=C:\Users\Administrator\Desktop
Setup=nl.exe
Setup=backdoor-reg-nl-restart
Overwrite=1
Silent=1
```

## 变体与关联

- 同源 TTP 卡：[[defense-incident-response-rdpminer-rdp-bruteforce-mining-worm-ttps]]。
- 其他 SFX/CAB 载体卡：[[code-analysis-reverse-windows-amadey-api-hash-loader-c2-config]]（CAB SFX）、[[code-analysis-reverse-windows-winrar-cli-file-infector-worm]]（WinRAR 命令行感染）。
- 变体：7z SFX、CAB SFX；也可不用密码直接 SFX（此时静态可见）。

## 检测与防御

- 检测：PE 带 WinRAR SFX stub / 含 RAR 注释串 `Setup=`、`Silent=1`；静默解压到 Desktop 或 `C:\Windows\debug` 后立即执行；SFX 子进程链（payload.exe → nl.exe / .bat）。
- 防御：限制 SFX 附件与未知自解压 PE；沙箱/EDR 观察子进程链与落盘；加密码的压缩包也走行为检测；及时清理解压残留。
