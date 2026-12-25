---
id: code-analysis-reverse-windows-spore-ransomware-one-byte-docx-crash-decoy
title: Spore 投递链的崩溃诱饵：HTA 释放临时 JS 多层解密后写 1 字节 docx 并运行致 Word 崩溃，用弹窗拖延用户后启动临时目录 exe
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ransomware-one-byte-docx-crash-decoy-distraction
tags:
- windows
- ransomware
- decoy
- hta
- jscript
- distraction
- malware-analysis
- delivery
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:40:46+08:00'
  notes: 已对照原文文字核对：HTA 释放 close.js 到临时目录、JS 多层解密、临时目录写 1 字节 docx 并运行致崩溃、随后运行临时目录 exe，与原文一致；拖延用户为原文推测、选文档类文件的理由为分析补充并已注明；原文截图为空图，未依赖图内细节；confidence 已标 low；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-spore-ransomware-one-byte-docx-crash-decoy/
draft: false
kb_aliases:
- 1 字节 docx 崩溃诱饵
- 崩溃诱饵文档
- 崩溃文档拖延用户
- Spore 投递链
- HTA close.js 多层解密
---

## 一句话结论

Spore 的投递链中，邮件 HTA 先把 `close.js` 释放到临时目录并运行，JS 经多层解密后（在临时目录）生成一个只有 1 字节的 `.docx` 并调用默认程序打开，Word 因文件损坏而崩溃/报错弹窗；原文推测其目的是让用户忙于关闭崩溃窗口，为随后启动临时目录中的勒索 EXE 争取时间——崩溃是干扰手段而非攻击目标。

## 原理

- **投递链**：HTA（邮件附件）→ 在 `%temp%` 写 `close.js` 并运行 → JS 多层解密（原文在 VS 中对变量 `b` 下断点观察逐层解密与调用）→ 在 `%temp%` 创建 1 字节 `.docx` 并运行 → 运行 `%temp%` 中释放的 exe。
- **1 字节 docx 为什么会崩溃**：`.docx` 是 ZIP 容器，1 字节内容必然无法解析；由默认关联程序（通常为 Word）打开后解析失败，弹出报错/崩溃对话框，用户注意力被弹窗占据。
- **目的（原文推测）**：原文表述为“应该黑客是为了，让用户忙于关闭这个崩溃的doc文件，为运行自己的勒索软件赢取时间”。（分析者补充、原文未说明：选文档类文件是因为终端上双击文档即由 Office 打开，用户对文档报错的容忍度高、不易立刻怀疑到恶意程序。）
- **成本与前提**：只需写入 1 字节文件并调用默认关联打开，不需要额外权限；但只有终端装有 Word/.docx 关联时才会出现崩溃弹窗。

## 触发条件

- 用户打开邮件附件 HTA（Windows 上由 `mshta.exe` 执行）并允许脚本运行。
- 临时目录可写；`.docx` 默认关联存在（装有 Office/Word 时才会出现崩溃窗口）。
- 后续勒索 exe 已释放到临时目录。

## 利用步骤

1. HTA 在 `%temp%` 写 `close.js` 并执行。
2. JS 多层解密并调用解密出的函数。
3. 在 `%temp%` 创建 1 字节 `.docx` 并运行（默认程序打开，Word 崩溃/报错）。
4. 运行 `%temp%` 中释放的勒索 exe（后续密钥与加密行为见关联卡）。

## PoC

```text
%temp%\close.js          # HTA 释放并执行（多层解密）
%temp%\<name>.docx       # 仅写入 1 字节，打开后 Word 崩溃/报错
%temp%\<guid>.exe        # 随后启动的勒索主程序
```

原文未给出 JS 解密算法、文件名与完整代码（相关截图未本地化），无武器化 PoC。

## 变体与关联

- 同篇其他卡：[[code-analysis-reverse-windows-spore-ransomware-rsa-aes-keyfile-crc32]]（密钥模型）、[[code-analysis-reverse-windows-spore-ransomware-folder-shortcut-lnk-cmd-type-tmp-reexec]]（快捷方式感染复发）、[[defense-hardening-windows-ransomware-mutex-disk-serial-immunization]]（互斥量免疫）。
- 同类“诱饵/干扰”行为：钓鱼中的诱饵文档（如 [[pentest-initial-access-docx-lnk-explorer-proxy-sideload-decoy-docx-cs]] 释放诱饵 docx）、关机窗口投放（[[code-analysis-reverse-windows-shutdown-window-payload-drop]]）；本卡是“损坏文档崩溃弹窗拖延用户”。
- 边界：“拖延用户”是原文作者的推断，未做用户行为实测；终端无 `.docx` 关联或禁用 Office 时崩溃窗口可能不出现。

## 检测与防御

- 检测：`mshta.exe` 启动 HTA；`%temp%` 下出现 `close.js` 与 1 字节 `.docx`；`wscript`/`mshta` 链随后启动 `%temp%` 下 exe；将 Office 崩溃日志与 `%temp%` 文件创建时间线关联。
- 防御：禁用或限制 `mshta.exe` 与邮件附件 HTA；Office 受保护视图；对 `%temp%` 下可执行文件创建做告警；终端用户教育（文档打开即崩溃时应警惕后续异常进程）。
