---
id: code-analysis-reverse-windows-bat-fake-bom-charpool-slice-loader-chain
title: BAT 木马伪 UTF-16LE BOM + %var:~N,1% 字符池切片混淆：三层还原后暴露杀软探测选包、PowerShell 下载解压与 Startup 持久化链
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: bat-fake-bom-charpool-slice-undefined-var-loader-chain
tags:
- reverse
- obfuscation
- bat
- malware-analysis
- windows
- encoding
- powershell
- persistence
- loader
- dropper
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:10:51+08:00'
  notes: 已对照原文与关键图核对：img/03 WinHex 头部 FF FE 后为 &@cls 等单字节文本、变量名 MÃja（4D C3 6A 61）、字符池一致；img/20 Go 脚本第一遍切片还原输出；img/22 tasklist 探 AvastUI/avgui 后选 cam.zip/bab.zip；img/25 startupppp.bat/PWS.vbs/PWS1.vbs 下载并 move 到 Startup；三层混淆（伪 BOM、%MÃja:~N,1% 切片、未定义 %XXX% 空展开）与还原后功能链均与原文一致。已修正字符池长度为 64（原写 77，实测池串 64 字符，索引48为 c）。dedup 候选（变量替换延迟扩展卡、ClientFix 注释藏载荷卡、BatCloak）均 related 非同链，dup-scan 无 pair，wikilink 存在。未验证点：未运行样本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-bat-fake-bom-charpool-slice-loader-chain/
draft: false
kb_aliases:
- 伪 UTF-16 BOM 乱码 BAT
- '%MÃja:~48,1% 切片混淆'
- BAT 环境变量字符池
- 未定义变量空展开噪声
- DCRat BAT 加载器
- nl-theatre-saver-impact trycloudflare
---

## 一句话结论

一款 DCRat 传播活动的 BAT 加载器用三层“错位”隐藏关键字：文件头伪造 UTF-16 Little Endian BOM（`FF FE`）让 Notepad++/010editor 把纯 ASCII 批处理显示成乱码；正文用 `set "MÃja=<64 字符池>"` 配合 `%MÃja:~N,1%` 子串切片逐字符重建命令；再在关键字中间插入系统不存在的 `%XXX%` 变量（运行时展开为空）作第二层拆分。按 ANSI/去 BOM 阅读、替换字符池切片、清除未定义变量后即可还原完整链：打开 PDF 诱饵、tasklist 探测 Avast/AVG 进程按杀软选择 `cam.zip`/`bab.zip`、PowerShell TLS1.2 下载解压并运行 Python 3.12 PYC、把 startupppp.bat/PWS.vbs 移入 Startup 目录实现持久化。

## 原理

- **伪 BOM 让人工与工具误判编码**：`FF FE` 是 UTF-16 Little Endian 的字节序标记，但该文件正文是单字节 ANSI/ASCII 的批处理字节。编辑器依 BOM 自动按 UTF-16LE 解释，把每两字节合成一个 CJK 字符（如开头 `FF FE 26 40` 被解读为 U+4026 `䀦`），于是全文“乱码”；WinHex 的 ANSI 视图或十六进制视图直接可见明文。识别要点：查看文件头是否只有 BOM、其后字节是否符合单字节文本特征（`0x00` 很少、ASCII 可打印字符密集），去掉前两字节按 ANSI 即可读。
- **字符池 + 子串切片重建关键字**：`set "MÃja=<长字符池>"` 把一整串无关字符存进一个环境变量（变量名本身含非 ASCII 字节 0xC3，显示为 MÃja，也让 grep/字符串规则更难写）；`%MÃja:~48,1%` 是 cmd 的子串语法，表示取变量值从下标 48 开始的 1 个字符。脚本里所有命令关键字都由这类表达式拼出，静态搜索不到 `powershell`、`Invoke-WebRequest` 等连续字符串。还原时提取字符池，把每个 `%名字:~i,1%` 按索引替换为池中字符即可。
- **未定义变量空展开作第二层拆分**：第一遍还原后仍残留 `%I�Wf�Ax%` 之类的片段——这些名字在系统中不存在，cmd 展开时得到空字符串，运行时关键字自动复原（如 `set "p%I�Wf�Ax%dfFile=%%f"` 实际执行 `set "pdfFile=%%f"`）。第二遍只需删除所有名不在合法环境变量表中的 `%XXX%`（保留 `%USERPROFILE%`、`%APPDATA%`、`%ERRORLEVEL%` 等）。
- **为什么能躲静态检测**：批处理是纯文本，检测规则通常匹配连续关键字（`powershell`、`Invoke-WebRequest`、`Startup`、`.zip`）；三层处理后文件中不存在任何连续关键字，且整体呈“UTF-16 乱码”外观，进一步降低人工分析意愿。执行时 cmd 逐层展开，行为完全不变。
- **还原后的运行时功能链**：在 Downloads 搜索并 `start` 打开任意 PDF 作诱饵掩护；`tasklist /FI "IMAGENAME eq AvastUI.exe"` 与 `avgui.exe` 检测杀软，命中则选 `cam.zip`、否则选 `bab.zip`；PowerShell 设 TLS1.2 用 `Invoke-WebRequest` 下载并 `Expand-Archive` 解压到 `Downloads\Extracted`；进入 `Extracted\Python\Python312` 依次执行 `t2rf-*.py`（PYC 加载器，属另一篇 DCRat 分析的内容）；下载 startupppp.bat、PWS.vbs、PWS1.vbs 并 `move` 到 `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`；再下载解压 FTSP.zip，删除 zip 并 `attrib +h` 隐藏 Extracted/Print 目录。

## 触发条件

- 拿到开头显示为乱码的 `.bat`（Notepad++/010editor 乱码、WinHex 正常），或钓鱼压缩包/邮件中的批处理脚本。
- 分析目标是还原 IOC 与行为：外联 URL、落盘路径、二阶段脚本、持久化位置。
- 目标环境为 Windows cmd（`%var:~N,1%` 子串与未定义变量空展开都是 cmd 解释器行为）。

## 利用步骤

1. 十六进制查看文件头：`FF FE`/`FE FF`/`EF BB BF` 与实际正文是否一致；若是伪 BOM，去掉前两字节按 ANSI 查看。
2. 提取字符池 `set` 语句（变量名可能含非 ASCII 字节），记录池字符串（注意前导空格也计入下标）。
3. 第一遍替换：把所有 `%池变量:~i,1%`（含负下标）替换为池中第 i 个字符。
4. 第二遍清理：删除所有未定义 `%XXX%` 噪声变量（按合法环境变量白名单保留），必要时重复至可读。
5. 阅读还原后的脚本，梳理进程/网络/文件行为：tasklist 探测、下载与解压命令、执行目录、Startup 写入、隐藏与删除动作。
6. 提取 IOC（域名/URL/文件名/目录名）并处置；需要闭环时在隔离沙箱动态运行并采集进程命令行与网络请求。

## PoC

伪 BOM + 字符池切片的等价最小样例（前两字节为 `FF FE`，正文为 ASCII）：

```text
FF FE 26 40 63 6C 73 20 ...            ; 十六进制：BOM 后是 &@cls ... 的单字节文本
@set "MÃja= 8IBOPaM6Yf4S2pGzQTyJ51VvruiHEoeKRZAL3wDsxtjnFg9cdkml@X7UNChqb0W"
@ech%I�Wf�Ax%o off
set%wSyãpk%local
```

通用还原脚本（两遍：切片替换 + 未定义变量清除）：

```python
import re
raw = open('new.bat', 'rb').read()
assert raw[:2] in (b'\xff\xfe', b'\xfe\xff')
txt = raw[2:].decode('latin-1')  # 正文实际为单字节 ANSI
m = re.search(r'set\s+"?([^\s="]+)=([^"\r\n]*)', txt, re.I)
name, keys = m.group(1), m.group(2)
txt = re.sub(r'%' + re.escape(name) + r':~(-?\d+),1%',
             lambda x: keys[int(x.group(1))], txt)
known = {'USERPROFILE', 'APPDATA', 'ERRORLEVEL', 'USERNAME', 'TEMP'}
txt = re.sub(r'%([^%\r\n]+)%',
             lambda x: x.group(0) if x.group(1).upper() in known else '', txt)
print(txt)
```

说明：真实样本的池字符串中含前导空格、变量名含 0xC3 字节（按 latin-1 解码为 Ã）；还原脚本为通用方法，未在本机执行样本。

## 变体与关联

- [[code-analysis-reverse-obfuscation-cmd-bat-variable-substitution]]：同属 BAT 变量混淆还原，但该卡机制是 `set 单字符` + `!var!` 延迟扩展拼接；本卡是单字符池 `%var:~N,1%` 切片 + 未定义变量空展开 + 伪 BOM，样本与还原步骤不同。
- [[code-analysis-reverse-windows-silverfox-bat-js-autoit-python-shellcode-chain]]：另一条 BAT 起始的多语言加载链（WSF/js.exe/AutoIt/便携 Python），可对比同类“BAT→脚本→内存载荷”结构。
- 编码识别与乱码判定方法可配合 [[code-analysis-reverse-crypto-encoding-identification-decrypt]]。
- 边界：若正文真为 UTF-16 双字节编码，需按 UTF-16 解码而非去除 BOM 当 ANSI 读；若混淆改用延迟扩展或 `call set` 动态构造，需按对应展开规则处理；最可靠的行为证据仍是运行时进程命令行与网络日志。

## 检测与防御

- **静态检测**：`.bat` 以 `FF FE` 开头但正文可按单字节解码；大量 `%VAR:~N,1%` 切片表达式；关键字内夹 `%XXX%` 未定义变量；同一脚本出现 tasklist 探测 `AvastUI.exe`/`avgui.exe`、`Invoke-WebRequest`+`Expand-Archive`、向 Startup 目录 `move`、`attrib +h` 隐藏目录的组合。
- **动态检测**：`cmd.exe`→`powershell.exe`→`python.exe` 进程链；`Downloads\Extracted\Python\Python312`、`FTSP.zip`、`startupppp.bat`、`PWS*.vbs` 等文件名；`attrib +h` 与 zip 自删除；对 `*.trycloudflare.com` 的下载请求（本样本 IOC：`nl-theatre-saver-impact.trycloudflare.com` 下的 `cam.zip`、`bab.zip`、`FTSP.zip`、`startupppp.bat`、`PWS.vbs`、`PWS1.vbs`；`t2rf-*.py`）。
- **防御**：开启命令行审计（4688 含命令行）与 PowerShell 脚本块日志；限制普通用户在 Downloads 等目录执行脚本与写 Startup；邮件网关/压缩包沙箱对伪装 BOM 的批处理做内容检测；EDR 对“BAT→PowerShell 下载→解压→脚本解释器”的进程链打分告警。
