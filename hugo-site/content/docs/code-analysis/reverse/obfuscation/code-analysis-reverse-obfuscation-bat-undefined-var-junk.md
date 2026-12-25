---
id: code-analysis-reverse-obfuscation-bat-undefined-var-junk
title: 批处理未定义环境变量垃圾串混淆：%随机名% 运行时展开为空，静态无关键字，按 DEFINED/set 剔除即还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: bat-undefined-env-var-junk-deobfuscation
tags:
- reverse
- obfuscation
- bat
- cmd
- batch
- variable-expansion
- malware-analysis
- windows
- deobfuscation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1038
  verified_at: '2026-12-10T10:51:55+08:00'
  notes: 已对照原文与全部20图核对；图06/07展示随机%变量%垃圾串嵌入@echo off等关键字、未定义时展开为空的实测与解混淆后脚本(if not DEFINED/自复制/copy/powershell)一致；已修正一处无原文依据的括注（样本仅setlocal enabledelayedexpansion，未见!var!片段）；与既有set片段+!VAR!卡手法可区分，dedup判likely_duplicate但两者还原算法不同，保留并互链
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-bat-undefined-var-junk/
draft: false
kb_aliases:
- 未定义变量混淆
- '%XXX% 垃圾串'
- 批处理空变量混淆
- undefined variable batch obfuscation
- 批处理反混淆
---

## 一句话结论

恶意批处理把大量**从未定义**的 `%随机名%` 变量插进命令关键字中间或整行填充，cmd 在批处理内展开时这些变量值为空串、命令照常执行，而静态查看/字符串扫描只能看到被截断的垃圾文本；还原时枚举脚本内所有 `set` 与环境变量、把其余 `%NAME%` 视为未定义并删除（或隔离环境中 `echo on` 观察展开），即可恢复原始脚本——无任何变量赋值的"纯引用型"垃圾变量是与 set 片段拼接混淆的关键区别。

## 原理

- **两种展开时机**：批处理解析一行时展开 `%VAR%`（延迟扩展 `!VAR!` 则在执行时展开）。对未定义变量，cmd 在批处理文件内将其替换为空字符串；实测 `echo %sns%@%sns%e% %sns%c%h%` 输出就是 `@echo c` 之类的去垃圾结果（交互式命令行则通常保留字面量，二者行为不同，分析时以批处理内为准）。
- **攻击者利用点**：把随机名变量当作"可抛弃填充"塞进 `@echo off`、`set`、`copy`、`powershell`、URL、Base64 等任意 token 之间，甚至整行只有 `%a% %b% %c%`。文件里因此不存在连续关键字，杀软/EDR 的字符串规则、YARA、人工 grep 全部失效；运行时展开为空，逻辑与明文脚本完全一致。
- **与 set 片段拼接的区别**：set 混淆（`set dQ=u` + `!dQ!` 拼接）存在大量 `set` 赋值和延迟扩展；本手法**没有任何 `set` 定义**，只有引用，文件里找不到变量值的来源，容易被误判为脚本损坏。两者都可用"展开到不动点"统一处理，但本手法只需删除未定义引用即可。
- **还原的确定性**：给定 `set`/`DEFINED`/环境变量集合，未定义 `%NAME%` 的展开结果是确定的空串；需特殊处理 `%%`（转义百分号）、`%0`~`%9`、`%*`（参数）、`%VAR:~x,y%`（子串语法）与 `for %%i` 循环变量，避免误删。若脚本在运行中动态 `set` 变量，则按行序模拟或改为隔离环境动态观察。
- **静态还原后的典型形态**：去掉垃圾变量后即可看到 `if not DEFINED <flag> ... start "" /min "%~dpnx0" %* && exit`、`copy "%sourceFile%" "%userprofile%\dwm.bat"`、隐藏窗口 `powershell -noprofile -windowstyle hidden -ep bypass -Command <Base64>` 等命令，随后按 Base64/`::`/`:::` 注释行继续提取载荷。

## 触发条件

- 拿到可疑 `.bat`/`.cmd`，文本中存在大量无意义 `%名字%` 引用，且脚本内没有对应的 `set` 定义。
- 首行/整行由 `%变量%` 与空格/符号组成；直接搜索 `powershell`、`http`、`copy`、`Invoke` 等关键字命中不到连续字符串。
- 需要还原真实命令、载荷提取路径与 IOC，或判断脚本是否为"垃圾变量型"混淆。

## 利用步骤

1. 通读脚本，收集所有 `set NAME=...`、`if DEFINED NAME`、`if not DEFINED NAME` 中出现过的变量名，以及当前环境变量名（如有样本运行环境快照）。
2. 正则提取全部 `%NAME%` 引用；排除 `set` 集合、`%%`、`%0`~`%9`、`%*`、含 `:~` 子串语法的表达式。
3. 将剩余未定义 `%NAME%` 全部替换为空串，得到第一版还原文本；检查是否出现连贯命令。
4. 对仍可疑的行（如含 `!VAR!` 或动态 `set`），在隔离 VM/沙箱中把 `@echo off` 改为 `echo on` 或直接 `cmd /c` 运行（仅在授权环境），捕获展开后的真实命令行。
5. 按还原结果继续分层：PowerShell `-Command` Base64 → UTF-16 解码；`::`/`:::` 注释行 → Base64/AES/GZip 等，提取下一阶段载荷与 IOC。

## PoC

```python
import re

txt = open("sample.bat", encoding="utf-8", errors="ignore").read()

defined = set(re.findall(r"(?i)\bset\s+([A-Za-z0-9_]+)=", txt))
defined |= set(re.findall(r"(?i)\bif\s+(?:not\s+)?DEFINED\s+([A-Za-z0-9_]+)", txt))
# 可再并入目标环境变量清单

def strip_junk(line):
    def repl(m):
        name = m.group(1)
        if name in defined or name in ("*",) or name.isdigit() or ":~" in name:
            return m.group(0)          # 保留特殊/已定义引用待后续处理
        return ""                       # 未定义变量展开为空
    return re.sub(r"%([^%]+)%", repl, line)

for line in txt.splitlines():
    out = strip_junk(line)
    if out.strip():
        print(out)
```

还原前后示意（取自公开样本的首行与自启动逻辑，短片段）：

```text
还原前: @%sns%%sns%@%sns%e%sns%c%sns%h%sns%o %sns%o%sns%f%sns%f%sns%
还原后: @echo off
还原后: if not DEFINED biqynwkwvtarxqsRzKvbiqynwkwvtarxqs set biqynwkwvtarxqsRzKvbiqynwkwvtarxqs=1 && start "" /min "%~dpnx0" %* && exit
```

## 变体与关联

- 与 [[code-analysis-reverse-obfuscation-cmd-bat-variable-substitution]] 对比：后者用 `set` 单字符片段 + `setlocal EnableDelayedExpansion` + `!VAR!` 拼接命令，必须按行序求值；本卡是"无 set 定义的纯未定义引用"，直接删除即还原，两者可在同一批处理中叠加出现（如本样本同时出现 `setlocal enabledelayedexpansion` 语句），需分别处理。
- 本样本出自 VHD 钓鱼样本（`PO-TS0066300011-MRTUNNING.bat`），还原后接隐藏 PowerShell + 注释行双载荷；完整投递链见 [[pentest-initial-access-vhd-lure-bat-powershell-venomrat]]。
- 同族批处理载体：ClientFix.bat（`::` 行藏 Base64+AES+GZIP，`pentest-c2-clientfix-bat-comment-line-aes-gzip-assembly-load`）、XWorm 活动 BAT（`pentest-c2-xworm-bat-powershell-aes-loader-amsi-anyrun-hosts-evasion`）。
- 变体：变量名混用大小写/反引号/中文；在 `%VAR%` 中插入 `:~` 子串语法；与 `^` 转义、`call` 二次解析叠加时，需要按 cmd 解析规则逐层处理。

## 检测与防御

- 静态检测：BAT/CMD 中 `%变量%` 引用密度异常但无相应 `set` 定义；首行为纯变量/空格；还原后出现的隐藏 PowerShell、`-ep bypass`、`::`/`:::` 大段 Base64 是高危信号。
- 动态检测：`cmd.exe /c` 启动的 BAT 拉起隐藏窗口 `powershell.exe`；随后 `Assembly.Load`、`Startup` 目录写入、`EtwEventWrite` patch 等行为组合。
- 防御：开启命令行审计（4688 含完整命令行）与 PowerShell 脚本块日志；对邮件/网盘来的 BAT 做沙箱执行并记录 `echo on` 展开；限制普通用户目录脚本执行；EDR 对"高密度 `%var%` 引用 BAT + 隐藏 PowerShell"的进程链告警。
