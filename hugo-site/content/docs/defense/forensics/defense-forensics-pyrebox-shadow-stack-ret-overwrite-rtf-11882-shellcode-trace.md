---
id: defense-forensics-pyrebox-shadow-stack-ret-overwrite-rtf-11882-shellcode-trace
title: PyREbox 影子堆栈插件动态验证 RTF 样本返回地址覆盖：call/RET 影子栈在非法 RET 停机进 IPython，跟出 CVE-2017-11882 多阶段 shellcode 并转储内存给 IDA
type: scenario
domain: defense
path: defense/forensics
technique: pyrebox-shadow-stack-plugin-ret-overwrite-rtf-cve-2017-11882-shellcode-trace
tags:
- forensics
- dynamic-analysis
- pyrebox
- qemu
- shadow-stack
- control-flow-integrity
- exploit-analysis
- rtf
- equation-editor
- cve-2017-11882
- shellcode
- volatility
- ipython
cve:
- CVE-2017-11882
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T09:06:26+08:00'
  notes: 按原文正文核对（原文图片为外链未落地）：影子栈插件监控 EQNEDT32 全部 call/RET、非法 RET 停机进 IPython、0x00411874 截停→0x0044fd22(RET)→第二阶段解密循环→PEB/kernel32→ExpandEnvironmentStrings/URLDownloadToFileA/ShellExecute→xyz.123/scvhost.exe、volatility VAD 转储给 IDA，及 MTEF 头随机化/F1 01/字体标记等静态线索均与原文一致；已修正错字 带宽→带。原文未给 PyREbox 命令与插件源码，卡内已注明。
url: /docs/defense/forensics/defense-forensics-pyrebox-shadow-stack-ret-overwrite-rtf-11882-shellcode-trace/
draft: false
kb_aliases:
- PyREbox
- PyREbox shadow stack plugin
- 影子堆栈插件
- 影子栈检测返回地址覆盖
- EQNEDT32 动态分析
- CVE-2017-11882 动态验证
- PyREbox IPython
- Volatility VAD dump
---

## 一句话结论

对疑似利用 CVE-2017-11882 的 RTF 样本，用 PyREbox（QEMU 全系统动态分析引擎，带 IPython 交互壳与 Volatility 接口）加载影子堆栈插件，只监控 EQNEDT32.exe 进程内的所有 call/RET：每次 call 把“下一条指令地址”压入影子栈，RET 跳到不在影子栈中的地址即判定返回地址被覆盖，暂停整机并进入 IPython 检查现场。原文样本在漏洞函数返回址 0x00411874 处被截停（返回地址已被改为 EQNEDT32 主模块内的 0x0044fd22，该地址又是一条 RET，第二次触发检测）；随后跟出第一阶段 shellcode 调用 GlobalLock(0x18f36e) 并跳到第二缓冲区、第二阶段 jmp/call 序列加解密循环解出最终 payload，最终阶段 PEB 遍历找 kernel32、解析导出表取 LoadLibrary/GetProcAddress，调用 ExpandEnvironmentStrings、URLDownloadToFileA、ShellExecute 下载并以 scvhost.exe 执行 xyz.123。期间可在 PyREbox shell 用 volatility 列出进程 VAD 并把解密后的缓冲区转储交 IDA 分析。

## 原理

- **为什么需要动态验证**：RTF 样本高度混淆，VirusTotal 上 58 引擎仅 2 家报出可疑（AhnLab-V3 报 `RTF/Malform-A.Gen`、Zoner 报 `RTFBadVersion`，只是“格式错误”类告警），而 Cisco Threat Grid 的行为链显示 Winword.exe → EQNEDT32.exe → 名为 scvhost.exe 的进程（近似 svchost.exe 的仿冒名）→ C2 流量。单靠静态难确认具体用了哪个漏洞、shellcode 做了什么；需要整机动态执行并盯住控制流。
- **PyREbox 的能力**：基于 QEMU 的整系统动态分析引擎，可观测 guest 的指令执行、内存读写、OS 事件，并随时进入 IPython 交互 shell 检查/修改模拟系统状态；其 shell 还可调用 volatility 框架。
- **影子堆栈插件的判定原理**：插件监视指定进程（本例为公式编辑器进程，插件会等它被创建）上下文内执行的所有 call 与 RET 指令，维护一个“影子栈”记录每个已执行 call 的下一条指令地址（合法返回地址）。正常 call/ret 配对时 RET 目标必在影子栈顶；一旦 RET 跳转到并非某次 call 之后的地址，说明栈上保存的返回地址被覆盖（栈溢出），插件立即停止系统执行并进入 IPython。由此不必事先知道漏洞函数或下断点，也能捕获返回地址劫持。
- **停在哪里、怎么继续**：PyREbox 先停在 0x00411874 的返回处——这是 CVE-2017-11882 所报告的 EQNEDT32 脆弱函数的返回地址；攻击者把返回地址覆盖成 0x0044fd22（公式编辑器主可执行模块内的一条 RET 指令），于是第一次 RET 跳到 0x0044fd22 再 RET，从栈上弹出下一个地址继续——影子栈插件会再次检测并停住，逐步暴露整条利用链。
- **后续 shellcode 阶段**：第二个 RET 之后执行第一阶段 shellcode，它调用 GlobalLock（0x18f36e）并跳到存放第二阶段的另一缓冲区；第二阶段由一串 jmp/call 和解密循环组成，解包出最终 payload 后跳入解码缓冲区。最终阶段用 PEB 中已加载模块链表找 kernel32.dll，解析其导出表取 LoadLibrary/GetProcAddress，再解析出 ExpandEnvironmentStrings、URLDownloadToFileA、ShellExecute，从 URL 下载 xyz.123 并以 scvhost.exe 名称启动（.NET 的 Agent Tesla 窃密木马）。
- **内存转储**：在 PyREbox 任意时刻均可用其 shell 内的 volatility 列出目标进程 VAD 区域，把含有趣代码的缓冲区转储出来，导入 IDA 做静态分析（原文据此确认解密后的最终 payload）。
- **与静态线索互证**：OLE 对象类名 EQuATioN.3、\objupdate、MTEF 头字段被随机填充（仅版本字段必须为 2 或 3）、MTEF 头后 1~2 字节未知标记 F1 01 与字体标记 08 E0 7B… 后跟不像字体名的 B9 C3… 字节，均提示这是 CVE-2017-11882 利用文档；与已知 shellcode 相比只是寄存器等小处被改，但漏洞点相同。

## 触发条件

- 分析人员在隔离测试环境手里有可疑 RTF/文档样本，部署 PyREbox 及影子堆栈插件（Talos 公开的恶意软件监控脚本；同批发布的还有 shellcode 检测、栈旋转检测脚本）。
- Windows guest 中装有受影响且未打补丁的 Office/EQNEDT32（CVE-2017-11882 环境，原文未细列版本，见既有攻击构造卡）。
- 插件配置为监控 EQNEDT32.exe（等待其被创建）；在 guest 中用 Word 打开该 RTF 触发 OLE 公式对象。
- 判定条件：任意 RET 的目标不是紧随某条 call 的地址（非法返回地址）。

## 利用步骤

1. 在分析宿主机启动 PyREbox 运行 Windows guest，加载影子堆栈插件并把被监控进程设为 EQNEDT32.exe。
2. 在 guest 内打开恶意 RTF，Word 触发内嵌 Equation.3 OLE 对象，EQNEDT32 被拉起。
3. 插件在返回地址 0x00411874 处停下；查看栈/寄存器，发现返回地址被覆盖为 0x0044fd22（模块内一条 RET 指令）。
4. 继续执行，第二次 RET 后影子栈再次报警停住；确认进入第一阶段 shellcode：调用 GlobalLock(0x18f36e) 后跳到第二缓冲区。
5. 继续跟到第二阶段：jmp/call 序列与解密循环，定位解包后的最终 payload 缓冲区。
6. 在 PyREbox 的 IPython shell 里用 volatility 列出进程 VAD、转储含 shellcode 的内存缓冲区；导入 IDA。
7. 分析最终阶段：PEB 遍历→kernel32→LoadLibrary/GetProcAddress→ExpandEnvironmentStrings/URLDownloadToFileA/ShellExecute，还原下载 URL、落地文件名（xyz.123 / scvhost.exe）与行为。
8. 结合静态线索（OLE 类名 EQuATioN.3、\objupdate、MTEF 头随机化、字体标记后异常字节）与网络/行为日志形成 IOC。

## PoC

原文未给出 PyREbox 配置命令与插件脚本源码，仅给出分析过程与关键地址/结论；要点如下（非可执行脚本）：

```text
# PyREbox + shadow stack plugin 使用要点
# 1) 启动 PyREbox（整系统模拟 Windows guest），加载 shadow stack 插件
# 2) 插件 target 进程 = EQNEDT32.exe（等其创建后开始监控全部 call/RET）
# 3) guest 内 Word 打开样本 RTF -> EQNEDT32 被拉起
# 4) 第 1 次停：RET 地址 0x00411874（CVE-2017-11882 漏洞函数返回处）
#    栈上返回地址已被覆盖为 0x0044fd22（模块内 RET 指令）
# 5) 第 2 次停：0x0044fd22 的 RET 又弹出下一地址
# 6) 第一阶段 shellcode：call GlobalLock (0x18f36e) -> jmp 第二缓冲区
# 7) 第二阶段：jmp/call 序列 + 解密循环 -> 最终 payload 缓冲区
# 8) PyREbox shell: volatility 列出 VAD -> 转储缓冲区 -> IDA
# 9) 最终阶段：PEB 遍历 -> kernel32 导出表 -> LoadLibrary/GetProcAddress
#    -> ExpandEnvironmentStrings / URLDownloadToFileA / ShellExecute
#    -> 下载并执行 xyz.123（落地名 scvhost.exe，Agent Tesla）
```

静态线索（分析时先行锁定样本方向）：

```text
rtfobj / rtfdump -> OLE 对象类名 EQuATioN.3（Equation.3）
RTF 含 \objupdate（嵌入对象显示前强制更新，打开即触发，无需点击）
objdata -> MTEF 头：版本字段须为 2 或 3；其余头字段被随机值填充
MTEF 头后：1~2 字节未知标记 F1 01，字体标记 08 E0 7B ...，其后 B9 C3 ...
（不像正常字体名）——CVE-2017-11882 利用文档的强指标
```

## 变体与关联

- [[defense-forensics-office-rtf-equation-editor-sample-shellcode-triage]]：同族样本的静态/模拟执行 triage（oleid/rtfobj/xorsearch/scDbg 还原 URLDownloadToFileW+ShellExecuteExW）；本卡是整系统动态执行 + 影子栈控制流检测，能直接抓到返回地址覆盖与逐阶段解密。
- [[pentest-initial-access-cve-2017-11882-rtf-equation-editor-shellcode]]：该漏洞的攻击构造面（RTF 内嵌 Equation.3 OLE、88 字节 shellcode、CVE-2018-0802）；本卡为其动态验证/取证手法。
- [[code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace]]、[[code-analysis-dynamic-debugging-multi-layer-shellcode-decrypt-dump]]：其它 shellcode 动态跟踪/分层解密转储手法（Unicorn 模拟、调试器 dump）；PyREbox 的差异是整系统指令级监控 + 影子栈异常判定 + IPython/Volatility 交互。
- 变体：同批插件还有 shellcode 检测与栈旋转（stack pivot）检测；也可监控其它 Office 子进程（如 xlsx 触发的公式编辑器 CVE-2018-0798 链）或用 PyREbox 在任意时刻转储内存。
- 边界：只对 RET 型（返回地址覆盖）异常敏感；对不含 RET 劫持的利用（如仅数据篡改、jmp 类控制流）需换用其它检测脚本；纯动态分析需在隔离 guest 进行。

## 检测与防御

- 本卡主要是分析与取证手法：把 PyREbox/影子栈用于利用样本验证、漏洞利用链还原、内存 payload 转储（输出给 IDA 的缓冲区便于进一步规则编写）。
- 防守侧：安装 CVE-2017-11882/2018-0802 补丁、对 EQNEDT32 做 kill-bit/禁用或移除公式编辑器、启用 Protected View/ASR 阻断 Office 创建子进程与 OLE 更新。
- 行为检测：Word 打开 RTF 时拉起 EQNEDT32 并出现子进程（cmd/powershell/scvhost.exe 仿冒名）或外连；`\objupdate` + Equation.3 OLE 类名 + MTEF 头随机化/异常字体标记字节的文档指纹。
- 检测陷阱：样本对 AV 的检出率极低（仅报格式错误），需靠沙箱/整机行为（Threat Grid 一类）与文档结构规则补充；PyREbox 影子栈输出可直接作为利用确认证据。
