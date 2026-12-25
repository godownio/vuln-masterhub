---
id: ctf-reverse-tcl-tk-evalfile-script-check-2char-sha256-childwindow-count
title: Tcl/Tk 解释器逆向题：Tcl_CreateInterp→Tcl_Init→Tk_Init→Tcl_EvalFile 执行拖入的 TCL 脚本，check 要求 12 行各取头 2 字符拼 24 字符后 SHA256 前 20 hex=a683618184fc18105b71、EnumChildWindows 计 TkChild×10+Button==13、cwd 匹配且存在 Taskmgr.exe 后被 Terminate；解：照参考窗写 12 条命令，cmd.exe 改名 Taskmgr.exe 绕过 TCL exec invalid argument
type: scenario
domain: ctf
path: ctf/reverse
technique: tcl-tk-evalfile-script-check-2char-concat-sha256-childwindow-count
tags:
- ctf
- reverse
- tcl
- tk
- windows
- gui
- sha256
- enumchildwindows
- drag-drop
- taskmgr
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1407
  verified_at: '2026-12-20T05:46:37+08:00'
  notes: 已对照原文与17张图逐张核对：图01 param!=1/2 弹 'Seek the start-up sequence.'，图02 help、图03 build & check mode 与 LoadStringW/j_init_window、图04 j_handle→lpfnWndProc、图05 DragAcceptFiles+LoadBitmapA(0x65)、图06 DragQueryFileA 0x104→CreateThread j_evalTcl→Sleep(0x3E8)→DragFinish、图07 Tcl_CreateInterp/Tcl_Init/Tk_Init/Tcl_EvalFile 与 'It cannot eat this completely.'、图08 eat script 位图+Please repair+FINISH、图09 j_checktcl/Complete! 消息框(原文 congratulation!!)、图10 GetCurrentDirectoryA/strncmp 0xB、图11 Toolhelp 找 Taskmgr.exe→OpenProcess 0x411→TerminateProcess、图12 FindWindowA 标题、图13/14 EnumChildWindows 计 Button+1/TkChild+10 且 lParam==13、图15 ReadFile 0x400/头2字符/找'.'/strcat_s 25→24字符、图16 CryptCreateHash 0x800C→CryptHashData 24→GetHashParam→hex→strncmp 'a683618184fc18105b71' 20、图17 最终窗体与 Complete 消息框。脚本 12 条命令、拼接 key cdexwmcaimpabupabupabupa 与 sha256 前缀/全文(经本地计算核对)均一致；已补注 EnumFunc 还有 !j_strcmp(&String, &Str2) 文本条件（截图未显示 Str2 值），并把原文消息框 'congratulation!!' 拼写改对；卡内已剔除赛事名/题目名/flag 前缀；未实测运行题目 exe。
url: /docs/ctf/reverse/ctf-reverse-tcl-tk-evalfile-script-check-2char-sha256-childwindow-count/
draft: false
kb_aliases:
- Tcl_CreateInterp Tcl_EvalFile 题
- Tk_Init 脚本解释器逆向
- TCL 每行前两字符 SHA256
- TkChild 计数 13 题
- EnumChildWindows 控件计数逆向
- TCL exec invalid argument 绕过
- 改名 Taskmgr.exe cmd.exe
- TCL 拖放脚本题
---

## 一句话结论

一个只接受 1 个参数的 Windows 玩具程序（参数不对弹 "Seek the start-up sequence."；参数 2 打印 help message；参数 1 进入 build & check mode 并建窗），窗体受理拖放文件后另起线程把文件交给 Tcl 解释器（`Tcl_CreateInterp` → `Tcl_Init` → `Tk_Init` → `Tcl_EvalFile(脚本)`）执行；脚本跑完后程序做两类 check——环境/窗体侧（`GetCurrentDirectoryA` 等于固定目录、`Process32*` 找到 `Taskmgr.exe` 即 `TerminateProcess`、`FindWindowA(0, <窗口标题>)` 命中、`EnumChildWindows` 统计满足 `count(TkChild)*10 + count(Button) == 13`）与脚本内容侧（按行取头 2 个字符拼接、头两字符含 `.` 的行跳过、拼满 24 字符后 SHA-256 的前 20 个 hex 等于 `a683618184fc18105b71`）——全过就弹 `Complete!` 消息框并把 SHA-256 全文 hex 当 flag 输出。解：照 "FINISH" 参考窗写 12 条 TCL 命令（cd/exec/wm/canvas/image/pack/button×3/pack×3 → 头两字符拼成 `cdexwmcaimpabupabupabupa`），并针对 TCL `exec "Taskmgr.exe" "/c"` 的 invalid argument 权限报错，把 `cmd.exe` 改名 `Taskmgr.exe` 放进工作目录、且在运行前先手动启动真任务管理器让 check 命中。

## 原理

- **参数门**：`if (param1 != 1) { if (param1 != 2) { MessageBoxA(0, "Seek the start-up sequence.", "ERROR", 0); exit(1); } }`；参数 2 打印 help message（"help message!!\n" + 背景故事文本），参数 1 打印 "build & check mode" 后建窗（`RegisterClassExW` 把 `j_handle` 设为 `lpfnWndProc`，`LoadIconA`/`LoadCursorA` 等）。
- **拖放 → Tcl 解释器**：窗口过程 `case 1u:` 调 `DragAcceptFiles(hWnd, 1)` 并 `LoadBitmapA(hInstance, 0x65)` 取 "eat script" 脸图；拖放处理里 `DragQueryFileA(hDrop, 0, tcl_script, 0x104)` 取文件名 → `CreateThread(..., j_evalTcl, tcl_script, ...)` → `Sleep(0x3E8)` → `DragFinish(hDrop)`。`j_evalTcl` 里 `Tcl_CreateInterp()` → `Tcl_Init(interp)` → `Tk_Init(interp)` → `Tcl_EvalFile(interp, script)`；返回错误则 `MessageBoxA(0, <Tcl_GetStringResult>, ..., "Oops!", ...)` 显示 "It cannot eat this completely." 并 `exit(1)`；成功则 `Tk_MainLoop()`、`Tcl_Finalize()`。
- **目标形态**：位图资源里的 "eat script" 粉色脸 + 手写 "Please repair" 和 "FINISH" 示意窗——要脚本把窗修成：脸图 canvas + 绿 Go、蓝 Back、红 Stop 三个按钮（宽 80，`-command exit`）。
- **Check 1（环境/窗体，j_checktcl 内）**：
  1. `GetCurrentDirectoryA(0x105, &Buffer)` 后 `strncmp(&Buffer, <固定目录>, 0xB)` 匹配 → `*check_flag = 1`；
  2. `CreateToolhelp32Snapshot(2)` + `Process32First/Next`，`stricmp(pe.szExeFile, "Taskmgr.exe")` 命中 → `OpenProcess(0x411, 0, pid)`、`TerminateProcess(hProcess, 1)`、`check_flag[1] = 1`（找到即杀，随后 CloseHandle）；
  3. `FindWindowA(0, <窗口标题>)` 非 0 → `check_flag[2] = 1`；
  4. `EnumChildWindows(hWnd, EnumFunc, &lParam)`：回调里 `GetWindowTextA` + `GetClassNameA`，且要求控件文本满足 `!j_strcmp(&String, &Str2)`（截图未显示 Str2 的取值），类名 `Button` 的 `++*count`（每个 +1），类名 `TkChild` 的 `*count += 10`；结束后 `if (lParam == 13) check_flag[3] = 1`——即 1 个 TkChild（canvas 容器）×10 + 3 个 Button = 13。
- **Check 2（脚本内容）**：`CreateFileA(tcl_script)` + `ReadFile(&Buffer, 0x400)`。首行 `strncpy_s(Dst, 3, &Buffer, ...)` 取头 2 字符；随后 `while` 用 `findch(Str, '\n')` 逐行，`strncpy_s(Src, 3, Str + 1, ...)` 取该行头 2 字符，`if (!findch(Src, '.'))`（头两个字符含 `.` 的行不选，如 `.c create image ...`）再 `strcat_s(Dst, 25, Src)`（最多拼 24 字符，即 12 条语句）。最后 `CryptCreateHash(..., 0x800C, ...)`（CALG_SHA_256）→ `CryptHashData(hHash, Dst, 24)` → `CryptGetHashParam(2)` → 逐字节 `"%02x"` 拼 hex → `strncmp(hex_hash, "a683618184fc18105b71", 20)`：相等则 `v6 = hex_hash`，否则 `v6 = "fail"`。
- **为什么这 12 条命令能解**：题目提示只能写 `button`、`exec`、`cd`、`wm`、`canvas`、`image`、`pack` 这几个命令；要让控件计数 10+3=13（canvas 的 TkChild + 3 个 button）并把窗口修成 "FINISH" 图，12 条不以 `.` 开头的命令正好是：`cd`、`exec`、`wm`、`canvas`、`image`、`pack`（.c）、`button`（.go）、`pack`（.go）、`button`（.back）、`pack`（.back）、`button`（.stop）、`pack`（.stop）。头两字符依次 `cd ex wm ca im pa bu pa bu pa bu pa`，拼成 `cdexwmcaimpabupabupabupa`；其 SHA-256 前 20 hex 恰为 `a683618184fc18105b71`（题目校验的常量）——完整 hex 就是消息框里输出的 flag 内容（原文按赛制 flag 前缀格式显示，此处不录）。
- **TCL exec 的坑**：`exec "Taskmgr.exe" "/c"` 真去启动系统任务管理器会报 `invalid argument`（原文称权限不够；管理员模式下可启动）。解法：在工作目录放一个 `cmd.exe` 改名为 `Taskmgr.exe`（TCL 的 exec 从当前目录找），传 `/c` 让命令跑完立即退出、不残留控制台窗口而破坏后续窗口设置；又因为 `/c` 会让该 `Taskmgr.exe` 立即退出，而 check 要求进程列表里存在 `Taskmgr.exe` 才置位并 `TerminateProcess`，所以要先在程序外手动启动真正的任务管理器，再让程序喂脚本，检查时就能命中并被杀掉。

## 触发条件

- 题目是 Windows GUI + TCL/Tk 脚本解释器的逆向题：程序把用户给的 .tcl 交给 `Tcl_EvalFile` 执行；可运行 exe（原文建议 Windows 10 实机，TCL exec 与 Tk 窗口才正常）。
- 要通过两处 check：4 项环境/窗体条件 + 脚本内容 hash 前缀。
- 能在工作目录写文件（放改名后的 Taskmgr.exe 替身）、并可手动起 Taskmgr.exe；不需要管理员权限（用 cmd.exe 替身）。
- 能先逆出目标窗形（位图 "FINISH" 参考图）与固定常量（目录、窗口标题）。

## 利用步骤

1. 逆向入口：参数必须为 1（或 2 看帮助）；定位 `j_handle` WndProc 与 `j_evalTcl` 线程函数，确认走 `Tcl_CreateInterp → Tcl_Init → Tk_Init → Tcl_EvalFile`。
2. 反向 `j_checktcl`：读出 4 项环境检查（目录、Taskmgr 进程并 TerminateProcess、FindWindowA 标题、EnumChildWindows 计数公式 `TkChild×10+Button==13`）与脚本内容检查（按行头 2 字符、跳过头两字符含 `.` 的行、拼 24 字符的 SHA-256 前 20 hex 常量）。
3. 提取固定字符串（目标目录、窗口标题）与位图/"FINISH" 目标造型（脸图 + 绿/蓝/红三按钮）。
4. 写 `.tcl`：12 条命令（见 PoC），把目录与标题常量替换为题目值；在目标目录放改名后的 `cmd.exe` → `Taskmgr.exe`。
5. 先手动启动真正的任务管理器（Taskmgr.exe），再运行程序并传脚本（参数 1，或把脚本拖入窗口）→ 程序执行 TCL 脚本并关窗 → `j_checktcl()` 通过 → 消息框 `Complete!` 显示「congratulation!! flag is …」。
6. 也可直接把 12 条命令头两字符拼成 `cdexwmcaimpabupabupabupa`，验证 `sha256(...).hexdigest()[:20] == "a683618184fc18105b71"`，完整 hex 即 flag 内容。

## PoC

```tcl
# 拖给程序的 TCL 脚本（原文；<...> 处替换为题目里的固定串）
cd "C:\\<题目工作目录>"
exec "Taskmgr.exe" "/c"
wm title . "<目标窗口标题>"
canvas .c
image create photo img -file face.png
.c create image 300 110 -image img
pack .c -expand yes -fill both -side top
button .go -text "Go" -command exit -background green -width 80
pack .go
button .back -text "Back" -command exit -background blue -width 80
pack .back
button .stop -text "Stop" -command exit -background red -width 80
pack .stop -side bottom
```

（`.c create image ...` 一行以 `.` 开头、头两字符含 `.`，不参与「前 2 字符」拼接；其余 12 条的头两字符依次 `cd ex wm ca im pa bu pa bu pa bu pa`。）

```python
import hashlib
# 12 条行首两字符拼接（按 FINISH 参考窗顺序）
key = "cdexwm" + "caimpa" + "bupabupabupa"
assert len(key) == 24
sha = hashlib.sha256(key.encode()).hexdigest()
assert sha[:20] == "a683618184fc18105b71"
print("flag{ %s }" % sha)   # 原文按赛制 flag 前缀输出，此处用占位
# sha 全文: a683618184fc18105b7157a52727d004681844be54fd792add4c90ff15a66e6f
```

## 变体与关联

- Windows 窗体 WndProc 定位（消息断点）：[[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]。
- 变体：同类题可把 hash 从 SHA-256（`CryptCreateHash` 的 0x800C）换成 MD5（0x8003）；取字符规则可换（首字节、去首字符、每行前缀等）；控件计数公式系数（TkChild×10+Button）可换；exec 权限坑可用 `cmd.exe /c` 同名替身，或把替身放进 `%PATH%` 靠前目录。
- 边界：若程序以管理员运行、或 exec 的子进程在目标权限下能正常启动，则改名 cmd.exe 的戏法不必要；若 Tk 版本把 canvas 子控件类名/计数改变，则 12 条命令的组合要重算；`ReadFile` 只读前 0x400 字节，脚本超长会截断影响判断。
- 关联：TCL/Tk 解释器（`Tcl_EvalFile`）让用户脚本在宿主进程执行，是本类题可玩 cwd/进程/窗体检查的根本原因。

## 检测与防御

- 本题为 CTF 题，无实际攻击面；正向启示：产品中不要把不可信脚本交给 `Tcl_EvalFile`/`Tcl_Eval` 之类脚本引擎（宿主权限全暴露：可 `cd`、`exec`、改窗体、枚举进程）。
- 校验设计：原文只比较 SHA-256 前 20 hex（80 bit）并把输入压成「12 行×前 2 字符」（24 字符）——出题靠意图顺序补全；真实校验应比较完整摘要并避免把输入空间压得可比对还原。
- 复现/排查：Windows 10 实机；x64dbg 在 `j_evalTcl`、`Tcl_EvalFile`、`EnumChildWindows` 回调、`CryptHashData` 下断可核验；TCL exec 报 invalid argument 时即是权限/路径问题，可用改名 cmd.exe 替身避开。
