---
id: code-analysis-dynamic-debugging-x64dbg-createwindowexw-breakpoint-callstack-nop-call-ad-remove
title: x64dbg 窗体 API 断点 + 调用堆栈回溯定位广告窗体创建调用点并 NOP 掉 call 指令去广告：导入表排除 MFC/QT 后对 CreateWindowExW 下断，CPU 视图 FF15 call 填充 NOP 后修补文件 dump，另用 Resource Hacker 改字符串
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: x64dbg-window-api-breakpoint-callstack-nop-call-patch
tags:
- reverse
- windows
- debugging
- x64dbg
- breakpoint
- call-stack
- stack-backtrace
- nop-patch
- binary-patch
- resource-hacker
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:25:43+08:00'
  notes: 已对照原文全文与15张截图核对：导入表仅标准系统DLL(排除MFC/QT)、bp CreateWindowExW 成功断在 0000000077BA07B8、bp CreateDialogA 报无效地址、调用堆栈 winrar.000000013FE7D259/13FDA0000 用户模块帧、双击跟到 000000029B7F0、CPU 视图 000000013FA805ED FF15 65E50600 call CreateWindowExW、二进制用NOP填充、修补文件后广告消失、Resource Hacker 改标题均与原文截图一致；未实际执行。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-x64dbg-createwindowexw-breakpoint-callstack-nop-call-ad-remove/
draft: false
kb_aliases:
- 软件去广告
- CreateWindowExW 断点去广告
- 调用堆栈栈回溯定位调用点
- bp CreateWindowExW
- NOP 填充 call 指令
- 修补文件去广告
- Resource Hacker 修改字符串 Log
---

## 一句话结论

对打开即弹广告窗的 WinRAR 评估版：先查导入表排除 MFC/QT，把候选缩到系统窗体 API（CreateWindowExA/W、CreateDialogA/W、DialogBoxA/W），在 x64dbg 用 `bp CreateWindowExW` 下断（`bp CreateDialogA` 报无效地址即未使用）；F9 命中后看「调用堆栈」的「方」列，忽略 user32/ole32 等系统模块帧，等主窗体之后由 winrar.exe 用户模块（winrar.000000013FE7D259 等）发起的 CreateWindowExW，双击栈行跟随到返回地址进入 CPU 视图，找到 `call qword ptr ds:[<&CreateWindowExW>]`（如 000000013FA805ED）后右键「二进制→用 NOP 填充」，再「补丁→修补文件」dump 替换原 exe，广告窗体不再出现；另可用 Resource Hacker 改资源字符串（窗口标题 Log → 自定义文字）。

## 原理

- **为什么从窗体 API 入手**：广告/弹窗要显示必调 Windows 窗体创建 API（CreateWindowExA/W、CreateDialogA/W、DialogBoxA/W，或 MFC/QT 等框架的封装）。导入表先排除 MFC/QT → 只剩 user32 的几个系统 API，再借调试器看实际用到哪一个。
- **精确排除未用 API**：导入表/符号窗口列出实际导入函数（user32 含 CreateWindowExW、CreateDialogParamW 等）；x64dbg 命令行 `bp CreateWindowExW` 成功（断点已设置在 0000000077BA07B8 = user32!CreateWindowExW），而 `bp CreateDialogA` 返回「无效地址」，说明该 API 未被使用；逐一尝试后只剩 CreateWindowExW。
- **调用堆栈（栈回溯）区分系统/用户模块**：命中 CreateWindowExW 时上层是 user32.dll、ole32.dll 等系统模块的层层调用，x64dbg「调用堆栈」页的「注释/方」列会标系统模块或用户模块；在用户模块帧出现前都是系统内部调用。广告窗与主窗体各走一次窗体创建，等 WinRAR 主窗体创建后出现的第二次由 `winrar.000000013FE7D259`、`winrar.000000013FDA0000` 等用户模块帧调用的 CreateWindowExW 才是广告窗体。
- **回到调用点**：双击调用堆栈里那行用户模块帧，跟随到返回地址（如 000000029B7F0，即 CreateWindowExW 返回后的下一条指令），CPU 视图上方即调用点 `call qword ptr ds:[<&CreateWindowExW>]`（机器码 `FF15 65E50600`）。函数调用前已把参数（含窗体标题等）放好，抹掉这条 call 就让该窗体创建不发生。
- **NOP 补丁与固化**：先右键→二进制→复制（记下该指令 16 进制，错误定位后可快速跳回该地址）；在该 call 行 F2 下断点并删除 API 断点，Ctrl+F2 重启 + F9 运行到该地址，右键→二进制→用 NOP 填充（把 6 字节 call 抹成 NOP），F9 继续验证广告窗体消失；最后右键→补丁→修补文件 dump 出新的 exe 替换原文件，永久生效。
- **Resource Hacker 改字符串**：用 Resource Hacker 字符串搜索定位目标字符串（如窗口标题 Log），手动编辑后「编译保存」写入 exe，窗口标题即改为自定义文字（文中改为「yong夜专用版」）。
- **本质**：把「广告窗是第二个开始的窗体」这类运行时行为转成对单一 API 的断点观察，用调用堆栈把 API 调用还原到用户模块代码，再对调用指令做机器码级 NOP 补丁；不依赖逆向算法，属于 API 定位型破解。

## 触发条件

- 目标为未加壳/无反调试的原生 Windows GUI 程序（本例 WinRAR 评估版弹广告窗），可用 x64dbg 调试运行；
- 目标弹窗由标准 Windows 窗体 API（本例 CreateWindowExW）创建，程序无代码完整性校验/自校验；
- 调试器能显示调用堆栈并区分系统/用户模块；修改后的 exe 可替换原文件。

## 利用步骤

1. 运行未破解程序观察广告窗体；查看导入表排除 MFC/QT，收集候选窗体 API（CreateWindowExA/W、CreateDialogA/W、DialogBoxA/W）。
2. x64dbg 载入程序：在符号窗口确认导入的 API 与地址；命令行 `bp CreateWindowExW` 下断（对报「无效地址」的候选 API 直接排除）。
3. F9 运行，命中 API 断点后先跳过入口点断点；在「调用堆栈」页看「方」列，忽略系统模块帧（user32/ole32），F9 继续到目标窗体——主窗体创建之后由 winrar.exe 用户模块帧（winrar.000000013FE7D259 等）发起的 CreateWindowExW。
4. 双击该用户模块栈行，跟随到返回地址（000000029B7F0）；切到 CPU 视图看调用点 `call qword ptr ds:[<&CreateWindowExW>]`（000000013FA805ED），右键→二进制→复制留档该 16 进制指令。
5. 在 call 行 F2 下断并删除 API 断点；Ctrl+F2 重启 + F9 回到该地址，右键→二进制→用 NOP 填充；F9 继续，确认广告窗体不再弹出。
6. 右键→补丁→修补文件，选择输出路径 dump 修改后的 exe 并替换原文件；双击打开验证广告已移除。
7. 如需改标题/文案：Resource Hacker 打开 exe，用字符串搜索定位目标字符串，编辑后「编译保存」。

## PoC

无脚本 PoC；关键操作与机器码要点：

```
# x64dbg 命令行下断（symbols 窗口可确认导入的 API 与地址）
bp CreateWindowExW        ; 断点已设置在 0000000077BA07B8（user32!CreateWindowExW）
bp CreateDialogA          ; 无效地址 → 该 API 未导入/未使用，排除

# 命中 CreateWindowExW 后看「调用堆栈」：
#   首个命中是系统模块（user32/ole32）内部调用，忽略；
#   等 WinRAR 主窗体创建后，出现 winrar.000000013FE7D259 等“用户模块”帧的 CreateWindowExW
#   → 双击该栈行跟随到返回地址 000000029B7F0（CreateWindowExW 返回后的下一条指令）
# CPU 视图调用点（示例地址，随机/版本相关）：
000000013FA805ED   FF15 65E50600    call qword ptr ds:[<&CreateWindowExW>]
# 右键该行 → 二进制 → 用 NOP 填充（6 字节 call 被抹成 NOP）
# 右键 → 补丁 → 修补文件 → 另存输出 exe，替换原文件
```

## 变体与关联

- **变体**：广告/弹窗由 MFC/QT 等第三方框架创建时，先看框架 DLL 的窗体创建封装或仍从 CreateWindowEx 系列 API 下断；也可改条件跳转跳过创建窗体分支，而不必 NOP 掉 call。
- **变体**：静态文案/标题修改直接走 Resource Hacker 字符串表（文中「编辑个人Log」）；去广告还可用改配置文件/注册表值、API hook 等路线。
- **关联**：[[code-analysis-dynamic-debugging-crackme-password-check-patch]]（x64dbg 改寄存器/ZF 与补丁）、[[code-analysis-dynamic-debugging-ollydbg-messagebox-return-address-jcc-patch]]（API 断点取栈返回地址改条件跳转 + 保存补丁）、[[code-analysis-dynamic-debugging-delphi-dialog-getdlgitem-windowtext-locate]]（窗体/对话框 API 定位注册框）、[[code-analysis-dynamic-debugging-crackme-splash-tickcount-jcc-bypass]]（去启动等待/倒计时/弹窗同类思路）、[[code-analysis-dynamic-debugging-software-breakpoint-int3-byte-patch]]（断点原理）。
- **边界**：只适用于未加壳、可动态调试的普通程序；若广告窗由联网内容/服务端控制或程序有校验和/反调试，需先脱壳/绕过保护。

## 检测与防御

- **保护方**：对 exe 做代码签名与完整性/自校验（校验关键调用点是否被 NOP），加壳与混淆窗体创建逻辑（动态解析 API、多路径创建）；不要把广告/授权这类纯本地分支当作唯一控制。
- **检测**：监控进程内存/磁盘映像 text 段的异常修改（`FF15` call 被 `90` 填充特征）、调试器进程或调试端口、INT3 断点痕迹。
- **复核**：调用堆栈「方」列为用户模块的帧即用户调用点；CPU 视图中确认调用指令为 `call qword ptr ds:[<&CreateWindowExW>]` 且返回地址与栈帧一致。
