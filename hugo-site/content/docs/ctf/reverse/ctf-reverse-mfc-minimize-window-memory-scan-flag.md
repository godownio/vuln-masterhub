---
id: ctf-reverse-mfc-minimize-window-memory-scan-flag
title: MFC 程序最小化后在内存出现 flag：EnumWindows 定位窗口 + ShowWindow(SW_MINIMIZE) + ReadProcessMemory 全内存扫描
type: scenario
domain: ctf
path: ctf/reverse
technique: mfc-minimize-window-memory-scan-flag
tags:
- ctf
- reverse
- windows
- mfc
- winapi
- readprocessmemory
- memory-scan
- dynamic-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1128
  verified_at: '2026-12-13T07:26:35+08:00'
  notes: 已通读原文与全部26图核对：MFC题Prompt最小化触发、EnumWindows+GetWindowThreadProcessId定位HWND、ShowWindow SW_MINIMIZE、OpenProcess+VirtualQueryEx+ReadProcessMemory全内存strnicmp扫描与原文脚本一致；搜索前缀已由比赛标识改为flag{占位
url: /docs/ctf/reverse/ctf-reverse-mfc-minimize-window-memory-scan-flag/
draft: false
kb_aliases:
- MFC 最小化出 flag
- SW_MINIMIZE 触发解密
- ReadProcessMemory 扫内存找 flag
- EnumWindows 定位目标窗口
- Windows API 动态取 flag
---

## 一句话结论

当 MFC 程序提示“最小化后可在内存中找到 flag”、而最小化按钮/组件被作者禁用时，不必逆算法：按 PID 用 `EnumWindows` 找到进程主窗口，调用 `ShowWindow(hwnd, SW_MINIMIZE)` 触发其隐藏的最小化处理逻辑，再用 `ReadProcessMemory` 遍历该进程所有已提交内存区域扫描 flag 前缀，即可直接读出明文。

## 原理

- **隐藏逻辑靠窗口状态触发**：MFC 程序可以重写 `OnSysCommand`/`OnSize` 等消息处理，在窗口最小化（`SIZE_MINIMIZED`）时执行解密或把 flag 拷贝到堆/全局缓冲区。作者禁用了最小化按钮和菜单，但窗口消息仍可由外部调用触发。
- **跨进程触发窗口状态**：`EnumWindows` 枚举顶层窗口，`GetWindowThreadProcessId` 匹配目标 PID 得到 `HWND`，`ShowWindow(hwnd, SW_MINIMIZE)` 发送最小化请求，等同于用户点击最小化；`Sleep` 等片刻让程序完成解密。
- **跨进程内存扫描**：`OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)` 打开目标进程；`GetSystemInfo` 取用户地址空间上限；循环 `VirtualQueryEx` 遍历内存区域，跳过非 `MEM_COMMIT` 或 `PAGE_NOACCESS` 的区域；对每个区域 `ReadProcessMemory` 读入缓冲区，用 `strnicmp`/`memmem` 扫描已知 flag 前缀（如 `flag{`），命中即打印地址与内容。
- **为什么可行**：flag 在触发后以明文存在于进程可读内存中，而读取同用户进程内存不需要调试权限之外的额外机制；扫描覆盖 .data/堆/栈等所有可读区域，无需知道具体地址。
- **等价工具**：Cheat Engine 附加进程后扫描字符串、Spy++ 查看窗口树后手工发送消息，都能达到同样效果。

## 触发条件

- 目标程序为 Windows GUI 程序（MFC/Win32），flag 只有在特定窗口状态（最小化）后才加载到内存。
- 攻击者与目标进程同用户或具备读取进程内存的权限。
- flag 以明文或可直接识别的编码存在于已提交可读内存中。
- 最小化入口被禁用，但底层窗口消息处理仍存在。

## 利用步骤

1. 运行目标程序，记录其 PID（任务管理器或 `GetWindowThreadProcessId` 结果）。
2. 枚举顶层窗口，按 PID 找到主窗口句柄；必要时用窗口标题/类名过滤。
3. `ShowWindow(hwnd, SW_MINIMIZE)` 最小化窗口，等待程序完成解密/加载。
4. `OpenProcess` 打开进程，遍历 `VirtualQueryEx` 区域并 `ReadProcessMemory` 读取。
5. 在每块内存中搜索 flag 前缀（如 `flag{`/`ctf{`），命中后打印偏移与完整字符串。
6. 若明文不在内存，可同时 dump 整个区域再用 strings/十六进制搜索，或恢复窗口后重复触发。

## PoC

```c
// 关键流程（省略错误处理）
EnumWindows(EnumWindowsProc, (LPARAM)pid);  // 回调里按 pid 记录 hwnd
ShowWindow(hwndTarget, SW_MINIMIZE);
Sleep(2000);

HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
SYSTEM_INFO si; GetSystemInfo(&si);
unsigned char *addr = 0;
MEMORY_BASIC_INFORMATION mi;
while (addr < si.lpMaximumApplicationAddress && VirtualQueryEx(h, addr, &mi, sizeof mi)) {
    if (mi.State == MEM_COMMIT && mi.Protect != PAGE_NOACCESS) {
        char *buf = malloc(mi.RegionSize);
        SIZE_T n;
        if (ReadProcessMemory(h, addr, buf, mi.RegionSize, &n)) {
            for (size_t i = 0; i < n; i++)
                if (strnicmp(buf + i, "flag{", 5) == 0)
                    printf("0x%llx: %s\n", (long long)(addr + i), buf + i);
        }
        free(buf);
    }
    addr += mi.RegionSize;
}
```

说明：按原文脚本压缩为关键流程，PID/前缀需按目标替换；仅用于授权测试。

## 变体与关联

- 变体：触发条件可换成恢复窗口、点击隐藏菜单、发送自定义 `WM_COMMAND`、模拟快捷键；扫描目标可换成堆块 dump 后离线 strings。
- 关联：Windows 内存取证/记事本控件明文读取见 [[ctf-forensics-memdump-notepad-edit-control-plaintext]]；窗口消息断点定位处理函数见 [[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]。
- 边界：flag 不以明文驻留、进程受保护（PPL）、跨权限读取失败或最小化逻辑被彻底移除时，该手法需改用调试/逆向算法。

## 检测与防御

- CTF/分析侧：先尝试窗口状态触发与内存扫描，再决定是否逆算法；扫描前确认进程权限与可读区域。
- 真实软件：不要把敏感数据以明文长期驻留内存，触发后及时清零；最小化等状态变化不应解密敏感信息；对进程内存读取做保护（PPL、反调试仅提高门槛）。
