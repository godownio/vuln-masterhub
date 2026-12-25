---
id: code-analysis-reverse-windows-comspec-shell-executeex-self-delete
title: 样本通过 %COMSPEC% 的 cmd /c del 自删除：GetModuleFileNameW 取自身路径 → GetEnvironmentVariableW(COMSPEC) → 拼接 "/c del <自身> > nul" → ShellExecuteExW 隐藏拉起 cmd
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: comspec-cmd-del-self-delete
tags:
- windows
- anti-forensics
- self-deletion
- comspec
- cmd
- shellexecuteex
- malware-analysis
- defense-evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1477
  verified_at: '2026-12-21T15:58:03+08:00'
  notes: 已对照原文图 12 反汇编核对：GetModuleFileNameW(0,&String2,0x800)、GetEnvironmentVariableW(L"COMSPEC",...,0x800)、lstrcatW 拼 /c del 自身 > nul、ShellExecuteExW(cbSize=60,fMask=64,nShow=0,lpVerb=L"Open") 均与原文一致；查重候选为不同自删除实现（ADS :wtfbbq、timeout+/f /q 等），无同链；无 CVE、原文无版本信息未设 affected_versions。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-comspec-shell-executeex-self-delete/
draft: false
kb_aliases:
- '%COMSPEC% 自删除'
- cmd /c del 自删除
- ShellExecuteExW 自删除
- del > nul 自删
- 恶意样本自删除
- COMSPEC del self
---

## 一句话结论

运行时无法直接删除自身的 EXE 可以借系统自带的 cmd 完成自删除：样本用 `GetModuleFileNameW(NULL, ...)` 取自身路径、`GetEnvironmentVariableW(L"COMSPEC", ...)` 取 cmd.exe 路径，`lstrcatW` 拼出 `/c del <自身路径> > nul`，再 `ShellExecuteExW`（lpVerb="Open"、nShow=0、fMask=SEE_MASK_NOCLOSEPROCESS）拉起 cmd 隐藏执行；进程退出后文件被删，磁盘上不留下样本。

## 原理

- **为什么借 cmd**：Windows 正在运行的映像文件被占用，直接 `DeleteFile` 自身会失败；交给外部 `cmd.exe /c del` 在样本进程退出后执行即可删掉文件——最经典、依赖最少的自删除走法（只用系统自带组件，无需额外文件）。
- **为什么用 %COMSPEC%**：`%COMSPEC%` 指向当前系统的命令行解释器完整路径（通常 `C:\Windows\System32\cmd.exe`），不写死盘符/路径，跨盘安装的 Windows 也能用；读取路径只需一个 API 调用。
- **原文反汇编（图 12）复现的调用序列**：
  1. `GetModuleFileNameW(0, &String2, 0x800)` → 自身完整路径；
  2. `GetEnvironmentVariableW(L"COMSPEC", &Buffer, 0x800)` → cmd.exe 路径；
  3. `lstrcatW(&String1, L"/c del ")` → `lstrcatW(&String1, &String2)` → `lstrcatW(&String1, L" > nul")`；
  4. `ShellExecuteExW(&ExecInfo)`：`cbSize=60`、`lpFile=&Buffer`（COMSPEC）、`lpParameters=&String1`、`lpVerb=L"Open"`、`hwnd=0`、`lpDirectory=0`、`nShow=0`（SW_HIDE 隐藏窗口）、`fMask=64`（SEE_MASK_NOCLOSEPROCESS，0x40）。
- **细节**：`> nul` 抑制 del 的输出/错误提示；`nShow=0` 让 cmd 窗口不可见，减少用户察觉；`fMask=SEE_MASK_NOCLOSEPROCESS` 让调用方拿到子进程句柄（需要时可等待或直接退出）。
- **成立条件与竞态**：`del` 要成功，样本必须先从自身映像退场（文件锁释放）；此类实现通常拼完即调用 ShellExecuteExW 并随后退出，cmd 在父进程退出后才真正删掉文件。若样本未带 `/f /q`，遇到只读属性或交互确认的场景可能删不掉。

## 触发条件

- Windows 上运行的样本（普通用户权限即可删除自己的文件）。
- `%COMSPEC%` 环境变量存在（常规系统必有）。
- 样本具备自我清理/反取证逻辑（常见于勒索、加载器、C2 木马收尾阶段）。

## 利用步骤

1. `GetModuleFileNameW(NULL, selfPath, 0x800)` 取自身路径。
2. `GetEnvironmentVariableW(L"COMSPEC", cmdPath, 0x800)` 取 cmd.exe 路径。
3. 拼接命令字符串：`/c del ` + selfPath + ` > nul`。
4. 填 `SHELLEXECUTEINFOW`：`cbSize=sizeof`，`fMask=0x40`，`lpVerb=L"Open"`，`lpFile=cmdPath`，`lpParameters=命令串`，`nShow=0`，调 `ShellExecuteExW`。
5. 样本退出，cmd 执行 `del` 删除样本文件。

## PoC

原文为反汇编截图，按图 12 还原的核心逻辑（x86，ShellExecuteExW 的 `cbSize=60`）：

```c
WCHAR self[MAX_PATH], cmdPath[MAX_PATH], params[MAX_PATH + 32];
GetModuleFileNameW(NULL, self, 0x800);
if (GetEnvironmentVariableW(L"COMSPEC", cmdPath, 0x800)) {
    lstrcpyW(params, L"/c del ");
    lstrcatW(params, self);
    lstrcatW(params, L" > nul");

    SHELLEXECUTEINFOW ei = {0};
    ei.cbSize       = sizeof(ei);   // 60 (x86)
    ei.fMask        = 0x40;         // SEE_MASK_NOCLOSEPROCESS
    ei.hwnd         = NULL;
    ei.lpVerb       = L"Open";
    ei.lpFile       = cmdPath;      // %COMSPEC%
    ei.lpParameters = params;
    ei.lpDirectory  = NULL;
    ei.nShow        = 0;            // SW_HIDE
    ShellExecuteExW(&ei);
}
// 随后样本退出，cmd 的 del 才能删除已解锁的自身文件
```

## 变体与关联

- 关联 [[code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete]]：同样借 ShellExecute 拉 cmd 自删，但那条是 `wsprintfW("/c timeout -c 5 & del \"%s\" /f /q")`——带 `timeout` 延时等自身退出、`/f /q` 强制静默，且用于语言门控命中分支（GandCrab）。
- 关联 [[code-analysis-reverse-windows-self-delete-ads-wtfbbq]]：不依赖外部进程的运行时自删除（自身重命名到 NTFS ADS `:wtfbbq` 再 FileDispositionInfo 删除）。
- 关联 [[code-analysis-reverse-windows-festi-dropper-driver-service-selfdelete]]（写 .bat 自删）、[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]（临时 BAT 清理并自删）。
- 同一样本主卡：[[code-analysis-reverse-windows-globeimposter-true-variant-rsa-keyid-file-selfdelete]]（GlobeImposter .TRUE 变种，图 12 即该样本收尾）。
- 变体：`del /f /q` 加强制；`ping -n`/`timeout` 做延时；执行体可换 `ShellExecuteW`/`CreateProcessW`；也可用 `cmd /c start /min ...`、schtasks 或 WMI 调起 del；更隐蔽的还有「先复制自身到临时名再删旧名」的更换手法。

## 检测与防御

- 检测：命令行出现 `cmd(\.exe)?\s+/c\s+del\s+"?[^ ]+\.exe"?\s*>\s*nul`；cmd.exe 的父进程是位于 `%APPDATA%`/`%TEMP%` 等用户可写目录的非常规可执行；进程退出后其映像路径立即消失（Sysmon 1/11、USN journal 可回溯）；ShellExecuteExW 带 `SEE_MASK_NOCLOSEPROCESS` + `nShow=0` 拉起 cmd 的组合。
- 防御：限制用户可写目录执行可执行文件（AppLocker/WDAC）；对非交互进程派生 cmd.exe 的链路告警；EDR 规则关注「进程自删」行为；保留卷影副本与内存镜像，样本自删后仍能取证。
