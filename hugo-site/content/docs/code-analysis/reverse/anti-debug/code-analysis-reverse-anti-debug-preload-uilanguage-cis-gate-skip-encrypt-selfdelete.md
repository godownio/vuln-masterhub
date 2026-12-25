---
id: code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete
title: 勒索样本 CIS 语言门控：读注册表 Keyboard Layout\Preload 与 00000419 比较，再用 GetUserDefaultUILanguage/GetSystemDefaultUILanguage 匹配 16 个 LANGID，命中即跳过加密并 cmd /c timeout -c 5 & del 自删
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: preload-registry-uilanguage-cis-gate-skip-encrypt-selfdelete
tags:
- anti-debug
- anti-analysis
- windows
- language
- registry
- langid
- evasion
- malware-analysis
- cis
- self-delete
- gandcrab
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:00:35+08:00'
  notes: 已对照原文与图 23-26 核对：HKCU Keyboard Layout\Preload 值与 00000419 的 lstrcmpiW（img 24 String1=00000804）、栈上 16 个 LANGID（0x419…0x843）与 GetUserDefaultUILanguage/GetSystemDefaultUILanguage movzx+循环 0x10（img 26）、命中后 VirtualAlloc(0x400,0x3000,4)+GetModuleFileNameW+wsprintfW /c timeout -c 5 & del "%s" /f /q+ShellExecuteW cmd.exe+ExitProcess(0)（img 25）均一致；未复现
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete/
draft: false
kb_aliases:
- Keyboard Layout\Preload 检测
- 00000419 输入法检查
- GetUserDefaultUILanguage 语言门控
- GetSystemDefaultUILanguage
- 16 个 LANGID 白名单
- 俄语系统跳过加密
- 勒索软件地区门控
- timeout -c 5 & del 自删除
---

## 一句话结论

GandCrab V4.3 在加密前做两道地区门控：先读 HKCU `Keyboard Layout\Preload` 下的输入法值逐个与常量 "00000419"（俄语键盘布局）做 lstrcmpiW 比较；再用 GetUserDefaultUILanguage 和 GetSystemDefaultUILanguage（movzx 取低 16 位 LANGID）与栈上 16 个独联体/前苏联地区 LANGID 列表比对。任一命中就不加密，转去自删除分支：`wsprintfW("/c timeout -c 5 & del \"%s\" /f /q", 自身路径)` 后 ShellExecuteW 启动 cmd.exe 删掉自身，再 ExitProcess(0)。

## 原理

- **输入法门控（img 23/24）**：打开 HKCU `Keyboard Layout\Preload`，枚举/查询其值（截图里值为 "00000804"，即中文键盘布局），把值字符串与常量 "00000419" 做 lstrcmpiW；相等即命中。
- **语言门控（img 26）**：把 16 个 DWORD LANGID 放栈上数组，循环取 `GetUserDefaultUILanguage()` 与 `GetSystemDefaultUILanguage()` 的返回，movzx eax, ax 取低 16 位后与数组每一项比较（循环计数 0x10）。
- **16 个 LANGID**：0x419（俄语）、0x422（乌克兰）、0x423（白俄罗斯）、0x428（塔吉克）、0x42B（亚美尼亚）、0x42C（阿塞拜疆-拉丁）、0x437（格鲁吉亚）、0x43F（哈萨克）、0x440（吉尔吉斯）、0x442（土库曼）、0x443（乌兹别克-拉丁）、0x444（鞑靼）、0x818/0x819（原文标未知）、0x82C（阿塞拜疆-西里尔）、0x843（乌兹别克）。
- **命中后的动作 = 不自加密 + 自删（img 25）**：`VirtualAlloc(0x400, 0x3000, 4)` 拿命令行缓冲 → `GetModuleFileNameW(NULL, path, 0x200)` 取自身路径 → `wsprintfW(cmd, "/c timeout -c 5 & del \"%s\" /f /q", path)` → `ShellExecuteW(0, "open", "cmd.exe", cmd, 0, 0)` → `ExitProcess(0)`；`timeout -c 5` 保证进程退出后文件已解锁再 del。
- **目的**：避开 CIS 地区（俄/乌等）用户与对应分析环境，同时借用系统自带 cmd+timeout 完成免额外文件的自我清理。

## 触发条件

- 样本启动后、加密流程开始前执行，两道门控任一命中即走自删除分支；
- 需要 HKCU `Keyboard Layout\Preload` 存在（常规桌面环境默认就有）；
- 测试复现：把系统显示语言/默认输入法改成俄语（0x419），或把 Preload 值改为 "00000419"，运行样本观察是否只自删而不加密。

## 利用步骤

1. 对 "Keyboard Layout\Preload" 字符串或 RegQueryValueExW 下断，沿调用栈跟到 lstrcmpiW，确认比较的常量是 "00000419"。
2. 在 GetUserDefaultUILanguage / GetSystemDefaultUILanguage 下断，读出返回的 LANGID；在比较循环处 dump 栈上 16 个 DWORD 数组（0x10 次循环）。
3. 对照原文标注的国家/语言：419、422、423、428、42B、42C、437、43F、440、442、443、444、818、819、82C、843。
4. 命中后跟到 `VirtualAlloc(0x400, 0x3000, 4)` → `GetModuleFileNameW` → `wsprintfW("/c timeout -c 5 & del \"%s\" /f /q")` → `ShellExecuteW(0, "open", "cmd.exe", cmd, 0, 0)` → `ExitProcess(0)`。
5. 复现/验证门控：把测试机默认语言改为俄语或改 Preload 值后运行样本，观察是否跳过加密、进程是否由 cmd 删除自身。

## PoC

无 PoC（原文为反汇编截图）。逻辑伪代码：

```
void gate() {
    wchar_t v[?];
    RegQuery(HKCU, L"Keyboard Layout\\Preload", v);
    if (lstrcmpiW(v, L"00000419") == 0) goto self_delete;

    DWORD lang[16] = {0x419,0x422,0x423,0x428,0x42B,0x42C,0x437,0x43F,
                      0x440,0x442,0x443,0x444,0x818,0x819,0x82C,0x843};
    WORD u = (WORD)GetUserDefaultUILanguage();
    WORD s = (WORD)GetSystemDefaultUILanguage();
    for (int i = 0; i < 16; i++)
        if (u == lang[i] || s == lang[i]) goto self_delete;
    return;                       // 继续互斥体/密钥/加密流程

self_delete:
    wchar_t path[0x200], cmd[0x400];
    GetModuleFileNameW(NULL, path, 0x200);
    wsprintfW(cmd, L"/c timeout -c 5 & del \"%s\" /f /q", path);
    ShellExecuteW(0, L"open", L"cmd.exe", cmd, 0, 0);
    ExitProcess(0);
}
```

## 变体与关联

- [[code-analysis-reverse-anti-debug-getkeyboardlayoutlist-cis-language-gate]]：用 GetKeyboardLayoutList 返回 HKL 数组、repne scasw 扫 0x419/0x422 的键盘布局门控。
- [[code-analysis-reverse-anti-debug-getuserdefaultlangid-cis-language-gate]]：用 GetUserDefaultLangID 命中 10 个 CIS LANGID 即 ExitProcess 的门控。
- [[code-analysis-reverse-windows-self-delete-ads-wtfbbq]]：其他自删除手法（ADS 改名等）。
- 同一样本其余卡：[[code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep]]（加载器）、[[code-analysis-reverse-windows-gandcrab43-host-fingerprint-random-image-url-wininet-post]]（主机指纹+上线）、[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]（密钥与赎金）、[[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]]（对抗清理）。
- 变体：键盘来源可用 GetKeyboardLayoutList（HKL 低字 LANGID）或注册表 Preload 字符串；语言可用 GetUserDefaultLangID / GetUserDefaultUILanguage / GetSystemDefaultUILanguage；命中动作可以是 ExitProcess、跳过加密或自删除。

## 检测与防御

- 检测：监控读取 `HKCU\Keyboard Layout\Preload` 后紧跟 GetUserDefaultUILanguage/GetSystemDefaultUILanguage 比对的行为；命令行出现 `cmd /c timeout -c 5 & del "<自身路径>" /f /q` 直接告警（`timeout -c 5 & del` 是明显特征）。
- 沙箱规避：分析时把系统语言/键盘伪装成 CIS 地区，样本会走自删除分支，可用于快速确认门控存在并避免真实加密。
- 防御：对 rz 勒索可配置「语言白名单」不适用；更实际的是限制 cmd.exe 由非交互进程启动（ShellExecuteW → cmd.exe 子进程链路监控）、开启受控文件夹访问。
- 边界：0x818/0x819 原文未给具体语言名；Preload 值格式（4 位字符串 vs 数字）随系统而异，移植到其他样本要实测。
