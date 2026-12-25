---
id: code-analysis-reverse-anti-debug-defender-emulator-createprocessa-return-one-antiemulation
title: Windows Defender 仿真器反仿真：mpengine 的 CreateProcessA 恒把返回值置 1（pe_set_return_value→DTProcessor_32::setreg(0x32,1)），用必然失败的 CreateProcess 调用（不存在的 exe）识别是否在仿真器中
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: defender-emulator-createprocessa-return-one-antiemulation
tags:
- code-analysis
- anti-debug
- anti-sandbox
- anti-emulator
- defender
- mpengine
- createprocessa
- windows
- evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:17:08+08:00'
  notes: 已对照原文与 img/07-11 核对：KERNEL32_DLL_CreateProcessA 的 push 1 / pe_set_return_value、setreg(0x32,1)、jumptable 5A59008E cases 0,40,50、fakecalc.exe 调用与 if(p==0) 逻辑、JohnDoe/HAL9TH/Mp 前缀均一致；未在 Defender 环境实测
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-defender-emulator-createprocessa-return-one-antiemulation/
draft: false
kb_aliases:
- Defender 仿真器反仿真
- mpengine CreateProcessA 恒返回 1
- pe_set_return_value setreg 0x32
- 反仿真器 CreateProcess 调用
- JohnDoe HAL9TH 仿真器指纹
- Windows Defender emulator detection
---

## 一句话结论

Windows Defender 的扫描引擎 `mpengine.dll` 会用内置仿真器「模拟」被 hook 的 Windows API，但模拟行为与真实系统有差异：`Mpengine!KERNEL32_DLL_CreateProcessA` 不管参数如何都会调 `pe_set_return_value(pe_vars, 1)` → `DTProcessor_32::setreg(0x32, 1)`，把返回值寄存器（0x32）置 1。于是只要用必然失败的参数调一次 `CreateProcess(NULL, "C:\\Windows\\System32\\fakecalc.exe", ...)` 并看返回值：真实系统应返回 0（失败）→ 进入恶意逻辑；仿真器里恒返回非 0 → 跳过，从而被动识别自己是否正在被 Defender 仿真。

## 原理

- **Defender 的仿真器**：Windows Defender 扫描可疑文件时，会用 `mpengine.dll` 里的模拟执行引擎跑一遍样本，并 hook/模拟一批常用 Windows API（IsDebuggerPresent、VirtualAlloc/VirtualProtect 的 RWX、CreateFile 等）来观察行为。`mpengine.dll` 在现代 Windows 上就有，也可从 Microsoft 定义更新页下载；微软还提供了它的调试符号。
- **CreateProcessA 的模拟实现**：IDA 打开 `Mpengine!KERNEL32_DLL_CreateProcessA`（函数序言后紧跟）：
  ```
  6390DD8B  push esi
  6390DD8C  push 1
  6390DD8E  call ?pe_set_return_value@@YAXPAUpe_vars_t@@_K@Z   ; pe_set_return_value(pe_vars, 1)
  ```
- **pe_set_return_value → setreg**：该函数把参数转给 `DTProcessor_32::setreg(MP_REG_TYPE, ulong)`：
  ```
  push 32h                  ; 0x32 = 50
  push [ebp+arg_0]
  call ?setreg@DTProcessor_32@@UAEAV1@W4MP_REG_TYPE@@K@Z
  ```
- **setreg 的 switch**：`setreg` 用第一个参数做 `switch`（jumptable `5A59008E` cases `0,40,50`）；`0x32`（十进制 50）命中对应 case：
  ```
  mov ecx, [esi+20h]
  mov eax, [ebp+arg_4]
  mov [ecx], eax          ; 把值 1 写进寄存器槽（返回值寄存器）
  ```
  结果：**仿真器里的 CreateProcessA 返回值恒为 1**，与是否真的创建了进程无关。
- **真实行为**：MSDN 写得很清楚：CreateProcessA 成功返回非零、失败返回 0。两个环境对同一失败调用的返回值不同 → 可当仿真器指纹。
- **反仿真检查（文章示例）**：
  ```c
  int main(void) {
      STARTUPINFO si;
      PROCESS_INFORMATION pi;
      memset(&si, 0x00, sizeof(si));
      // Make this some process that should never exist
      char *cmd = "C:\\Windows\\System32\\fakecalc.exe";
      BOOL p = CreateProcess(NULL, cmd, NULL, NULL, false, 0, NULL, NULL, &si, &pi);
      if (p == 0) {
          // Malicious code goes here   ← 真实环境才进；仿真器返回 1 → 跳过
      }
      return 0;
  }
  ```
- **其他仿真器破绽**（文章转述的《Reverse Engineering Windows Defender's Antivirus Emulator》演讲）：
  - `GetUserNameA` 返回用户名 `JohnDoe`；
  - `GetComputerNameExA` 返回 `HAL9TH`；
  - 虚拟文件系统里存在伪造的配置文件；
  - Winsock 库包含的字符串经常以 `Mp` 开头。
- **结论**：仿真器对任一被 hook API 的模拟与真实行为（返回值/错误码/输出）有差异，都能反过来当沙箱指纹——Defender 必须完整模拟被 hook API 的所有（包括「古怪」的）行为，才不会被这种"故意制造失败再看返回值"的检查识破。

## 触发条件

- 样本在 Windows Defender 的仿真扫描路径里执行（首次扫描可执行文件时进入模拟器）。
- 样本直接调用 CreateProcessA（或其它被仿真器模拟的 API），且该版本仿真器的模拟行为与真实系统有差异。
- 样本可检查 API 返回值（如判断 `p == 0`）。

## 利用步骤

1. 调用 `CreateProcessA(NULL, "C:\\Windows\\System32\\fakecalc.exe", NULL, NULL, false, 0, NULL, NULL, &si, &pi)`（或明显非法的参数，保证真实系统必然失败）。
2. 检查返回值：`== 0` 视为真实环境、进入后续恶意逻辑；`!= 0`（尤其未真的创建进程却返回 1）视为处于 Defender 仿真器 → 直接退出/什么都不做。
3. 可交叉使用其他仿真器指纹（`JohnDoe`/`HAL9TH`/`Mp` 前缀 Winsock 字符串/伪配置文件）提高置信度。
4. 验证：在真实机器（开启 Defender）上跑一次，`p == 0` 进入逻辑；被仿真器扫描时 `p != 0`、不进逻辑。

## PoC

```c
#include <Windows.h>
#include <String.h>

int main(void) {
    STARTUPINFO si;
    PROCESS_INFORMATION pi;
    memset(&si, 0x00, sizeof(si));
    // 让 CreateProcess 必然失败：不存在的可执行文件
    char *cmd = "C:\\Windows\\System32\\fakecalc.exe";
    BOOL p = CreateProcess(NULL, cmd, NULL, NULL, false, 0, NULL, NULL, &si, &pi);
    if (p == 0) {
        // 真实 Windows：失败返回 0 → 进入恶意逻辑
    }
    // Defender 仿真器：CreateProcessA 恒返回 1 → 不进入
    return 0;
}
```

```text
# 仿真器里 mpengine 的 CreateProcessA 模拟（IDA 反汇编要点）
KERNEL32_DLL_CreateProcessA:
    ...
    push 1
    call pe_set_return_value(pe_vars, 1)
        ...
        call DTProcessor_32::setreg(0x32, 1)   ; jumptable case 0x32: mov [ecx], eax
```

## 变体与关联

- **同类 Defender 模拟器检测**：[[code-analysis-reverse-anti-debug-defender-emulator-sandbox-checks]]（`\myapp.exe` 进程名、`Mpclient` 导出哈希、`NtIsProcessInJob`/`NtCompressKey` 无效句柄返回值等检查）、[[code-analysis-reverse-anti-debug-api-flooding-emulator-timeout]]（重复调用把仿真器拖到超时）、[[crypto-side-channel-av-emulator-eicar-oracle-file-leak]]（AV 仿真器 EICAR oracle）。
- **变体**：不止 CreateProcessA——任何「模拟返回值与真实语义不符」的 API 都能用「故意失败看是否成功」的方式反仿真（`GetUserNameA`→`JohnDoe`、`GetComputerNameExA`→`HAL9TH`、Winsock 字符串 `Mp` 前缀、VFS 伪配置文件）；同理可看错误码（GetLastError）是否被正确设置。
- **边界**：仿真器升级修掉该差异（或不再模拟 CreateProcessA）后失效；若样本就在真实机器上被实时防护直接静态查杀，也轮不到仿真器；靠单一代 API 行为判定有误报风险，通常与其它环境检查组合。

## 检测与防御

- **仿真器 / AV 侧**：让被模拟 API 对无效参数返回正确的错误码/返回值（例如 CreateProcessA 失败必须返回 0）；随机化伪用户名/主机名/伪配置；减少可被指纹的固定字符串（`JohnDoe`、`HAL9TH`、`Mp` 前缀等）；对「调用明显必然失败路径并检查返回值」的模式作为反仿真行为特征告警。
- **攻击样本侧（检测视角）**：静态/动态找 `CreateProcess` 调用后紧跟 `if (ret == 0)` 分支、字符串里的 `fakecalc.exe` 之类不可能存在的路径、`GetUserNameA`/`GetComputerNameExA` 结果与常量 `JohnDoe`/`HAL9TH` 的比较。
- **防御**：不要只依赖仿真器作为唯一防线——云查杀、行为监控、AMSI 与基于真实执行的沙箱互补；定期用这类"故意失败调用"样本做仿真器健壮性测试。
