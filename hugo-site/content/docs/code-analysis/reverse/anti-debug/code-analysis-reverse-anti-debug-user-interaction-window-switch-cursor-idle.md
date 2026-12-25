---
id: code-analysis-reverse-anti-debug-user-interaction-window-switch-cursor-idle
title: 加壳器反沙箱的用户交互检测三变体：GetForegroundWindow 统计窗口切换（>3 次才继续，否则 Sleep 0x99 循环）、GetCursorPos+Sleep 查鼠标移动、GetLastInputInfo+GetTickCount 查输入空闲
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: anti-sandbox-user-interaction-window-switch-cursor-idle-checks
tags:
- anti-debug
- anti-sandbox
- windows
- user-interaction
- delphi-packer
- evasion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:48:17+08:00'
  notes: 已对照原文与图05核对：GetForegroundWindow 循环计数（counter>3 才 break，每轮 Sleep_0(0x99u)）逐行一致；GetCursorPos+Sleep、GetLastInputInfo+GetTickCount 两变体与原文描述一致；原文仅称该加壳器有三个变体，已把“多个恶意加壳器”改为“某恶意加壳器（地下论坛售卖的 Delphi 打包/加密服务）”；未实测。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-user-interaction-window-switch-cursor-idle/
draft: false
kb_aliases:
- GetForegroundWindow 窗口切换检测
- 窗口切换 3 次 反沙箱
- GetCursorPos Sleep 鼠标移动 检测
- GetLastInputInfo GetTickCount 空闲检测
- 加壳器 反沙箱 用户行为
- Delphi 加壳器 反分析
---

## 一句话结论

某恶意加壳器（地下论坛售卖的 Delphi 打包/加密服务）在真正解密执行载荷前，用“用户交互行为”做沙箱判定：变体 1 循环调用 `GetForegroundWindow()` 统计前台窗口切换次数，超过 3 次才继续、否则每次 `Sleep(0x99)` 无限等待；变体 2 用 `GetCursorPos` + `Sleep` 轮询鼠标是否移动；变体 3 用 `GetLastInputInfo` + `GetTickCount` 判断系统输入空闲时长。沙箱/自动化环境没有真人操作，样本就一直“不行为”；原文称该技术虽然简单，却能检测到多种常用沙箱。

## 原理

- **变体 1（窗口切换计数，图 05 反编译代码）**：
  ```c
  counter = 0;
  window_1 = GetForegroundWindow();
  while ( 1 ) {
      window_2 = GetForegroundWindow();
      if ( window_2 != window_1 ) { window_1 = window_2; ++counter; }
      if ( counter > 3 ) break;
      Sleep_0(0x99u);
  }
  return sub_4710AC();
  ```
  前台窗口句柄发生变化即计数 +1；`counter > 3` 才跳出循环继续执行（`sub_4710AC()`）。普通用户在一段时间内通常会切换多个应用窗口，而沙箱/无人值守机器前台窗口不变 → 循环 `Sleep(0x99)`（约 153ms）无限等待。
- **变体 2（鼠标移动）**：用 `GetCursorPos` 取鼠标位置，`Sleep` 后再取，坐标变化才认为有真人操作（与 GetCursorPos 轮询类反沙箱同类，见关联卡）。
- **变体 3（输入空闲）**：用 `GetLastInputInfo` 配合 `GetTickCount` 计算距上次键鼠输入的空闲时长，空闲过久即判为分析环境。
- **为什么有效**：自动化沙箱一般没有真实键鼠与窗口切换；这些 API 调用廉价、通用，不触发高敏感行为规则；原文指出尽管简单，仍能检测到多种常用沙箱，并总结“利用模拟真实用户行为的沙箱来引爆样本已不再可靠”。

## 触发条件

- 样本处于加壳器/loader 阶段，在解密、执行载荷前先做门控；
- 分析环境无人值守：无窗口切换、无鼠标移动、无键盘输入；
- 沙箱未伪造这些 API 返回值。

## 利用步骤

1. 加壳器入口先执行变体 1/2/3 的检测（不同变体用不同 API 组合）。
2. 条件不满足时 `Sleep` 死循环（不直接退出，避免被样本超时判定）。
3. 条件满足后调用后续函数（如 `sub_4710AC()`）继续解包、执行载荷。

## PoC

```c
/* 变体 1：原文反编译代码 */
counter = 0;
window_1 = GetForegroundWindow();
while (1) {
    window_2 = GetForegroundWindow();
    if (window_2 != window_1) { window_1 = window_2; ++counter; }
    if (counter > 3) break;
    Sleep(0x99);
}
/* 变体 2：GetCursorPos + Sleep 比较前后坐标是否变化
   变体 3：GetLastInputInfo + GetTickCount 计算空闲时长 */
```

## 变体与关联

- [[code-analysis-reverse-anti-debug-silverfox-vmtools-mac-mouse-checks]]：GetCursorPos 轮询鼠标位置的反沙箱实例。
- [[code-analysis-reverse-anti-debug-external-time-api-delta-sandbox-check]]、[[code-analysis-reverse-anti-debug-sandbox-environment-checks]]：其它反沙箱时间/环境检测组合。
- 对抗：分析时Hook `GetForegroundWindow` / `GetCursorPos` / `GetLastInputInfo` 或在沙箱里模拟键鼠与窗口切换；原文强调依赖“模拟真实用户行为”的沙箱已不可靠。

## 检测与防御

- 检测：样本入口循环调用 `GetForegroundWindow` / `GetCursorPos` / `GetLastInputInfo` 并伴随 `Sleep`，可作为沙箱/反分析行为特征。
- 防御：沙箱内模拟真实用户键鼠输入与窗口切换（或 Hook 这些 API 返回“有活动”）；对长时间空转的样本做超时与静态判定。
