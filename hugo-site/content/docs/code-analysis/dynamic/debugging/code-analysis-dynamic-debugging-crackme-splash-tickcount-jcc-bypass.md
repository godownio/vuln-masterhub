---
id: code-analysis-dynamic-debugging-crackme-splash-tickcount-jcc-bypass
title: Win32 Crackme 启动动画绕过：CreateWindowExA 断点回溯主模块，GetTickCount + 0x7D0(2000ms) 计时循环 jbe 改 jnb 首次比较即退出
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: crackme-splash-gettickcount-loop-jcc-invert-bypass
tags:
- reverse
- windows
- ollydbg
- dynamic-analysis
- patch
- jcc
- gettickcount
- crackme
- splash
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:42+08:00'
  notes: 已对照原文全文与全部 30 张图核对：CreateWindowExA 断点→Ctrl+F9/F7 回溯、GetTickCount 取 t0+0x7D0(2000ms) 循环 cmp [local.13],eax; jbe→jnb 补丁、保存重启后动画消失均与原文/图 29-30 一致；原文无版本，affected_versions 留空正确；未实测
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-crackme-splash-tickcount-jcc-bypass/
draft: false
kb_aliases:
- 跳过开机动画
- GetTickCount 延时循环
- splash 绕过
- jbe 改 jnb
- CreateWindowExA 断点回溯
- 启动动画补丁
---

## 一句话结论

Win32 crackme 的启动动画/启动延时常以 `GetTickCount` 计时循环实现：在 `CreateWindowExA` 下断，`Ctrl+F9` 执行到返回再 `F7` 回到主模块，即可看到 `GetTickCount` 取 t0、`add [local], 0x7D0`（2000 ms）后 `cmp [local], eax; jbe` 的等待循环；把 `jbe` 改成 `jnb` 让第一次比较就满足跳出条件，保存补丁重启后启动动画不再出现。

## 原理

- **计时循环的实现**（原文汇编）：
  ```asm
  call GetTickCount
  mov  [local.13], eax
  add  [local.13], 0x7D0        ; t0 + 2000ms（原文注“2秒”）
  loop:
  call GetTickCount
  cmp  [local.13], eax
  jbe  short <退出>             ; [local.13] <= now（到时间）→ 跳出循环
  jmp  short loop               ; 否则继续等待
  ```
  程序在创建窗口后原地轮询 GetTickCount 直到 2 秒过去，形成“启动动画/弹窗停留”。
- **定位方法**：程序启动阶段只有窗口创建等少量动作，给 `CreateWindowExA` 下断；命中后在栈上 `Ctrl+F9` 执行到返回，再 `F7` 单步回到主模块，附近就能看到 `GetTickCount` 调用与 0x7D0 常量。
- **补丁为什么有效**：`cmp [local.13], eax` 后 `jbe`（无符号 <=）在到时间时跳出去；改成 `jnb`（无符号 >=，即 `jae`）后，第一次比较 `[local.13]=t0+2000` 与 `now≈t0` 时 `t0+2000 >= now` 成立，直接跳转退出循环，不再等待。原文表述为“将 jbe 改成 jnb，让它第一次就满足条件，不再比较”。
- **验证**：补丁保存到可执行文件后重新运行，启动动画消失，任务完成。

## 触发条件

- 原生 Win32 GUI 程序，启动时有动画/延时，且用 `GetTickCount` 计时循环实现（无强反调试/代码完整性校验）。
- 可用调试器（OllyDbg）附加、修改代码并保存补丁文件。

## 利用步骤

1. 运行程序观察：启动时有数秒动画/弹窗（原文为 “Splish, Splash” 启动画面）。
2. OllyDbg 载入，`Ctrl+N` 或在 API 处下 `CreateWindowExA` 断点；运行程序命中后 `Ctrl+F9`（执行到返回），`F7` 回主模块。
3. 在主模块代码中找到 `GetTickCount` 调用：`add [local.13], 0x7D0` 初始化目标时间，循环里 `cmp [local.13], eax; jbe <退出>; jmp <回调用>`。
4. 把 `jbe` 改成 `jnb`（或直接改常量/跳转），使首次比较即满足退出条件。
5. 保存补丁（复制到可执行文件/所有修改），重新运行确认动画不再出现。

## PoC

原文无脚本；关键代码（原文汇编，OllyDbg 反汇编视图）：

```asm
00401558  call   <jmp.&KERNEL32.GetTickCount>
0040155D  mov    [local.13], eax
0040155E  add    [local.13], 0x7D0        ; 时间间隔 2000ms（原文注释 2 秒）
00401565  call   <jmp.&KERNEL32.GetTickCount>
0040156A  cmp    [local.13], eax
0040156D  jbe    short 00401571           ; 到时间才跳出循环
0040156F  jmp    short 00401565           ; 继续等待
; 补丁：0040156D 的 jbe（0x76）改为 jnb（0x73）→ 首次比较即退出
```

## 变体与关联

- 变体：把等待改为 `Sleep`/`PeekMessage`/`QueryPerformanceCounter` 的实现同理（改条件跳转、NOP 掉等待或把延时常量改 0）；同一思路也用于广告/倒计时弹窗。
- 关联：[[code-analysis-dynamic-debugging-ollydbg-messagebox-return-address-jcc-patch]]（MessageBoxA 返回地址定位关键跳转并 je→jmp 爆破）、[[code-analysis-dynamic-debugging-crackme-password-check-patch]]（改 ZF/补丁绕过密码校验）、[[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]。
- 边界：有反调试/代码完整性校验时需先绕过；动画若由独立进程或资源播放而非计时循环控制，本手法不适用。

## 检测与防御

- 检测：二进制中 `GetTickCount` 调用附近出现 0x7D0 等延时常量与比较循环；补丁后条件跳转字节被改（jbe→jnb）。
- 防御：启动延时只是体验而非安全边界，不应依赖；关键授权逻辑放服务端或加签名校验；加反调试/完整性校验提高修改门槛。
