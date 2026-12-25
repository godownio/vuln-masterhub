---
id: ctf-reverse-csharp-click-counter-hidden-branch-dnspy-dump
title: C# 按钮点击计数触发隐藏校验：dnSpy 下断点 dump 运行时迷宫，密钥取自控件几何属性
type: scenario
domain: ctf
path: ctf/reverse
technique: csharp-click-counter-hidden-logic-runtime-dump
tags:
- ctf
- reverse
- csharp
- dotnet
- dnspy
- dynamic-debugging
- hidden-branch
- maze
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:32:52+08:00'
  notes: 已对照原文与图片核对；密钥取自button1.Left与Right、点击100次触发，迷宫已修正为6行
url: /docs/ctf/reverse/ctf-reverse-csharp-click-counter-hidden-branch-dnspy-dump/
draft: false
kb_aliases:
- 点击 100 次触发
- dnSpy 动态调试
- 运行时 dump 数组
- 控件坐标作密钥
- 计数器隐藏分支
---

## 一句话结论

C# 程序把真实校验藏在按钮点击计数之后（第 100 次点击才调用 mazeMake），XTEA 密钥又取自 `button1.Left/Right` 这类控件几何属性，静态翻阅时极易漏掉；用 dnSpy 打开后在触发函数与校验函数下断点，动态读取运行时生成的迷宫数组与拼接出的移动串，即可跳过逆向构造公式，直接拿到判定材料。

## 原理

- **隐藏触发**：`button1_Click` 主体只做 `this.time++`，`if (this.time == 100) this.mazeMake(text)`；不点到阈值真实逻辑不会执行，按方法名/字符串搜索容易把该分支当成废弃代码。
- **运行期构造**：mazeMake 用三个静态方法返回值（base64 风格片段）加两次输入派生串拼接成 text1，再把 `this.MAZE` 交给 XTEA/RC4 变体函数处理，最后 `mazeGo(text, array)` 做迷宫校验——判定数据不是常量，而是运行时生成。
- **密钥来自控件属性**：`uint[] key = { (uint)this.button1.Left, (uint)this.button1.Right }`——密钥是 UI 控件的布局坐标，由设计器/运行期布局决定，不在代码里以常量出现，纯静态抄不到确定的 key。
- **动调降级复杂度**：与其还原每条生成公式，不如在生成完成处断点，直接从局部变量/Watch 窗口 dump `this.MAZE`、构造出的 text 和 key；把“还原构造算法”降级为“读取中间状态”。
- **后续求路径**：拿到迷宫布局与移动规则后，按图形 BFS/DFS 求正确移动序列，或单步观察比较逻辑确定通过条件。

## 触发条件

- 目标为 C#/.NET 程序，dnSpy 可附加调试（debug 编译，或可 patch 后调试）。
- 真实逻辑由重复交互计数/隐藏条件触发，正常交互看不到。
- 判定数据（数组、字符串）在运行期构造，或密钥派生自控件/环境属性。

## 利用步骤

1. 用 Exeinfo/strings 确认 .NET 后，dnSpy 打开程序，先定位按钮事件与计数器字段，确认触发阈值（本题为 100）。
2. 在触发函数（mazeMake）入口与校验函数（mazeGo）下断点；运行程序，手动点击到阈值，或在调试器里直接改 `this.time` 字段触发。
3. 断下后读取运行时状态：MAZE 数组内容、构造出的 text、XTEA 的 key（button 的 Left/Right 值）。
4. 依据迷宫数据与移动规则求出正确路径；或在 mazeGo 内单步比较，直接得到通过条件。
5. 构造正确输入完成校验，确认程序弹出成功提示/flag。

## PoC

无通用 PoC（依赖 .NET 调试器交互）。核心操作是在 dnSpy 中对 `mazeMake`/`mazeGo` 下断点后，从局部变量或 Watch 窗口 dump `this.MAZE`、`text` 与 key。本题 dump 出的迷宫为 6 行字符画（`*`、`0`、`1` 混排），按移动规则通关后弹窗给出 flag。

## 变体与关联

- **触发条件变体**：计数阈值可换成滚动位置、特定输入序列、系统时间/日期；识别特征是按钮事件里只有自增计数与一个神秘阈值分支。
- **密钥来源变体**：控件坐标/尺寸/颜色、窗体标题、随机种子、环境变量；这类“非代码常量”的 key 静态很难确定，动调最省事。
- **混淆变体**：真实样本常配合 de4dot 去混淆、字符串加密与反调试，必要时先静态去混淆再动态调试。
- **关联卡片**：[[ctf-reverse-dotnet-dnspy-de4dot-arithmetic-inverse]]（dnSpy 静态反编译与逐字节逆推）、[[ctf-reverse-autothink-plc-project-maze-counter-tamper]]（计数器触发的迷宫类校验）。
- **边界**：强混淆或 native stub 会阻断 dnSpy 调试；非 debug 编译需 patch 或用运行时 attach；若判定完全在 native 层，本手法不适用。

## 检测与防御

- **解题特征**：按钮事件只有计数器与阈值分支；密钥/数据来自控件属性或运行期生成；迷宫/校验数据在内存中构造。
- **检测视角**：真实样本中的“计数器后门”（隐藏功能、付费解锁）也是类似形态，动态调试是首选发现手段。
- **防御视角**：客户端隐藏分支只提高发现成本，不构成安全边界；敏感判定与密钥派生应放服务端，UI 属性不应参与密钥。
