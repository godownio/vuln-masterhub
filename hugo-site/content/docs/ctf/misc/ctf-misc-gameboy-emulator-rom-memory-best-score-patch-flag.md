---
id: ctf-misc-gameboy-emulator-rom-memory-best-score-patch-flag
title: 网页 GameBoy 模拟器小游戏：JS 注释泄露 ROM 文件名，下载 ROM 用模拟器打开后改内存 Best Score（0xc0a2 16 位）为 0xffff，结算画面变 flag
type: scenario
domain: ctf
path: ctf/misc
technique: gameboy-emulator-rom-memory-best-score-patch
tags:
- ctf
- misc
- gameboy
- emulator
- rom
- memory-patch
- cheat
- js-source
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1315
  verified_at: '2026-12-16T00:11:25+08:00'
  notes: 已对照原文 Misc 鲲or鳗orGame 题与唯一截图核对：页面 JS 注释 //var romPath = "laoyanqiang.gb"; 泄露 ROM，本地 VisualBoyAdvance 打开 rom/game.gb，WRAM 0xc0a2 处 16 位 Best Score 改 0xffff 后结算显示 flag（截图为 {PS03R49UE576R421RE8}，已按放大视图修正卡内 42IRE8 笔误）；dedup 仅自匹配（其余候选均 new），三个 wikilink 目标存在；无比赛名，无 sources 字段，domain=ctf 与 path 第一段一致；无 CVE/版本。
url: /docs/ctf/misc/ctf-misc-gameboy-emulator-rom-memory-best-score-patch-flag/
draft: false
kb_aliases:
- 网页模拟器改内存分数
- GameBoy 内存修改 flag
- game.gb 高分改 ffff
- VisualBoyAdvance 改内存
- 模拟器游戏 高分 隐藏 flag
---

## 一句话结论

网页上是 GameBoy 模拟器小游戏，页面 JS 注释 `//var romPath = "laoyanqiang.gb";` 泄露 ROM 资源（rom/game.gb）；下载 ROM 用本地模拟器（VisualBoyAdvance）打开，把内存地址 `0xc0a2` 处的 Best Score（16 位）从 16 改成 `0xffff`，结算界面即显示 flag。

## 原理

- 网页端 GB 模拟器通常把 ROM（.gb）作为静态资源加载，前端 JS/注释里会留下 ROM 文件名/路径（本例 `//var romPath = "laoyanqiang.gb";`，实际可下载 `rom/game.gb`）。
- 游戏把 Best Score 存在 GameBoy WRAM 的固定地址（0xc0a2，16 位无符号），达到最高分/通关条件后结算画面输出 flag 字符串（修改后模拟器窗口显示 `{PS03R49UE576R421RE8}`）。
- 本地模拟器自带内存查看器/金手指，可直接改 WRAM 字节；把分数改成 0xffff（65535）即满足或触发 flag 的显示分支。
- 本质是“客户端状态可改”：分数与显示逻辑都在本地 ROM/客户端内，没有服务端校验。

## 触发条件

- 题目为网页端游戏模拟器（浏览器 JS/emscripten 或提供 ROM 下载）。
- 能从前端源码/注释/网络请求拿到 ROM 文件。
- 游戏状态（分数/标志位）存在模拟器可写内存/存档，与 flag 显示条件相关。
- 有本地 GB 模拟器（VisualBoyAdvance 等）或可改内存的调试手段。

## 利用步骤

1. 查看页面源码/JS 注释（如 `//var romPath = "laoyanqiang.gb";`），定位 ROM 文件名/路径并下载（如 `rom/game.gb`）。
2. 用本地模拟器打开 ROM，玩到结算界面确认 Best Score 与显示。
3. 用模拟器内存查看器搜索当前分数（16 位），定位 WRAM 地址（本例 0xc0a2）。
4. 将该 16 位值改为 0xffff（65535），返回/重新打开结算界面，显示 flag。
5. 也可用金手指（Game Genie/CodeBreaker）或改存档达到同样效果。

## PoC

```text
// 页面 JS 注释泄漏 ROM：
//var romPath = "laoyanqiang.gb";

# VisualBoyAdvance：Tools → Memory viewer / Cheats
# WRAM 地址 0xc0a2：16-bit Best Score 16 -> 0xffff
# 结算画面显示：{PS03R49UE576R421RE8}
```

## 变体与关联

- 变体：无 GUI 模拟器时用 JS 调试器/内存 dump、改存档文件；地址定位可用“搜初始值→改值→再搜”的 Cheat Engine 思路。
- 关联：[[web-generic-client-side-score-trust]]（客户端上报分数可信）、[[mobile-android-sqlite-local-save-file-patch]]（本地存档篡改）、[[ctf-reverse-predictable-score-derived-aes-key-iv]]（分数派生密钥）。
- 边界：分数由服务端校验/回传，或 ROM 内对分数做加密/校验和时无效。

## 检测与防御

- 检测：CTF/单机题无；现实场景服务端对分数上报做校验与范围限制。
- 防御：不要把 flag/敏感逻辑与信任状态放在客户端；分数/成绩以服务端为准。
