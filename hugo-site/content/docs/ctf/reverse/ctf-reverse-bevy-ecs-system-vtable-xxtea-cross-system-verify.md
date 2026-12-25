---
id: ctf-reverse-bevy-ecs-system-vtable-xxtea-cross-system-verify
title: Bevy/Rust ECS 游戏逆向：按 system 注册字符串定位 run_unsafe 虚表，跨多个 system 拼出 XXTEA×3+XOR 校验并按运行约束复现
type: scenario
domain: ctf
path: ctf/reverse
technique: bevy-ecs-system-vtable-cross-system-verify
tags:
- reverse
- bevy
- rust
- ecs
- xxtea
- game
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:11:04+08:00'
  notes: 已对照原文 Re/babygame 核对：Bevy add_systems system 包装为虚表、run_unsafe 入口、注册字符串(select_combined_aspect)定位、开源原型 tsumi、check_all_aspects_full/highlight_and_select_bed/determine_ending 三次 XXTEA+XOR、输入数字与固定数运算、时间/次数反作弊，均与原文一致。
url: /docs/ctf/reverse/ctf-reverse-bevy-ecs-system-vtable-xxtea-cross-system-verify/
draft: false
kb_aliases:
- babygame
- Bevy 游戏逆向
- Rust ECS system 虚表
- run_unsafe 定位
- 跨 system 校验拼接
---

## 一句话结论

Bevy（Rust）游戏把验证逻辑拆散到多个 ECS system 中：`App::add_systems(Update, f)` 注册的每个 system 被包装为虚表，实际调用入口是 `run_unsafe`；注册时传入的路径字符串（如 `game::aspect::combiner::select_combined_aspect`）保留在二进制里，可据此定位注册点、顺藤找到 system 虚表与 `run_unsafe`。本题校验横跨四个 system：输入收集与固定数运算、`check_all_aspects_full` 的一次 XXTEA、`highlight_and_select_bed` 的一次 XXTEA、`determine_ending` 的 XXTEA+XOR 终验（还带“输入时间不能太短/太长、必须真的输入一定次数”的反作弊）；按源码（可先找开源原型如 tsumi）流程把四段拼起来即可写出解密脚本拿 flag。

## 原理

- **Bevy system 的调用形态**：`add_systems(Update, hello_world_system)` 编译后 system 是 trait object，虚表中 `run_unsafe` 是实际执行入口；对无符号也可通过“注册字符串 → 注册函数 → 虚表偏移”定位每个 system。
- **分散校验**：出题人把算法拆到多个 system（输入收集中做 `与固定数字运算`、合并判断时 XXTEA、选床时 XXTEA、结局判定时 XXTEA+XOR 对比），单看任一 system 都无法还原完整校验——逆向必须沿事件流（如 `PlayerWentToBed`、`<<game_over>>`）把 system 串起来。
- **反作弊**：`determine_ending` 还校验输入耗时与次数阈值，直接调用判定函数会被判负——需要按正常输入节奏供给，或 patch 计时判断。
- **开源原型对照**：题目基于开源项目（Paw 类游戏 tsumi）改造，先读上游源码理清正常流程，再 diff 二进制找被改动的三处 XXTEA 与终验，是本题的最短路径。
- **解密**：按“终验逆序 → 选床逆 → 合并逆 → 输入运算逆”重放，XXTEA 用标准逆变换，XOR 与固定数运算按反推。

## 触发条件

- 目标为 Bevy/Rust 游戏二进制（含符号或可用字符串定位注册点）。
- 验证被拆入多个 system，事件/资源在 system 间传递。
- 存在可对照的开源原型或能从字符串还原 system 职责。
- 反作弊可被正常输入节奏或 patch 绕过。

## 利用步骤

1. 搜注册字符串（`module::path::system_name`）定位 `add_systems` 调用与各 system 虚表，找到 `run_unsafe` 入口。
2. 按事件（`PlayerWentToBed`、`game_over`）梳理 system 顺序，标出各段算法：输入数字收集与 `固定数` 运算、两处 XXTEA、终验 XXTEA+XOR 与比对常量。
3. 从二进制提取 XXTEA 的 key/delta 与终验常量、XOR 值。
4. 编写逆推脚本（Python 即可）按逆序解出满足约束的输入串；按正常节奏/次数喂给游戏或 patch 计时与次数检查验证。
5. 提交输入拿到 flag。

## PoC

```python
# 骨架：按 system 链逆推（XXTEA 逆 + XOR 逆 + 输入运算逆）
def solve(enc):
    x = xxtea_decrypt(enc, key)          # determine_ending 的 XXTEA
    x = xor_bytes(x, xor_const)          # 终验 XOR
    x = xxtea_decrypt(x, key2)           # highlight_and_select_bed 的 XXTEA
    x = xxtea_decrypt(x, key3)           # check_all_aspects_full 的 XXTEA
    inp = invert_input_math(x)           # 输入收集 system 的固定数运算逆
    return inp
```

## 变体与关联

- 变体：其它 Rust 游戏引擎（macroquad、ggez）与 ECS 框架（specs、legion）同样以虚表/注册名定位 system；校验拆散 + 反作弊是游戏逆向题的通用结构。
- 关联：Rust 二进制逆向（符号还原、trait object 虚表）通用手法。
- 边界：原文为 CTF（confidence medium）；具体 key/常量需从目标二进制提取。

## 检测与防御

- 防护：剥离符号、混淆注册字符串、把校验合并进单点、白盒化 XXTEA；反作弊加入更严格的行为校验。
- 逆向侧经验：先找开源原型再 diff 是游戏题的高效路径；同步按事件流重建 system 顺序避免漏段。
