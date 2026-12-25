---
id: blockchain-defi-solana-system-create-account-prefund-pda-dungeon-fail
title: Solana system create_account 拒绝已有余额地址：提前向 boss PDA 转入少量 lamports 使地牢生成失败，未击败 boss 即满足胜利条件
type: scenario
domain: blockchain
path: blockchain/defi
technique: solana-system-create-account-prefund-pda-fail
tags:
- solana
- system-program
- pda
- create-account
- initialization
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:03+08:00'
  notes: 已对照原文 Misc/Gacha Game Vulnerability 2 核对：boss PDA=[b"boss",idx] 可预测、system create_account 要求目标地址余额为0否则 AccountAlreadyInUse、预充值使 generate_dungeon 失败、胜利条件 boss 账户为空被满足，均与原文一致；已按原文 Exploit 将 PoC 改为仅向 idx=0 充值。
url: /docs/blockchain/defi/blockchain-defi-solana-system-create-account-prefund-pda-dungeon-fail/
draft: false
kb_aliases:
- Gacha Game
- PDA 预充值阻断 create_account
- system program 账户已占用检查
- 地牢生成失败判胜
- Solana 初始化拒绝服务
---

## 一句话结论

地牢生成指令按 `[b"boss", idx]` 计算 boss 的 PDA 并调用 system program 的 `create_account` 创建账户；`create_account` 在创建前检查目标地址余额是否为 0，不为 0 即视为“已被占用”并拒绝。玩家可在管理员生成地牢之前，先向预先计算出的 boss PDA 地址转入任意少量 lamports——随后所有 boss 的 create_account 全部失败，地牢生成中止、boss 账户不存在，而通关条件“5 个 boss 账户均为空”反而被满足，直接领取 flag，无需击败任何 boss。

## 原理

- **PDA 可预测**：`Pubkey::find_program_address(&[b"boss", &idx.to_le_bytes()], program_id)` 完全由程序 ID 与常量种子决定，任何人事先算出 5 个 boss 地址。
- **create_account 的存在性检查**：system program `create_account` 要求目标账户不存在或余额为 0（`AccountAlreadyInUse` 否则）。转入 1 lamport 即令该地址“非空”，后续管理员创建失败。
- **失败路径的语义漏洞**：`generate_dungeon` 循环中任一 `create_account` 失败即整笔交易失败（事务性回滚管理员侧创建，但预充值的 lamports 仍在 PDA 上）；挑战的胜利判定只看“boss 账户均为空/未创建”，因此生成失败=跳过战斗=判胜。
- **时序**：Solana 上玩家可在管理员（server）指令之前发送交易（题目允许在 admin 创建地牢前操作），或预充值交易与生成交易竞争上链；PDA 地址不依赖 random，预充值总能提前完成。

## 触发条件

- 程序用 PDA + `system_program::create_account` 创建“必须存在才能战斗”的对象，且未处理“预先被充值/占用”的情况。
- 胜利判定以对象不存在/为空作为满足条件。
- 攻击者可在管理员初始化之前发起交易（或能抢跑）。

## 利用步骤

1. 从源码/IDL 提取 boss PDA 种子（`b"boss"` + 小端 idx）与 program_id，离线计算 idx=0..4 的 PDA 地址。
2. 在管理员调用 generate_dungeon 之前，向任一 boss PDA（如 idx=0，原文只对 idx=0 充值）转账 1 lamport（`system_program::transfer`，无账户数据要求）；循环创建中该 boss 失败即令整笔 generate_dungeon 失败。
3. 管理员生成地牢时，`create_account(CpiContext::new_with_signer(...))` 对已充值地址返回错误，地牢创建失败，boss 账户全部缺失。
4. 检查通关条件（boss 账户为空）成立，领取 flag。

## PoC

```rust
// 预充值：原文只向 idx=0 的 boss PDA 转 1 lamport（任一 boss 创建失败即整笔失败）
let (boss_pda, _bump) = Pubkey::find_program_address(&[b"boss", &0u8.to_le_bytes()], &challenge_id);
system_program::transfer(
    CpiContext::new(system_program.to_account_info(),
        system_program::Transfer { from: attacker.to_account_info(), to: boss_pda_account.to_account_info() }),
    1,
)?;
// 之后 admin 的 create_account 因 AccountAlreadyInUse 失败 -> 地牢不生成 -> 判胜
```

## 变体与关联

- 变体：预充值/抢注任何“稍后由程序创建”的 PDA（金库、市场、元数据账户），使初始化失败或状态机卡死；与“PDA 复用”卡互补（一个防创建，一个防初始化）。
- 关联：Solana system program `create_account`/`init` 约束；Anchor 的 `init` 也会检查账户未初始化，但对“有余额无数据”的地址行为需按版本验证。
- 边界：原文为 CTF（confidence medium）；依赖挑战“生成失败仍判胜/允许抢跑”的设定，实际程序需核实胜利条件。

## 检测与防御

- 程序：创建前主动处理“地址已存在/有余额”的情形（不许 admin 交易整体失败，或失败时判负）；用程序自有 seed 与 `checked` 创建逻辑；对预充值地址做余额清零或拒绝。
- 挑战/裁判侧：胜利判定不能以“对象不存在”为充分条件；生成失败应按未完成处理。
- 审计：枚举所有用 PDA 初始化对象的指令，评估第三方可预占的时序窗口。
