---
id: blockchain-defi-solana-anchor-duplicate-mutable-account-merge-free-levelup
title: Anchor merge 指令未校验传参账户与角色数组映射、且允许同一账户充当 character1/character2：Anchor 二次序列化后写覆盖前写，零消耗无限升级
type: scenario
domain: blockchain
path: blockchain/defi
technique: solana-anchor-duplicate-mutable-account-double-write
tags:
- solana
- anchor
- rust
- account-confusion
- duplicate-accounts
- defi
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:09:58+08:00'
  notes: 已对照原文 Misc/Gacha Game Vulnerability 1 核对：merge 仅校验 player.characters 索引键而未校验 ctx.accounts 账户映射、同一账户同时作 character1/character2、Anchor 结束时二次序列化写回后写覆盖前写、零成本升级凑 3 个 10 级角色，均与原文 merge 源码及完整 Exploit 一致；已修正利用步骤中索引选取表述。
url: /docs/blockchain/defi/blockchain-defi-solana-anchor-duplicate-mutable-account-merge-free-levelup/
draft: false
kb_aliases:
- Gacha Game
- Solana 重复可变账户
- Anchor 账户二次写回
- merge 免消耗升级
- duplicate mutable accounts
---

## 一句话结论

Solana 抽卡游戏的 `merge(ctx, character1: u8, character2: u8)` 只校验角色索引在玩家数组中的键（非默认、非相等、同名、等级范围），却**没有校验 `ctx.accounts.character1/character2` 两个传入账户与 `player.characters[character1/2]` 的映射关系**，也没有禁止两个角色参数指向同一账户；攻击者把同一个角色账户同时作为 character1 和 character2 提交：Anchor 分别反序列化出两份可变视图，程序里 `level-=1` 与 `level+=1` 各自生效，交易结束时 Anchor 对同一账户先后写回两次——后写覆盖前写，实际结果是零成本升级（持有 2 级角色即可无限刷等级，凑满 3 个 10 级角色进地牢）。

## 原理

- **指令与账户脱钩**：`merge` 用 `character1/character2`（u8 索引）从 `player.characters[]` 取 key 做 `require_keys_neq` 等检查，但随后操作的 `ctx.accounts.character1/character2` 是另外传入的账户，代码从未 `require_keys_eq!(ctx.accounts.character1.key(), c1_key)`。参数校验与账户写入目标不一致即账户混淆。
- **Anchor 序列化语义**：`&mut ctx.accounts.character1` 与 `&mut ctx.accounts.character2` 是同一底层账户的两份借用视图；Anchor 在指令结束时按账户顺序序列化写回，同一账户被写两次，最后一次（character2 的 `level+1, attack+20, defense+20`）覆盖前一次（character1 的 `level-1, ...`），净效果为升级且不消耗另一角色。
- **关闭分支被回滚**：即使 `character1_account.level` 减到 0 触发 `close_account` 与 `player.characters[i]=default`，随后同一交易内对同一账户的第二次写回与账户状态冲突或覆盖，实际以最后写为准；攻击者只需保证合并后等级不降。
- **经济意义**：抽卡每次消耗 1 SOL 且初始只有 8 SOL；用重复账户合并即可把低等级角色刷到高等级，绕过资源约束。

## 触发条件

- Anchor 程序里同一指令接收多个同类型 `Account<...>` 且没有 `require_keys_neq!(a.key(), b.key())`。
- 角色参数（索引/ID）与账户列表分离传入，且程序未把索引解析出的 key 与传入账户 key 做相等校验。
- 账户带 `#[account(mut)]`，Anchor 在退出时序列化写回。

## 利用步骤

1. 正常抽卡两次获得同职业角色（其中一个达到 2 级，或任意可作素材的角色）。
2. 组交易：`merge(character1=i, character2=j)`，但 accounts 里 `character1` 与 `character2` 填**同一个**高价值角色账户地址；参数 i、j 选玩家数组里两个非默认且不相等的角色索引以通过 `require_neq`/`require_keys_neq`（name 相等检查由两个 account 传同一实体天然满足）。
3. 交易执行后读取该角色账户：等级净增 1（后写覆盖），素材角色未被消耗/关闭。
4. 重复步骤 2 把 3 个出战角色刷到 ≥10 级，进入地牢满足通关条件。

## PoC

```rust
// 攻击要点（Anchor CPI 调用形态）：
challenge::cpi::merge(
    CpiContext::new(challenge_program, challenge::cpi::accounts::Merge {
        player: player_account,
        character1: target_character.clone(),   // 同一账户
        character2: target_character.clone(),   // 同一账户
        user: attacker,
        system_program: system_program,
    }),
    0,   // character1 索引（数组中同名角色）
    1,   // character2 索引（另一同名角色）
)?;
```

## 变体与关联

- 同类：Solana 上“同一账户多次传入”导致双重扣款/双重铸币/写覆盖（duplicate mutable accounts）；Anchor 层面 `constraint = a.key() != b.key()` 缺失即面。
- 关联：索引-账户映射错位（参数校验对象与写对象不同）在 EVM/Solana 都常见。
- 边界：原文为 CTF（confidence medium）；实际效果取决于 Anchor 版本对重复账户的写回次序，需要在目标程序上验证净效果。

## 检测与防御

- 指令入口：`require_keys_neq!(ctx.accounts.character1.key(), ctx.accounts.character2.key())`；并把索引解析出的 key 与账户 key 做 `require_keys_eq!` 双向校验。
- Anchor 约束：`#[account(mut, constraint = ...)]`、使用 `Account<'info, T>` 的 `has_one` 关系；升级 Anchor 版本对重复账户的防护。
- 审计：检查所有多同类型账户指令，验证参数与账户的一一对应关系与去重。
