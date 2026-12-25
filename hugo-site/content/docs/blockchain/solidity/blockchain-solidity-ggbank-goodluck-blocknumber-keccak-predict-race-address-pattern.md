---
id: blockchain-solidity-ggbank-goodluck-blocknumber-keccak-predict-race-address-pattern
title: ggbank goodluck 随机数预测：random=uint(keccak256(abi.encodePacked(block.number)))%100 要与 uint(keccak256(abi.encodePacked(msg.sender)))%100 相等才给 20000；选好地址算出左值，离线枚举未来命中的 block.number 再守候该块抢打包发交易（authenticate 还要求地址含 nibble 对齐的 0x7d7ec 位模式）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: ggbank-blocknumber-keccak-mod100-address-predict-race
tags:
- blockchain
- solidity
- ethereum
- randomness
- block-number
- keccak256
- predict
- race
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T21:36:33+08:00'
  notes: 已对照原文核对：goodluck 的 keccak256(abi.encodePacked(block.number))%100 与 keccak256(abi.encodePacked(msg.sender))%100 判定、+20000、_airdropAmount=1000、PayForFlag>200000、checkfriend 的 0x7d7ec/0xfffff nibble 对齐窗口（循环34次左移4位）、locknumber 均与原文源码一致；原文只给思路未给完整脚本，卡内已如实标注；抢打包/枚举为原文思路的合理展开。无比赛名泄漏。
url: /docs/blockchain/solidity/blockchain-solidity-ggbank-goodluck-blocknumber-keccak-predict-race-address-pattern/
draft: false
kb_aliases:
- ggbank goodluck 预测
- keccak256(block.number) % 100 随机数
- keccak256(msg.sender) % 100
- block.number 枚举 抢打包
- checkfriend 地址位模式
- authenticate 地址校验
---

## 一句话结论

`ggbank` 的 `goodluck()` 用 `uint(keccak256(abi.encodePacked(block.number))) % 100` 当随机数，要求它等于 `uint(keccak256(abi.encodePacked(msg.sender))) % 100` 才给 20000 余额（目标是攒到 `>200000` 调 `PayForFlag` 换 flag）。左值只取决于 `msg.sender`——攻击者可自选地址（还需满足 `authenticate` 的 `checkfriend` 位模式约束）离线算出；右值只取决于 `block.number` 且逐块 +1，于是可以预先枚举出满足等式的未来区块号，写脚本盯链、等该块出现时抢发交易，保证命中。

## 原理

- 合约（Solidity 0.4.24，ERC20 `ggToken` + `ggbank`，含 SafeMath）：
  ```solidity
  modifier authenticate { require(checkfriend(msg.sender)); _; }

  function goodluck() public payable authenticate returns (bool success) {
      require(!locknumber[block.number]);
      require(balances[msg.sender] >= 100);
      balances[msg.sender] -= 100;
      uint random = uint(keccak256(abi.encodePacked(block.number))) % 100;
      if (uint(keccak256(abi.encodePacked(msg.sender))) % 100 == random) {
          balances[msg.sender] += 20000;
          _totalSupply += 20000;
          locknumber[block.number] = true;
      }
      return true;
  }
  ```
- 目标：`PayForFlag` 里 `require(balances[msg.sender] > 200000)`；`getAirdrop()` 给每个新地址 1000（`initialized` 只发一次）。每次 goodluck 先扣 100，命中 +20000。
- 可预测性：
  - **右值** `keccak(block.number) % 100` 是区块号的确定函数：区块号公开、逐块 +1，可离线预先枚举所有未来命中的 N。
  - **左值** `keccak(msg.sender) % 100` 只取决于调用者地址，而 `msg.sender` 是攻击者自选的（原文：“msg.sender 可以直接控制已知的地址，那么左值就是已知的”）。
  - 攻击流程：选定地址 → 算出余数 r → 枚举 N 使 `keccak(N)%100 == r` → 盯链上 block.number 快到时提前发交易抢打包，让交易恰好落在区块 N 即命中（约每 100 块出现一次）。
- **额外门 `authenticate`/`checkfriend`**：地址须含 nibble 对齐的 20-bit 窗口等于 0x7d7ec：
  ```solidity
  bytes20 addr = bytes20(_addr);
  bytes20 id = hex"000000000000000000000000000000000007d7ec";
  bytes20 gg = hex"00000000000000000000000000000000000fffff";
  for (uint256 i = 0; i < 34; i++) {
      if (addr & gg == id) return true;
      gg <<= 4; id <<= 4;
  }
  return false;
  ```
  需先“挖”一个满足位模式的地址（暴力生成地址/密钥对）。
- `locknumber[block.number]` 限制同一块只成功一次；未命中也会扣 100。

## 触发条件

- 合约用 `block.number` 的哈希取模当随机数并与地址相关值比较（或类似可用公开量预测的判定），奖励影响余额/资格。
- 攻击者可控制 `msg.sender`（生成大量地址挑合适余数），并能暴力生成满足 `checkfriend` 位模式约束的地址。
- 攻击者能控制交易发送时机/抢打包（提高 gas 或与矿工协作）。

## 利用步骤

1. 读合约：确认 goodluck 的随机与判定公式、authenticate/checkfriend 位模式、locknumber、`PayForFlag` 阈值。
2. 生成满足 checkfriend 的地址（地址含 nibble 对齐的 0x7d7ec 窗口），调用 `getAirdrop()` 得 1000 余额。
3. 对该地址算 `keccak(msg.sender) % 100` 得 r；离线枚举 N 使 `keccak(N) % 100 == r`。
4. 监控链上区块高度：快接近 N 时提前发 `goodluck()` 并抢打包（提 gas），让交易落在区块 N。
5. 命中 +20000（每块锁一次）；反复到 `balances > 200000` → `PayForFlag(b64email)`。

## PoC

原文未给完整脚本（只说“写脚本监控这个值出现，提前开始发起交易抢打包”）。核心思路：

```solidity
// 目标判定（节选）
uint random = uint(keccak256(abi.encodePacked(block.number))) % 100;
if (uint(keccak256(abi.encodePacked(msg.sender))) % 100 == random) { /* +20000 */ }
```

```text
# 离线枚举（思路伪代码）
r = int(keccak256(abi.encodePacked(attacker_address))) % 100
for N in range(current_block, current_block + 1000):
    if keccak256(N) % 100 == r:
        target_block = N
# 在 block.number 临近 target_block 时抢发 goodluck() 交易
```

## 变体与关联

- 同类的区块字段随机数卡：`blockchain-solidity-block-variable-seed-randomness-predict`、`blockchain-solidity-blockhash-prev-block-randomness-predict`、`blockchain-solidity-blockhash-current-block-zero-misuse`、`blockchain-solidity-blockhash-256-blocks-zero-predict`。
- 相关：`blockchain-solidity-frontrunning-gas-price-oracle-pending`（抢跑）、`blockchain-solidity-cve-2018-12454-guess-lottery-curhash-storage-predict-revert`（同块预测/revert 重试）。
- 变体：其它 `keccak(block.number)%k` 与地址相关值比较的合约同理；这里是“离线枚举未来块号 + 卡点抢打包”，与同交易内预测（先算后调）路径不同。
- 边界：原文为竞赛合约，未给出完整脚本；抢包成功率取决于出块网络条件。

## 检测与防御

- 审计：搜索 `block.number`/`block.timestamp` 等公开字段参与 keccak/取模比较的随机判定；检查类似 `checkfriend` 的位模式地址门是否可被暴力满足（不构成安全边界）。
- 防御：不要用区块公开字段做随机；用 commit-reveal/VRF；对需要“随机”的奖励改为不可预测来源。
- 监控：某地址在特定区块抢发交易且命中率异常（100%）可作为攻击特征。
