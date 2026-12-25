---
id: blockchain-solidity-erc721-callback-prevowner-owner-mismatch-redeem
title: ERC-721 回调重入制造 prevOwner/owner 错位：redeem 利息按 owner 计算却扣款 prevOwner（余额 0），无限领取奖励
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc721-callback-prevowner-owner-accounting-mismatch
tags:
- blockchain
- solidity
- defi
- erc721
- callback
- reentrancy
- accounting
- cusdc
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:06:24+08:00'
  notes: 已对照原文0x02全文核对：unStake用safeTransferFrom归还LCK触发onERC721Received，攻击合约与helper来回转移使_prevOwners为helper而owner为攻击合约，redeem按owner计息按prevOwner扣款且0余额减法不回滚，循环deposit/stake/unStake/redeem抽干市场，与原文EXP一致；已将PoC注释unwrap改为unStake回调
url: /docs/blockchain/solidity/blockchain-solidity-erc721-callback-prevowner-owner-mismatch-redeem/
draft: false
kb_aliases:
- Lockdown
- ERC721 onERC721Received 重入
- prevOwner 记账错位
- 解质押回调套利
- cUSDC 利息重复领取
---

## 一句话结论

质押市场 `unStake` 用 ERC-721 `safeTransferFrom` 把代币还给用户时触发 `onERC721Received` 回调；攻击者在回调里把该 token 在两个账户间来回转移，使 `_prevOwners[tokenId]` 变成余额为 0 的 helper 而实际 owner 仍是攻击者，随后“按 owner 计息、按 prevOwner 扣款”的 redeem 路径因 0 余额减法保护不 revert 而返回 0，利息被攻击者反复领取，配合 deposit/stake/unStake 循环抽干市场资金。

## 原理

- **回调注入点**：ERC-721 的 `safeTransferFrom` 在接收方是合约时强制调用 `onERC721Received`。`unStake(tokenId)` 流程中市场合约把 LCK 转回质押人，质押人合约在回调里获得执行权。
- **prevOwner 被可重入改写**：市场维护 `_prevOwners[tokenId]`，在每次转移前记录转出方。攻击者 A 的 `onERC721Received` 中把 token 转给 helper B，B 的回调里再把 token 转回 A；整个 unStake 调用返回时 `_prevOwners[tokenId] = B`，而 `ownerOf(tokenId) = A`。
- **计息与扣款账户不一致**：`unStake` 后续 `_swapCUSDCforUSDC(_prevOwners[tokenId], tokenId)` 用 prevOwner（B）做扣款/结算，而 `redeemCompoundRewards` 里 `_cusdc.redeem(_cUSDCInterest[_iLockToken.ownerOf(tokenId)])` 用当前 owner（A）的利息额度。
- **0 余额减法被吞**：B 的利息/余额是 0，合约的减法保护（saturating/require 前的截断）不会 revert 而是返回 0，导致 A 的利息被正常兑付、B 这边没有真实扣款，奖励凭空多出，可反复循环累积。
- **放大手段**：`stake` 后立即 `unStake` 并触发上述错位，再 `redeemCompoundRewards` 领取利息、把 USDC 重新 `depositUSDC` 进同一 tokenId，重复直到市场可兑付资金不足（需调试避免合约因偿付不足 revert）。

## 触发条件

- 质押凭证是 ERC-721，解除质押用 `safeTransferFrom` 归还且未加防重入锁。
- 合约分别用 `_prevOwners[tokenId]` 与 `ownerOf(tokenId)` 做记账/计息，两者可在回调中被拉开差异。
- 扣款逻辑对余额不足采用截断/吞错（不 revert），使 0 余额账户可以“空扣”。
- 市场内有可被反复领取的收益池（如 cToken 利息）。

## 利用步骤

1. 攻击合约作为 LCK 接收方：`mintWithUSDC` 铸造 token，`stake` 质押 USDC。
2. 调用 `unStake(attack, tokenId)`；市场 `safeTransferFrom` 触发攻击合约 `onERC721Received`。
3. 回调中把 token `safeTransferFrom` 给 helper；helper 的 `onERC721Received` 立即把 token 转回攻击合约（此时 prevOwner 变为 helper，owner 仍是攻击合约）。
4. unStake 继续执行，按 prevOwner 扣 0 余额、按 owner 结算利息；随后 `redeemCompoundRewards` 领取奖励。
5. 把奖励与本金重新 `depositUSDC`/`stake`，循环直到收益耗尽，最后 `withdrawUSDC` 并转走资金。

## PoC

```solidity
// 攻击合约回调：在 unStake 的 safeTransferFrom 回调里把 token 转给 helper，helper 再转回
function onERC721Received(address, address _from, uint256 _tokenId, bytes calldata)
    external returns (bytes4) {
    if (_from == address(marketplace) && hack) {
        token.safeTransferFrom(address(this), address(helper), _tokenId);
        hack = false;
    }
    return IERC721Receiver.onERC721Received.selector;
}

// helper 回调：立即转回，制造 prevOwner=helper、owner=attack
function onERC721Received(address, address from, uint256 tokenId, bytes calldata)
    external returns (bytes4) {
    if (hack) {
        token.transferFrom(address(this), from, tokenId);
        hack = false;
    }
    return IERC721Receiver.onERC721Received.selector;
}

// 循环主体（示意）
token.approve(address(marketplace), tokenId);
marketplace.stake(tokenId, stakeAmount);
hack = true;
helper.hackNext();
marketplace.unStake(address(this), tokenId);
helper.getReward(tokenId, address(this));   // redeemCompoundRewards
marketplace.depositUSDC(tokenId, USDC.balanceOf(address(this)));
```

## 变体与关联

- 回调载体可换成 ERC-1155 `onERC1155Received`、ERC-777 `tokensReceived`、闪电贷回调等一切外部调用点。
- 记账键不一致的变体：owner/prevOwner、from/to、msg.sender/参数地址；只要“读的账户”和“扣的账户”能被回调分开即可尝试。
- 关联：[[blockchain-solidity-cross-function-readonly-reentrancy-lock-bypass-stale-state]]（跨函数/共享状态重入）、[[blockchain-solidity-reentrancy-withdraw-call-before-zero-drain]]（经典先转账后清零重入）、[[blockchain-solidity-elevator-double-call-toggle-toctou]]（同一状态两次读取不一致）。
- 边界：unStake 若加 `nonReentrant`、或回调期间禁止转移（如先改状态再转账、或使用 transferFrom 而非 safeTransferFrom 不触发回调）、或扣款与计息使用同一账户，则错位不成立。

## 检测与防御

- 给 `stake/unStake/redeem` 全路径加防重入锁，且不要在外部转账（含 safeTransferFrom 回调）之后再读取可被回调修改的状态（`_prevOwners`）。
- 记账与计息统一使用同一账户键，并在转账前缓存金额；余额不足必须 revert，禁止 saturating 减法吞错。
- 检测：同一 tokenId 在 unStake 期间发生多次转移；prevOwner 与 owner 在结算时不一致；奖励领取频率与质押规模不符。
