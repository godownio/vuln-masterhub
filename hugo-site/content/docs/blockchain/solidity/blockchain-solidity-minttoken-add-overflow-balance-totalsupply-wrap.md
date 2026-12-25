---
id: blockchain-solidity-minttoken-add-overflow-balance-totalsupply-wrap
title: Solidity mintToken 加法溢出回绕：balanceOf[target] += mintedAmount 未用 SafeMath，同一地址连续铸入 2^255 两次后余额与 totalSupply 归零（GEMCHAIN 案例）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-minttoken-add-overflow-balance-totalsupply-wrap
tags:
- blockchain
- solidity
- evm
- integer-overflow
- addition-overflow
- mint
- totalsupply
- safemath
- token
- gemchain
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1358
  verified_at: '2026-12-17T10:49:37+08:00'
  notes: 已对照原文全文与图片（img26 mintToken 代码、img29-32 Remix 两次铸 2^255 后 balanceOf 2^255→0、Transfer 事件 value 一致）核对：PoC 代码、参数 0x14723a09acff6d2a60dcdf7aa4aff308fddc160c、2^255=57896044618658097711785492504343953926634992332820282019728792003956564819968 与原文一致；原文未明确写受影响版本区间（0.4.24 为演示编译器），affected_versions 保持为空；dedup 仅 related 无同链重复；未实测复现。
url: /docs/blockchain/solidity/blockchain-solidity-minttoken-add-overflow-balance-totalsupply-wrap/
draft: false
kb_aliases:
- GEMCHAIN mintToken 溢出
- mintToken 加法溢出
- Solidity 铸币加法溢出
- mintToken 整数溢出
- balanceOf 加法溢出回绕
- totalSupply 加法溢出
- mintToken integer overflow
---

## 一句话结论

GEMCHAIN 的 `mintToken(address target, uint256 mintedAmount)` 在旧版 Solidity（算术无溢出检查）里直接 `balanceOf[target] += mintedAmount; totalSupply += mintedAmount;`，既不用 SafeMath 也不用 `require` 校验溢出；同一地址连续两次被铸入 2^255（`0x8000...0000`）后 `2^255 + 2^255 = 2^256 ≡ 0`，该地址余额与 totalSupply 一起回绕归零（原文 Remix 实测余额 `57896...19968` → `0`）。

## 原理

- EVM 的 `uint256` 只能表示 `0 ~ 2^256-1`；Solidity 0.8 之前的 `+` 不做溢出检查，结果按 2^256 取模，因此 `2^255 + 2^255 = 2^256` 回绕成 0。
- GEMCHAIN 的 `mintToken` 是 `onlyOwner` 的增发函数：`balanceOf[target] += mintedAmount; totalSupply += mintedAmount;`，随后发两条 Transfer 事件（`Transfer(0, owner, mintedAmount)` 与 `Transfer(owner, target, mintedAmount)`）。两处累加都未做溢出保护。
- 当 `balanceOf[target]` 已有 2^255 时再铸 2^255，累加越过 `2^256-1` 回绕成 0：先前铸给该地址的 2^255 代币在账本上消失，`totalSupply` 同步回绕，代币总量统计被破坏。
- 原文 Remix 演示（演示环境 Solidity 0.4.24 编译器）：第一次 `mintToken(0x14723a09acff6d2a60dcdf7aa4aff308fddc160c, 0x8000000000000000000000000000000000000000000000000000000000000000)` 后 `balanceOf` 为 57896044618658097711785492504343953926634992332820282019728792003956564819968（2^255）；第二次同参调用后 `balanceOf` 查询为 0——溢出确实发生。
- 为什么成立：`mintToken` 的调用方（原文为 owner）只要传入使累计值 ≥ 2^256 的 `mintedAmount`，即可把目标地址余额和 totalSupply 清零。原文将其定位为「增发未校验溢出」的合约漏洞（审计发现），未给出外部攻击者由此外部牟利的路径。

## 触发条件

- 合约使用 0.8 之前、默认不做算术检查的 Solidity，或在 `unchecked` 块中运算。
- `mintToken`（或任何把可控数值累加到 `balanceOf[...]` / `totalSupply` 的函数）未用 SafeMath，也没有 `require` 检查溢出。
- 调用者能调用该增发函数（原文 GEMCHAIN 为 `onlyOwner`，需要 owner 权限），且 `mintedAmount` 使 `balanceOf[target] + mintedAmount ≥ 2^256`。
- 目标地址当前余额与 totalSupply 初始值不大（如 0），用两次 2^255 即可触发。

## 利用步骤

1. 审计合约：找 `balanceOf[...] += ...`、`totalSupply += ...` 等累加路径，确认既无 SafeMath 也无溢出 `require`。
2. 读目标地址现有余额，构造 `mintedAmount` 使 `balance + mintedAmount ≥ 2^256`（原文用同一地址调用两次 2^255；也可一次传 `2^256 - balance`）。
3. Remix 部署 GEMCHAIN，第一次 `mintToken(target, 2^255)`，确认 `balanceOf[target] = 2^255`。
4. 再次 `mintToken(target, 2^255)`，确认 `balanceOf[target] = 0`、`totalSupply` 回绕（原文两次 mint 的 Transfer 事件 value 均为 57896044618658097711785492504343953926634992332820282019728792003956564819968，最终 balanceOf 查询为 0）。
5. 影响：目标地址余额与 totalSupply 归零，账本被破坏。原文未给出由此外部获利的路径。

## PoC

```solidity
// 原文 GEMCHAIN 片段（演示编译环境 Solidity 0.4.24；原文截图未显示 pragma 行）
pragma solidity ^0.4.24;

contract GEMCHAIN {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    event Transfer(address indexed _from, address indexed _to, uint256 _value);

    modifier onlyOwner() { require(msg.sender == owner); _; }

    function mintToken(address target, uint256 mintedAmount) public onlyOwner {
        balanceOf[target] += mintedAmount;   // 无 SafeMath / 无溢出 require
        totalSupply += mintedAmount;
        Transfer(0, owner, mintedAmount);
        Transfer(owner, target, mintedAmount);
    }
}
```

```text
# Remix 调用（原文实测）
mintToken(0x14723a09acff6d2a60dcdf7aa4aff308fddc160c, 0x8000000000000000000000000000000000000000000000000000000000000000)
balanceOf[0x1472...160c] = 57896044618658097711785492504343953926634992332820282019728792003956564819968   # 2^255
# 同一参数再调用一次
balanceOf[0x1472...160c] = 0   # 2^255 + 2^255 = 2^256 ≡ 0
```

## 变体与关联

- 关联 [[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]：同族「Solidity 整数溢出造币」卡（加法溢出绕过 SMT 余额检查、乘法溢出 BEC batchTransfer、减法下溢 BTCR distributeBTR）；本卡是加法溢出在 mintToken 累加路径（余额 / totalSupply 回绕清零）的另一 sink。
- 变体：一切无校验的 `balanceOf[...] += amount`、`totalSupply += amount`（管理员增发、空投、staking 奖励、挖矿累积）同型；`uint8`/`uint128` 等窄类型更易溢出；Solidity 0.8+ 的 `unchecked` 块同样成立。
- 边界：Solidity 0.8+ 默认 revert；存在 `SafeMath.add` 或 `require(c >= a)` 校验则不成立。
- 同文其它案例：BEC 类 `batchTransfer` 乘法溢出（CVE-2018-10299）、CryptonitexCoin `amount * sellPrice` 乘法溢出、`distribute` 减法下溢，均属同族溢出。

## 检测与防御

- 防御：升级 Solidity 0.8+；或 `using SafeMath for uint256` 并对累加用 `.add()`；或在 `mintToken`/累加处加 `require(balanceOf[target] + mintedAmount >= balanceOf[target])`，并给 totalSupply 设上限 `require(totalSupply + mintedAmount <= cap)`（同时防溢出与无限增发）。
- 检测：Slither/Mythril 扫描未受保护的算术；链上监控 totalSupply 骤降/归零与异常大额 `Transfer(0x0, ...)` mint 事件。
- 审计要点（原文「特殊情况」）：totalSupply 固定且没有 mint 函数的合约，加法溢出不可达，应转向查乘法溢出与减法下溢。
