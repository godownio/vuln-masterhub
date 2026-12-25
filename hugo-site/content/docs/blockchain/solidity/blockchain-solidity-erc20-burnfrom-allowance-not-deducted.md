---
id: blockchain-solidity-erc20-burnfrom-allowance-not-deducted
title: ERC20 burnFrom 只校验不扣减 allowance：被授权者可反复销毁授权账户代币直至清零（XBLToken 实例）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-burnfrom-allowance-not-decremented
tags:
- blockchain
- solidity
- erc20
- burnfrom
- allowance
- token
- smart-contract
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V889
  verified_at: '2026-11-17T05:15:04+08:00'
  notes: 已对照原文与全部18张图片核对：图01 burnFrom 源码与卡内引用逐行一致（只做 balances 与 allowed 检查，balances/_totalSupply/_totalBurned 更新，无 allowed 扣减）；图02/03 合约 XBLToken（Billionaire Token，pragma ^0.4.8，Remix 编译器 0.4.26）与 decimals 18、totalSupply 3333333e18 一致；图05-08 owner 向 A/B 各转 1000e18；图09/10 A approve B 200e18 后 allowance=200e18；图12-14 第一次 burnFrom 后 A 余额 1000e18→800e18、allowance 仍 200e18；图15-17 第二次 burnFrom 后 800e18→600e18、allowance 仍 200e18；图18 为 OpenZeppelin ERC20Burnable 正确实现（_approve 扣减），与卡内代码一致。原理（allowance 为上限非一次性票据，可反复销毁至清零）与原文结论一致。路径 blockchain/solidity 合法（35 张卡）。原文未给受影响版本区间（pragma ^0.4.8 为合约自身版本），未设 affected_versions。dedup 与 transferFrom 下溢/burn 后门卡为不同缺陷点，保留。
url: /docs/blockchain/solidity/blockchain-solidity-erc20-burnfrom-allowance-not-deducted/
draft: false
kb_aliases:
- burnFrom 设计缺陷
- allowance 未更新
- 无限 burnFrom 销毁
- XBLToken burnFrom
- Billionaire Token 漏洞
- ERC20Burnable 标准实现
---

## 一句话结论

ERC20 的 `burnFrom(address _from, uint256 _value)` 语义是“被授权者替 `_from` 销毁代币”，正确实现必须在销毁后把 `allowed[_from][msg.sender]` 减去 `_value`；XBLToken（Billionaire Token，Solidity 0.4.x）只做了 `_value > allowed[_from][msg.sender]` 的检查却从不更新 allowance，导致被授权者 B 用同一份额度反复 `burnFrom`，可把授权者 A 的全部余额逐次销毁到 0（原文 Remix 实测：A 余额 1000→800→600，allowance 始终 200 不变）。

## 原理

- 脆弱代码（原文合约 `XBLToken.burnFrom`）：
  ```solidity
  function burnFrom(address _from, uint256 _value) returns (bool success) {
      if (balances[_from] < _value) throw;                          // 余额检查
      if (_value > allowed[_from][msg.sender]) throw;               // 额度检查
      balances[_from] -= _value;                                    // 扣余额
      _totalSupply -= _value;                                       // 减总量
      _totalBurned += _value;                                       // 记销毁量
      Burn(_from, _value);
      return true;
  }
  ```
  缺失 `allowed[_from][msg.sender] -= _value;`（以及 0.4.x 下未用 SafeMath 的溢出风险）。
- allowance 是“授权者可动用的上限”，不是“一次性票据”。不扣减意味着第二次调用时 `_value > allowed` 的检查仍以原始额度通过，被授权者可以把同一额度当成无限次销毁权。
- 危害方向：被授权者通常是交易所、合约或第三方 dApp。若其私钥/合约被攻破或本身作恶，可在授权范围内以每次 `_value` 为单位，连续销毁授权者全部余额；受害者在链上只能看到余额持续减少，而 allowance 查询仍显示原额度，容易误判。
- 正确实现（OpenZeppelin `ERC20Burnable.burnFrom`）：
  ```solidity
  uint256 currentAllowance = allowance(account, _msgSender());
  require(currentAllowance >= amount, "ERC20: burn amount exceeds allowance");
  unchecked { _approve(account, _msgSender(), currentAllowance - amount); }
  _burn(account, amount);
  ```
  即先检查、扣减 allowance、再 `_burn`。
- 同类设计缺陷还包括：`burn(address _from)` 的 `_from` 完全由调用者指定（owner 可销毁任何人的币，属后门）；`transferFrom` 检查但不扣减 allowance、或扣减对象写错导致下溢——审计时需逐一核对“检查—扣减—余额变更”三者的对象与顺序。

## 触发条件

- 代币合约的 `burnFrom` 未在销毁后扣减 `allowed[_from][msg.sender]`。
- 攻击者是被授权账户（存在任意非零 allowance），可调用 `burnFrom`；额度与目标余额足以覆盖单次 `_value`。
- 授权者未在每次操作后主动 `approve` 清零（无法阻止重复调用，只能及时撤销）。

## 利用步骤

1. 部署/定位存在缺陷的代币合约（原文示例：XBLToken，0x49aec0752e68d0282db544c677f6ba407ba17ed7）。
2. 授权者 A `approve(B, 200e18)`。
3. B 调 `burnFrom(A, 200e18)`：A 余额 1000e18→800e18，`allowance(A,B)` 仍为 200e18。
4. B 再次 `burnFrom(A, 200e18)`：A 余额 800e18→600e18，allowance 依旧 200e18。
5. 循环步骤 4，直到 A 余额不足单次额度；若额度 ≥ 余额，可一次清零。全过程 allowance 查询始终显示原始值。
6. 验证：`balanceOf(A)` 递减、`totalSupply`/`totalBurned` 同步变化，而 `allowance(A,B)` 不变。

## PoC

```solidity
// 脆弱实现（节选）
if (balances[_from] < _value) throw;
if (_value > allowed[_from][msg.sender]) throw;
balances[_from] -= _value;
_totalSupply -= _value;
_totalBurned += _value;
// 缺少：allowed[_from][msg.sender] -= _value;
```

```text
Remix 复现序列（A=0x4B20…c02db, B=0x7873…abaB）：
approve(B, 200e18)                 // allowance(A,B)=200e18
burnFrom(A, 200e18)  [B 调用]      // A: 1000e18 -> 800e18，allowance 仍 200e18
burnFrom(A, 200e18)  [B 调用]      // A:  800e18 -> 600e18，allowance 仍 200e18
...                                // 可继续直至 A 余额为 0
```

## 变体与关联

- 变体：`transferFrom` 的同类“检查但不扣 allowance”或扣减对象错误；`burn(address _from)` 的 `_from` 参数完全可控（owner 后门）。
- 关联：[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]——transferFrom 缺少 allowance 前置检查导致下溢。
- 关联：[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]——transferFrom 检查与更新对象不一致的下溢。
- 关联：[[blockchain-solidity-erc20-burn-from-param-owner-backdoor]]——burn 的 from 参数可控后门。
- 边界：若合约在销毁后正确扣减 allowance，或授权者及时 `approve(0)`，本手法不成立；只影响授权额度内的资产，不能凭空增发。

## 检测与防御

- 使用 OpenZeppelin `ERC20Burnable` 标准实现；自定义实现必须在销毁后 `_approve(account, msg.sender, currentAllowance - amount)`。
- 审计要点：对每个涉及 allowance 的函数核对“检查额度—扣减额度—变更余额”对象一致且顺序正确；Solidity 0.4.x 合约同时检查 SafeMath/下溢。
- 测试：断言 `burnFrom` 后 `allowance` 精确减少 `_value`；对“同一额度连续调用两次”的用例必须第二次失败。
- 链上检测：短时间同一 `(owner, spender)` 对出现多条 `Burn` 事件且 allowance 不变；监控异常连续 burnFrom 调用。
