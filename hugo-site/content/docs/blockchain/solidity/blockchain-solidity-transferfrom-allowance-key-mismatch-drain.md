---
id: blockchain-solidity-transferfrom-allowance-key-mismatch-drain
title: ERC20 transferFrom 授权检查与扣减 key 不一致：allowance 永不消耗，被授权者可反复转走授权人全部余额
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-transferfrom-allowance-key-mismatch-drain
tags:
- solidity
- erc20
- allowance
- transferfrom
- business-logic
- evm
- smart-contract
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V894
  verified_at: '2026-11-17T06:45:03+08:00'
  notes: 已对照原文与 21 张截图核对：img01 代码为 require(_value<=allowed[_from][msg.sender]) 与 allowed[_from][_to]-=_value 的 key 不一致；img03-12 复现 owner 授权攻击者1 10000 后攻击者1 连续两次 transferFrom(owner,攻击者2,10000) 均成功、攻击者2 余额 20000、allowance(owner,攻击者1) 仍 10000、allowance(owner,攻击者2) 下溢约 1.1579e77，与卡内 PoC/步骤一致。判重：与 missing-allowance-check-underflow（完全缺失校验、无需 approve）及 check-update-mismatch-underflow（balances 检查 msg.sender/扣减 _from 导致 B 余额下溢铸币）的缺陷行、入口条件和最终影响均不同，非同一条链；dup-scan 无涉及本卡 pair。文章第二场景 CountryCoin 与既有 verified 卡 blockchain-solidity-transferfrom-check-update-mismatch-underflow 同链，skip 合理。原文未标版本，未设 affected_versions（下溢依赖 <0.8 无 SafeMath 属推断，已在卡内注明）。未复现。
url: /docs/blockchain/solidity/blockchain-solidity-transferfrom-allowance-key-mismatch-drain/
draft: false
kb_aliases:
- allowed key 混用
- allowance 检查扣减不一致
- transferFrom 无限转账
- allowed[_from][_to] 扣减
- 授权额度不被消耗
- 不一致性检查
---

## 一句话结论

ERC20 `transferFrom` 若用 `require(_value <= allowed[_from][msg.sender])` 检查被授权者（当前调用者）的额度，却用 `allowed[_from][_to] -= _value` 扣减收款人的额度，则检查与扣减的对象不是同一个 key：真正被检查的 `allowed[_from][msg.sender]` 永远不会减少，且 `allowed[_from][_to]` 通常为 0，在 Solidity <0.8/无 SafeMath 时下溢成巨额授权；被授权者只需一次正常 approve，就能反复 `transferFrom` 把授权人的全部余额转到任意地址。

## 原理

- **approve/allowance 模型**：ERC20 中 `allowed[owner][spender]` 是 owner 授予 spender 的转账上限，`transferFrom` 每次执行必须同时校验并消耗同一对 key 的额度。
- **检查与扣减 key 错位**：漏洞合约校验的是 `allowed[_from][msg.sender]`（调用者），扣减的却是 `allowed[_from][_to]`（收款人）。两个 key 完全独立，被检查的额度因此保持不变，每次调用都能通过检查。
- **错误 key 下溢为巨额授权**：目标收款人通常从未被授权，`allowed[_from][_to]` 初值为 0；Solidity <0.8 默认不做整数溢出检查，`0 - _value` 回绕为 `2^256 - _value`，交易照常成功。若合约使用 SafeMath/0.8+，该减法会 revert，说明此利用链依赖旧编译器行为；即使不下溢，"检查 key 未被消耗"的缺陷本身也会让额度限制形同虚设。
- **影响**：授权人只要对攻击者做过任意金额的 approve，攻击者就能以 `_to` 为任意地址（自己的另一个账户或场外买家）反复 `transferFrom(owner, sink, amount)`，每次通过额度检查并把 owner 余额转出，直到 owner 的该代币余额被清空；区块浏览器上只看到一串合法的 Transfer 事件。
- **与余额下溢场景的区别**：本场景中 `balances` 会计是守恒的（没有凭空铸币），检查的是 allowance 而非余额；危害是"授权被无限放大"，而非"收款账户余额下溢"。

## 触发条件

- 合约编译器版本 <0.8.0 且未使用 SafeMath（否则扣错误 key 的减法会 revert，暴露缺陷）。
- `transferFrom` 的 allowance 校验 key（`allowed[_from][msg.sender]`）与扣减 key（`allowed[_from][_to]`）不一致。
- 受害者对攻击者地址有过至少 `_value` 的 approve，且受害者持有代币余额。
- 攻击者有能力触发 `transferFrom`（链上直接调用即可，无需特殊权限）。

## 利用步骤

1. 审计/反编译目标 ERC20 合约，确认 `transferFrom` 中 `require(_value <= allowed[_from][msg.sender])` 与 `allowed[_from][_to] -= _value` 的 key 不一致。
2. 等待/诱导受害者对攻击者地址调用 `approve(attacker, amount)`（amount 只需 >= 单次转账额，例如 10000）。
3. 攻击者调用 `transferFrom(_from=受害者, _to=攻击者小号, _value=amount)`：检查 `allowed[victim][attacker]` 通过，扣减 `allowed[victim][小号]` 发生下溢，交易成功。
4. 重复第 3 步（额度不会减少），直到受害者余额被转空；可把 `_to` 换成任意销赃地址。
5. 过程中可用 `allowance(victim, attacker)` 确认被检查额度始终等于初始值，`allowance(victim, 小号)` 变为 `2^256 - amount`。

## PoC

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6; // <0.8 无内建溢出检查

contract LightCoinToken {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowed;

    function approve(address spender, uint256 value) public returns (bool) {
        allowed[msg.sender][spender] = value;
        return true;
    }

    function transferFrom(address _from, address _to, uint256 _value) public returns (bool) {
        require(balances[_from] >= _value);
        require(balances[_to] + _value >= balances[_to]);
        require(_value <= allowed[_from][msg.sender]); // 检查调用者额度
        balances[_from] -= _value;
        balances[_to] += _value;
        allowed[_from][_to] -= _value;                 // 扣的是收款人 key -> 检查 key 永不消耗
        return true;
    }
}
// victim.approve(attacker, 10000);
// attacker.transferFrom(victim, attacker2, 10000); // 可无限重复
```

原文 Remix 复现：owner 对攻击者 1 授权 10000 后，攻击者 1 连续两次 `transferFrom(owner, 攻击者2, 10000)` 均成功，攻击者 2 余额两次累加（10000 → 20000），`allowance(owner, 攻击者1)` 仍为 10000，`allowance(owner, 攻击者2)` 下溢为约 `1.1579e77`（即 2^256 - 10000）。

## 变体与关联

- 变体：检查用 `allowed[_from][_to]`、扣减用 `allowed[_from][msg.sender]`（互换）；或检查 `allowed[msg.sender][_from]` 等完全错位的 key 组合。
- 变体：`burnFrom` 只检查不扣减 allowance 同类"额度不被消耗"缺陷（可反复销毁授权人代币）。
- 关联：与"余额检查用 msg.sender、扣减用 _from"的检查-更新不一致属同族业务逻辑缺陷，但后者破坏 balances 会计导致凭空铸币，本卡破坏 allowance 会计导致无限盗转。
- 限制：Solidity >=0.8 或 SafeMath 下错误 key 的减法 revert，攻击失效；但"检查 key 与扣减 key 不一致"仍是审计重点。

## 检测与防御

- 合约侧：检查与扣减必须使用同一 key——`require(allowed[_from][msg.sender] >= _value)` 对应 `allowed[_from][msg.sender] -= _value`；升级到 Solidity >=0.8 或对减法使用 SafeMath。
- 审计侧：逐个核对 `transferFrom`/`burnFrom` 中所有 `allowed[...][...]` 读写下标是否一致，重点检查 `msg.sender`、`_from`、`_to` 三元组混用。
- 监控侧：监控同一 owner 对同一 spender 的 allowance 长期不下降却持续产生 Transfer 的行为，以及 allowance 值接近 2^256 的异常 Approval/Transfer 组合。
