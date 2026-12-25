---
id: blockchain-solidity-erc20-approve-transaction-ordering-race
title: ERC20 approve 事务顺序依赖（条件竞争）：改额度交易被 transferFrom 抢跑，spender 先用旧额度 N 再拿新额度 M，合计 N+M
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-approve-transaction-ordering-dependence-race
tags:
- blockchain
- solidity
- erc20
- race-condition
- front-running
- transaction-ordering
- approve
- allowance
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1348
  verified_at: '2026-12-17T06:06:02+08:00'
  notes: 已对照原文全文与图片20-24核对：approve 覆盖式赋值、EIP-20 note 先归零建议、require 补丁与 OpenZeppelin increaseApproval/decreaseApproval 替代均与原文一致；N+M 抢跑流程与原文一致；未设受影响版本（原文未写）；无外部来源字段。
url: /docs/blockchain/solidity/blockchain-solidity-erc20-approve-transaction-ordering-race/
draft: false
kb_aliases:
- ERC20 approve 条件竞争
- approve 事务顺序依赖
- approve front-running
- allowance 竞态
- transferFrom 抢跑 approve
- EIP-20 approve race condition
- approve 覆盖额度被抢跑
---

## 一句话结论

ERC20 的 `approve(spender, value)` 是直接覆盖 `allowed[owner][spender]`：用户 A 曾授权 spender 额度 N，之后想把额度改成 M 而直接再发一笔 `approve(spender, M)` 时，若 spender 在这笔交易被矿工打包前抢先调用 `transferFrom` 用掉旧额度 N，等第二笔 approve 生效后又获得新额度 M，就可以合计转走 N+M（而不是 A 期望的 M）——即 approve 的事务顺序依赖性（条件竞争）。

## 原理

- **approve 是覆盖式赋值**：标准实现 `allowed[msg.sender][_spender] = _value;` 直接替换额度，不检查旧额度是否已清零。A 从 N 改到 M 的过程中间存在一个时间窗口，旧额度 N 仍然有效。
- **链上交易顺序不由用户签名顺序决定**：以太坊是公开的，任何人都能看到待处理（pending）交易的内容；矿工按 gas price 等规则选择排序打包。spender 看到 A 的第二笔 approve 交易后，可以用更高 gas price 抢先发出 `transferFrom` 消耗旧额度 N，再等 A 的 approve 落链把额度覆盖为 M，再转走 M。
- **成立三要素**：(1) approve 覆盖式设置额度且允许非零改非零；(2) 交易顺序可被第三方影响（mempool 可见 + gas 排序，或可插队的打包方）；(3) spender 是恶意/被攻破的合约且愿意主动抢跑。
- **官方结论**：EIP-20 文档的备注指出，为防止此类攻击，客户端应先把 allowance 置 0，再把同一 spender 的额度设为新值；但合约本身不应强制该检查，以保持对旧部署合约的向后兼容（原文引用的 EIP-20 note）。
- **标准性张力**：若在 approve 里加 `require((_value == 0) || (allowed[msg.sender][_spender] == 0))` 可以消除顺序依赖，但违反 ERC20 标准——OpenZeppelin 曾打过该补丁后以“违反 ERC20 标准”为由移除；OpenZeppelin 随后给出的替代方案是增加 `increaseApproval`/`decreaseApproval` 增量接口，而标准 `approve` 保持无 require。
- **利用难度**：原文明确指出该漏洞利用难度偏高——需要受害者恰好发起“非零改非零”的 approve、spender 能观察并抢跑交易。

## 触发条件

- 目标代币的 `approve` 为覆盖式赋值且不要求旧额度先归零（标准 ERC20 及多数手写实现）。
- 受害者（owner）此前对 spender 有非零授权 N，之后又发出 `approve(spender, M)`（M>0）修改额度，而不是先 `approve(spender, 0)`。
- spender 有作恶能力/动机：是可被攻击者控制的合约、被攻破的合约，或本身就是恶意方。
- 攻击者能观察 mempool 并发出更高 gas price 的交易（自建节点、公共 RPC 的 pending 订阅），且链/打包方按 gas price 等顺序排序；无私有交易通道或 commit-reveal 保护。

## 利用步骤

1. 前提：owner 曾 `approve(spender, N)`（N>0），现发起第二笔 `approve(spender, M)`（M>0）意图改额度。
2. 观察/监听 pending 交易池，捕获 owner 的这笔 `approve(spender, M)`。
3. 在该交易被打包前，以更高 gas price 抢先调用 `transferFrom(owner, attacker 收款地址, N)`（在 ≤ allowance 的范围内尽量用尽旧额度）。
4. 矿工打包 owner 的 approve 交易，`allowed[owner][spender]` 被覆盖为 M。
5. 再次调用 `transferFrom(owner, attacker 收款地址, M)`，把新额度也转走。
6. 合计获得 N+M 的转账额度（原文流程：B 在第二次 approve 被矿工处理之前先转走 N，第二次 approve 成功后 B 又获得 M 额度，即通过交易顺序攻击获得 N+M 额度）。

## PoC

原文无代码 PoC（仅文字流程描述）；最小示意如下（非原文代码，未实测）：

```solidity
// 典型（未做归零限制的）ERC20 approve：覆盖式赋值，存在事务顺序依赖
function approve(address _spender, uint256 _value) public returns (bool success) {
    allowed[msg.sender][_spender] = _value;   // 直接覆盖旧额度
    emit Approval(msg.sender, _spender, _value);
    return true;
}
function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
    require(balanceOf[_from] >= _value);
    require(_value <= allowed[_from][msg.sender]);
    balanceOf[_from] -= _value;
    balanceOf[_to] += _value;
    allowed[_from][msg.sender] -= _value;     // 按当前额度扣减
    return true;
}
```

```js
// 攻击方视角伪代码：旧额度 N>0，受害者发出 approve(spender, M)
// 1) 监听到 pending 的 approve(owner -> spender, M) 后，以更高 gasPrice 抢跑用掉旧额度 N：
await token.methods.transferFrom(owner, attacker, N).send({ from: spender, gasPrice: highGwei });
// 2) 等待受害者 approve(spender, M) 被打包，额度被覆盖为 M
// 3) 再转走新额度 M：
await token.methods.transferFrom(owner, attacker, M).send({ from: spender });
// 合计转走 N + M
```

## 变体与关联

- **三种常见处理方式（原文审计总结）**：
  1. 在 `approve` 中加 `require((_value == 0) || (allowed[msg.sender][_spender] == 0))`：能解决事务顺序依赖，但违反 ERC20 标准（原文列举了多个采用该写法的已部署代币合约）；
  2. 用 `increaseApproval`/`decreaseApproval` 增量接口替代 `approve` 供业务使用，而 `approve` 保持标准、不加 require：符合 ERC20 标准，但如果合约同时保留无保护的 public `approve`，用户仍可用 approve 直接设额度，顺序依赖问题依旧存在（原文作者观点）；
  3. 同时使用增量接口 + 在 `approve` 中加 require：安全但也偏离标准，采用较少。
- **OpenZeppelin 建议的增量写法**：`increaseApproval` 用 `safeAdd` 在旧额度上累加、`decreaseApproval` 用 `safeSub`（减到 0 为止），避免覆盖式修改。
- **关联**：交易顺序依赖（transaction ordering dependence）是 front-running 的子类；[[blockchain-solidity-frontrunning-gas-price-oracle-pending]] 讲的是竞猜/oracle 场景按 gas 抢跑，本卡是 ERC20 allowance 的覆盖竞态，触发条件与手法不同。
- **关联**：其他 allowance 机制缺陷分支——[[blockchain-solidity-transferfrom-allowance-key-mismatch-drain]]（检查与扣减 key 错位）、[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]（缺 allowance 前置校验）等。

## 检测与防御

- **用户/前端侧**：修改已有非零授权时，先 `approve(spender, 0)` 并等其确认上链，再 `approve(spender, 新值)`（EIP-20 官方建议）；或改用 `increaseAllowance`/`decreaseAllowance` 增量接口；授权额度按需最小化，尽量不长期保留大额授权。
- **合约侧**：如坚持标准兼容则把防护放到钱包/前端与调用规范；如需合约内强制，可要求非零改非零前必须归零（需接受与 ERC20 标准的偏离），或采用带 nonce + deadline 签名授权的 `permit`（EIP-2612）类设计。
- **监控**：mempool 中同一 owner 的 `approve` 紧跟（更高 gas 的）`transferFrom` 序列、或授权额度重置后即刻被转走，均属可疑抢跑模式。
