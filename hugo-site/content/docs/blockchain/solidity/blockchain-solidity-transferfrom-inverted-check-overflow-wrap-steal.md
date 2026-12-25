---
id: blockchain-solidity-transferfrom-inverted-check-overflow-wrap-steal
title: ERC20 transferFrom 比较符写反叠加回绕条件取反：传 _value = 2^256 - k 使 += 上溢、-= 下溢，无授权窃走他账户余额（CVE-2018-10468 / CVE-2018-11411）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-transferfrom-inverted-comparison-overflow-wrap-steal
tags:
- solidity
- erc20
- integer-overflow
- integer-underflow
- transferfrom
- access-control
- evm
- smart-contract
- token
cve:
- CVE-2018-10468
- CVE-2018-11411
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1319
  verified_at: '2026-12-16T01:43:04+08:00'
  notes: 已对照原文全文与5张截图核对：transferFrom 三条件（<= 写反、!overflowed 要求回绕）、_value=2^256-(10^22+1) 十六进制换算与回绕代数均复核无误；Remix 截图余额 1000→100002→501001 与原文一致；dedup 关联候选均非同链；未在链上或 Remix 实际复现。
url: /docs/blockchain/solidity/blockchain-solidity-transferfrom-inverted-check-overflow-wrap-steal/
draft: false
kb_aliases:
- transferFrom 条件写反
- sufficientFunds <= _value
- 溢出检查条件取反
- CVE-2018-10468
- CVE-2018-11411
- UselessEthereumToken 漏洞
- DimonCoin FUD 漏洞
- ERC20 大数 _value 回绕搬余额
---

## 一句话结论

Solidity <0.8 的 ERC20 合约若 `transferFrom` 把余额/授权检查写成 `fromBalance <= _value`、`allowance <= _value`（比较方向写反），又把回绕判断写成 `overflowed = balances[_to] + _value > balances[_to]` 并在 `if` 中要求 `!overflowed`（正常相加时为真、回绕后为假，取反后等于"必须回绕"），攻击者传入 `_value = 2^256 - k`（k ≤ `balances[_to]`）即可让三条条件同时成立：`balances[_to] += _value` 回绕成 `balances[_to] - k`，`balances[_from] -= _value` 下溢成 `balances[_from] + k`，无需任何授权就把 `_to` 的 k 枚代币搬给 `_from`。UselessEthereumToken（CVE-2018-10468）与 DimonCoin/FUD（CVE-2018-11411）是同一缺陷在两个真实合约上的部署，原文在 Remix 中复现了余额异常增长。

## 原理

缺陷代码的三个条件（Solidity 0.4.x，未用 SafeMath）：

```solidity
bool sufficientFunds = fromBalance <= _value;
bool sufficientAllowance = allowance <= _value;
bool overflowed = balances[_to] + _value > balances[_to];

if (sufficientFunds && sufficientAllowance && !overflowed) {
    balances[_to] += _value;
    balances[_from] -= _value;
    allowed[_from][msg.sender] -= _value;
    Transfer(_from, _to, _value);
}
```

- **比较符方向写反**：正常实现要求 `fromBalance >= _value` 与 `allowance >= _value`；原文写成 `<=`。当 `_value` 接近 2^256 时，任意余额、任意额度（哪怕 0）都满足 `<=`。
- **回绕判断语义颠倒**：uint256 加法回绕时 `balances[_to] + _value` 变小，未回绕时变大，因此 `balances[_to] + _value > balances[_to]` 在"正常相加"时为真、在"发生回绕"时为假。变量名虽叫 `overflowed`，`if` 要求 `!overflowed` 实际是在要求"必须发生回绕"；正确做法应 require 该表达式为真（或改用 SafeMath / Solidity ≥0.8 的内建检查）。
- **取 `_value = 2^256 - k` 后的代数**（Solidity <0.8 整数按 mod 2^256 运算）：
  - `fromBalance <= 2^256 - k` 与 `allowance <= 2^256 - k` 恒真；
  - 若 `balances[_to] >= k`，则 `(balances[_to] + _value) mod 2^256 = balances[_to] - k ≤ balances[_to]`，`overflowed` 为 false，`!overflowed` 为 true，三个条件全部通过；
  - 执行 `balances[_to] += _value` 得 `balances[_to] - k`（`_to` 减少 k），`balances[_from] -= _value` 下溢得 `balances[_from] + k`（`_from` 增加 k），`allowed[_from][msg.sender] -= _value` 同样下溢但无关紧要；
  - 前置 `if (_value == 0) { return false; }` 只挡 0 值，不影响取非零大数。
- **净效果是窃取而非增发**：总供应量不变，`_to` 的 k 枚余额被改记到 `_from` 名下，链上只留下一条合法的 `Transfer` 事件（金额是那个巨大的 `_value`）。攻击者把自己放在 `_from`、持币账户放在 `_to`；k 取 `balances[_to]` 可清空该账户，取更小值则部分窃取。
- 该缺陷依赖 Solidity <0.8 默认不检查整数溢出；若使用 SafeMath 或 0.8+，`+=`/`-=` 回绕处会 revert。

## 触发条件

- 编译器为 Solidity <0.8（原文合约 `pragma solidity ^0.4.10`），且 `transferFrom` 的加减未用 SafeMath。
- `transferFrom` 的比较符方向与回绕检查写法与原文同型：`fromBalance <= _value`、`allowance <= _value`、`!overflowed` 且 `overflowed = balances[_to] + _value > balances[_to]`。
- 攻击者可指定 `_from`（自己，余额可以为 0）与 `_to`（任何余额 ≥ k 的持币账户），并可传任意非零 uint256 `_value`。
- 无需任何 approve：allowance 为 0 时 `0 <= _value` 同样成立。

## 利用步骤

1. 找到满足上述缺陷模式的 ERC20 合约（Etherscan 开源源码或反编译，两起 CVE 的合约即属此类）。
2. 读取受害账户 `V`（将作为 `_to`）的 `balanceOf(V)` 得 B，选 k ≤ B（清空则 k = B）。
3. 计算 `_value = 2^256 - k`。原文给出的参数示例 `0xfffffffffffffffffffffffffffffffffffffffffffffde1e61f36454dbfffff` 等于 `2^256 - (10^22 + 1)`，即 k = 10^22 + 1。
4. 以攻击者地址为 `_from` 调用 `transferFrom(attacker, V, 2^256 - k)`。交易成功：`balances[V] -= k`，`balances[attacker] += k`。
5. 更换 `_to`、按各自余额重算 k 可对多个持币账户重复；再调用 `transfer` 将所得代币转出或抛售。
6. 原文 Remix 演示：部署合约后 owner 调 fallback 注资，新用户地址 0x5830… 花 10 wei 得到 1000 枚；以该地址为 `_from`、另一账户为 `_to` 调用 `transferFrom`，`balanceOf(_from)` 由 1000 → 100002 → 501001（每次增量即当次 k）。DimonCoin（CVE-2018-11411）的 `transferFrom` 带 `onlyPayloadSize` 防短地址修饰符，但比较条件同样写反，同样可被利用（原文截图可见）。

## PoC

缺陷核心（Solidity 0.4.x，未用 SafeMath）：

```solidity
bool sufficientFunds = fromBalance <= _value;              // 应为 >=
bool sufficientAllowance = allowance <= _value;            // 应为 >=
bool overflowed = balances[_to] + _value > balances[_to];  // 回绕时为 false，!overflowed 实为“要求回绕”
if (sufficientFunds && sufficientAllowance && !overflowed) {
    balances[_to] += _value;    // 回绕成 balances[_to] - k
    balances[_from] -= _value;  // 下溢成 balances[_from] + k
    allowed[_from][msg.sender] -= _value;
    Transfer(_from, _to, _value);
}
```

调用参数（k ≤ balanceOf(V)，示例 k = 10^22 + 1）：

```text
_value = 2**256 - k = 0xfffffffffffffffffffffffffffffffffffffffffffffde1e61f36454dbfffff
transferFrom(attacker, V, _value)
```

Python 复核：

```python
M = 2**256
k = 10000000000000000000001
value = M - k
bal_to = 5 * 10**22                      # 需 >= k
overflowed = (bal_to + value) % M > bal_to   # False -> !overflowed 为 True
assert not overflowed and (bal_to + value) % M == bal_to - k
```

本会话仅做数值验证，未在链上或 Remix 复现。

## 变体与关联

- **两个真实合约**：UselessEthereumToken（CVE-2018-10468）与 DimonCoin/FUD（CVE-2018-11411）的 `transferFrom` 缺陷几乎一致；DimonCoin 另有 owner 专用的 `distributeFUD`（批量扣减地址数组余额）与 `onlyPayloadSize` 修饰符，均不影响上述利用。
- **取值变体**：k 任取 ≤ `balances[_to]`，对每个受害者独立取 k = `balanceOf(V)`；攻击者 `_from` 余额为 0 亦可行（`0 <= _value` 成立，下溢后直接得到 k）。
- **关联卡片**：[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]（allowed 0 值下溢）、[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]（检查 msg.sender 扣减 _from）、[[blockchain-solidity-transferfrom-allowance-key-mismatch-drain]]（allowance key 错位）、[[blockchain-solidity-transfer-underflow-balance-wrap]]（transfer 校验恒真下溢）、[[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]（SMT/BEC/BTCR 溢出造币）；本卡特征是比较符整体写反 + 回绕条件取反，靠 `+=` 上溢与 `-=` 下溢一减一增完成搬运。

## 检测与防御

- **检测**：
  - 静态审计：搜索 `transferFrom` 中 `<= _value` 的余额/授权比较，以及 `... > balances[_to]` 配 `!overflowed` 的写法；比较符方向写反在代码审查中肉眼即可发现。
  - 链上监控：`transferFrom` 调用中 `_value > 2^255`（或 `_value > balanceOf(_from)`）高度可疑；关注 `Transfer` 事件金额接近 2^256、或某地址余额 `x → x-k`、另一地址 `y → y+k` 的对敲式变化。
- **防御**：
  - 使用 Solidity ≥0.8 内建检查或 SafeMath；按标准实现先 `require(balances[_from] >= _value)`、`require(allowed[_from][msg.sender] >= _value)` 再扣减。
  - 加法回绕检查应为 `require(balances[_to] + _value >= balances[_to])`（或直接用 OpenZeppelin ERC20）。
  - 已部署的旧合约无法改代码，只能迁移或经治理暂停/收回；对异常大 `_value` 的 `transferFrom` 调用做监控预警。
  - 审计要点：凡手写 ERC20 的 `transferFrom`，逐条核对比较符方向、allowance 消耗对象、加法回绕判断语义与编译器版本。
