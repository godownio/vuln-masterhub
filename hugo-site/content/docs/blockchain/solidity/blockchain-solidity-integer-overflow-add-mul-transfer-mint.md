---
id: blockchain-solidity-integer-overflow-add-mul-transfer-mint
title: Solidity 整数溢出造币：加法溢出绕过余额检查（SMT transferProxy）、乘法溢出把 amount 置零（BEC batchTransfer）、减法下溢（BTCR distributeBTR）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-integer-overflow-add-mul-sub-token-mint
tags:
- blockchain
- solidity
- evm
- integer-overflow
- integer-underflow
- token
- safemath
- bec
- smt
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V904
  verified_at: '2026-11-17T13:58:06+08:00'
  notes: 已对照原文与10张图片核对：uint8 加/乘/减溢出 Remix 演示（255+1=0、128*2=0、0-1=255，img01-06）、SMT transferProxy 参数（0x8fff...ffff + 0x7000...0001=2^256，已用 Python 复核）、BEC batchTransfer（cnt=2 × 0x8000...0000=2^256，img09 交易 57,896,...792003956564819968 BEC）、BTCR distributeBTR（21000000×10^8 / (2000×10^8)=10500 次下溢）、SafeMath 报错（img10 invalid opcode）均一致；原文『EBC』为笔误，实际为 BEC（img09 BeautyChain BEC Token），卡内用 BEC 正确。与既有 transfer/transferFrom 下溢卡 dedup 均 related、无 duplicate，本卡覆盖加/乘上溢造币与固定额循环下溢，种类合并于一篇（原文即三案例合述）合理；原文无受影响版本区间（^0.4.0 为演示 pragma），未设 affected_versions；未复现。
url: /docs/blockchain/solidity/blockchain-solidity-integer-overflow-add-mul-transfer-mint/
draft: false
kb_aliases:
- Solidity 整数溢出
- Solidity 加法溢出
- Solidity 乘法溢出
- batchTransfer 溢出
- transferProxy 溢出
- BEC 溢出事件
- SMT 溢出事件
- SafeMath
---

## 一句话结论

Solidity 的 `uint8`-`uint256` 是定长整数，旧版本（原文示例 `pragma ^0.4.0`）的算术运算不做溢出检查：攻击者控制参与运算的参数即可让结果按 2^n 回绕——SMT 的 `transferProxy` 用 `_feeSmt + _value` 上溢为 0 绕过余额校验，BEC 的 `batchTransfer` 用 `cnt * _value` 上溢为 0 使 `amount=0` 后向多个地址各转入巨额 `_value`，BTCR 的 `distributeBTR` 循环固定扣减直到 owner 余额下溢为 2^256 级巨款；三种形态都能凭空制造/转出巨量代币并砸盘。

## 原理

- **定长整数与回绕**：`uintN` 只能表示 `0 ~ 2^N-1`；上溢（超过最大值）回绕为 0（按 2^N 取模），下溢（小于 0）回绕为 `2^N-1`。Solidity 0.8 之前的 `+ - *` 不检查溢出，必须依赖 SafeMath 或手动校验；原文示例合约使用 `pragma solidity ^0.4.0`。
- **加法上溢绕过余额检查（SMT）**：`transferProxy` 先执行 `if(balances[_from] < _feeSmt + _value) revert();`。`_value`、`_feeSmt` 均为可控参数，选两个和恰为 2^256 的值（原文：`0x8fff...ffff` + `0x7000...0001`），`_feeSmt + _value` 回绕为 0，`balances[_from] < 0` 恒假从而通过检查；后续 `balances[_to] += _value`、`balances[msg.sender] += _feeSmt` 给攻击地址记上巨额余额，`balances[_from] -= _value + _feeSmt` 实际只减 0。
- **乘法上溢把金额置零（BEC）**：`batchTransfer(address[] _receivers, uint256 _value)` 先算 `amount = uint256(cnt) * _value;` 再 `require(balances[msg.sender] >= amount)`。当接收者数量 `cnt=2`、`_value=0x8000...0000`（2^255）时乘积为 2^256 回绕为 0，余额检查通过、`balances[msg.sender].sub(0)` 不扣钱，而循环中 `balances[_receivers[i]].add(_value)` 给每个接收地址加 2^255 量级的代币；原文攻击交易即凭空取得约 5.8e58 BEC 并抛售。
- **减法下溢（BTCR）**：`distributeBTR` 每次循环执行 `balances[owner] -= 2000 * 10**8` 与 `balances[addresses[i]] += 2000 * 10**8`，没有判断 owner 余额是否足够；初始 supply 为 `21000000 * 10^8`，执行约 10500 次转账后 owner 余额下溢为接近 2^256 的巨款。该函数 `onlyOwner`，只有 owner 私钥可触发，但同样造成供给关系失衡与币价崩盘。
- **为什么经典**：2018 年 BEC、SMT、FNT 等真实事件均源于此；原文指出 SMT/EBC 合约虽引入了 SafeMath，但关键运算处忘记调用，说明“库存在≠使用了库”。合约上链后不可篡改，漏洞只能在部署前避免。

## 触发条件

- 合约使用旧版 Solidity（原文示例 `^0.4.0`；0.8 之前默认不做溢出检查）或使用了 `unchecked` 块，且关键算术未调用 SafeMath/未手动校验。
- 参与校验或记账的算术操作存在攻击者可控参数（转账金额、手续费、接收者数组长度等）。
- 该函数可被攻击者调用（公开的 transfer/batchTransfer，或 BTCR 场景下攻击者掌握 owner 私钥）。
- 代币有实际市场/流动性，攻击者可抛售获利。

## 利用步骤

1. 审计合约：定位 `balances[...]` 与可控参数一起参与 `+ - *` 的位置，尤其是“先算 `a + b` / `cnt * value` 再与余额比较”或“先扣减后检查”的逻辑。
2. 计算回绕值：令 `_feeSmt + _value = 2^256`（加法）或 `cnt * _value = 2^256`（乘法），使校验值为 0；或计算循环次数让 `balances[owner]` 在多次固定扣减后越过 0。
3. 构造交易：按 ABI 编码参数（原文记录 SMT 交易参数 `[2]=0x8fff...ffff`、`[3]=0x7000...0001`；BEC 交易 `_receivers.length=2`、`_value=0x8000...0000`），调用目标函数。
4. 确认溢出后余额记账结果（攻击地址出现巨额余额 / recipient 收到巨额代币）。
5. 在 DEX 抛售或转移代币获利；注意此过程会快速砸盘并可能触发项目方拉黑地址。
6. 复现环境：Remix + JavaScript VM 用小整数（如 `uint8`）验证加/乘/减溢出（原文演示 `255+1=0`、`128*2=0`、`0-1=255`）。

## PoC

核心脆弱表达式（原文案例，非完整合约）：

```solidity
// SMT：加法上溢，_feeSmt + _value = 2^256 -> 0，绕过余额检查
if (balances[_from] < _feeSmt + _value) revert();

// BEC：乘法上溢，cnt * _value = 2^256 -> 0，amount=0 绕过余额检查
uint256 amount = uint256(cnt) * _value;
require(_value > 0 && balances[msg.sender] >= amount);

// BTCR：减法下溢，无余额检查，循环约 10500 次后 owner 余额回绕
balances[owner] -= 2000 * 10**8;
```

最小演示（原文 Remix 演示，`uint8`）：

```solidity
uint8 max = 2**8 - 1;   // 255
uint8 _overflow = max + 1;  // 0（加法上溢）
uint8 mul = 2**7;       // 128
uint8 _overflow2 = mul * 2; // 0（乘法上溢）
uint8 min = 0;
uint8 _underflow = min - 1; // 255（减法下溢）
```

## 变体与关联

- 关联 [[blockchain-solidity-transfer-underflow-balance-wrap]]、[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]、[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]：同为 Solidity 整数下溢，但那些是单笔 transfer/transferFrom 的余额或授权扣减缺陷；本卡覆盖加/乘上溢“造币”与固定额循环下溢三类经典模式。
- 变体：`unchecked` 块内运算、打包/压缩数值、`uint128` 等较小类型扩大溢出面；乘法溢出也可出现在汇率/精度换算（`amount * price / 1e18`）中。
- 边界：Solidity 0.8+ 默认检查溢出并 revert，除非显式 `unchecked`；使用 SafeMath 且所有关键运算都调用时该链不成立（原文 SMT/EBC 有 SafeMath 但漏用）。

## 检测与防御

- 防御：使用 Solidity 0.8+ 的检查算术；旧版本对所有算术使用 SafeMath（`add/sub/mul`）且确保每个关键点都调用；运算前后做范围校验（和大于加数、积大于乘数、差小于被减数）。
- 检测/审计：静态分析（Slither/Mythril）扫描未受保护的算术；重点看 `require` 中直接做加法/乘法的余额校验；监控链上异常的巨额 `Transfer`/mint 事件与同一地址短时间大量抛售。
- 应急：合约不可篡改，发现后只能通过暂停交易、拉黑地址、迁移合约等方式止损；上线前做形式化验证与审计。
