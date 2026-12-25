---
id: blockchain-solidity-honeypot-this-balance-includes-msgvalue-false-condition
title: this.balance 已含本次 msg.value 的蜜罐：multiplicate 的 msg.value >= this.balance 化为 v >= 原余额 + v，永远不成立
type: scenario
domain: blockchain
path: blockchain/solidity
technique: honeypot-this-balance-msgvalue-condition
tags:
- blockchain
- solidity
- honeypot
- msg-value
- this-balance
- payable
- scam
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1368
  verified_at: '2026-12-18T16:57:08+08:00'
  notes: 已对照原文全文核对：MultiplicatorX3 合约源码（Owner、withdraw、Command、multiplicate 的 msg.value>=this.balance 与 transfer(this.balance+msg.value)）逐行一致；msg.value 先入账使 this.balance=old+msg.value、条件等价 v>=old+v 恒假的推导正确；原文实验（预充 3 ETH、受害者附 4 ETH 调 multiplicate、合约余额 3→7、账户只减不增）与卡片一致；原文 19 张外链截图未下载，仅按正文文字核对；PoC 未执行；原文无版本标记，未设 affected_versions。
url: /docs/blockchain/solidity/blockchain-solidity-honeypot-this-balance-includes-msgvalue-false-condition/
draft: false
kb_aliases:
- MultiplicatorX3 蜜罐
- this.balance 包含 msg.value
- msg.value >= this.balance
- multiplicate 蜜罐合约
- 余额自比较条件恒假
- this.balance honeypot
---

## 一句话结论

`multiplicate(address adr) public payable { if (msg.value >= this.balance) adr.transfer(this.balance + msg.value); }` 看起来是“打钱超过合约余额就返还余额+打款”，但 payable 函数执行时 `this.balance` 已经含这次转入的 `msg.value`，条件等价于 `v >= 原余额 + v`，只要合约里先有余额就永远为假——蜜罐合约提前充值（原文 3 ETH），谁调 `multiplicate` 谁的 `msg.value` 就被白吃。

## 原理

- **msg.value 先入账**：调用 payable 函数时，EVM 在进入函数体前就把 `msg.value` 加到合约余额。因此函数体内读到的 `this.balance` = 调用前余额 + `msg.value`（不是调用前余额）。
- **条件代入**：`msg.value >= this.balance` ⇔ `v >= old + v` ⇔ `old <= 0`。只要合约原有余额 old > 0，条件恒假，`multiplicate` 里的 `adr.transfer(this.balance + msg.value)` 永远执行不到；`v` 留在合约里。
- **诱饵结构**：`contract MultiplicatorX3`：`address public Owner = msg.sender;` 不可改；`function() public payable {}` 可充钱；`withdraw()`（`require(msg.sender == Owner); Owner.transfer(this.balance);`）与 `Command(address,bytes)`（`require(msg.sender == Owner); adr.call.value(msg.value)(data);`）均 owner 专用 → 只有部署者能把钱取走。
- **收割**：部署者先往合约打 3 ETH 制造“余额池”，再公开源码；投机者以为发送 ≥ 余额 的 msg.value 就能触发（想拿回 balance+msg.value），实际每次调用 `this.balance` 已经被自己的钱抬高，条件不成立，账户只减不增、合约余额只增不减。部署者最后用 `withdraw()` 取走全部。
- 原文实验：owner 存 3 ETH → 换“受害者”账户设 value=4 ETH 调 `multiplicate`（此时 this.balance=7，4≥7 不成立）→ 受害者只亏 4 ETH，合约余额从 3 变 7。

## 触发条件

- 合约有 public payable 函数，条件/逻辑直接用 `this.balance` 与 `msg.value` 比较、没有减去本次 `msg.value`。
- 合约在调用前已有正余额（蜜罐部署者预充；old>0 时 `v >= old+v` 必假）。
- 没有其它限制阻止投机者调用（public）。
- 受害者以为投入更多钱就能触发自动返款。

## 利用步骤

（蜜罐布置视角）
1. 部署合约（`Owner` 为部署者）。
2. 向合约转入少量 ETH（原文 3 ETH）作为诱饵余额。
3. 公开源码，利用“打钱超过余额就能拿回余额+打款”的假象吸引投机者调用 `multiplicate`。
4. 每次调用 `msg.value >= this.balance` 都因 this.balance 已含 msg.value 而不成立；投机者的 ETH 留在合约。
5. 部署者 `withdraw()` / `Command()` 取走全部。

（识别视角）把函数里的 `this.balance` 展开成“调用前余额 + msg.value”再解不等式；只要出现 `msg.value >= this.balance`、`this.balance <= msg.value` 这类写法就要警惕。

## PoC

```solidity
pragma solidity ^0.4.18;

contract MultiplicatorX3 {
    address public Owner = msg.sender;

    function() public payable {}

    function withdraw() payable public {
        require(msg.sender == Owner);
        Owner.transfer(this.balance);
    }

    function Command(address adr, bytes data) payable public {
        require(msg.sender == Owner);
        adr.call.value(msg.value)(data);
    }

    function multiplicate(address adr) public payable {
        if (msg.value >= this.balance) {              // this.balance = old + msg.value
            adr.transfer(this.balance + msg.value);   // 条件等价 v >= old + v，old>0 恒假
        }
    }
}
```

原文 Remix 复现：owner 先存 3 ETH → 用另一账户附 4 ETH 调 `multiplicate(attacker)` → 账户余额只减不增，合约余额 3→7 ETH，4 ETH 被吞。

## 变体与关联

- 变体：`msg.value > this.balance`、`this.balance <= msg.value`、`if (address(this).balance <= msg.value)` 同理；把比较对象换成 `this.balance - msg.value` 才能写对。
- 关联：另一类蜜罐设计见 [[blockchain-solidity-honeypot-inheritance-owner-shadow-onlyowner-slot]]；其它蜜罐识别见 [[blockchain-solidity-crypto-roulette-honeypot-play-limit-owner-kill]]、[[blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot]]、[[blockchain-solidity-evm-guess-honeypot-detection]]；msg.value/balance 相关逻辑错误见 [[blockchain-solidity-buy-nft-loop-msgvalue-not-consumed-balance-based-mint]]。
- 边界：合约原余额为 0 时条件 `v >= v` 成立，会执行 transfer（但 transfer 试图发出的 this.balance+msg.value=2v 超过余额，多数情况下会因余额不足失败），所以蜜罐必须预充值。

## 检测与防御

- **识别蜜罐**：看到 payable 函数里 `this.balance` 与 `msg.value` 直接比较，就把 this.balance 展开为 old+msg.value 再解不等式；恒假的即诈骗合约，不要转钱。
- **编码规范**：不要用 `this.balance` 参与与 `msg.value` 的边界判断；需要比较时用 `address(this).balance - msg.value` 或单独的计账状态变量。
- **防御/审计**：写单元测试覆盖「合约已有余额」场景下的 payable 分支可达性；用 Solidity 静态检查/符号执行验证条件可满足性。
