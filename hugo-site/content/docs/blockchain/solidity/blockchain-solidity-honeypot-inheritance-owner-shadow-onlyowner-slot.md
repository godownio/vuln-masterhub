---
id: blockchain-solidity-honeypot-inheritance-owner-shadow-onlyowner-slot
title: 继承同名 owner 遮蔽蜜罐：子合约 owner 可被 useEmergencyCode 改掉，但父合约 onlyOwner 检查的是父槽位，withdraw 永远 revert
type: scenario
domain: blockchain
path: blockchain/solidity
technique: honeypot-inheritance-owner-shadow-slot
tags:
- blockchain
- solidity
- honeypot
- inheritance
- variable-shadowing
- storage-layout
- owner
- access-control
- scam
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1368
  verified_at: '2026-12-18T16:57:05+08:00'
  notes: 已对照原文全文核对：Owned/TestBank 合约源码（onlyOwner 在父合约、子合约重复声明 owner、useEmergencyCode 写子槽位、withdraw 读父槽位）逐行一致；原文实验参数（设 100,100、存 10 ETH、换账户调 useEmergencyCode、withdraw 失败、msg.value 取不回）与卡片描述一致；继承同名状态变量分属不同存储槽的机理说明正确；原文 19 张外链截图未下载，仅按正文文字核对；PoC 未执行；原文无版本标记（pragma ^0.4.18 为示例），未设 affected_versions。
url: /docs/blockchain/solidity/blockchain-solidity-honeypot-inheritance-owner-shadow-onlyowner-slot/
draft: false
kb_aliases:
- 继承 owner 遮蔽蜜罐
- TestBank 蜜罐合约
- useEmergencyCode 蜜罐
- onlyOwner 读父槽位
- 继承变量遮蔽骗局
- inheritance owner shadow honeypot
---

## 一句话结论

合约继承一个带 `owner` 状态变量与 `onlyOwner` modifier 的父合约后又**重新声明** `address public owner`，子合约里看似留了一个能改 owner 的口子（`useEmergencyCode`：付满 `msg.value == evalue` 且 `code == ecode` 就把子合约的 owner 改成调用者），但 `withdraw` 用的是父合约的 `onlyOwner`——读的是**父合约那个永远改不动的 owner 槽位**，投机者交的 `msg.value` 留在合约里白送。

## 原理

- **父合约定义**：`contract Owned { address public owner; function Owned(){ owner = msg.sender; } modifier onlyOwner{ if (msg.sender != owner) revert(); _; } }`。`onlyOwner` 写在 `Owned` 内，其中的 `owner` 在该合约作用域解析，读的是 `Owned` 自己的 owner 槽位。
- **子合约重复声明**：`contract TestBank is Owned { address public owner = msg.sender; ... }`。Solidity 0.4.x 允许派生合约再声明同名状态变量（只告警），EVM 会为它**新分配一个存储槽**；两个 `owner` 是互不相干的两个变量（与 `blockchain-solidity-variable-shadowing-ambiguity` 所述存储槽机制一致）。
- **诱饵函数**：`useEmergencyCode(uint256 code) public payable { if ((code == ecode) && (msg.value == evalue)) owner = msg.sender; }` 写的是子合约的 owner 槽位；`setEmergencyCode(code, value)` 是 onlyOwner（只有部署者能设），部署者先设成例如 `(100, 100)`。投机者看到源码以为：调用 `useEmergencyCode(100)` 并附 100 wei 就能成为 owner，再 `withdraw` 把合约余额转走。
- **真相**：`withdraw(uint amount) public onlyOwner { require(amount <= this.balance); msg.sender.transfer(amount); }` 的 `onlyOwner` 来自父合约，检查的是父合约的 owner（仍是部署者）→ 投机者调用必 revert。父合约的 owner 除了 `Owned` 的构造函数外没有任何写入点，谁也无法改。
- **收割**：投机者调用 `useEmergencyCode` 时附带的 `msg.value`（= evalue）已经进入合约，既拿不回来，也只有部署者能通过 `withdraw` 取走整个余额（原文实验里部署者存了 10 ETH）。

## 触发条件

- 合约使用 Solidity 0.4.x（允许派生合约重复声明同名状态变量，只告警不报错）。
- 父合约带 `owner` 状态变量与 `onlyOwner` modifier（modifier 在父合约作用域内读 owner）。
- 子合约重新声明同名 `owner`，并提供可把它改成调用者的 public 函数（本例 `useEmergencyCode`，需要满足猜测条件 + 付 `msg.value`）。
- 提现/关键函数用的是父合约的 `onlyOwner`；父合约 owner 无其它改写入口（部署者独占）。
- 面向“以为捡到漏洞”的投机者：合约里有真实余额（部署者预充）。

## 利用步骤

（蜜罐布置视角）
1. 部署 `TestBank`（部署者即 `Owned.owner` 与 `TestBank.owner` 的初值）。
2. 调 `setEmergencyCode(100, 100)` 设好“暗号”与要付的 `value`（只有部署者能设）。
3. 向合约转入资金（原文 10 ETH）作为诱饵余额。
4. 公开源码：投机者发现 `useEmergencyCode` 可“夺权”，调用并附 100 wei 后看到 `owner` 变成自己，再去调 `withdraw` → `onlyOwner` 读父槽位 revert，钱取不出；其 msg.value 留在合约。
5. 部署者最后 `withdraw` 取走全部余额。

（识别视角）看到“继承 + 同名 owner 重声明 + 可改 owner 的付费入口 + 父合约 modifier 守卫的提现”组合，先用存储槽/静态分析确认 `onlyOwner` 里解析的是哪个 owner。

## PoC

```solidity
pragma solidity ^0.4.18;

contract Owned {
    address public owner;
    function Owned() { owner = msg.sender; }
    modifier onlyOwner { if (msg.sender != owner) revert(); _; }
}

contract TestBank is Owned {
    event BankDeposit(address from, uint amount);
    event BankWithdrawal(address from, uint amount);
    address public owner = msg.sender;   // 新槽位，与 Owned.owner 不同
    uint256 ecode;
    uint256 evalue;

    function() public payable { deposit(); }
    function deposit() public payable { require(msg.value > 0); BankDeposit(msg.sender, msg.value); }

    function setEmergencyCode(uint256 code, uint256 value) public onlyOwner { ecode = code; evalue = value; }

    function useEmergencyCode(uint256 code) public payable {
        if ((code == ecode) && (msg.value == evalue)) owner = msg.sender;  // 只改子合约的 owner
    }

    function withdraw(uint amount) public onlyOwner {  // onlyOwner 读的是 Owned.owner
        require(amount <= this.balance);
        msg.sender.transfer(amount);
    }
}
```

原文 Remix 复现：设 (100,100) → 存 10 ETH → 换账户调 `useEmergencyCode(100)` 附 100 → `owner()` 显示已变 → 调 `withdraw` 仍 revert，msg.value 也取不回。

## 变体与关联

- 变体：把“暗号”条件换成任何可被投机者猜到的条件（固定 code、可读的 ecode、无校验等）；把 owner 改成别的权限变量（admin/白名单）也可套用。
- 关联：继承同名状态变量产生独立槽位的机制见 [[blockchain-solidity-variable-shadowing-ambiguity]]；其它蜜罐套路见 [[blockchain-solidity-honeypot-this-balance-includes-msgvalue-false-condition]]、[[blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot]]、[[blockchain-solidity-crypto-roulette-honeypot-play-limit-owner-kill]]。
- 边界：若 `withdraw` 的 modifier 定义在子合约或用的是子合约 owner，则投机者真能取钱；若父合约 owner 另有可被利用的改写点，蜜罐也可能被真打穿。

## 检测与防御

- **识别蜜罐**：审计时对“继承 + 同名状态变量重声明”用 Slither `shadowing-state` 或人工核对存储槽，确认每个函数/modifier 解析到哪个槽位；不要向不明合约转钱。
- **编码规范**：不要重复声明基合约状态变量，改用构造函数赋值或重命名；把编译器 warning 当 error。
- **防御**：引入静态分析/存储布局 diff；上线前在本地链分别用不同账户复测“夺权”路径是否真的能调用关键函数。
