---
id: blockchain-solidity-transfer-from-unauthenticated-arbitrary-holder-drain
title: 代币合约 _transfer(from,to,value) 未鉴权：任意调用者自选 from 转走他人（含 INITIAL_SUPPLY 持有者）代币，过 payforflag 余额门槛
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-transfer-from-unauthenticated-arbitrary-drain
tags:
- blockchain
- solidity
- access-control
- erc20
- token
- transfer
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:59:24+08:00'
  notes: 已对照原文区块链段核对：_transfer(from,to,value) 三个 require（余额/to 非零/单笔<=10000000）确无调用者身份校验、原文注“可以未授权直接运行”、合约创建者持有 INITIAL_SUPPLY=20000000000*10**decimals、转移后调 payforflag 均一致；PoC 为按原文整理的通用模板（原文未给 payforflag 签名与链上地址）；dedup 仅同族 related（allowance 下溢/余额下溢/时间锁绕过等，机制不同）；未链上复现。
url: /docs/blockchain/solidity/blockchain-solidity-transfer-from-unauthenticated-arbitrary-holder-drain/
draft: false
kb_aliases:
- _transfer 未授权调用
- public _transfer 任意转账
- transfer from 参数可控
- 代币任意地址转走
- payforflag 余额门槛
- 缺少 msg.sender == from 校验
---

## 一句话结论

Solidity 代币合约把 `_transfer(address from, address to, uint256 value)` 对外暴露却没有任何调用者校验（没要求 `msg.sender == from`，也没有 onlyOwner/allowance），任何账户都能直接调用并自选 `from`：把持有 `INITIAL_SUPPLY`（`20000000000 * 10**decimals`）的合约创建者地址填进 `from`、`to` 填自己，即可把他人的巨额代币余额转进自己账户，满足 `payforflag` 的余额门槛后调它拿 flag。

## 原理

- **错误的权限假设**：ERC20 惯例里 `_transfer` 是 internal 内部函数，真正对外的 `transfer`/`transferFrom` 入口才负责校验 `msg.sender == from` 或 allowance。若合约把 `_transfer` 直接写成 `public`（或提供了外部可调、却把 `from` 当参数透传给扣余额逻辑），前置校验就整个缺失——`from` 变成攻击者任意指定的输入。
- **原文给出的漏洞函数**（原文只贴了这一个函数，并注明“可以未授权直接运行”）：
  ```solidity
  function _transfer(address from, address to, uint256 value) {
      require(value <= _balances[from]);
      require(to != address(0));
      require(value <= 10000000);

      _balances[from] = _balances[from].sub(value);
      _balances[to] = _balances[to].add(value);
    }
  ```
  三个 require 只检查「余额够」「to 非零地址」「单笔 ≤ 10,000,000」，没有一条与调用者身份有关。
- **为什么能打大户**：合约创建者（部署者）持有全部初始供应 `uint256 public constant INITIAL_SUPPLY = 20000000000 * (10 ** uint256(decimals));`，这些币记在创建者地址的 `_balances` 里。调 `_transfer(creator, attacker, value)` 就能把创建者余额扣掉、加到自己头上。
- **单笔上限**：`require(value <= 10000000)` 限制单次额度，分多次转即可（每次 10000000，直到够门槛）。
- **收割**：拿到代币后调用题目的 `payforflag`（通常校验 `balanceOf(msg.sender)` ≥ 某门槛或要求把代币转给指定地址）即可领 flag。
- **线索**：原文说最初只给合约字节码（“说要逆向”），后来直接给了源码，审计发现该函数后两三分钟就拿到 flag——关键是审计代币转账函数的可见性与 `from` 参数来源。

## 触发条件

- 目标代币合约的转账函数可被外部直接调用（public/external 的 `_transfer`，或透传用户 `from` 的外部函数），且没有 `msg.sender == from`、allowance、onlyOwner 中任何一种校验。
- 目标地址（合约创建者/大户/池子）在 `_balances` 里的余额足够大。
- 攻击者能用自己的地址发起交易（有 gas、知道合约地址与接口）。
- 单笔上限之类约束可用多次调用绕过；题目有按代币余额判定的领取/兑奖函数（`payforflag`）。

## 利用步骤

1. 拿到合约源码（或对字节码反编译），找 `_transfer` / `transfer` / `transferFrom` 的定义与可见性。
2. 确认没有 `msg.sender == from` 之类的身份校验，`from` 完全由调用者传参（原文 `_transfer(from,to,value)` 可直接对外跑）。
3. 确定资金来源：合约创建者（部署者）持有 `INITIAL_SUPPLY = 20000000000 * 10**decimals`（也可先 `balanceOf(deployer)` 确认）。
4. 以自己地址为 `to` 调用 `_transfer(deployer, attacker, value)`；受 `value <= 10000000` 限制就循环多次调用。
5. 调 `payforflag`（或按题目规则把代币转给指定地址）领取 flag。

## PoC

```solidity
interface ITarget {
    function _transfer(address from, address to, uint256 value) external;
    function balanceOf(address who) external view returns (uint256);
}

contract Exploit {
    ITarget t;
    address creator; // 合约创建者 / 持有 INITIAL_SUPPLY 的地址

    function run() external {
        uint256 n = t.balanceOf(creator) / 10000000;      // 单笔 <= 10000000，分批
        for (uint256 i = 0; i < n; i++) {
            t._transfer(creator, address(this), 10000000); // from 自选，无需授权
        }
        // 余额达标后调用题目 payforflag（按实际签名）
    }
}
```

```javascript
// 或用 web3/ethers 直接发：合约若把 _transfer 声明为 public，ABI 里就有该函数
await token._transfer(deployer, attacker, 10000000);   // 重复若干次
```

## 变体与关联

- 同「from/授权缺失」族：[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]、[[blockchain-solidity-transferfrom-allowance-key-mismatch-drain]]、[[blockchain-solidity-erc20-burn-from-param-owner-backdoor]]（burn 的 `_from` 参数可控，但仅 owner 可调）、[[blockchain-solidity-public-transfer-msgsender-contract-balance-drain]]（公开函数未鉴权，借 transfer 转走合约持仓）。
- 权限类泛型：[[blockchain-solidity-cve-2018-10705-unprotected-setowner-owner-takeover]]（setOwner 未加 onlyOwner）、[[blockchain-solidity-function-constructor-keyword-owner-unset-public-callable]]（构造函数关键字写错致 owner 可被公开设置）。
- 「payforflag 余额门槛」类题型可对照其它 solidity CTF 卡（重入/下溢造余额绕过门槛）。
- 边界：`_transfer` 是 internal/private（标准 ERC20 做法）时不可直接调；外部入口 `transfer` 固定 `from=msg.sender` 且 `transferFrom` 正确扣 allowance 时本手法不成立；单笔上限靠循环绕过，若另有每地址频次限制则需另想。

## 检测与防御

- 检测：审计代币合约的转账函数——`function _transfer` 的可见性不是 `internal`；或任何 `external/public` 函数把调用者可控的 `from` 传给扣余额逻辑；确认有没有 `require(msg.sender == from)` / allowance 前置校验。
- 防御：`_transfer` 保持 `internal`，只通过 `transfer`（`from = msg.sender`）和 `transferFrom`（先扣 allowance）对外；任何外部函数对 `from` 参数都必须做 `msg.sender == from` 或 allowance 校验；用 OpenZeppelin ERC20 标准实现，不要自写。
