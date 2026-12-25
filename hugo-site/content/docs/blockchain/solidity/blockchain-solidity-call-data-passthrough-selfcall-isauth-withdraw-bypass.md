---
id: blockchain-solidity-call-data-passthrough-selfcall-isauth-withdraw-bypass
title: Solidity 可控 bytes 透传 this.call(data) 自调用：msg.sender 变合约自身绕过 isAuth(msg.sender) 的 src==address(this) 放行，withdraw 转空合约余额
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-call-data-selfcall-msgsender-isauth-bypass
tags:
- blockchain
- solidity
- evm
- call-injection
- access-control
- msg-sender
- calldata
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:49:37+08:00'
  notes: 已对照原文权限绕过模型源码与推演核对 this.call(data) 自调用绕过 isAuth 与 withdraw；原文为教学模型无实链交易，confidence=medium；受影响版本原文未给（仅示例 pragma）
url: /docs/blockchain/solidity/blockchain-solidity-call-data-passthrough-selfcall-isauth-withdraw-bypass/
draft: false
kb_aliases:
- call 注入权限绕过
- this.call(data) 自调用
- isAuth 绕过
- msg.sender 变合约自身
- 可控 calldata 自调用
- callFunc data 注入
- withdraw 鉴权绕过
---

## 一句话结论

合约若提供一个把外部传入的 `bytes data` 原样交给 `this.call(data)`（或 `A.call(Data)`）的公开函数，而敏感函数（如 `withdraw(address)`）的鉴权用 `isAuth(msg.sender)` 且把 `src == address(this)` 视为合法，则攻击者把 `withdraw(address)` 的选择器与自己的地址按 ABI 编码成 `data` 传入，合约就会以自身身份调用自己：被调函数里 `msg.sender` 是合约地址，`isAuth` 直接放行，合约余额被转到攻击者地址。

## 原理

- **call 原样发 calldata**：`address.call(data)` 把 `data` 作为 calldata 发出去（前 4 字节为函数选择器即 keccak256(签名) 前 4 字节，其后是 ABI 编码参数），目标合约按选择器分派函数；调用帧里的 `msg.sender` 永远是「直接发起这次调用的地址」。
- **自调用让 msg.sender 变合约**：当代码执行 `this.call(data)` 且 `data` 由攻击者控制时，`call` 的目标是合约自身，被调函数看到的 `msg.sender` 是 `address(this)`，而不是最初的 EOA。
- **鉴权把 address(this) 当合法**：示例 `isAuth(address src)` 为 `if (src == address(this) || src == owner) return true; else return false;`——本意是「合约自身或 owner 就放行」；`withdraw(address addr)` 先 `if(!isAuth(msg.sender)) throw;` 再 `addr.transfer(this.balance)`。
- **攻击拼装**：`callFunc(bytes data)` 只是 `this.call(data);`。攻击者构造 `data = abi.encodeWithSignature("withdraw(address)", attacker)`（4 字节 selector + 左补零的 32 字节地址），调用 `callFunc(data)` 后，合约自调用 `withdraw(attacker)`：`msg.sender == address(this)` → `isAuth` 返回 true → `withdraw` 把合约全部 ETH 余额转给 `attacker`。
- **同族第二个模型**：`CPcall(address A, uint256 value, bytes Data)` 把攻击者可控的 `Data` 交给 `A.call(Data)`，可去调用 A 上带 `transferAllowed(msg.sender)` 修饰的 `transfer(address to, uint256 value)`——`transfer` 看到的调用者是 CPcall 合约本身而不是攻击者 EOA，借助「调用者身份变成原合约」绕过修饰符对 `msg.sender` 的检查（原文：Data 可控即可在 calldata 里把 `to` 设为攻击者地址），把币转给自己。
- **前提特性**：EVM 不校验 call 的参数个数——多传的参数被忽略、少传的按零值处理（原文另有 `callFunc()` 传 10、11、12 调用 `test(uint256 a)` 照样成功的示例），所以按 ABI 精确构造的 calldata 足以命中任意参数个数的敏感函数。

## 触发条件

- 合约存在公开函数，把攻击者可控的 `bytes` 原样传给 `.call(...)`（`this.call(data)` 自调用，或调用某个受信/持币合约 `A.call(Data)`），没有对选择器或 calldata 做白名单。
- 存在受 `msg.sender` 保护的敏感函数，其授权逻辑把 `address(this)`（合约自身）视为合法调用者（如 `isAuth` 的 `src == address(this)` 分支），或修饰符只检查调用者是某个受信合约。
- 敏感函数的地址/金额等参数可由 calldata 指定（如 `withdraw(address)` 的目标地址），且合约持有可被转走的资金/资产。

## 利用步骤

1. 找到以 `bytes` 参数为原始调用数据的公开入口（如 `callFunc(bytes data)` 里的 `this.call(data)`，或 `CPcall(address A, uint256 value, bytes Data)` 里的 `A.call(Data)`）。
2. 选定目标敏感函数（如 `withdraw(address)`），用 `abi.encodeWithSignature("withdraw(address)", attacker)` 或手工拼 ABI：`bytes4(keccak256("withdraw(address)"))` 后接左补零 32 字节的攻击者地址。
3. 调用 `callFunc(data)`：合约 `this.call(data)` 自调用 `withdraw(attacker)`，`msg.sender` 为合约地址，`isAuth` 放行。
4. 交易成功后合约余额转入攻击者地址，查余额/事件确认。

## PoC

```solidity
// 漏洞合约（原文模型，Solidity 0.4.x；owner 为部署者地址）
function isAuth(address src) internal view returns (bool) {
    if (src == address(this) || src == owner) { return true; }
    else { return false; }
}

function callFunc(bytes data) public {
    this.call(data);
}

function withdraw(address addr) public {
    if (!isAuth(msg.sender)) throw;
    addr.transfer(this.balance);
}
```

```solidity
// 攻击调用
bytes memory data = abi.encodeWithSignature("withdraw(address)", attacker);
victim.callFunc(data);

// 等价手工拼：bytes4(keccak256("withdraw(address)")) ++ 32 字节左补零 attacker
// 执行：victim 自调用 withdraw(attacker)，msg.sender = victim → isAuth 通过
//       → attacker.transfer(victim.balance)
```

原文以模型代码给出完整推演，未附实链交易/截图；置信度记为 medium。

## 变体与关联

- 变体（仅可控函数名）：若入口不给完整 `bytes`，而是把可控字符串当选择器（`_to.call(bytes4(keccak256(fallback)), ...)`），见 [[blockchain-solidity-fallback-selector-name-injection-transfer-drain]]。
- 变体：`CPcall(address A, uint256 value, bytes Data)` → `A.call(Data)` → 调带 `transferAllowed(msg.sender)` 的 `transfer`，利用调用者变为 CPcall 合约本身绕过对调用者的限制。
- 关联：[[blockchain-solidity-evilreflex-selector-call-self-owner-takeover]]（同根因：可控 calldata/选择器交给 call，`src == address(this)` 放行；该卡是 ERC223 `_custom_fallback` 自调用 `setOwner` 夺 owner，本卡是 `this.call(bytes)` 全量 calldata 自调用 `withdraw` 取余额）。
- 关联：[[blockchain-solidity-public-transfer-msgsender-contract-balance-drain]]（nested call 中 `msg.sender` 是合约自身，但无 call 注入）、[[blockchain-solidity-txorigin-msgsender-owner-hijack]]、[[blockchain-solidity-fallback-delegatecall-storage-collision-owner-hijack]]（fallback 直接 `delegatecall(msg.data)` 直通任意选择器）。

## 检测与防御

- 检测：审计所有把用户可控 `bytes`/`string` 传给 `.call`/`delegatecall` 的代码（`this.call(data)`、`X.call(Data)`）；授权函数中出现 `src == address(this)`、`msg.sender == address(this)` 放行即高危信号；敏感函数参数由 calldata 位置决定时重点核。
- 防御：绝不把用户输入当 calldata/选择器，必须回调时用固定函数签名 + 白名单；授权判断不要信任 `msg.sender == address(this)`，改用显式角色（owner 直接比对）；敏感操作按调用者记账而非按 `msg.sender` 隐含身份；对外部调用结果 `require` 成功并校验参数来源。
