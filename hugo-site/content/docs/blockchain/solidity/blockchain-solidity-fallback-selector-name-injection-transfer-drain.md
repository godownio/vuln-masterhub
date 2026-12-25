---
id: blockchain-solidity-fallback-selector-name-injection-transfer-drain
title: Solidity 只可控函数名时的选择器注入：CPcall 把 keccak256(fallback) 当 selector 调 _to.call，传 fallback=transfer 借合约身份转走代币（EVM 忽略多余参数）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-selector-name-injection-keccak-fallback-transfer-drain
tags:
- blockchain
- solidity
- evm
- call-injection
- selector
- calldata
- abi
- msg-sender
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:49:39+08:00'
  notes: 已对照原文代币方法器注入模型核对 keccak256(fallback) 选择器注入与 EVM 忽略多余参数；原文 fallback 简写已按 selector 规则补全并在卡内注明；受影响版本原文未给
url: /docs/blockchain/solidity/blockchain-solidity-fallback-selector-name-injection-transfer-drain/
draft: false
kb_aliases:
- 代币方法器注入
- 选择器注入
- fallback 字符串做选择器
- keccak256(fallback) 注入
- 函数名注入 call
- EVM 忽略多余参数
- call 参数个数不校验
---

## 一句话结论

当合约把外部可控的字符串 `fallback` 直接 `bytes4(keccak256(fallback))` 当作函数选择器去 `_to.call(...)` 时，即使攻击者只能改函数名、改不了其余参数，也能把 `fallback` 设为 `transfer` 的签名：EVM 不校验参数个数、多出的第 3 个参数 `_data` 被截断，`transfer(address a, uint value)` 的位置参数恰好取到 `a = msg.sender`（在发起 call 的合约上下文里即攻击者地址）与 `value = _value`；而 `transfer` 内部看到的 `msg.sender` 是发起 call 的合约自身，于是 `trans(msg.sender, a, value)` 把合约自己持有的代币转给攻击者。

## 原理

- **选择器即函数名哈希**：EVM 用 calldata 前 4 字节（= keccak256(函数签名) 前 4 字节）分派函数。`_to.call(bytes4(keccak256(fallback)), ...)` 把用户可控字符串直接变成选择器，等价于「让 `_to` 执行任意函数」——攻击者只要给出目标函数的签名就能选中它。（原文示例简写为把 `fallback` 改成 `transfer`；实际应填 `transfer(address,uint256)` 这类带参数类型的完整签名，前 4 字节才是正确的 selector。）
- **EVM 不校验参数个数**：`call` 发出的是「selector + 若干个 32 字节参数」的 calldata，被调函数按自己的 ABI 从前往后取参数——多余的参数被忽略（原文 `callFunc()` 传 10、11、12 调 `test(uint256 a)` 仍成功），缺少的按零值处理，编译与运行阶段都不报错。
- **参数位置对齐**：示例 `CPcall(address _to, uint _value, bytes data, string fallback)` 中执行 `_to.call(bytes4(keccak256(fallback)), msg.sender, _value, _data)`；把 `fallback` 设为 `transfer(address,uint256)` 后，被调 `transfer(address a, uint value)` 得到 `a = msg.sender`、`value = _value`，第三个实参 `_data` 无对应形参被丢弃。
- **身份变成发起 call 的合约**：`msg.sender` 在 `CPcall` 的表达式里求值（即攻击者 EOA）并作为第一个参数传出去，但 `transfer` 函数体里的 `msg.sender` 是直接调用者——发起本次 call 的合约自身。`transfer` 的实现 `trans(msg.sender, a, value)` 因此是「从合约账户转给 a」：`a` 已被对齐成攻击者地址，合约自己的代币（原文称「偷币」）就被转到攻击者名下。
- **为什么能成立**：目标合约信任 `msg.sender` 作为付款方/主体，却不知道 `msg.sender` 可以被「中间合约代为调用」顶替；中间合约又把选择器交由用户输入决定，两者叠加就是选择器注入。

## 触发条件

- 合约把用户可控字符串经 `bytes4(keccak256(userInput))` 变成 `call` 的选择器去调用外部合约 `_to.call(...)`，没有选择器白名单。
- 目标合约存在以「直接调用者（msg.sender）」为转账来源/授权主体的函数（如 `trans(msg.sender, a, value)` 的 `transfer`），且发起 call 的中间合约持有可被转走的代币/资产。
- 中间合约 call 时传入的固定参数能按位置对齐到目标函数的前几个形参，多余参数由 EVM 忽略（攻击者只需改 `fallback` 一个参数）。

## 利用步骤

1. 找到形如 `CPcall(address _to, uint _value, bytes data, string fallback)` 的入口，确认其中 `_to.call(bytes4(keccak256(fallback)), msg.sender, _value, _data)` 且 `fallback` 可控。
2. 选定目标函数 `transfer(address a, uint value)`（实现 `trans(msg.sender, a, value)`），写出完整签名 `transfer(address,uint256)`，其 selector 为 `keccak256("transfer(address,uint256)")[:4]`。
3. 调用 `CPcall(tokenAddr, value, data, "transfer(address,uint256)")`（原文正文简写为 `fallback = transfer`）。
4. call 发出后：`a = msg.sender`（CPcall 上下文 = 攻击者 EOA）、`value = _value`、`_data` 被忽略；`transfer` 内 `msg.sender` = CPcall 合约 → `trans(CPcall 合约, 攻击者, value)`。
5. 查询代币余额：合约余额减少、攻击者余额增加。

## PoC

```solidity
// 中间合约（原文模型）
function CPcall(address _to, uint _value, bytes data, string fallback) public {
    // ...
    assert(_to.call(bytes4(keccak256(fallback)), msg.sender, _value, _data));
    // ...
}

// 目标 token 合约
function transfer(address a, uint value) public returns (bool success) {
    trans(msg.sender, a, value); // 向 a 转账 value 数量的钱
}
```

```text
攻击者调用 CPcall(tokenAddr, value, data, "transfer(address,uint256)")
  → token.call(selector(transfer), attacker, value, data)
  → transfer(a=attacker, value=value)，第三个参数 data 被 EVM 忽略
  → transfer 内 msg.sender = 中间合约地址
  → trans(中间合约, attacker, value)   // 合约的代币转给攻击者
```

原文为模型示例，未附实链交易/截图；`fallback` 的写法在原文中简写为 `transfer`，卡片按 selector 规则补全为带参数类型的签名，置信度记为 medium。

## 变体与关联

- 变体（可控完整 calldata）：入口直接透传 `bytes` 时攻击者连参数一起构造，见 [[blockchain-solidity-call-data-passthrough-selfcall-isauth-withdraw-bypass]]。
- 同类选择器注入：ERC223 的 `_custom_fallback` 同样被 `bytes4(keccak256(_custom_fallback))` 当作选择器，见 [[blockchain-solidity-evilreflex-selector-call-self-owner-takeover]]（该卡为自调用 `setOwner` 夺 owner；本卡是仅可控函数名、靠参数位置对齐调 `transfer` 偷合约代币）。
- 关联：EVM `call` 参数个数不校验（多余参数截断、缺失补零）是原文独立小节，也是本条与上一条能成功的共同前提。
- 关联：[[blockchain-solidity-public-transfer-msgsender-contract-balance-drain]]（`transfer` 的 `msg.sender` 是调用方合约导致扣错账户的同类身份混淆）。

## 检测与防御

- 检测：搜索 `bytes4(keccak256(<变量>))`、以 `fallback`/`selector` 等用户输入作为 `call` 首参的写法；`call` 目标由用户字符串决定即高危；审计目标合约中按 `msg.sender` 扣款的 `transfer` 类函数。
- 防御：回调只用固定函数签名并做白名单；禁止用用户输入构造选择器；授权以显式角色（owner/白名单）代替隐式 `msg.sender` 身份；需要回调时校验 `_to` 白名单并确保中间合约不持有可被 `msg.sender` 动用的资产。
