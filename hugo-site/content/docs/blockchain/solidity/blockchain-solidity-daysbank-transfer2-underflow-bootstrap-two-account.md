---
id: blockchain-solidity-daysbank-transfer2-underflow-bootstrap-two-account
title: Solidity 0.4 无源码合约 DaysBank transfer2：require(balance - arg1 >= 0) 恒真下溢，空投+profit 垫余额、双账户合池到 4 后再超量转账刷出巨额代币
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-daysbank-transfer2-underflow-bootstrap
tags:
- blockchain
- solidity
- evm
- integer-underflow
- token
- decompiler
- reverse-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: verifier-V1327
  verified_at: '2026-12-16T16:58:10+08:00'
  notes: 已对照原文与13张图核对：img01 Etherscan 未开源合约 0x4555...288c（744 txns、仅 opcode）、img02 ethervm.io 反编译、img03 Public Methods 7 个 selector（0x652e9d91 Unknown/0x66d16cc3 profit/0x6bc344bc Unknown/0x70a08231 balanceOf/0x7ce7c990 transfer2/0xa9059cbb transfer/0xcbfc4bce Unknown）、img04-07 func_01DC/profit/transfer/transfer2 伪代码、img08 uint 标注、img09 payforflag require(balance>=10000)、img10-13 交易记录（0x652e9d91 nonce0、0x66d16cc3 nonce1、0xa9059cbb to=0x...9077f value=2 nonce2、0x6bc344bc 36字节base64参数 nonce3）均与卡文一致。修正：transfer2 后两账户不可能同时为 2^256 级，原卡「两账户余额变为2^256级」「Addr2回绕为巨款且Addr1收到arg1」与 PoC 取 0xffff...ffff 矛盾，已改为 arg1=余额+1 时付款方回绕为 2^256-1、arg1 极大时收款方收巨款，至少一地址过 10000 门槛；原文「profit 循环1万次」与伪代码 gift 置2 冲突，卡内已标注未验证。标题/别名/正文无赛事名。合约无受影响版本区间，affected_versions 已 clear。dedup 仅命中自身，与 transfer-underflow-balance-wrap(0.8933) 等仅 related，非同链。
url: /docs/blockchain/solidity/blockchain-solidity-daysbank-transfer2-underflow-bootstrap-two-account/
draft: false
kb_aliases:
- DaysBank
- transfer2 下溢
- DaysBank transfer2
- 余额减法下溢双账户
- 空投+profit 垫余额下溢
- func_01DC profit transfer2
- payforflag 10000
---

## 一句话结论

DaysBank 合约的 `transfer2(address,uint256)`（selector `0x7ce7c990`）把余额校验写成 `require(balance - arg1 >= 0)`（伪代码 `if (storage[keccak256(sender,0)] - arg1 <= 0) revert`），Solidity 0.4 无 SafeMath 时 `arg1 > balance` 会让 uint 减法下溢回绕成极大正数，检查恒过；由于它还要求 `arg1 > 2` 且余额 > 2，需先用空投 `func_01DC`（`0x652e9d91`）+ `profit()`（`0x66d16cc3`）把两个地址各垫到 2、再 `transfer` 2 枚合池成 4，然后调 `transfer2` 传入超出余额的 `arg1` 触发下溢回绕（`arg1 = 余额+1` 时付款方余额变成 2^256-1，`arg1` 取 0xffff…ffff 时由收款方直接收到巨款），使至少一个地址余额越过 10000 门槛，调用 `payforflag`（`0x6bc344bc`）触发 SendFlag 事件。

## 原理

- **题目信息与目标**：给定合约地址与 `broken.so`，附带源码片段（`pragma solidity ^0.4.24; contract DaysBank`）只列出 `mapping(address => uint) public balanceOf;`、`mapping(address => uint) public gift;`、`address owner;`、`event SendFlag(uint256 flagnum, string b64email);` 与 `function payforflag(string b64email)`：`require(balanceOf[msg.sender] >= 10000); emit SendFlag(1, b64email);`。链上合约未开源，只有 ABI/opcode。
- **反编译还原**：把合约地址丢进 ethervm.io 反编译，得到 7 个 selector：`0x652e9d91`（func_01DC，空投领取）、`0x66d16cc3` `profit()`、`0x6bc344bc` func_0278(string)（即 payforflag：`require(balanceOf[msg.sender] >= 0x2710)` 后 log 事件）、`0x70a08231` `balanceOf(address)`、`0x7ce7c990` `transfer2(address,uint256)`、`0xa9059cbb` `transfer(address,uint256)`、`0xcbfc4bce` func_0417(address)（读 mapping 槽 `0x01` 即 gift）。伪代码中 `memory[0x20:0x40] = 0x00` 对应 storage slot 0（balanceOf），`= 0x01` 对应 slot 1（gift），`keccak256(memory[0x00:0x40])` 即 `mapping[msg.sender]` 槽位。
- **状态函数语义（伪代码还原）**：
  - `func_01DC`（`0x652e9d91`）：`gift[msg.sender] != 0` 则 revert；否则 `balanceOf[msg.sender] += 1`、`gift[msg.sender] = 1` —— 每个地址一次的空投，余额变 1、gift 置 1。
  - `profit()`（`0x66d16cc3`）：`balanceOf[msg.sender] != 1` 或 `gift[msg.sender] != 1` 则 revert；通过后 `balanceOf[msg.sender] += 1`、`gift[msg.sender] = 2` —— 把余额从 1 提到 2，同时 gift 被消耗成 2。
  - `transfer`（`0xa9059cbb`）：`arg1 <= 1` revert、`balance <= 1` revert、`arg1 > balance` revert，然后 `balance[msg.sender] -= arg1; balance[arg0] += arg1;`。
  - `transfer2`（`0x7ce7c990`）：`arg1 <= 2` revert；`0x02 >= balance` revert（伪代码写法，即余额须 > 2）；随后 `if (balance - arg1 <= 0) revert` —— 这是关键漏洞点：Solidity 0.4 的 uint256 减法不检查下溢，`arg1 > balance` 时 `balance - arg1` 回绕成接近 2^256 的大数，`<= 0` 不成立而通过；接着 `balance[msg.sender] -= arg1`（回绕成巨款）、`balance[arg0] += arg1`。
- **为什么需要两个账户**：空投 + `profit` 后单个地址最多只有 2 枚，而 `transfer2` 要求余额 > 2，直接调会被 `0x02 >= balance` 拦下。`transfer` 允许「金额 > 1 且 ≤ 余额」的转账，于是把 Addr1 的 2 枚转给已垫到 2 的 Addr2 → Addr2 余额变 4，满足 `transfer2` 门槛；再用超出余额的 `arg1` 触发下溢：`arg1 = 5` 时 Addr2 余额 4-5 回绕为 2^256-1、Addr1 得 5；`arg1 = 0xffff…ffff` 时 Addr1 收到该巨款、Addr2 回绕为 5（4 - (2^256-1) mod 2^256）。两者至少一个地址余额可过 `payforflag` 的 `>= 10000`（0x2710）门槛。
- **原文的“常规解法”与伪代码不符**：文中另称可以「领空投+profit → 转账给第二账户清零 → 反复调 profit 累计 10000 次」；但伪代码中 `profit()` 会把 `gift` 置 2，同一地址第二次调用会因 `gift != 1` revert，该叙述未验证、与代码不符。

## 触发条件

- 合约使用 Solidity 0.4.x（源码 `pragma solidity ^0.4.24`）、无 SafeMath，且转账函数把余额校验写成减法形式 `balance - arg1 >= 0`（uint 恒真/下溢）。
- 目标合约未开源，只有 ABI/opcode/合约地址，需先反编译（ethervm.io）或按 4byte selector 识别函数。
- 调用 `transfer2` 的前置门槛可满足：gift 未被领过（空投可领一次）、余额从 0 经空投+profit 垫到 2、需第二个地址通过 `transfer` 合池凑到余额 > 2（如 4）。
- `payforflag` 的余额阈值 10000（0x2710）可由下溢后的巨额余额轻松满足。

## 利用步骤

1. 取得合约地址并在链上浏览器查看（ABI/opcode，源码未公开），用 ethervm.io 反编译，按 selector 识别 7 个函数并还原 storage 槽（slot 0 = balanceOf、slot 1 = gift）。
2. 准备两个地址 Addr1、Addr2。
3. Addr1 调 `0x652e9d91`（func_01DC）：balance 1、gift 1；再调 `0x66d16cc3`（profit）：balance 2。
4. Addr2 同样执行步骤 3：balance 2。
5. Addr1 调 `0xa9059cbb`（transfer(Addr2, 2)）：Addr1 余额 0、Addr2 余额 4。
6. Addr2 调 `0x7ce7c990`（transfer2(Addr1, 超量 arg1)）：`arg1 > 2`、余额 4 > 2 均通过；`balance - arg1` 下溢回绕为极大正数，`<= 0` 检查被绕过。`arg1 = 5` 则 Addr2 余额回绕为 2^256-1、Addr1 得 5；`arg1 = 0xffff…ffff` 则 Addr1 收到巨款、Addr2 回绕为 5——至少一个地址余额 >= 10000。
7. 用任一余额 >= 10000 的地址调 `0x6bc344bc`（payforflag），参数为 ABI 编码的 base64 邮箱字符串（selector + offset 0x20 + length 0x24 + 36 字节字符串），触发 SendFlag 事件拿到 flag。

## PoC

原文未给出完整脚本；按伪代码还原的 calldata 序列示意：

```
# 1) 空投 func_01DC（无参数）
0x652e9d91
# 2) profit()（无参数）
0x66d16cc3
# 3) transfer(address,uint256) 转 2 给 Addr2
0xa9059cbb + abi.encode(Addr2) + 0x000...0002
# 4) transfer2(address,uint256) 传超出余额的 arg1 触发下溢回绕：
#    arg1=5 使 Addr2 余额回绕为 2^256-1；arg1=0xffff...ffff 使 Addr1 收到巨款
0x7ce7c990 + abi.encode(Addr1) + abi.encode(arg1)
# 5) payforflag(string b64email)：selector 0x6bc344bc
0x6bc344bc + 0x...20(offset) + 0x...24(length) + <36 字节 base64 邮箱字符串>
```

`transfer2` 伪代码逻辑还原（修正文章中的 `>=` 写法）：

```solidity
function transfer2(address arg0, uint256 arg1) public {
    require(arg1 > 2);
    require(balanceOf[msg.sender] > 2);           // 伪代码：if (0x02 >= storage[...]) revert
    require(balanceOf[msg.sender] - arg1 >= 0);   // uint 下溢：arg1 > balance 时恒过
    balanceOf[msg.sender] -= arg1;                // 回绕成 2^256 级巨款
    balanceOf[arg0] += arg1;
}
```

原文给出的链上交易记录（同一发起地址）：`0x652e9d91` 空投 → `0x66d16cc3` profit() → `0xa9059cbb` transfer(address,2) → `0x6bc344bc` payforflag（带 36 字节 base64 字符串参数），依次对应上述步骤；`transfer2` 那笔未贴截图，为按文章叙述还原。

## 变体与关联

- 通用模式见 [[blockchain-solidity-transfer-underflow-balance-wrap]]（`balances[msg.sender] - _value >= 0` 恒真下溢）；本卡多出「空投+profit 垫余额（单地址上限 2）→ transfer 合池到 4 才过 `transfer2` 余额 > 2 门槛」的前置构造，且合约无源码需反编译。
- 无源码合约反编译方法见 [[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]，手工构造 calldata 调未命名函数见 [[blockchain-solidity-unverified-contract-raw-calldata-interaction]]。
- 其他余额减法下溢变体：[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]、[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]。
- 原文“profit 循环 10000 次”的常规解法与伪代码不符（gift 被置 2 后无法再调 profit），未验证。

## 检测与防御

- 合约侧：Solidity >=0.8 或使用 SafeMath；余额校验写成 `require(balanceOf[msg.sender] >= arg1)`，不要用 `a - b >= 0` 或 `if (a - b <= 0) revert` 形式。
- 审计侧：搜索 `- arg >= 0`、`if (... - ... <= 0) revert` 等减法比较模式；检查「空投/首刷状态变量 + 转账函数」组合是否可通过多账户合池绕过前置门槛。
- 监控侧：余额突变为 2^256 级巨款、同一批地址按「空投→profit→transfer→大额 transfer」顺序调用。
- 该场景来自测试链合约分析，非特定产品版本漏洞，未设 affected_versions。
