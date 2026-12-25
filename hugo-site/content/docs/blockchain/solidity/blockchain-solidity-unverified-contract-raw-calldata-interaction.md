---
id: blockchain-solidity-unverified-contract-raw-calldata-interaction
title: 无源码合约反编译后手工构造 calldata 调用未命名函数：Remix At Address、web3.js 离线签名与浏览器 console 三种发送方式
type: scenario
domain: blockchain
path: blockchain/solidity
technique: unverified-contract-raw-calldata-interaction
tags:
- blockchain
- ethereum
- solidity
- evm
- calldata
- selector
- web3
- remix
- transaction
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1212
  verified_at: '2026-12-14T04:23:53+08:00'
  notes: 已对照原文与全部4张图片核对：ethervm 反编译恢复 selector 5ad0ae39 与四参数伪代码、手工 ABI 编码 calldata、Remix At Address 伪合约、web3.js ethereumjs-tx 离线签名 rawTx、浏览器 console eth.sendTransaction 三种发送方式均与原文一致；第三参数为金额 0x3e8、第四参数满足 msg.sender 加 53231323 的约束，与伪代码相符。未执行链上操作，Ropsten 与示例合约为测试环境，未填 affected_versions。
url: /docs/blockchain/solidity/blockchain-solidity-unverified-contract-raw-calldata-interaction/
draft: false
kb_aliases:
- 无源码合约交互
- 伪合约调用
- At Address 调用合约
- rawTx 调用合约
- 手工 ABI 编码 calldata
- 未命名函数调用
---

## 一句话结论

只有 opcode 的合约经反编译可恢复各函数的 4 字节 selector 与参数类型；即使函数名无法还原（4byte 库未收录或出现碰撞），也能按 `selector + ABI 编码参数` 手工拼出 calldata，通过 Remix 的 At Address 伪合约、web3.js 离线签名 rawTx 或浏览器控制台 `eth.sendTransaction` 发送交易，调用隐藏/未公开函数完成攻击（如触发带弱校验的转账函数清空余额）。

## 原理

- **calldata 结构**：EVM 函数分发只比较 calldata 前 4 字节 selector（函数签名 keccak256 的前 4 字节），其后是按 ABI 编码的参数：静态类型（address/uint/bool）各占 32 字节，address 左补零、uint 大端；动态类型（string/bytes/数组）先放偏移再放长度与数据。
- **函数名不是调用前提**：分发逻辑只认 selector，不认名字。反编译器给出 selector 与伪代码参数后，即使 4byte.directory 反查不到签名，也可以按伪代码推断参数类型，直接构造 calldata 调用。原文目标函数 `5ad0ae39()` 就是未还原出名字的函数，按伪代码的四个参数（两个 address、一个 uint、一个 uint）编码后成功调用。
- **伪代码推断参数**：反编译伪代码中 `balanceOf[_arg0] -= _arg2; balanceOf[_arg1] += _arg2; allowance[_arg0] -= _arg2` 说明前两个参数是 address、第三个是金额；`require(storage[2] + msg.sender == _arg3)` 说明第四个参数是 uint 且需满足与调用者地址相关的约束。参数类型由掩码（`& 0xff..ff` 为 address）与算术使用方式推断。
- **三种发送方式的定位**：Remix 伪合约用最小 interface 让 IDE 生成 calldata（部署时选 At Address 绑定已部署地址，不真正部署）；web3.js 构造 rawTx 并用私钥离线签名，适合脚本化/无 UI/批量调用；浏览器 console 直接用钱包注入的 `eth.sendTransaction`，由插件处理手续费与签名。
- **危害**：该方法本身只是调用手段，危害取决于被调用的隐藏函数——未开源合约里常存在未公开的转账、管理或后门函数，配合反编译发现的弱校验即可完成余额转移、权限变更等操作。

## 触发条件

- 目标合约未开源或只给了部分源码，需要从 opcode/反编译结果恢复 selector 与参数类型。
- 攻击者持有可发交易的账户（测试网私钥、浏览器钱包）和目标链 RPC/网络。
- 目标函数可被攻击者地址调用：无权限修饰符，或攻击者能满足其 require 条件（如参数与 `msg.sender` 的算术关系）。

## 利用步骤

1. 反编译合约（ethervm.io 等）得到函数表与伪代码；记录目标函数的 4 字节 selector。签名未收录时按伪代码推断参数类型与含义。
2. 按 ABI 规则编码参数：静态参数各 32 字节，address 左补零、uint 大端；把 selector 与参数依次拼接成 calldata。
3. 选择发送方式：
   - **Remix 伪合约**：写一个只含目标函数签名（名字可任意，参数类型必须一致）的合约，编译后 Deploy 选 At Address 填入目标地址，调用函数发送交易。
   - **web3.js**：读取 nonce，构造 `{nonce, gasPrice, gasLimit, to, from, value, data}`，用 `ethereumjs-tx` 签名后 `sendSignedTransaction` 并监听 receipt。
   - **浏览器 console**：在注入 web3 的钱包页面执行 `eth.sendTransaction({from, to, data})`，MetaMask 弹窗确认。
4. 交易上链后读取事件/状态（余额、事件日志）确认调用结果；若目标函数有前置依赖（如先 approve 再 transferFrom），按伪代码顺序先发前置交易。

## PoC

```text
# calldata = selector + 4 个 32 字节静态参数（address 左补零，uint 大端）
0x5ad0ae39
000000000000000000000000<20 字节 arg0 地址>
0000000000000000000000000000000000000000000000000000000000000000
00000000000000000000000000000000000000000000000000000000000003e8
000000000000000000000000<20 字节 arg3 数值>
```

```javascript
// web3.js 离线签名发送（占位符替换为目标链/账户/calldata）
let Web3 = require("web3");
let Tx = require("ethereumjs-tx").Transaction;
let web3 = new Web3(new Web3.providers.HttpProvider(RPC_URL));
async function sendTx() {
  let rawTx = {
    nonce: web3.utils.toHex(await web3.eth.getTransactionCount(FROM)),
    gasPrice: web3.utils.toHex(web3.utils.toWei('10', 'gwei')),
    gasLimit: web3.utils.toHex(3000000),
    to: TO, from: FROM, value: "0x00", data: DATA
  };
  let tx = new Tx(rawTx, {'chain': CHAIN});
  tx.sign(PRIVATE_KEY);
  await web3.eth.sendSignedTransaction('0x' + tx.serialize().toString('hex'))
    .on('receipt', console.log);
}
sendTx();
```

```javascript
// 浏览器 console（钱包注入 web3）
eth.sendTransaction({from: FROM, to: TO, data: "0x5ad0ae39" + ARGS_HEX});
```

说明：原文用 Ropsten 测试网演示，Remix 伪合约、web3.js 与 console 三种方式均成功发出调用；测试网/链 ID、gas 与 nonce 配置错误是常见失败原因。

## 变体与关联

- 前置关联：[[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]（用在线反编译器恢复 selector 与伪代码）与 [[blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery]]（手工栈推演）；本卡补齐“还原之后如何实际调用”的环节。
- 变体：动态类型参数需手工计算 ABI offset/length；payable 函数需带 `value`；批量调用可循环生成多笔 rawTx。
- 变体：4byte 签名碰撞时不能依赖反查名字，必须按伪代码确认参数类型。
- 边界：函数有 onlyOwner/白名单等权限校验时，构造 calldata 也无法直接调用；目标链 RPC 不可用或私钥无 gas 时交易无法上链。

## 检测与防御

- 合约侧：开源并验证源码，避免在未公开函数中放置弱校验的转账/管理逻辑；关键函数加权限控制与 timelock。
- 链上监控：对未验证合约的异常 selector 调用、与已知弱校验模式匹配的 calldata 做告警。
- 防御方审计：以链上字节码为准核对合约是否存在源码未体现的隐藏函数（selector 表比对）。
