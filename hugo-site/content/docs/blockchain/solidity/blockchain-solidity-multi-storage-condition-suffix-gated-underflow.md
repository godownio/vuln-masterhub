---
id: blockchain-solidity-multi-storage-condition-suffix-gated-underflow
title: 无源码合约题：payforflag 三重 storage 条件拼装，用地址后缀门控的余额减法下溢绕过余额门槛
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-multi-storage-condition-suffix-underflow
tags:
- blockchain
- solidity
- evm
- ctf
- integer-underflow
- access-control
- reverse-engineering
- decompiler
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:27:00+08:00'
  notes: 已对照原文核对；反编译伪代码、三个 setter 条件（余额门槛 0x0f4240、0x525b 后缀门控减法下溢、msg.value/1 ether 的 >=1 与 ==1 区间）与原文一致；PoC 为按语义还原的 web3 等价脚本（原文未给完整脚本）；与 storage-slot-owner-confusion 卡为不同利用链
url: /docs/blockchain/solidity/blockchain-solidity-multi-storage-condition-suffix-gated-underflow/
draft: false
kb_aliases:
- 多重 storage 条件拼装
- 地址后缀门控下溢
- msg.sender & 0xffff 门控
- payforflag 多条件
- msg.value 整除 setter
- 余额门槛下溢绕过
---

## 一句话结论

面对无源码合约题，先反编译定位 `payforflag`：它要求 `storage[0]`、`storage[1]`、`storage[2]` 三个槽都等于 `msg.sender`；再逐个还原 setter 的准入条件——余额门槛可以用“地址低 16 位等于常量才执行减法”的下溢分支拉高余额，另外两个槽分别由 `msg.value / 1 ether >= 1` 与 `== 1` 的函数写入；用同一个后缀匹配的账户按顺序调用即可满足全部条件拿 flag。

## 原理

- **目标条件**：`payforflag(string)` 依次 `require(msg.sender == storage[0] && storage[1] && storage[2])`，然后 `owner.call{value: address(this).balance}` 并把传入字符串（邮箱）写入 `SendFlag` 事件。要过关必须让三个槽都指向攻击者地址。
- **槽 2：余额门槛 + 下溢**。`func_076D`：`require(balance[msg.sender] > 0x0f4240)`（1,000,000）后清零余额并把 `storage[2]` 设为 `msg.sender`。余额由 `func_0654` 维护：`balance[msg.sender] += msg.value / 1 ether`；随后 `if (uint160(msg.sender) & 0xffff == 0x525b) balance[msg.sender] -= 0xb1b1`。Solidity <0.8 无检查算术下，余额不足 `0xb1b1`（45,489）时减法回绕成 `2^256 - 0xb1b1`，轻松越过 1,000,000 门槛——但该分支被 `msg.sender` 低 16 位必须等于 `0x525b` 门控，所以调用账户（或其部署的合约）地址必须以 `525b` 结尾。
- **槽 1：整除下界**。`func_059E`：`var0 = msg.value / 1 ether; if (var0 >= 1) storage[1] = msg.sender;`。只要随调用发送 ≥1 ether 即可（整除向下取整，1 ether 到 2 ether-1 wei 之间都得到 1）。
- **槽 0：整除精确值**。`Cow()`：同样的整除后要求 `var0 == 1` 才写 `storage[0]`；即必须发送 `[1 ether, 2 ether)` 区间内的 value，多一分（≥2 ether）都会变成 2 而失败。
- **顺序**：下溢（func_0654）必须先于余额门槛函数（func_076D）；两个 value 函数与 payforflag 顺序无关，但都要用同一个后缀账户发起，因为三个槽记录的都是当时的 `msg.sender`。
- **为什么成立**：合约只按 `msg.sender` 记账，不区分账户是否“真实用户”；地址后缀门控是算术分支的入口条件而非认证，任何人只要持有（或生成）一个低 16 位为 `0x525b` 的地址即可进入下溢分支——暴力生成约 2^16 个密钥即可命中，成本很低。

## 触发条件

- 合约未开源或只有字节码，需要反编译；Solidity <0.8 或使用 `unchecked`，余额减法可下溢。
- 下溢/奖励分支被 `msg.sender` 地址位（后缀、低位掩码）门控，攻击者能生成后缀匹配的账户。
- 多个状态槽分别由不同函数写入，且写入门槛可由 value/余额操作满足。
- 合约 `payforflag` 只校验这些 storage 槽等于 `msg.sender`，没有额外的 owner 签名或时间锁。

## 利用步骤

1. 反编译字节码（ethervm 等），列出 selector 与函数；定位 `payforflag` 及其三个 storage 槽比较。
2. 用 `eth_getStorageAt` 读 `storage[0..2]`，确认当前是他人地址，需要全部替换。
3. 逐个还原 setter：找出 `storage[i] = msg.sender` 的写入点，记录其 require 条件（余额阈值、value 整除值、地址位门控）。
4. 生成/准备一个地址低 16 位为门控常量的账户（本例 `0x525b`，约 65536 次尝试），所有调用都从该地址发起。
5. 先调用下溢函数（value 可为 0，余额 0 减 `0xb1b1` 回绕），再调用余额门槛函数写槽 2。
6. 用 `[1 ether, 2 ether)` 的 value 调用精确整除函数写槽 0；用 ≥1 ether 的 value 调用下界函数写槽 1。
7. 调用 `payforflag(邮箱/参数)`；从 `SendFlag` 事件或邮箱接收 flag。

## PoC

原文为 Ropsten 上的合约题，操作等价形式（web3 伪代码，selector 来自反编译）：

```python
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(RPC))
c = w3.eth.contract(address=TARGET, abi=[])  # 仅用 raw 调用
acct = w3.eth.account.from_key(VANITY_KEY)   # 地址以 525b 结尾

def send(selector, value=0, data=b""):
    tx = {"from": acct.address, "to": TARGET, "value": value,
          "data": selector + data, "gas": 200000,
          "nonce": w3.eth.get_transaction_count(acct.address)}
    signed = acct.sign_transaction(tx)
    return w3.eth.send_raw_transaction(signed.raw_transaction)

send(bytes.fromhex("9ae5a2be"))                      # balance += 0；&0xffff==0x525b 分支减 0xb1b1 下溢
send(bytes.fromhex("ed6b8ff3"))                      # require balance > 0x0f4240；storage[2]=msg.sender
send(bytes.fromhex("96c50336"), value=Web3.to_wei(1, "ether"))   # storage[1]=msg.sender
send(bytes.fromhex("ff2eff94"), value=Web3.to_wei(1, "ether"))   # var0==1；storage[0]=msg.sender
send(bytes.fromhex("6bc344bc"), data=encode_string(email))       # payforflag(email)
```

说明：原文未给出完整攻击脚本，PoC 按文中函数语义与链上交易记录（0 Ether / 1 Ether 调用）还原；`0x0de0b6b3a7640000` 即 1 ether。

## 变体与关联

- 反编译到伪代码的通用流程与惯用法见 [[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]；本卡是“反编译后多条件拼装利用”的完整案例。
- 余额减法下溢的通用形态见 [[blockchain-solidity-transfer-underflow-balance-wrap]]；重入制造重复扣减再下溢的同类思路见 [[blockchain-solidity-reentrancy-double-decrement-underflow-flag]]。
- 变体：门控条件可换成地址低位、`tx.origin`、区块号等；匹配地址可用暴力密钥或 CREATE2 盐生成。
- 变体：`msg.value / 1 ether` 的整除语义要精确区分 `>= 1` 与 `== 1`，后者意味着 value 区间 `[1 ether, 2 ether)`；带小数的 value 会被向下取整，可用来卡边界。
- 边界：Solidity 0.8+ 或 `unchecked` 外的减法会 revert，下溢不成立；合约若校验 `tx.origin`、多签或白名单，单靠后缀地址不够。

## 检测与防御

- 合约侧：升级 Solidity >=0.8 或对余额减法用 SafeMath/显式比较；不要把地址位作为安全分支条件；关键状态写入应有权限控制而非仅凭 value/余额。
- 审计侧：检查所有 `storage[x] = msg.sender` 的写入路径与 `payforflag` 式多槽校验；对 `& 0xffff`/取模/位运算门控的分支重点看是否存在下溢或绕过。
- 监控侧：同一合约短期内出现大量后缀相同的新地址写入状态、余额异常回绕、以及 `SendFlag` 类事件，均为异常信号。
