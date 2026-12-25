---
id: blockchain-solidity-storage-slot-owner-confusion-multiplier-mint
title: Solidity 存储槽权限混淆：公开函数把 owner 槽改写为调用者，绕过乘数 setter 权限刷代币过 payforflag 门槛
type: scenario
domain: blockchain
path: blockchain/solidity
technique: storage-slot-owner-confusion-multiplier-token-mint
tags:
- blockchain
- solidity
- evm
- storage
- access-control
- business-logic
- reverse-engineering
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:30:37+08:00'
  notes: 已对照原文全文与10张图核对：ethervm 反编译函数列表（airdrop/payforflag/gift/deposit/balance、func_0293/03B2/0860/08C6）、func_03B2(0) 将 storage[0] 写为 msg.sender 并暂存 storage[1]、func_08C6 的 owner 校验后设 storage[2] 乘数、func_0293 乘数结算 storage[temp0]+=var0*storage[0x02]、payforflag 门槛 0x0f4240、调用序列与各步 storage 快照（1 ether→1、乘数 1000000、2 ether→2、结算 2000002）、Ropsten Etherscan SendFlag 事件与 flag 回显均一致，链已端到端打通。卡内标题/别名/正文/ID 未含具体赛事名，符合规范。dedup 重跑 top 候选均 related/new（构造函数拼写、变量遮蔽、重入下溢 payforflag 等非同链）。挑战合约无版本信息，未设 versions。frontmatter 无 sources/source_url。
url: /docs/blockchain/solidity/blockchain-solidity-storage-slot-owner-confusion-multiplier-mint/
draft: false
kb_aliases:
- 存储槽权限混淆
- owner 槽可写
- storage[0] 覆盖
- 乘数刷币
- 合约逻辑漏洞刷代币
- 无源码合约逆向利用
- func_08C6 权限绕过
---

## 一句话结论

无源码合约里一个公开函数把 `storage[0]`（被另一个 setter 当作 owner/管理员槽）写成 `msg.sender`，攻击者先调用它把“管理员”改成自己，再通过 owner 校验的乘数 setter 把奖励乘数设为 1,000,000，随后用 `deposit` + 带乘数的结算函数把余额放大到阈值以上，调用 `payforflag` 拿到 flag。

## 原理

- **无源码逆向**：合约只给地址，先用在线反编译器（ethervm 等）拿到 Public/Internal Methods 与类 C 伪代码，再按固定惯用法还原语义：`memory[0x00:0x20]=msg.sender; memory[0x20:0x40]=0x03; storage[keccak256(...)]` 是 `mapping(address=>uint)` 余额表；`storage[0x00]`、`storage[0x01]`、`storage[0x02]` 是普通状态变量（owner/记录/乘数）。
- **关键函数**（伪代码语义）：
  - `deposit()`：`balance[msg.sender] += msg.value / 1e18`；
  - `func_0293(arg)`：`arg == storage[0x01]` 时 `balance += (msg.value/1e18) * storage[0x02]`（乘数结算），否则清空余额并重置乘数；
  - `func_03B2(arg)`：`arg == 0` 时 `storage[0x00] = msg.sender`、`storage[0x01] = balance[msg.sender]`，否则把余额转到 `storage[arg]`；
  - `func_08C6(arg)`：要求 `msg.sender == storage[0x00]`，然后 `storage[0x02] = arg`（乘数 setter）；
  - `payforflag(arg)`：要求 `balance > 0x0f4240`（1,000,000），然后转走合约余额并发出 `SendFlag` 事件。
- **漏洞核心**：`func_03B2(0)` 是公开可调用的，且把 `storage[0x00]` 这个“管理员/owner 槽”直接写成 `msg.sender`。随后 `func_08C6` 的权限判断 `msg.sender == storage[0x00]` 自然通过——**权限状态与业务状态共用低槽位，且公开写接口能改写权限槽**，等价于把 onlyOwner 绕成 anyone。
- **刷币路径**：充值得到 1 个代币 → `func_03B2(0)` 把 owner 槽改成自己并把余额暂存到 `storage[0x01]` → `func_08C6(1000000)` 把乘数设为 1,000,000 → 再充值 2 个代币 → `func_0293(1)` 因参数等于 `storage[0x01]` 走乘数分支：`balance += 2 * 1,000,000 = 2,000,002`，越过 1,000,000 门槛 → `payforflag` 成功并发出 `SendFlag` 事件。
- **为什么成立**：EVM storage 是合约可任意读写的 32 字节槽数组，没有类型或访问隔离；只要存在“公开函数写权限槽”+“另一函数读同一槽做权限判断”的组合，就能完成权限提升。乘数/汇率类结算函数再把一次充值放大，形成任意铸币。

## 触发条件

- 合约未开源或源码不可信，需要先反编译理解逻辑（CTF、链上审计、蜜罐识别）；
- 存在公开函数按用户输入写入低槽位（owner/管理员/配置槽），且没有与权限判断隔离；
- 管理员 setter 读取同一槽位做 `msg.sender == storage[x]` 校验；
- 存在按乘数/汇率放大余额的结算函数，以及 `payforflag`/提现等阈值判断；
- 攻击者能按顺序发起多笔交易（或写攻击合约在一笔交易内串行调用）。

## 利用步骤

1. 用在线反编译器输入合约地址/opcode，记录 selector 与函数签名，阅读伪代码还原 storage 布局（mapping 槽与普通变量槽）；
2. 标记每个函数写入的槽位，找出“公开函数可写权限槽”与“权限判断读取该槽”的冲突；
3. 找出可放大余额的乘数 setter 与结算函数，规划调用顺序；
4. 按顺序调用：充值 → 改写 owner 槽 → 设置乘数 → 再充值 → 乘数结算；
5. 调用 `payforflag`/提现，检查事件日志或交易回执确认成功。

## PoC

原文在 Ropsten 测试链上的调用序列与 storage 变化：

```text
deposit() value=1 ether      -> storage[3] = 1
func_03B2(0)                 -> storage[0] = msg.sender（owner 槽被改）
                                storage[1] = 1（暂存余额）
                                storage[3] = 0
func_08C6(1000000)           -> storage[2] = 1000000（乘数）
deposit() value=2 ether      -> storage[3] = 2
func_0293(1)                 -> storage[3] += 2 * 1000000 = 2000002
payforflag("<base64邮箱>")    -> 余额 > 0x0f4240，转走合约余额并发出 SendFlag
```

`0x0f4240` 即十进制的 1,000,000，是 `payforflag` 的余额门槛。

## 变体与关联

- **反编译方法论**：ethervm 伪代码惯用法与 selector/storage[keccak256] 还原（见 [[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]）；未开源合约的裸 calldata 交互（见 [[blockchain-solidity-unverified-contract-raw-calldata-interaction]]）。
- **其它 storage 槽覆盖类**：未初始化 storage 指针写 slot0（见 [[blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite]]）、动态数组长度下溢写 owner（见 [[blockchain-solidity-array-length-underflow-arbitrary-storage-owner]]）。
- **其它 payforflag 门槛绕过**：重入重复扣减 + 0.4.x 下溢（见 [[blockchain-solidity-reentrancy-double-decrement-underflow-flag]]）、空投重复领取（见 [[blockchain-solidity-airdrop-balance-zero-repeat-claim]]）。
- **变体**：权限槽换成 `storage[0x05]` 等任意槽、乘数换成汇率/积分倍率，思路相同；若合约在 setter 中同时校验不可被其他函数写 owner，则链不成立。

## 检测与防御

- **审计**：列出 storage 布局与每个函数的写入槽位，检查权限槽是否可被非特权函数写入；权限状态与业务状态分离存放；owner 只允许在构造/受控迁移函数中修改。
- **实现**：使用 OpenZeppelin `Ownable`/`AccessControl`，setter 加 `onlyOwner`；乘数/汇率类参数加上限与变更事件；结算函数对乘数范围做校验。
- **检测**：链上监控 owner/权限槽的变更来源（非 owner 交易告警）；短时间内的 setter + 结算 + `payforflag` 调用序列；异常大额的 mint/结算事件。
- **边界**：合约已开源且 owner 槽不可被业务函数改写、或结算乘数有上限时，本链不成立。
