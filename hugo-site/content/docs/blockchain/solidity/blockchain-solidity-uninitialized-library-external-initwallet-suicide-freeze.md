---
id: blockchain-solidity-uninitialized-library-external-initwallet-suicide-freeze
title: 共享库合约未初始化 + external initWallet：only_uninitialized 只看库自身存储，任何人可把自己设为库 owner 再 kill→suicide 自毁，所有 delegatecall 它的多签钱包永久瘫痪
type: scenario
domain: blockchain
path: blockchain/solidity
technique: uninitialized-library-external-initwallet-suicide-freeze
tags:
- blockchain
- solidity
- evm
- delegatecall
- library
- uninitialized
- initializer
- access-control
- suicide
- selfdestruct
- multisig
- wallet
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1397
  verified_at: '2026-12-19T22:39:19+08:00'
  notes: 已对照原文核对：delegatecall/call/callcode 对比、WalletLibrary 未初始化时 only_uninitialized 守卫盲区、initWallet/initMultiowned 写 owner、kill→suicide 致全部 delegatecall 钱包冻结均与原文一致；PoC MethodID 与 calldata 字段选自原文 initWallet 交易；已修正 initDaylimit/setDailyLimit/resetSpentToday 修饰器的表述。未复现链上交易
url: /docs/blockchain/solidity/blockchain-solidity-uninitialized-library-external-initwallet-suicide-freeze/
draft: false
kb_aliases:
- 未初始化库合约 initWallet 接管
- WalletLibrary 未初始化
- only_uninitialized 绕过
- 外部 initWallet 成为 owner
- kill suicide 自毁共享库 钱包冻结
- Parity 多签钱包第二次事件
- 多签库 delegatecall 常量库地址
---

## 一句话结论

多签钱包把自己的逻辑放在一个共享的库合约（`WalletLibrary`）里，各钱包的 payable fallback 只是 `_walletLibrary.delegatecall(msg.data)`；为防第一次事件给 `initWallet`/`initMultiowned` 加了 `only_uninitialized`（`if (m_numOwners > 0) throw;`），但**这个守卫只读“当前执行上下文自己的存储”**，而链上部署的库合约本身从未初始化（自身 `m_numOwners == 0`）→ 任何人都能调用库合约的 external `initWallet(...)`（或经钱包 fallback 以 `msg.data` 转发）通过该守卫，把自己写成 `m_owners[1]`/`m_ownerIndex[msg.sender]=1` 成为库的 owner（且可把 `_required` 设为 0），随后调用 `kill()` 的 `suicide(_to)` 让库合约自毁；所有钱包都用常量地址引用该库且没有更换引用的方法，功能（包括取回 ETH）随库一起丢失，资金永久锁死。

## 原理

- **三种低级调用的差别（为何库代码能改调用方存储）**：`call` 改变了 `msg`（`msg.sender`=调用者）、执行环境是被调用者存储（实验中调用 `three_call` 后 B 的 `temp1=address(A), temp2=100`，A 为 0）；`delegatecall` 不改变 `msg`、但执行环境是调用者的运行环境（A 的 `temp2=100`，B 为 0）；`callcode` 改变 `msg`、执行环境也是调用者（A 的 `temp1=address(A), temp2=100`，B 为 0）。钱包用 `delegatecall` 就能把库里的逻辑跑在**钱包自己的存储**上。
- **共享库架构**：多签钱包 `Wallet` 合约只保留一个常量库地址 `_walletLibrary`（源码中占位 `0xcafecafecafecafecafecafecafecafecafecafe`，部署时替换为实际的 `WalletLibrary` 地址），fallback 为：
  ```solidity
  function() payable {
      if (msg.value > 0) Deposit(msg.sender, msg.value);
      else if (msg.data.length > 0) _walletLibrary.delegatecall(msg.data);
  }
  ```
  用户不必各自部署大代码量的多签逻辑，省 Gas；但这也意味着库里任何一个可被外部调用的写状态函数（在库自身地址上或在某个钱包的 delegatecall 上下文里）都可能被滥用。
- **守卫的盲区**：为防止第一次事件重演，`initWallet`、`initMultiowned` 加了 `only_uninitialized` 修饰器（`initDaylimit` 为 `internal`；`setDailyLimit`、`resetSpentToday` 由 `onlymanyowners` 保护）：
  ```solidity
  modifier only_uninitialized { if (m_numOwners > 0) throw; _; }
  function initWallet(address[] _owners, uint _required, uint _daylimit) only_uninitialized {
      initDaylimit(_daylimit);
      initMultiowned(_owners, _required);
  }
  ```
  `only_uninitialized` 只检查执行上下文里的 `m_numOwners` 是否为 0。对“已由创建者调用过 initWallet 的钱包”它能防重复初始化；但对**部署在链上、从未初始化过的 `WalletLibrary` 合约本体**，它自己的存储全为 0，`only_uninitialized` 天然通过。
- **`initWallet` 是 external，且谁都能调**：`initMultiowned` 里 `m_numOwners = _owners.length + 1; m_owners[1] = uint(msg.sender); m_ownerIndex[uint(msg.sender)] = 1; for (i...) { m_owners[2+i] = uint(_owners[i]); m_ownerIndex[uint(_owners[i])] = 2+i; } m_required = _required;`——只要调用 `initWallet(_owners=[<attacker>], _required=0, _daylimit=0)`，攻击者就是 `m_owners[1]`，并且 `m_required = 0`，`onlymanyowners` 保护直接满足。
- **到达路径**：原文先以钱包 fallback 讲解——对钱包合约发 `value = 0, msg.data.length > 0` 的交易（`msg.data`= `initWallet(...)` 的 calldata）就会走 `_walletLibrary.delegatecall(msg.data)` 分支，把 `initWallet` 跑在钱包存储上；本次事件真正的关键是 `WalletLibrary` 合约自身也已部署且未初始化，攻击者直接对库合约调用 `initWallet` 成为“库合约的 owner”。两条路径根因相同：初始化函数 external、守卫只信任自身可被外部首次写入的状态。
- **自毁放大影响**：库合约里的 `function kill(address _to) onlymanyowners(sha3(msg.data)) external { suicide(_to); }`。攻击者成为 owner 且 `m_required == 0`，调用 `kill` → `suicide` 让 `WalletLibrary` 自毁。所有现存 `Wallet` 都通过常量地址 delegatecall 这个库且**没有任何更改引用的方法**，自毁后钱包只剩 payable fallback（只发 `Deposit` 事件），取回 Ether 等功能全部失效 → 该类多签钱包里的以太立即永久不可恢复。

## 触发条件

- 合约通过 `delegatecall` 使用一个**共享库/逻辑合约**（所有实例共用同一个库地址，且钱包侧无更换库地址的升级/迁移入口）。
- 库合约上的初始化函数（`initWallet`/`initMultiowned` 等）为 `public`/`external`，仅由依赖自身存储状态的修饰器（`only_uninitialized` 之类）保护；库合约自身部署后从未初始化（自身存储为空）。
- 库合约 owner 权限可触达危险函数（`kill`→`suicide`/`selfdestruct`），且 `onlymanyowners` 的 `m_required` 可由攻击者经 `initWallet` 置 0。
- 攻击者只需能发普通交易（无需任何权限）；库地址可从钱包合约代码/公开数据中读到。

## 利用步骤

1. 读取 `Wallet` 钱包合约的 fallback 与常量 `_walletLibrary`，确定实际部署的 `WalletLibrary` 合约地址。
2. 读取该库合约自身存储的 `m_numOwners`（链上为 0，说明库本身未初始化）。
3. 准备 `initWallet(address[] _owners, uint256 _required, uint256 _daylimit)` 的 calldata（MethodID `0xe46dcfeb`）：`_owners = [<attacker>]`、`_required = 0`、`_daylimit = 0`。
4. 向 `WalletLibrary` 合约地址发送 `value = 0` 的交易调用 `initWallet(...)`（原文同时指出：对钱包合约 fallback 发 `value = 0, msg.data.length > 0`、`msg.data = initWallet(...)` 时也可经 `_walletLibrary.delegatecall(msg.data)` 进入 `initWallet`）。`only_uninitialized` 判断 `m_numOwners == 0` 通过；`initMultiowned` 写 `m_owners[1] = msg.sender`、`m_ownerIndex[msg.sender] = 1`、`m_required = 0` → 攻击者成为 owner。
5. 调用 `kill(<attacker 地址>)`（`onlymanyowners(sha3(msg.data))`；`m_required == 0` 直接通过）→ `suicide(_to)` 自毁 `WalletLibrary`。
6. 验证影响：所有引用该库的 Wallet 的 delegatecall 目标地址已无代码，只剩 payable fallback，取款/管理功能全部失效，资金永久锁死。

## PoC

```text
Function: initWallet(address[] _owners, uint256 _required, uint256 _daylimit)
MethodID: 0xe46dcfeb
[0]: 0000000000000000000000000000000000000000000000000000000000000060  // _owners 数组偏移
[1]: 0000000000000000000000000000000000000000000000000000000000000000  // _required = 0
[2]: 0000000000000000000000000000000000000000000000000000000000000000  // _daylimit = 0
[3]: 0000000000000000000000000000000000000000000000000000000000000001  // _owners.length = 1
[4]: 000000000000000000000000<attacker 20 字节地址>                    // _owners[0] = 攻击者
```

```solidity
// 钱包 fallback：任意 msg.data 转发给共享库执行（派生自原事件公开源码）
function() payable {
    if (msg.value > 0) Deposit(msg.sender, msg.value);
    else if (msg.data.length > 0) _walletLibrary.delegatecall(msg.data);
}
// 库合约：守卫只读自身存储，未初始化的库上恒通过；initMultiowned 把 msg.sender 写成 owner
modifier only_uninitialized { if (m_numOwners > 0) throw; _; }
function initWallet(address[] _owners, uint _required, uint _daylimit) only_uninitialized {
    initDaylimit(_daylimit);
    initMultiowned(_owners, _required);
}
function initMultiowned(address[] _owners, uint _required) only_uninitialized {
    m_numOwners = _owners.length + 1;
    m_owners[1] = uint(msg.sender);
    m_ownerIndex[uint(msg.sender)] = 1;
    for (uint i = 0; i < _owners.length; ++i) {
        m_owners[2 + i] = uint(_owners[i]);
        m_ownerIndex[uint(_owners[i])] = 2 + i;
    }
    m_required = _required;
}
function kill(address _to) onlymanyowners(sha3(msg.data)) external { suicide(_to); }
```

## 变体与关联

- **未初始化初始化函数的同族**：[[blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun]]（代理未 initialize 被抢先成为 owner；本卡是**共享库合约本体**未初始化被直接 initWallet，并经 suicide 放大到所有钱包）、[[blockchain-solidity-misnamed-constructor-public-owner-set]]、[[blockchain-solidity-function-constructor-keyword-owner-unset-public-callable]]（构造函数写法错误导致 owner 可被公开设置）。
- **fallback delegatecall(msg.data) 的滥用**：[[blockchain-solidity-fallback-delegatecall-storage-collision-owner-hijack]]（任意选择器转发 + 存储碰撞改 owner）、[[blockchain-solidity-delegatecall-library-slot0-owner-hijack]]（delegatecall 存储碰撞改库地址）、[[blockchain-wallet-safe-delegatecall-slot0-mastercopy-hijack]]（钱包 delegatecall 改 masterCopy）。
- **变体**：任何“守卫只检查自身是否已初始化”的库/逻辑合约（新部署、未使用、存储为 0）都可被公开初始化；若库内还有自毁或权限函数，影响从单个实例扩大到所有 delegatecall 它的实例（不可变库地址时）。防御侧的做法是把 `initWallet`、`initDaylimit`、`initMultiowned` 都加 `internal`，禁止外部直接调用。
- **边界**：需要库合约直接部署在链上且未初始化；若钱包允许更换库地址且项目方能迁移，则影响仅限来不及迁移的实例；自毁后无资金可被取出（永久锁死，非转入攻击者）。

## 检测与防御

- **代码修复**：给 `initWallet`、`initDaylimit`、`initMultiowned` 加 `internal`（只允许构造函数/受保护入口内部调用），绝不把初始化函数暴露为 external；部署时在构造函数中完成状态初始化，或部署脚本在同笔交易里完成初始化并让任何外部可调路径在未初始化状态下 revert。
- **移除危险原语**：库/多签合约不要保留 owner 可调的 `suicide`/`selfdestruct`（或至少其权限不能被未初始化状态下的公开函数接管）。
- **架构**：钱包侧预留可更换库地址/可升级/迁移机制，避免单点自毁使全体用户资产冻结；对共享库合约做“未初始化状态不可被公开写入”的断言。
- **链上监控**：对共享库地址的 `initWallet` 等初始化函数调用（尤其 sender ≠ 部署者）、库地址上的 `suicide`/`selfdestruct`、以及 `m_numOwners == 0` 的库合约首次状态写入告警；对“fallback `delegatecall(msg.data)` + 常量库地址”的钱包模式做部署前审计与未初始化检查。
