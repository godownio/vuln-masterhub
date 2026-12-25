---
id: blockchain-solidity-function-constructor-keyword-owner-unset-public-callable
title: Solidity `function constructor()` 写法错误：旧版编译当普通 public 函数、部署后 owner 保持 0x0，任何人可调用它把 owner 设为 msg.sender；0.4.22+ 才引入 constructor 关键字
type: scenario
domain: blockchain
path: blockchain/solidity
technique: function-constructor-keyword-misuse-owner-unset-public-setter
tags:
- blockchain
- solidity
- constructor
- access-control
- owner
- legacy-solidity
- compiler-warning
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:49:35+08:00'
  notes: 已对照原文与图 01-04 核对：0.4.22 引入 constructor() 关键字、旧编译器把 function constructor() public 当普通函数不报错、部署后 owner=0x000...000（图02）、'最新版本'编译报错（图03）、正确写法 constructor() public（图04）、示例 owned 合约的 ownershipTransferAllowed/allowTransferownership/transferOwnership 均一致。dedup 仅自身 exact 重复，top related misnamed-constructor(0.9144) 为合约名拼写错误路线，本卡为 function constructor 关键字误用（编译器版本边界），触发/环境不同，append_scenario 判 new 成立；无 sources 字段；无比赛名；domain=blockchain=path 首段；原文未声明受影响版本，不设 versions；未复跑。
url: /docs/blockchain/solidity/blockchain-solidity-function-constructor-keyword-owner-unset-public-callable/
draft: false
kb_aliases:
- function constructor 写法错误
- constructor() 与 function constructor() 区别
- 构造函数未执行 owner 0x0
- Solidity 0.4.22 constructor 关键字
- constructor 关键字误用
- owner 未初始化
---

## 一句话结论

Solidity 0.4.22 才引入无 `function` 关键字的 `constructor()` 语法；在此前的编译器里，构造函数必须与合约同名，写成 `function constructor() public { owner = msg.sender; }` 只是普通 public 函数、**不会在部署时执行**，于是合约部署后 `owner` 停在 `0x0`；而该函数仍可被任何人调用把 `owner` 改成 `msg.sender`，等于把合约所有权公开（同一类错误的变体：新版 0.4.22+ 中 `function constructor()` 会告警/报错，但旧代码可能已经上线）。

## 原理

- **Solidity 构造函数演变**：
  - 旧写法：构造函数是与合约同名的函数（如 `contract Owned { function Owned() { owner = msg.sender; } }`）。
  - 0.4.22 起引入 `constructor()`（无 `function` 关键字）：`constructor() public { ... }`；
  - `function constructor() public {}` 是**错误写法**：在 0.4.22 之前的版本被编译器当作普通函数（不报错），后续版本也只是先警告再报错。
- **后果**：部署后构造函数未执行 → `owner` 为 `address(0)`（原文 Remix 图 02 显示 `owner` 返回 `0x000000...`）；若该函数体内是 `owner = msg.sender;`，任何账户都能调用这个 public 函数把 owner 设为调用者（或如果该函数只做初始化，也会留下未初始化状态可被任意人改写）。
- **为什么是严重访问控制问题**：所谓“构造函数守卫”失效；合约的 `onlyOwner` 修饰符要求 `msg.sender == owner`，而 `owner` 原本 0x0、任何人都可调用这个函数变成 owner，从而获得 `allowTransferownership`/`transferOwnership` 等全部特权（原文示例合约 `owned` 有 `ownershipTransferAllowed=false`、`allowTransferownership(bool)`、`transferOwnership(address)`）。
- **正确做法**：`constructor() public { ... }`（无 function 关键字）；关注编译器告警（不只是错误）；用较新的编译器版本（原文最新版本直接编译不通过）。
- **变体本质**：只要是“初始化/设置特权地址”的函数没被编译器识别为构造函数且无访问控制，就会变成任意人可调用的入口——与拼写错误的构造函数（如 Fal1out）同一根因。

## 触发条件

- 使用 Solidity 0.4.22 之前的版本（或未强制编译器版本）且合约用 `function constructor()` / 自定义名字的“构造函数”设置 owner。
- 部署时构造函数未执行，owner 保持 0x0 或默认值。
- 该函数为 public/external 且无 onlyOwner/require 等校验。
- 攻击者能与合约交互。

## 利用步骤

1. 看源码/字节码：检查构造函数写法是否为 `function constructor()` 或函数名与合约名不一致；确认合约编译版本（pragma）。
2. 部署后读 `owner()`（或 `owner` public 变量）是否为 `0x000000...`（原文 Remix 图 02）。
3. 用任意账户调用该 `constructor()` 函数（若是 `owner = msg.sender`）→ `owner` 变为攻击者。
4. 之后调用 `onlyOwner` 函数（示例的 `allowTransferownership(true)` + `transferOwnership`、`unlockToken` 等）转走资产/修改权限。
5. 若合约部署已是旧代码且 owner 已被正确初始化，则此路不通，改为寻找其它 access-control 缺陷。

## PoC

```solidity
// 错误写法：function constructor() 在旧编译器里是普通 public 函数
contract owned {
    address public owner;
    bool public ownershipTransferAllowed = false;
    function constructor() public {   // 不是构造函数（0.4.22 之前）
        owner = msg.sender;
    }
    modifier onlyOwner { require(msg.sender == owner); _; }
    function allowTransferownership(bool flag) public onlyOwner { ownershipTransferAllowed = flag; }
    function transferOwnership(address newOwner) public onlyOwner { owner = newOwner; }
}
// 部署后 owner() == 0x0（构造函数没执行）；任意账户调用 constructor() → owner = msg.sender
```

```solidity
// 正确写法（0.4.22+）
contract TokenExample {
    constructor() public {
        // ...
    }
}
```

## 变体与关联

- 同根因（构造函数不被识别 → 公开可调）：[[blockchain-solidity-misnamed-constructor-public-owner-set]]（合约名拼写错误 Fal1out/Fallout）、[[blockchain-solidity-cve-2018-11329-public-ceo-setter-drugdealer-fee-theft]]（设置 ceoAddress 的函数成了 public 普通函数）、[[blockchain-solidity-cve-2018-10705-unprotected-setowner-owner-takeover]]（setOwner 缺 onlyOwner）。
- 变体：`constructor()` 漏 `public`/可见性（旧编译器默认 public 时也危险）；初始化函数 `initialize()` 无 initializer 修饰符（[[blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun]]）。
- 边界：Solidity 0.4.22+ 的 `constructor()` 正常执行则不成立；用最新编译器时 `function constructor()` 编译失败可从源头阻止。

## 检测与防御

- 编译期：使用较新版本 solc（0.4.22+，理想 0.8+），把告警当错误处理（`-Wall`/CI 中 `--fatal-warnings`）；检查 pragma 与部署一致。
- 审计：核对构造函数是否与合约同名或用 `constructor()`；确认部署后 owner 已正确初始化；所有初始化函数加 `initializer`/onlyOwner 保护。
- 检测：部署后 owner == 0 的合约、`constructor()` 在 ABI 里作为普通函数出现、部署交易中未写入 owner 槽。

## 防御观念

- 编译器的“警告只是警告”会让人忽略致命错误；构造函数写错是把 admin 权限直接送给所有人，上线前必须用自动化检查确认 owner 已被设置。
