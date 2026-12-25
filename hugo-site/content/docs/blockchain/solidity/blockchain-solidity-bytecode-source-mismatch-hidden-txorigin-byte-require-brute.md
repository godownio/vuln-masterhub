---
id: blockchain-solidity-bytecode-source-mismatch-hidden-txorigin-byte-require-brute
title: 合约源码与链上字节码不一致：读 storage 定位关联合约、反编译未验证 bytecode 发现隐藏 require，爆破 tx.origin 地址字节后过校验
type: scenario
domain: blockchain
path: blockchain/solidity
technique: bytecode-source-mismatch-hidden-txorigin-byte-require-brute
tags:
- blockchain
- solidity
- evm
- decompile
- bytecode
- source-mismatch
- tx-origin
- vanity-address
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:54:58+08:00'
  notes: 已对照原文核对：关联合约源码只对得上 ABI、getStorageAt(fake3d, 2) 读出 wlist 地址与字节码对比、反编译伪代码 selector 0x03b6eb88 写入 storage[0]/[1] 后对 tx.origin 移位字做 byte(0x12)==0xb1 或 byte(0x13)==0x43 判断（不满足 revert）、地址爆破脚本与余额转移后调用 CaptureTheFlag 拿 flag，均与原文一致。注：原文正文“倒数第二个字节为 b1”与其脚本检查地址末字节 b1、0x12 字节位次存在自相矛盾，卡内已按“原文的结论是…”归属表述并保留原脚本 slice(38,40)==b1，未擅改。dedup 复跑仅命中自身（trigram 1.0），related 均为不同链；卡片无比赛名/来源 URL/文章 ID 泄漏。
url: /docs/blockchain/solidity/blockchain-solidity-bytecode-source-mismatch-hidden-txorigin-byte-require-brute/
draft: false
kb_aliases:
- 链上合约字节码与源码不同
- 反编译隐藏 require
- tx.origin 地址字节校验爆破
- storage 读关联合约地址
- 未验证合约 bytecode 逆向
- vanity 地址过合约校验
---

## 一句话结论

题目合约公布源码里的关联合约（`WinnerList.note`）看似只存了个局部结构体、无任何副作用，但调用主合约 `CaptureTheFlag` 却总是 revert——因为主合约构造时指向的 `wlist` 合约地址处的链上字节码与公布源码并不一致（只对得上 ABI）；从主合约 storage 读出 `wlist` 地址、反编译其 runtime bytecode，可发现 `note()` 还藏着一个针对 `tx.origin` 地址字节的硬编码比较（`0xb1` / `0x43`），不满足就 revert；于是离线爆破出一个地址字节满足条件的 EOA，把余额转给它并由它调用 `CaptureTheFlag`，即可通过隐藏校验拿到 flag。

## 原理

- **只信 ABI 的“源码验证”**：主合约 `Fake3D` 里 `wlist = WinnerList(_addr)`，`CaptureTheFlag` 调 `wlist.note(msg.sender, balance[msg.sender])` 后 `emit FLAG`。公布的 `WinnerList` 源码中 `note(address,uint)` 只是给局部 `Richman rm` 赋值（未写 storage），按源码看不会 revert；但链上部署的 `wlist` 合约字节码并不是这份源码编译出来的，只要 selector/ABI 对得上，部署和“对照源码”都不会报错。
- **定位真正的关联合约**：`wlist` 是 `Fake3D` 的 state variable，落在固定 storage 槽（原文 slot 2），用 `web3.eth.getStorageAt(fake3d, 2)` 读出地址（原文 `0xd229628fd201a391cf0c4ae6169133c1ed93d00a`），再取其 runtime bytecode；与用公布源码本地编译的 `WinnerList` 对比，字节码不同。
- **反编译找隐藏逻辑**：反编译（如 ethervm 一类 EVM 反编译器）得到伪代码：入口只认 selector `0x03b6eb88`（`note(address,uint)`），先写 `storage[0]=arg0`、`storage[1]=arg1`，随后对 `tx.origin` 做字节比较——把 `tx.origin` 左移后取 `byte(...,0x12)` 与 `0xb1` 比，不等再取 `byte(...,0x13)` 与 `0x43` 比，两者都不满足就 `revert`，满足才 `return`。原文的结论是要求 `tx.origin` 的地址倒数第二个字节为 `0xb1`（其 PoC 用地址末字节 `b1` 的 EOA 即可通过）。
- **为什么用 tx.origin 也能过**：`CaptureTheFlag` 由攻击者的 EOA 直接调用时，`msg.sender == tx.origin`，所以只要调用者地址字节满足比较条件，`note()` 就不 revert，`emit FLAG` 正常执行；作者先让正常地址把余额 `transfer` 给这个爆破出的地址，再由它调 `CaptureTheFlag`。
- **地址爆破为什么便宜**：`tx.origin` 只是 160 位地址，要求地址某一字节固定为 `0xb1`（1/256 概率）或另一字节为 `0x43`，本地用 `ethjs-account`/随机私钥循环生成几百到几千个地址即可命中，无需私钥碰撞。
- **边界**：需要能从 storage/源码/交易中拿到关联合约地址与链上 bytecode（未开源也能取）；反编译伪代码的 `byte()` 参数顺序与位移常量需按 EVM 语义核对；若 `CaptureTheFlag` 要求 `msg.sender` 为合约或限制 EOA，则改用合约地址爆破（CREATE2/salt）。

## 触发条件

- 题目合约公布的源码与链上实际部署字节码不一致（只校验/对齐 ABI，或关联合约被“假源码”替换）；
- 关键逻辑在另一地址的合约里，需要读 storage 或按调用链找到该地址并取 bytecode；
- 隐藏校验依赖 `tx.origin`（或 `msg.sender`）地址上的可爆破字节条件，且判定失败的路径是 revert；
- 攻击者能把余额/资格转到满足条件的地址，并由该地址调用入口函数。

## 利用步骤

1. 审源码发现 `CaptureTheFlag` 只做 `balance > 8888` 与 `wlist.note(msg.sender, balance[msg.sender])`，按源码不应失败，但实测调用 revert；怀疑链上关联合约与源码不符。
2. 读 `Fake3D` 的 storage 槽 2 得 `wlist` 地址：`web3.eth.getStorageAt(fake3d, 2)` → `0x000...d229628fd201a391cf0c4ae6169133c1ed93d00a`。
3. 取该地址 runtime bytecode，与本地编译的 `WinnerList` 比较，确认不同；丢进 EVM 反编译器得到伪代码。
4. 读伪代码：selector `0x03b6eb88` 入口先写 storage，再对 `tx.origin` 地址字节做 `0xb1` / `0x43` 比较，不满足 `revert`；确定要满足的地址字节条件。
5. 写脚本爆破 EOA：循环生成账户直到 `address.slice(38, 40) == 'b1'`（地址最后一个字节为 0xb1）。
6. 用原账户把 token 余额转到爆破出的地址，再用该地址（其私钥在脚本里）调用 `CaptureTheFlag(b64email)`；`note()` 校验通过，事件 `FLAG` 给出 flag。

## PoC

```javascript
// 爆破地址末字节为 b1 的 EOA（原文思路）
const generate = require('ethjs-account').generate;
let seed = '随便一个初始种子';
function fuzz() {
  for (let k = 0; k < 5000; k++) {
    seed = seed + Math.random().toString(36).substring(12);
    for (let i = 0; i < 2000; i++) {
      const res = generate(seed);
      if (res.address.slice(38, 40) === 'b1') {   // 地址最后一个字节 == 0xb1
        console.log(res);                          // 保存 address 与 privateKey
        return res;
      }
    }
  }
}
```

```text
// 反编译得到的关键逻辑（伪代码，简化）
selector == 0x03b6eb88  // note(address,uint)
storage[0] = arg0; storage[1] = arg1;
if (byte(tx.origin 左移后的字, 0x12) == 0xb1) return;   // 满足即放行
if (byte(tx.origin 左移后的字, 0x13) == 0x43) return;
revert();

// 读关联合约地址
web3.eth.getStorageAt("0x4082cC8839242Ff5ee9c67f6D05C4e497f63361a", 2)
// => 0x000000000000000000000000d229628fd201a391cf0c4ae6169133c1ed93d00a
```

## 变体与关联

- 关联：[[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]、[[blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery]]（EVM 反编译/反汇编还原合约逻辑的基础手法）。
- 关联：[[blockchain-solidity-extcodesize-constructor-iscontract-bypass]]（同题另一关：`turingTest` 用 `extcodesize(msg.sender)==0` 只允许 EOA，可用攻击合约 constructor 调用绕过）、[[blockchain-solidity-block-variable-seed-randomness-predict]]（同题 `airDrop` 的区块变量种子可预测）。
- 变体：隐藏校验可换成地址任意字节/前缀/后缀、`tx.origin` 余额、区块高度等可提前计算或可爆破的条件；也可直接爆破 CREATE2 合约地址满足条件绕过对合约的限制。
- 边界：若关联合约源码已验证且 bytecode 一致则该法无效；伪代码还原需注意 `byte()` 参数顺序与算术截断；隐藏 require 只是抬高门槛，地址字节条件可被离线爆破。

## 检测与防御

- **部署方**：合约部署后按完整源码验证（bytecode 级 Sourcify/区块浏览器验证），不要只信 ABI 或自行公布的源码；构造时把关联合约地址写死为不可替换，并在部署脚本里校验被调合约的 bytecode hash。
- **审计方**：对 `call` 目标的实际 bytecode 做一致性核对，不能只看主合约里引用的源码文件；把 `tx.origin` 当作校验因子本身不安全（可爆破、可钓鱼）。
- **检测**：链上出现调用同一 `note` selector 但关联地址 bytecode 与已公布源码不符的合约；大量新地址向单地址归集余额后立刻调用受保护函数（地址爆破特征）；合约验证信息与链上 bytecode hash 不一致告警。
