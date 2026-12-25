---
id: blockchain-solidity-private-password-storage-changeowner-initseed-prng-predict
title: 合约用 private 状态变量存 changeOwner 密码：getStorageAt 按槽读出密码夺 owner，再 initSeed 重设 seed 使 seed*block.number%200000 在指定区块等于目标值
type: scenario
domain: blockchain
path: blockchain/solidity
technique: private-password-getstorageat-changeowner-initseed-blocknumber-prng
tags:
- blockchain
- ethereum
- solidity
- evm
- storage-slot
- eth-getstorageat
- randomness
- block-number
- access-control
- prng
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1403
  verified_at: '2026-12-20T02:48:33+08:00'
  notes: 已对照原文及 2 张截图核对：password 为 private bytes32 位于 slot 6、pickUp 的 result=mod(seed*block.number,200000) 且 result==12345 置 getItem、initSeed onlyOwner、changeOwner 密码等值比较、played/1e6 与 lastHash 同块限制、图1 getStorageAt(addr,6)=0x253545000... 均与原文一致；反解 seed 的 12345*b^-1 思路为对原文“按区块号选特定值”的推导，验证时修正了逆元条件笔误（非 25 的倍数→非 5 的倍数，200000=2^6*5^5）。未实际复现。
url: /docs/blockchain/solidity/blockchain-solidity-private-password-storage-changeowner-initseed-prng-predict/
draft: false
kb_aliases:
- getStorageAt 读 private 密码
- changeOwner 密码泄漏
- initSeed 重设种子
- seed * block.number 随机数
- Solidity private 变量读取
- 合约 owner 接管改种子
- 区块号随机数预测
- 存储槽密码
---

## 一句话结论

合约把「改 owner 的密码」放在 `private bytes32` 状态变量里、owner 又能调 `initSeed` 重设随机数种子时，这两道保护在链上都是透明的：`web3.eth.getStorageAt(合约地址, 槽位号)` 直接读出密码原文 → 调 `changeOwner(password)` 把 owner 换成自己 → 调 `initSeed` 把 seed 设成任意值。而中奖判定只是 `result = mod(seed * block.number, 200000)`，seed 可控、未来 block.number 可预知，于是按目标区块号 b 反解 `seed = 12345 * b⁻¹ mod 200000`，到第 b 块调 `pickUp()` 就必中，`result == 12345` 置 `getItem = true`。

## 原理

- **private 不等于机密**：Solidity 的 `private` 只阻止其它合约在 Solidity 层面直接读取，链上存储本身对所有节点公开，JSON-RPC 的 `eth_getStorageAt` 可读任意槽位。按状态变量声明顺序排槽：`owner`(slot 0)、`player`(1)、`played`(2)、`seed`(3)、`lastHash`(4)、`getItem`(5，bool)、`password`(6，bytes32)。bytes32 独占一个槽，返回值即原文（不像动态 string 还要 keccak256(slot) 拼接）。
- **密码等值比较即授权**：`changeOwner(bytes32 _password)` 写成 `if (password == _password) owner = msg.sender;`，没有别的鉴权/时间锁；读到密码就能把自己变成 owner。
- **owner 可重设随机数种子**：`initSeed(uint256 _seed) onlyOwner` 让 owner 任意改 `seed`，把「随机」的来源完全交到了攻击者手里。
- **随机数只由公开/可控量决定**：`pickUp()` 里 `uint256 result = mod(seed * block.number, 200000); seed = result; if (result == 12345) getItem = true;`。block.number 是确定的公开值（未来区块号=当前+1），seed 可任选；对任选的目标区块 b（取奇数且非 5 的倍数，使 gcd(b,200000)=1，逆元存在），令 `seed = 12345 * b⁻¹ mod 200000`，则 `seed * b ≡ 12345 (mod 200000)`，在第 b 块调用 `pickUp()` 必得 12345。
- **其余限制怎么绕**：`require(player == msg.sender)` 要求调用者是部署时指定的 player（解法场景里就是解题者地址）；`lastHash == blockValue` 只防同一区块重复调用（换块即可）；`played++` 后 `mod(played, 1000000) == 0` 才解锁的路径需要调用百万次，不现实，所以走 12345 判定。

## 触发条件

- 合约把敏感值（改 owner 的口令、管理口令）放进 `private` 状态变量，并据此授予权限（等值比较后改 owner/管理员）。
- owner 可修改参与随机数计算的种子（如 `initSeed`），且随机数由 `seed × block.number % N` 这类公开、可控输入决定。
- 目标判定值固定（如 `result == 12345`），使得「按区块号反解 seed」可行。
- 攻击者能向合约发交易，且 `msg.sender` 能满足调用限制（如 player 已设为攻击者地址）。

## 利用步骤

1. 读合约源码，按状态变量声明顺序数出 password 的槽位（示例合约里是 slot 6：owner、player、played、seed、lastHash、getItem 之后的 bytes32）。
2. `web3.eth.getStorageAt(合约地址, 6)` 读槽得到 bytes32 值；示例里返回 `0x253545000…0000`，对应密码 `0x253545`（bytes32 右补零）。
3. 用读到的密码调 `changeOwner(password)`，owner 变为攻击者地址。
4. 选定目标区块号 b（取与 200000 互素的奇数，如非 5 的倍数），计算 `s = 12345 * modInverse(b, 200000) % 200000`，调 `initSeed(s)` 写入 seed。
5. 等 `block.number == b` 时（用 player 地址）调 `pickUp()`：`result = s * b % 200000 = 12345`，`getItem` 置 true，达成目标。
6. 若目标合约在 b 块前被别人调用 `pickUp()` 把 seed 改了，重新执行第 4 步重设 seed 即可（owner 仍在手里）。

## PoC

```solidity
// 目标合约要点（按原文）
contract Gacha {
    address public owner;
    address public player;
    uint256 public played = 0;
    uint256 public seed;
    uint256 public lastHash;
    bool public getItem = false;
    bytes32 private password;                          // slot 6

    function pickUp() public returns(bool) {
        require(player == msg.sender);
        uint256 blockValue = uint256(blockhash(block.number-1));
        if (lastHash == blockValue) { revert(); }
        lastHash = blockValue;
        played++;
        if (mod(played, 1000000) == 0) { getItem = true; return getItem; }
        uint256 result = mod(seed * block.number, 200000);
        seed = result;
        if (result == 12345) getItem = true;           // 目标
        return getItem;
    }
    function initSeed(uint256 _seed) onlyOwner public { seed = _seed; }
    function changeOwner(bytes32 _password) public { if (password == _password) owner = msg.sender; }
}
```

```javascript
// 1) 读 private 密码（slot 6）；示例返回 0x253545000...0000 → 密码 0x253545
web3.eth.getStorageAt('0x<合约地址>', 6).then(v => console.log(v));

// 2) 选目标区块 b（与 200000 互素）后反解 seed：s*b % 200000 == 12345
//    s = 12345 * modInverse(b, 200000) % 200000

// 3) 夺 owner 并重设 seed
// gacha.methods.changeOwner('0x25354500...00').send({from: attacker});
// gacha.methods.initSeed(s).send({from: attacker});

// 4) 等 block.number == b 时调用 pickUp()：result = seed*block.number % 200000 == 12345 → getItem = true
```

## 变体与关联

- 关联：[[blockchain-solidity-private-state-storage-read]]（private 存储可读的一般手法：动态 string 按 keccak256(slot) 拼接连续槽；本条是 bytes32 单槽口令可直接读出，并串起 changeOwner→initSeed 的完整夺权链）、[[blockchain-solidity-block-variable-seed-randomness-predict]]（区块公共变量当随机种子可预测的一般手法）、[[blockchain-solidity-chained-seed-bfs-blocknumber-sequence-attack-contract-nonce-flood]]（同一合约第二关：密码被改成 keccak256 哈希后再也拿不到明文，只能离线搜索未来区块号序列按链式 PRNG 预测）。
- 变体：若 `password` 存的是 `keccak256(abi.encodePacked(_password))` 且 `checkPassword` 仅做 true/false 比较，getStorageAt 只能拿到哈希——口令熵低时可离线字典/爆破，熵高则该路不通，需换其它突破点。
- 变体：owner 可改 seed 的其它形态——`setSeed`、`reseed`、`setRandom` 等只要 onlyOwner 可写且参与随机数即同型；seed 与 block.number 的运算不必是乘法，加/异或/取模同理（可控量 + 可预知量）。
- 边界：目标值须与可解性相容（这里 12345 与用到的逆元存在条件）；`player == msg.sender`、`lastHash` 同块限制需满足；若种子在每次开奖前被外部锁定/提交则本链不成立。

## 检测与防御

- 审计：grep `private` 状态变量是否被当秘密使用（口令、授权码）；grep `changeOwner`/`setOwner` 类函数是否仅靠 `if (password == _password)` 等值比较授权；grep onlyOwner 可改且参与随机数/判定的 state 变量（如 `initSeed`、`seed`）。
- 防御：不要把链上存储当秘密——授权改用 `msg.sender` 校验或链下签名（EIP-712）；随机数用 Chainlink VRF 或 commit-reveal；不要给 owner 留可随时重设的随机数种子；关键函数加时间锁/多签并监控异常 owner 变更。
- 检测：监控 `changeOwner`/`initSeed` 这类权限与参数重设事件，以及谁在重设后立刻在特定区块调用消费随机数的函数；同一地址先大量 getStorageAt 读槽再发起敏感交易的行为可作为线索。
