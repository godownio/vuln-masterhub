---
id: blockchain-solidity-safemath-assert-commented-noop-underflow-mint
title: SafeMath 库内 assert 被注释成空壳：transfer/transferFrom 依赖 sub() 抛异常的余额检查失效，授权额度比余额多 1 即触发下溢增发
type: scenario
domain: blockchain
path: blockchain/solidity
technique: safemath-assert-commented-noop-underflow-transfer-mint
tags:
- blockchain
- solidity
- integer-underflow
- safemath
- erc20
- token
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1348
  verified_at: '2026-12-17T06:28:26+08:00'
  notes: 已对照原文全文核对（原文 images 列表为空，正文图片为 jianshu 外链未随文抓取，无本地图可读）：BasicToken.transfer 无余额显式检查、StandardToken.transferFrom 仅有注释 Check is not needed because sub will already throw、approve 带 (value!=0 && allowed!=0) throw、submitTokens 的 tokens=msg.value.mul(PRICE).div(1 ether) 且 PRICE=300000、1 ether 得 300000 UCN、approve 0x4b08... 300001、transferFrom(0x1472...,0x4b08...,300001) 后 0x1472 余额下溢为 2^256-1，均与原文一致；原文明确说“用于检查溢出的关键函数被注释掉”，SafeMath 空壳描述有原文依据（具体注释行以原文图片为准）；原文无 CVE、未明确写受影响版本（示例为 0.4 语法 var/throw），未设 affected_versions 正确。dedup 唯一 related 候选为“未用 SafeMath 且缺 allowance 检查”的 transferFrom 下溢，与本卡 SafeMath 空壳+approve(余额+1)+余额下溢根因/触发不同，非同一条链，dedup_review 成立；dup-scan.json 未涉及本卡。domain=blockchain 与 path 首段一致，无 CTF/比赛名、无 sources/source_url。
url: /docs/blockchain/solidity/blockchain-solidity-safemath-assert-commented-noop-underflow-mint/
draft: false
kb_aliases:
- SafeMath 被注释
- SafeMath 失效
- SafeMath 空壳
- UCN 溢出
- SaveUNICOINs 溢出
- sub 不抛异常下溢增发
---

## 一句话结论

UCN（SaveUNICOINs）合约里 `using SafeMath for uint256` 看似安全，但 SafeMath 库中 `sub/add/mul` 的 `assert` 检查被注释掉，`sub` 退化为普通减法；`transfer`/`transferFrom` 又没有显式余额校验、只靠注释里那句“sub will already throw”——于是持 300000 UCN 的账户 A 给 B 授权 300001（比余额多 1），B 调 `transferFrom(A, B, 300001)` 时 allowance 扣减正常，`balances[A] = 300000 - 300001` 下溢成 `2^256-1`，同时 `balances[B] += 300001`，两个账户凭空获得巨额/新增代币。

## 原理

- **SafeMath 空壳**：合约引入 SafeMath 并用 `.sub()`/`.add()` 调用来“防溢出”，但库函数体内的 `assert` 被注释掉，等价于普通算术：
  ```solidity
  function sub(uint256 a, uint256 b) internal constant returns (uint256) {
      // assert(b <= a);
      return a - b;
  }
  function add(uint256 a, uint256 b) internal constant returns (uint256) {
      uint256 c = a + b;
      // assert(c >= a);
      return c;
  }
  ```
  “引入了 SafeMath ≠ SafeMath 生效”。
- **transfer 无余额检查**：
  ```solidity
  function transfer(address _to, uint256 _value) {
      balances[msg.sender] = balances[msg.sender].sub(_value);
      balances[_to] = balances[_to].add(_value);
      Transfer(msg.sender, _to, _value);
  }
  ```
  注释说明作者默认 SafeMath.sub 会 throw，所以没写 `require(balances[msg.sender] >= _value)`；sub 不再 throw 后，余额不足也能转账并下溢。
- **transferFrom 同理（原文实测点）**：
  ```solidity
  function transferFrom(address _from, address _to, uint256 _value) {
      var _allowance = allowed[_from][msg.sender];
      // Check is not needed because sub(_allowance, _value) will already throw if this condition is not met
      balances[_to] = balances[_to].add(_value);
      balances[_from] = balances[_from].sub(_value);
      allowed[_from][msg.sender] = _allowance.sub(_value);
      Transfer(_from, _to, _value);
  }
  ```
  挑一个 `_value <= allowance` 但 `_value > balances[_from]` 的值：allowance 扣减正常，`balances[_from]` 下溢。`approve` 是抄来的 ERC20 模板（带 `if ((_value != 0) && (allowed[msg.sender][_spender] != 0)) throw;` 归零防 race），不影响此链。
- **数字对账**：`submitTokens` 中 `tokens = msg.value.mul(PRICE).div(1 ether)`，PRICE=300000 → 入 1 ether 得 300000 UCN；A `approve(B, 300001)` 后 B `transferFrom(A, B, 300001)` → `balances[A] = 300000 - 300001 = 2^256 - 1`（115792089237316195423570985008687907853269984665640564039457584007913129639935），B 余额 +300001。
- **面**：同一合约所有 `.sub()`/`.add()` 处（`feedUnicorn`、`addMessageToQueue` 等）同样无检查，可按需选择利用点。

## 触发条件

- Solidity 0.4.x（原文代码用 `var`/`throw`/`constant` 语法）。
- 合约使用 SafeMath 但库体内 `assert` 被注释/改坏；transfer/transferFrom 没有显式 `require(balances[msg.sender] >= _value)` / `require(allowed[...] >= _value)`，仅依赖 `.sub()` 抛异常。
- 攻击者可控制两个账户：A 持有至少 1 枚代币并能发起 `approve`，B 为被授权者。

## 利用步骤

1. 审计 SafeMath 库源码，发现 `assert` 被注释；检查 transfer/transferFrom 是否无显式余额检查。
2. 账户 A 通过 `submitTokens` 等用 1 ether 买入得到 300000 UCN。
3. A 调 `approve(B, 300001)`（额度 = 余额 + 1）。
4. B 调 `transferFrom(A, B, 300001)`：allowance 300001-300001=0 正常；`balances[A] = 300000 - 300001` 下溢为 2^256-1；`balances[B] += 300001`。
5. 查 `balanceOf(A)` 为 `115792089237316195423570985008687907853269984665640564039457584007913129639935`，目的达成；其后可用 `transfer` 把下溢余额转出等。

## PoC

```solidity
// 被注释掉检查的 SafeMath（原文合约行为等价）
function sub(uint256 a, uint256 b) internal constant returns (uint256) {
    // assert(b <= a);
    return a - b;
}

// 实验（原文 Remix 部署后）：
// A = 0x14723a09acff6d2a60dcdf7aa4aff308fddc160c，submitTokens 传 1 ether 得 300000 UCN
// A: approve(0x4b0897b0513fdc7c541b6d9d7e929c4e5364d2db, 300001)
// B: transferFrom("0x14723a09acff6d2a60dcdf7aa4aff308fddc160c",
//                 "0x4b0897b0513fdc7c541b6d9d7e929c4e5364d2db", 300001)
// => balances[0x1472...c160c] = 2^256 - 1
```
（原文在 Remix 中实测；未复跑。）

## 变体与关联

- 关联：[[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]（无 SafeMath/关键处漏用 SafeMath 的加/乘上溢与循环下溢）、[[blockchain-solidity-transfer-underflow-balance-wrap]]（transfer 里 `require(balance - value >= 0)` 恒真型下溢）、[[blockchain-solidity-transferfrom-missing-allowance-check-underflow]]（transferFrom 缺 allowance 检查的下溢）。
- 变体：SafeMath 的 assert 被注释/写错（如恒真）、条件写反；或库函数在 0.4.x 里用 `assert` 而 0.8 前 `unchecked` 块绕过。
- 检测/审计要点：审计时直接读 SafeMath 实现而不是只看 `using SafeMath`；核对每个 `.sub()`/`.add()` 处是否有独立 `require`。

## 检测与防御

- 转账函数写显式检查：`require(balances[msg.sender] >= _value); require(allowed[_from][msg.sender] >= _value);`。
- 使用经审计的 OpenZeppelin SafeMath 并检查库体未被改动；升级 Solidity 0.8+（内建溢出检查）。
- 检测：监控余额异常接近 2^256 的账户与 `Transfer` 事件中 `value > balance` 的转账。
