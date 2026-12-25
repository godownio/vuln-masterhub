---
id: blockchain-solidity-timestamp-dependence-miner-tamper
title: 智能合约时间戳依赖：矿工在 900 秒合法窗口内调整 block.timestamp，使 now 相关 require 通过或操纵时间戳抽奖结果
type: scenario
domain: blockchain
path: blockchain/solidity
technique: timestamp-dependence-miner-tamper
tags:
- blockchain
- ethereum
- solidity
- smart-contract
- timestamp
- block-timestamp
- miner
- timestamp-dependence
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T22:44:40+08:00'
  notes: 已对照原文核对：时间戳 900 秒窗口、require(now>999999) 示例与抽奖幸运数字描述均与原文一致；原文未给受影响版本，affected_versions 为空正确；原文无本地图片（内嵌远程图未查看，不影响结论）。
url: /docs/blockchain/solidity/blockchain-solidity-timestamp-dependence-miner-tamper/
draft: false
kb_aliases:
- 时间戳依赖
- timestamp dependence
- block.timestamp 矿工篡改
- now 条件绕过
- 矿工时间戳操纵
- 时间戳抽奖预测
---

## 一句话结论

智能合约若用 `now`/`block.timestamp` 做条件判断（如 `require(now > 999999)`）或参与生成开奖“幸运数字”，执行结果就部分落到出块矿工手里：以太坊只要求新区块时间戳大于父区块且差值小于 900 秒，矿工可在该合法窗口内挑选对自己有利的时间戳出块，使时间门槛条件成立后调用转账/领奖函数，或预先试不同时间戳算出“幸运数字”把奖品发给自己想给的地址。

## 原理

- **时间戳可由矿工在合法范围内调整**：以太坊规则下，矿工处理新区块时，若新区块时间戳大于上一区块、且两者之差小于 900 秒，该时间戳即合法。也就是说时间戳由出块者写入，没有不可篡改的外部时钟约束，同一父区块之后的一段时间内矿工都能选择写入哪个合法值。
- **时间戳依赖（timestamp dependence）**：智能合约的执行依赖当前区块的时间戳，时间戳不同则执行结果不同。原文列举的三类典型依赖：用时间戳调用随机性函数、按时间戳锁定一段时间资金、按时间变化的条件语句。
- **获利路径 1（条件型）**：合约写成 `require(now > 999999 && neverPlayed == true); neverPlayed = false; msg.sender.transfer(999 ether);` 这类时间门槛。门槛未到则普通用户无法通过；矿工可在自己打包的区块里把 timestamp 调到满足条件的值，并在同一笔交易中调用 `play()`，走到 `msg.sender.transfer(999 ether)` 领走 999 ether。若到期解锁/过期领取这类条件只剩“时间”一道门，矿工同样能把时间戳选在对自己有利的一侧。
- **获利路径 2（抽奖型）**：合约用“当前时间戳 + 若干变量”计算一个“幸运数字”，再把该数字与官方提出的数字比较决定奖品归属。矿工在挖矿/打包时可以提前尝试不同的候选时间戳，算出能让指定地址中奖的“幸运数字”，再按这个时间戳出块，从而把奖品送给自己想给的获奖者。
- **为什么成立**：时间戳的写入权在出块者手里，合法区间相对父区块仍有数百秒自由度，合约逻辑对 `now` 越敏感，结果就越受出块者控制；链上也不存在一个不可被出块者影响的“当前时间”信号来兜底。原文的检测思路也印证这一点：时间通常用于条件判断或随机数生成，编程时应用不可更改的属性（如 block index）替代时间戳。

## 触发条件

- 目标合约的控制流或结果由 `now`/`block.timestamp`（或以其为输入的计算，如解锁时间判断、开奖幸运数字、随机数）决定。
- 存在可获利的动作：时间条件满足后可转账/领取较大额 ETH（原文例为 `msg.sender.transfer(999 ether)`），或时间戳参与决定奖品/资产归属。
- 攻击者能控制或影响出块时间戳：本身是矿工/出块者，或能与按指定时间戳打包交易的出块者协作。
- 所需“有利时间戳”能落在合法窗口内：大于父区块时间戳且差值小于 900 秒（不满足时可等待区块推进到阈值附近，再在窗口内挑选）。

## 利用步骤

1. 审计目标合约：搜索 `now`、`block.timestamp` 出现在 `require`/`if` 条件、时间锁/解锁判断，或“幸运数字”/随机数/开奖判定公式中的位置。
2. 评估收益：条件型看时间门槛通过后触发的转账/解锁金额；抽奖型看奖品与“幸运数字”计算公式。
3. 条件型：计算满足 `require` 所需的最小时间戳；在父区块时间戳 + 900 秒窗口内选择该时间戳出块，并在该区块中打包调用 `play()` 等领奖交易（如原文 `require(now > 999999 && neverPlayed == true)` → `msg.sender.transfer(999 ether)`）。
4. 抽奖型：针对 `f(timestamp, vars)` 的“幸运数字”公式，用不同候选时间戳离线穷举，找出让指定受益地址中奖的 timestamp；再按该时间戳出块并让抽奖交易/获奖地址落在结果上。
5. 验证：在本地测试链上把区块 `timestamp` 调到目标值模拟执行，确认条件通过、结果符合预期。

## PoC

原文只给出一个时间戳门槛合约片段，无完整攻击 PoC：

```solidity
// 时间门槛示例：是否可领取取决于 now
function play() public {
    require(now > 999999 && neverPlayed == true);
    neverPlayed = false;
    msg.sender.transfer(999 ether);
}
```

概念性利用（示意，非原文 PoC）：

```solidity
// 出块者预先选定本块 timestamp（需满足 parent.timestamp < ts < parent.timestamp + 900）
// 当窗口内存在 ts > 999999 时，在该时间戳区块内调用 play()
interface IPlay { function play() external; }

contract MinerExec {
    function go(address target) external {
        require(block.timestamp > 999999); // 出块者按选定 timestamp 打包本交易
        IPlay(target).play();
    }
}

// 抽奖型：离线枚举 ts，找到使 f(ts, vars) 等于目标幸运数字的 ts，
// 再由出块者按该 ts 出块打包抽奖交易
```

## 变体与关联

- [[blockchain-solidity-block-variable-seed-randomness-predict]]（`block.timestamp` 等区块公共变量被当随机数种子时，普通攻击合约可在同一交易内读同值预测；本卡侧重矿工主动设定/微调时间戳来满足条件或挑选结果）。
- [[blockchain-solidity-blockhash-prev-block-randomness-predict]]、[[blockchain-solidity-ggbank-goodluck-blocknumber-keccak-predict-race-address-pattern]]（时间/区块号类链上公开变量参与结果判定的预测面）。
- [[blockchain-solidity-locktime-add-overflow-bypass]]（时间锁条件被算术绕过；本卡是矿工直接操纵时间戳满足时间条件）。
- 变体：按时间戳锁定资金的“到期解锁”逻辑——到期前后由出块者挑选 timestamp，可能被提前或延迟触发；用时间戳生成“幸运数字”或胜负判定的抽奖合约（原文抽奖例）。

## 检测与防御

- 符号执行/静态审计：为时间戳变量（`now`/`block.timestamp`）设置特殊符号，检测是否存在依赖该符号的路径；工程上可直接 grep `now`、`block.timestamp` 出现在 `require`/`if`/取模/哈希/随机数逻辑中的位置。
- 编程时用不可更改的属性替代时间戳（原文建议，如 block index）；注意区块高度等区块字段同样是链上公开、可被出块者有限影响的值，涉及资产归属的安全敏感判定应改用不可操纵的外部信号（VRF、commit-reveal 等）。
- 避免将时间戳用于抽奖、随机数或奖品归属；时间门槛类业务应对数分钟量级的时间偏移做冗余容忍，或拆开“弹一下时间戳即可直接获利”的资产路径。
