---
id: blockchain-solidity-eos-inline-action-revert-rollback-and-prng-predict
title: EOS.IO 赌博合约交易回滚攻击与伪随机数预测：inline action 先 bet 后校验，输则抛异常回滚整笔交易；或反编译 PRNG 同交易算号下注
type: scenario
domain: blockchain
path: blockchain/solidity
technique: eos-inline-action-revert-rollback-prng-predict
tags:
- blockchain
- eos
- eosio
- smart-contract
- revert
- inline-action
- prng
- gambling
- rollback
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T05:07:24+08:00'
  notes: 已对照原文 EOS 段核对：inline action 回滚攻击（bet 后校验 win、输则抛异常整笔回滚）与伪随机数预测两法、eosio.code 权限、cleos 部署/调用流程、win>=10 后 sendmail 要 flag 与原文一致；原文未给合约源码与 PRNG 算法，confidence low 合理，cleos 命令中的账户/公钥已占位符化。未本机复跑。
url: /docs/blockchain/solidity/blockchain-solidity-eos-inline-action-revert-rollback-and-prng-predict/
draft: false
kb_aliases:
- EOS 交易回滚攻击
- EOS 回滚攻击 耍赖
- EOS inline action 回滚
- EOS 赌博合约 伪随机数预测
- eosio.code 权限 inline action
- EOS 猜数字 回滚
---

## 一句话结论

EOS.IO 赌博合约的 `bet` action 在一笔交易内完成猜数字并更新用户表 win/lost 计数；攻击者部署自己的合约并给账号加 `eosio.code` 授权，用 inline action 先调用目标 `bet` 猜数字、再在交易内检查自己 win 是否 +1：赢了正常结束、输了抛异常使整笔交易连同 bet 结果和计数一起回滚（俗称“耍赖”式交易回滚攻击），重复调用到 win≥10 后调 `sendmail` 领 flag；第二种方法：反编译合约得到伪随机数算法，在同一交易里先算出将要产生的随机数再调 `bet`（伪随机数预测）。

## 原理

- **EOS 交易原子性**：一笔 transaction 内所有 action（含 inline action 派生出来的）要么都成功要么整体回滚；任一 action 抛异常（`eosio::check`/`assert` 失败）就回滚整笔交易状态——包括 `bet` 的扣款/输赢和 users 表的 win/lost 计数。于是“输了就回滚”等于让结果只保留赢局。
- **inline action 实现先下注后判定**：攻击合约在一次 `makebet` 里：
  1. 用 `action(permission_level{get_self(), "eosio.code"_n}, target_contract, "bet"_n, ...).send()` 发 inline action 调用目标赌博合约；
  2. 继续读取状态（自己的 win 计数）判断刚才是否赢；
  3. 没赢则 throw → 整个交易回滚，重试直到赢。
  这要求给攻击账号的 active 权限附加 `eosio.code` 授权（`cleos set account permission ... eosio.code`），否则 inline action 无权限。
- **伪随机数预测（方法二）**：若合约的“随机数”由可预测的链上量（时间/区块信息等）导出，反编译得到算法后在攻击合约里按同一算法算出一致随机数，再用它调用 `bet`，无需回滚也能必赢。
- **领奖**：win 次数达标后调用目标合约的 `sendmail`（参数为账号、邮箱）领取 flag。

## 触发条件

- 目标 EOS.IO 合约（`bet`/`sendmail` 等 action），单笔交易内结算，且允许任意账号调用。
- 攻击者账号可部署自定义合约并被授予 `eosio.code` 权限。
- 目标 PRNG 可预测（方法二）或结果在交易内可观察（方法一）。

## 利用步骤

1. 观察目标合约：`bet` 在一笔交易内完成猜数字，赢则 users.win+1，输则 users.lost+1。
2. 授 `eosio.code` 权限，编译并部署攻击合约（方法一：inline action 猜数字→检查 win→输则抛异常回滚）。
3. （或方法二）反编译目标合约得到 PRNG 算法，攻击合约同交易算随机数后调 `bet`。
4. 多次调用 `makebet` 直到 win≥10，再调 `sendmail` 要 flag。

## PoC

原文 cleos 命令（合约账户/目标合约名换成占位符）：

```bash
# 给账号 active 权限加 eosio.code 授权
cleos set account permission <acct> active '{"threshold": 1,"keys": [{"key": "<pubkey>","weight": 1}],"accounts":[{"permission":{"actor":"<acct>","permission":"eosio.code"},"weight":1}]}' owner -p <acct>@owner
# 编译部署攻击合约
eosio-cpp -o attack4.wasm attack4.cpp
cleos set contract <acct> . -p <acct>@active
# 多次调用直到 win>=10
cleos push action <acct> makebet '[]' -p <acct>@active
# 请求发送 flag
cleos push action <target> sendmail '["<acct>", "xxxx@qq.com"]' -p <acct>@active
```

## 变体与关联

- **同思想（EVM）**：[[blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage]]（低层 call + require 失败只回滚调用帧 + 奖金复投）；本条是 EOS inline action + 整笔交易回滚。
- **变体**：伪随机数预测不依赖回滚；也可结合 `delegatebw`/资源问题测试。
- **边界**：原文仅给思路与 cleos 命令，未给出合约源码与具体 PRNG 算法，confidence 低。

## 检测与防御

- 合约不要把“下注→结算→可读取结果”放在可被外部合约同交易观察的路径；用 commit-reveal 或可信 VRF 提供随机数。
- 不要允许任意合约账号引用 `eosio.code` 权限；限制 action 调用者。
- 检测：同一账号高频 `makebet` 交易、大量 failed transaction（回滚）、win 计数短时间内快速增长。
