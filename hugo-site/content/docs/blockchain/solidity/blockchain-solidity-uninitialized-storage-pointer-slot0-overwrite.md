---
id: blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite
title: Solidity 未初始化 storage 指针从 slot0 起写：结构体局部变量依次覆盖数组长度/head/owner 全局变量（BelluminarBank）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: uninitialized-storage-pointer-state-overwrite
tags:
- blockchain
- solidity
- ctf
- storage-overwrite
- integer-overflow
- access-control
- uninitialized-pointer
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V951
  verified_at: '2026-11-18T04:42:50+08:00'
  notes: 已对照原文与13张图核对：合约源码、storage 布局 slot0 balances/slot1 head/slot2 owner/slot3 secret、if 分支内声明 Investment storage investment 而 else 分支未初始化即写成员（0.4.x 函数级作用域）、两次 invest 后 balances[0..2].amount=31337/2/3（图09）、owner 变为攻击者/head=0/合约余额 31340（图07）、Taijie selfdestruct 注资 2 wei 后 31342（图10/11）、confiscate(2,0x...01) 后余额 0（图12/13）均一致。已修正卡内常量错误：原文 prose 写 2^256-3153600 有误（少一位 0），其给出的十进制数与图文实测均为 2^256-31536000（1 years=31,536,000 秒），卡内三处 3153600 已改为 31536000；并把『第一步后』改为『两次 invest 调用后』。注：原文部署参数文字（deposit_term/_secret）与图02/03 显示相反（实际 secret=0x...01、deposit_term=1000），卡内未引用该部署参数，不影响卡正确性。dedup 候选（数组长度下溢任意槽写、private storage 读取、delegatecall slot0）均不同根因/不同链，非重复；dup-scan.json 无本卡 pair。未复现。
url: /docs/blockchain/solidity/blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite/
draft: false
kb_aliases:
- 未初始化 storage 指针
- storage pointer 变量覆盖
- Investment storage investment 覆盖 owner
- BelluminarBank 整数溢出
---

## 一句话结论

Solidity 0.4.x 中，函数里声明结构体/数组类型的 `storage` 局部变量却没有赋值为某个状态变量的引用时，该指针默认指向 slot 0；对结构体成员的赋值会从 slot 0 开始按顺序写入，从而覆盖合约前面的全局变量。BelluminarBank 在 `invest()` 的 else 分支里用未初始化的 `Investment storage investment` 写入 `amount/deposit_term/owner`，依次覆写 `balances`（数组长度）、`head` 与 `owner`，把调用者变成合约所有者并控制遍历起点；再配合 `deposit_term + 1 years` 整数上溢为 0 绕过时间锁，最后调用 `confiscate()` 取走合约全部余额。

## 原理

- Solidity 状态变量按声明顺序从 slot 0 开始存储；动态数组在自身 slot 中存长度，元素数据位于 `keccak256(slot)` 开始的区域。结构体成员则从所引用槽位起连续占用（每成员一个 slot）。
- `Investment storage investment = balances[account];` 只写在 `if (account >= head && account < balances.length)` 分支里；else 分支直接在未赋值的 `investment` 上写成员。Solidity 0.4.x 对未初始化的 storage 引用不做强制报错，它指向 slot 0，于是：
  - `investment.amount = msg.value` → slot 0，即 `balances` 数组长度；
  - `investment.deposit_term = deposit_term` → slot 1，即 `head`；
  - `investment.owner = msg.sender` → slot 2，即 `owner`。
- 数组长度与 amount 存在别名联动：第一次 invest 时 `balances.length` 原为 1，写入 `amount=1` 后长度仍 1，随后 `balances.push(investment)` 使长度变 2，而 `amount` 读同一槽也变成 2（实际只转了 1 wei）；第二次以 2 wei 进入同样循环后账目 amount 变为 3。账目比合约实际余额多出 2 wei，需要用自毁合约强制转入 2 wei 来抹平。
- 时间锁绕过：`require(deposit_term >= balances[balances.length - 1].deposit_term + 1 years)` 中 `deposit_term` 由攻击者控制，取 `2^256 - 31536000`（即 `2^256 - 1 years`，years=31536000 秒）使加法上溢为 0，条件恒成立；第二次传 `deposit_term=0` 把 `head` 还原为 0，使 `confiscate()` 的 `for (i = head; i <= account; i++)` 能遍历到全部记录。
- 权限绕过：owner 被覆盖为攻击者地址后，`confiscate()` 的 `require(msg.sender == owner)` 通过；`secret` 尽管是 `private`，仍存在链上 storage[3]，用 `eth_getStorageAt` 直接读取即可满足 `require(secret == _secret)`。
- 最终 `confiscate()` 累加 `balances[head..account]` 的 amount 并 `transfer` 给调用者，合约余额清零。

## 触发条件

1. 合约使用 Solidity 0.4.x（0.5.0 起未初始化 storage 指针是编译错误），且函数中存在未初始化即写入的 `storage` 结构体/数组局部变量。
2. 结构体成员写入恰好覆盖到与权限/控制流相关的状态变量（如 owner、数组长度、索引）。
3. 合约存在将全部余额转出的函数，且其前置条件可被上述覆盖与整数溢出满足。
4. 攻击者能调用含缺陷分支的函数（通常无权限限制）。

## 利用步骤

1. 确认目标合约编译版本为 0.4.x，审计 `X storage y;` 未初始化即写成员的代码路径，对照状态变量声明顺序推算覆盖的 slot。
2. 读敏感槽位：`eth_getStorageAt(contract, 0x3)` 取 `secret`（private 不代表保密）。
3. 第一次 `invest(account=1, deposit_term=115792089237316195423570985008687907853269984665640564039457584007913098103936)`，附带 1 wei：覆盖 owner=攻击者、head=巨大值、触发时间比较加法上溢。
4. 第二次 `invest(account=2, deposit_term=0)`，附带 2 wei：head 归零、数组长度与账目联动变为 3 条。
5. 账目比合约余额多 2 wei，部署含 `selfdestruct(target)` 的合约并附带 2 wei 自毁，强制把差额转入目标。
6. 调用 `confiscate(account=2, _secret=读到的 secret)`，`transfer` 走全部余额，合约余额归零。

## PoC

```text
# 1) 读取 private 的 secret（storage slot 3）
eth_getStorageAt(0xBank, "0x3")
=> 0x00000000000000000000000000000001

# 2) 第一次 invest：覆盖 owner/head，触发 +1 years 上溢
invest(account=1,
       deposit_term=115792089237316195423570985008687907853269984665640564039457584007913098103936)
       value=1 wei
#    = 2^256 - 31536000，deposit_term + 31536000 ≡ 0 (mod 2^256)

# 3) 第二次 invest：head 归零，balances.length/amount 联动为 3
invest(account=2, deposit_term=0) value=2 wei

# 4) 自毁合约强制注入 2 wei，抹平账目与真实余额差额
contract Taijie { function taijie() public { selfdestruct(0xBank); } }

# 5) confiscate 取走全部余额（secret 用步骤 1 读到的值）
confiscate(account=2, _secret=0x00000000000000000000000000000001)
```

实测结果：两次 invest 调用后 owner 变为攻击者、合约余额 31340 wei；强制注资后余额 31342 wei；`confiscate(2, secret)` 后合约余额 0 Ether。

## 变体与关联

- 同一根因的其他形态：未初始化 storage 指针指向 slot0 覆盖数组长度后可配合任意下标写全存储（与“动态数组长度下溢任意槽写”殊途同归）；未初始化的 storage 数组写入也会从 slot0 开始。
- 时间比较/期限校验中的 `+ 1 years` 溢出属于 unchecked arithmetic；Solidity <0.8 或未用 SafeMath 的加法都可能上溢为 0，绕过“必须等待 N 年”之类的锁定期。
- `private` 状态变量链上可见，可直接按 slot 读取（secret/密码/commitment 前置值）。
- `selfdestruct` 可强制向任意合约注资，用于污染 `address(this).balance` 相关记账或补平账目差额。
- 关联通用手法：变量覆盖（storage collision）、整数溢出、权限变量布局。

## 检测与防御

- 升级到 Solidity >=0.5（未初始化 storage 指针直接编译错误），或显式使用 `memory`；审查所有 `storage` 局部变量必须赋值为具体状态变量引用。
- 使用 Solidity >=0.8 的内置溢出检查或 SafeMath 处理所有时间/余额加法，期限比较改用 `deposit_term` 与当前时间的饱和运算，避免 `+ 1 years` 上溢。
- 敏感变量不要依赖 `private` 保密：用哈希承诺或链下保存；权限变量与可写数据结构分离，避免布局相邻被覆盖。
- 审计与监控：关注接近 `2^256 - 31536000` 的巨额 deposit_term、无限制的 invest 调用、异常 selfdestruct 注资与随后的 confiscate 提款。
