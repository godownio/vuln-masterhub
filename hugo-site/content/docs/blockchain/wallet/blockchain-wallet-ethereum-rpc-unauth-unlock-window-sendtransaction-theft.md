---
id: blockchain-wallet-ethereum-rpc-unauth-unlock-window-sendtransaction-theft
title: 以太坊节点 JSON-RPC 未鉴权暴露 + 解锁窗口「偷渡」：扫描端口调 eth_accounts 找账户，持续轮询 eth_sendTransaction，等用户解锁钱包的免密窗口转走全部余额
type: scenario
domain: blockchain
path: blockchain/wallet
technique: ethereum-rpc-unauth-unlock-window-sendtransaction-theft
tags:
- blockchain
- ethereum
- json-rpc
- rpc
- unauthenticated
- wallet
- eth_sendtransaction
- unlock-account
- fund-theft
- geth
- parity
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1469
  verified_at: '2026-12-21T10:34:58+08:00'
  notes: 已对照原文与 2 张截图核对；RPC 默认无鉴权、unlockAccount duration 为 nil 默认 300 秒 / 0 永久解锁、TimedUnlock 的 timeout>0 才起 expire 协程、eth_accounts/eth_getBalance/eth_sendTransaction 持续轮询、gas 0x55f0 与 value 0x112345fc212345000 均与原文及截图一致；原文未给受影响版本；dedup 复核与 DNS 重绑定卡为相关但触发载体不同，非同链重复
url: /docs/blockchain/wallet/blockchain-wallet-ethereum-rpc-unauth-unlock-window-sendtransaction-theft/
draft: false
kb_aliases:
- 以太坊偷渡漏洞
- Ethereum RPC 未鉴权盗币
- eth_sendTransaction 解锁窗口
- 以太坊 RPC 未授权转账
- personal_unlockAccount 解锁窗口
- Geth RPC 盗币
- Ethereum RPC smuggling
---

## 一句话结论

以太坊节点（Geth/Parity）的 JSON-RPC API 默认无鉴权，一旦 RPC 端口暴露到公网，任何人都能远程调用：先 `eth_accounts` 枚举节点管理的账户、按公开链上数据查余额，再持续对受害账户发送 `eth_sendTransaction`——只要用户在自己的钱包里输入密码临时解锁过账户（`personal_unlockAccount` 默认解锁 300 秒），攻击者在免密窗口内发出的转账就会立即成功，把余额转走；原文把这套「蹲解锁窗口」的手法称为以太坊「偷渡」漏洞。

## 原理

- 未鉴权的 RPC：以太坊最流行的节点程序（Geth/Parity）都提供 JSON-RPC API 供矿池、钱包等第三方对接，默认无需密码即可调用，官方 RPC API 也没有设置 RPC 密码的功能——RPC 端口一旦暴露在互联网，等同于把节点管理接口交出去。
- `eth_sendTransaction` 的前提是 from 账户处于解锁状态（节点内存里保存了解密后的私钥）。用户平时账户是锁着的；当用户使用钱包时，客户端会调用 `personal_unlockAccount`（原文引用 go-ethereum `internal/jsre/deps/api.go` 的 `UnlockAccount`）：`duration` 为 nil 时默认解锁 300 秒；`duration=0` 则是永久解锁，直到节点进程退出（`accounts/keystore/keystore.go` 的 `TimedUnlock`：`timeout > 0` 才起 expire 协程，`timeout <= 0` 用不带 abort 的 unlocked 结构）。
- 攻击者的「偷渡」：在没有密码的情况下预先构造好从受害地址转出全部余额的 `eth_sendTransaction`，不断重复发送；多数请求因账户锁定失败，但用户一旦解锁（哪怕只有 300 秒），排队的转账就会在窗口内成功——不需要服务器权限，也不需要 keystore 密码。
- 余额与金额：可用 `eth_getBalance` 或本地按公开账本数据计算；转账 gas 固定（原文 `0x55f0`），value 按余额调整（原文 `0x112345fc212345000` wei ≈ 19.76 ETH）。
- 该攻击依赖「RPC 默认无鉴权 + 解锁窗口」的设计组合，不是可打补丁的代码缺陷；原文称当时以太坊最新代码仍无针对性防护，早在 2016 年就有黑客利用暴露 RPC 的以太坊节点，且有安全团队公开过同类手法。
- 攻击链前段：全球端口扫描找以太坊 RPC，用 `eth_getBlockByNumber('last', false)` 看区块高度判断是否以太坊节点；即便节点是分叉币、高度不一致也不放弃。

## 触发条件

- 以太坊节点的 RPC 端口对外开放（公网可达）。
- RPC 无额外鉴权（未用 nginx 等做认证保护）。
- 节点已同步到网络最新区块高度（原文：否则无法在该节点转账）。
- 目标账户会在节点所在钱包中被用户临时解锁（用户使用钱包时输入密码）；`eth_accounts` 能列出节点管理的账户。

## 利用步骤

1. 端口扫描找到暴露的以太坊 JSON-RPC，用 `eth_getBlockByNumber('last', false)`（或 web3.py 的 `web3.eth.blockNumber`）确认。
2. `eth_accounts` 枚举节点上的账户。
3. `eth_getBalance`（或本地链上数据）查余额，挑有余额的地址。
4. 持续发送 `eth_sendTransaction`（from=受害地址，to=攻击者地址，gas 固定，value=余额），轮询余额变化并刷新金额；用户解锁钱包的窗口一出现，交易即成功、余额被转走。
5. 攻击者侧用 go-web3 等库高频调用，请求 User-Agent 常见「Go-http-client/1.1」，可作为流量特征。

## PoC

```json
{"jsonrpc":"2.0","id":2,"method":"eth_sendTransaction","params":[{"from":"<victim_address>","gas":"0x55f0","to":"<attacker_address>","value":"0x112345fc212345000"}]}
```

```python
# 快速测试：RPC 未鉴权能读到区块号即可能存在该问题
from web3 import Web3, HTTPProvider
web3 = Web3(HTTPProvider('http://<ip>:<port>'))
print(web3.eth.blockNumber)
```

```text
# value 单位是 wei（1 ETH = 10^18 wei）
0x112345fc212345000 = 19758522752314920960 wei ≈ 19.76 ETH
```

## 变体与关联

- 浏览器侧变体：DNS 重绑定让受害者浏览器以同源访问本机 8545 的 JSON-RPC，同样用 `eth_accounts`/`eth_sendTransaction` 转币：[[web-generic-cors-ethereum-geth-jsonrpc-dns-rebinding-steal-eth]]；Geth HTTP RPC 默认 CORS 放行任意 Origin：[[web-generic-cors-geth-http-rpc-default-cors-allow-all-origins]]。
- 同域相关：节点 RPC 暴露导致的 keystore 导出/离线破解：[[blockchain-wallet-node-rpc-export-unauth-keystore-disclosure]]；节点 RPC 参数校验缺失：[[blockchain-consensus-rpc-setminercoinbase-address-validation-missing]]。

## 检测与防御

- 检测：RPC 日志出现频繁的 `eth_sendTransaction`/`eth_getBalance`/`eth_accounts` 调用；大量来自同一来源的 JSON-RPC POST（User-Agent 如 "Go-http-client/1.1" 或空）；异常转账（from 为本节点账户、to 为陌生地址、gas 固定）与账户余额骤降；扫描器对 8545/8546 等 RPC 端口的探测。
- 防御：不要把 RPC 端口暴露公网；必须暴露时前置鉴权代理（如 nginx 认证）与 IP 白名单/防火墙；用 `--rpcapi` 限制暴露的 API 模块、不开放 personal 接口；用硬件钱包/离线签名，不把私钥托管给节点；及时升级节点程序并关注官方告警。
