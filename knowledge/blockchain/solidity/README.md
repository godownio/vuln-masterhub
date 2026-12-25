# Solidity

## 这层是什么

重入、整数、权限、代理与编译器问题。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [ABI 动态数组长度字段伪造：只校验 length 的门槛可用超大长度通过而无需真实元素数据](blockchain-solidity-abi-dynamic-array-forged-length-check-bypass.md) | verified | high | 2026-12-14 |
| [blockhash(block.number) 恒为 0：把“当前区块哈希”当随机数的合约结果退化为公开输入的确定函数（deal() %52 洗牌可预测）](blockchain-solidity-blockhash-current-block-zero-misuse.md) | verified | high | 2026-12-15 |
| [blockhash(block.number-1) 当随机数可同交易预测：攻击合约先算好硬币正反面再调 flip，连胜 10 次](blockchain-solidity-blockhash-prev-block-randomness-predict.md) | verified | high | 2026-11-16 |
| [CREATE 地址预计算 + 公开 selfdestruct：由创建者地址与 nonce 找回丢失合约并销毁取走余额](blockchain-solidity-create-address-precompute-public-selfdestruct.md) | verified | high | 2026-11-07 |
| [CVE-2018-10705：继承的 Owned.setOwner 未加 onlyOwner，任意账户改 owner 夺取 AURA 代币控制权，unlockToken + uploadBalances 给自己增发余额](blockchain-solidity-cve-2018-10705-unprotected-setowner-owner-takeover.md) | verified | high | 2026-12-15 |
| [CVE-2018-11329（ceoAnyone）：EtherCartel 合约把设置 ceoAddress 的构造函数式函数写成 public 普通函数 DrugDealer()，任何人调用成为 ceo 并把 sellDrugs/buyDrugs 手续费转给自己](blockchain-solidity-cve-2018-11329-public-ceo-setter-drugdealer-fee-theft.md) | verified | high | 2026-12-15 |
| [CVE-2018-12454 抽奖合约 PRNG 预测：getStorageAt 读合约 storage 中的链式 curhash，同块重算中奖下标，revert 不中奖交易重试到自己中奖](blockchain-solidity-cve-2018-12454-guess-lottery-curhash-storage-predict-revert.md) | verified | high | 2026-12-16 |
| [EOS.IO 赌博合约交易回滚攻击与伪随机数预测：inline action 先 bet 后校验，输则抛异常回滚整笔交易；或反编译 PRNG 同交易算号下注](blockchain-solidity-eos-inline-action-revert-rollback-and-prng-predict.md) | verified | low | 2026-12-15 |
| [ERC-721 回调重入制造 prevOwner/owner 错位：redeem 利息按 owner 计算却扣款 prevOwner（余额 0），无限领取奖励](blockchain-solidity-erc721-callback-prevowner-owner-mismatch-redeem.md) | verified | high | 2026-12-11 |
| [ERC1155 batchReceive 空数组即入验证者名单 + newThreshold uint256→uint96 截断使门槛归零 + 空 signatures 跳过循环取空桥合约](blockchain-solidity-erc1155-empty-batch-validator-uint96-threshold-truncation.md) | verified | medium | 2026-12-11 |
| [ERC20 approve 事务顺序依赖（条件竞争）：改额度交易被 transferFrom 抢跑，spender 先用旧额度 N 再拿新额度 M，合计 N+M](blockchain-solidity-erc20-approve-transaction-ordering-race.md) | verified | medium | 2026-12-17 |
| [ERC20 burn(address _from) 的 _from 参数可控：owner 可任意销毁用户代币的"中级后门"](blockchain-solidity-erc20-burn-from-param-owner-backdoor.md) | verified | high | 2026-11-11 |
| [ERC20 burnFrom 只校验不扣减 allowance：被授权者可反复销毁授权账户代币直至清零（XBLToken 实例）](blockchain-solidity-erc20-burnfrom-allowance-not-deducted.md) | verified | high | 2026-11-17 |
| [ERC20 transfer 内嵌首次交互空投 initialize：批量 new 临时合约地址各领一份空投并即时转账归集](blockchain-solidity-transfer-initialize-auto-airdrop-new-contract-sybil-farm.md) | verified | high | 2026-12-18 |
| [ERC20 transferFrom 余额检查用 msg.sender 而扣减 _from：小额授权触发 _from 余额下溢，凭空铸出 2^256 代币](blockchain-solidity-transferfrom-check-update-mismatch-underflow.md) | verified | high | 2026-11-11 |
| [ERC20 transferFrom 授权检查与扣减 key 不一致：allowance 永不消耗，被授权者可反复转走授权人全部余额](blockchain-solidity-transferfrom-allowance-key-mismatch-drain.md) | verified | high | 2026-11-17 |
| [ERC20 transferFrom 比较符写反叠加回绕条件取反：传 _value = 2^256 - k 使 += 上溢、-= 下溢，无授权窃走他账户余额（CVE-2018-10468 / CVE-2018-11411）](blockchain-solidity-transferfrom-inverted-check-overflow-wrap-steal.md) | verified | high | 2026-12-16 |
| [ERC20 transferFrom 缺少 allowance 前置校验：allowed 映射 0-value 下溢成巨额授权，可转走任意账户代币](blockchain-solidity-transferfrom-missing-allowance-check-underflow.md) | verified | high | 2026-11-11 |
| [ERC20 时间锁只加在 transfer：approve 自我授权后走未加锁的 transferFrom，绕过 player 持仓锁仓](blockchain-solidity-erc20-transfer-timelock-transferfrom-bypass.md) | verified | high | 2026-11-15 |
| [ERC20 购买函数循环内重复校验 msg.value 却不扣费、按当前余额+1 铸币：1 ether 指数增发绕过持有量阈值](blockchain-solidity-buy-nft-loop-msgvalue-not-consumed-balance-based-mint.md) | verified | medium | 2026-11-11 |
| [EthConnectPonzi 庞氏代币 sell() 扣错账户下溢：transferFrom 的 _to 填合约地址时进入 sell(_value) 却扣 msg.sender（被授权者 B）的 balanceOfOld 而非 _from，B 余额从 0 下溢成 2^256-1](blockchain-solidity-ethconnectponzi-transferfrom-sell-msgsender-underflow.md) | verified | high | 2026-12-17 |
| [EVM delegatecall 沙箱按「代码字节」黑名单封 opcode：CREATE2(0xF5) 漏网 + 动态数组槽偏移 write-what-where 改 owners，成为 owner 后 delegatecall 手写汇编合约提权](blockchain-solidity-delegatecall-sandbox-opcode-byte-blacklist-bypass-create2-storage-write-owner.md) | verified | medium | 2026-12-15 |
| [EVM 反汇编手工栈推演：从 selector 分发到递归循环还原 Solidity 函数逻辑](blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery.md) | verified | high | 2026-11-18 |
| [EVM 手动栈机合约的 ROP：memory[0x100] 栈指针 + CALLDATACOPY 把 calldata 拷进栈区覆盖栈帧/返回地址，伪造 set_impl 调用写 storage[0x20]=自己地址，die() selfdestruct 拿款](blockchain-solidity-evm-manual-stack-rop-memory-0x100-copydata-overwrite-set-impl-storage-die.md) | verified | medium | 2026-12-15 |
| [EVM 猜谜蜜罐合约识别：幌子 Start 交易 + 隐藏 New 内部调用 + 管理员抢跑改哈希](blockchain-solidity-evm-guess-honeypot-detection.md) | verified | high | 2026-11-06 |
| [EVM 调用深度上限 1024 递归耗尽：攻击合约自递归 1023 层后调用目标 sendether，使 send 因深度限制失败而合约未检查返回值仍认为已付款（旧 EVM）](blockchain-solidity-evm-call-depth-1024-recursion-send-fail.md) | verified | medium | 2026-12-19 |
| [extcodesize 合约地址检测在构造期失效：攻击合约在 constructor 中调用目标，绕过 isContract/禁止合约参与校验](blockchain-solidity-extcodesize-constructor-iscontract-bypass.md) | verified | high | 2026-11-11 |
| [fallback 直接 delegatecall(msg.data) 直通库函数：调用 pwn() 选择器在代理上下文覆写 slot0 owner](blockchain-solidity-fallback-delegatecall-storage-collision-owner-hijack.md) | verified | high | 2026-11-09 |
| [Gas 堵塞攻击（Block Stuffing）锁定最后买家：用高 gas price、以 assert/INVALID 耗尽全部 gas 的失败交易占满区块，排挤竞争交易并赢走 Fomo3D 奖池](blockchain-solidity-gas-block-stuffing-assert-fail-fomo3d-last-buyer.md) | verified | high | 2026-12-18 |
| [Gatekeeper One 三重门绕过：中间合约满足 msg.sender != tx.origin、爆破 gas 使 gasleft()%8191==0、按 uint 截断规则构造 bytes8 key](blockchain-solidity-gatekeeper-one-txorigin-gasleft-typecheck-bypass.md) | verified | high | 2026-11-15 |
| [ggbank goodluck 随机数预测：random=uint(keccak256(abi.encodePacked(block.number)))%100 要与 uint(keccak256(abi.encodePacked(msg.sender)))%100 相等才给 20000；选好地址算出左值，离线枚举未来命中的 block.number 再守候该块抢打包发交易（authenticate 还要求地址含 nibble 对齐的 0x7d7ec 位模式）](blockchain-solidity-ggbank-goodluck-blocknumber-keccak-predict-race-address-pattern.md) | verified | medium | 2026-12-18 |
| [isLastFloor 两次调用返回不同值：攻击合约按内部状态取反，先返回 false 进分支再返回 true 置 top](blockchain-solidity-elevator-double-call-toggle-toctou.md) | verified | high | 2026-11-16 |
| [Merkle Tree 第二原像攻击：把内部节点冒充叶子缩短证明链，用 64 字节 packed 原像伪造空投领取（MerkleDrop）](blockchain-solidity-merkle-tree-second-preimage-internal-node-forged-leaf.md) | verified | high | 2026-11-09 |
| [Parity 多签钱包初始化函数可重复调用：fallback 的 _walletLibrary.delegatecall(msg.data) 把 initWallet 跑在钱包存储上重写 m_owners/m_required，随后 execute() 以 owner 身份转走全部 ETH](blockchain-solidity-parity-multisig-initwallet-reinit-delegatecall-execute-drain.md) | verified | medium | 2026-12-20 |
| [pragma abicoder v1 关闭 uint8 等窄类型 ABI 校验：脏高位 calldata 经内联汇编 sstore 越界写入提现比例](blockchain-solidity-abicoder-v1-narrow-type-dirty-calldata-sstore.md) | verified | high | 2026-12-11 |
| [SafeMath 库内 assert 被注释成空壳：transfer/transferFrom 依赖 sub() 抛异常的余额检查失效，授权额度比余额多 1 即触发下溢增发](blockchain-solidity-safemath-assert-commented-noop-underflow-mint.md) | verified | high | 2026-12-17 |
| [selfdestruct 强制转账绕过 receive/fallback：向没有任何 payable 入口的合约强塞 ETH，可污染基于 address(this).balance 的记账](blockchain-solidity-selfdestruct-force-eth-bypass-receive.md) | verified | high | 2026-11-16 |
| [Shop 合约 view 价格两次调用 TOCTOU：攻击者按 isSold 切换返回值以 0 价格买入](blockchain-solidity-shop-view-price-double-call-toctou.md) | verified | high | 2026-11-07 |
| [Solidity 0.4 无源码合约 DaysBank transfer2：require(balance - arg1 >= 0) 恒真下溢，空投+profit 垫余额、双账户合池到 4 后再超量转账刷出巨额代币](blockchain-solidity-daysbank-transfer2-underflow-bootstrap-two-account.md) | verified | medium | 2026-12-16 |
| [Solidity 0.4.x 结构体局部变量未初始化 storage 指针从 slot0 起覆写状态变量：owner 调 forceReseed 把抽奖 LuckyNumber 改成 7 令中奖条件恒假（蜜罐合约）](blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot.md) | verified | high | 2026-12-17 |
| [Solidity <0.6 动态数组长度下溢：retract 把 length 减成 2^256-1，revise 任意槽写覆写 owner](blockchain-solidity-array-length-underflow-arbitrary-storage-owner.md) | verified | high | 2026-11-07 |
| [Solidity `function constructor()` 写法错误：旧版编译当普通 public 函数、部署后 owner 保持 0x0，任何人可调用它把 owner 设为 msg.sender；0.4.22+ 才引入 constructor 关键字](blockchain-solidity-function-constructor-keyword-owner-unset-public-callable.md) | verified | medium | 2026-12-15 |
| [Solidity evilReflex：可控函数选择器 call 以合约自身身份调用 setOwner 接管 token 合约](blockchain-solidity-evilreflex-selector-call-self-owner-takeover.md) | verified | high | 2026-11-17 |
| [Solidity mintToken 加法溢出回绕：balanceOf[target] += mintedAmount 未用 SafeMath，同一地址连续铸入 2^255 两次后余额与 totalSupply 归零（GEMCHAIN 案例）](blockchain-solidity-minttoken-add-overflow-balance-totalsupply-wrap.md) | verified | high | 2026-12-17 |
| [Solidity private 状态变量链上可读：eth_getStorageAt 按槽位还原动态字符串](blockchain-solidity-private-state-storage-read.md) | verified | high | 2026-11-07 |
| [Solidity send/call.value 返回值未检查：接收合约拒收（fallback revert/耗尽 2300 gas/调用栈 1024）使转账失败，已付状态仍置 true，后续提款函数被他人调用取走合约余额](blockchain-solidity-unchecked-send-call-return-value-state-advance-withdraw-drain.md) | verified | medium | 2026-12-19 |
| [Solidity Transient Storage 可组合性陷阱：tstore 配置在外部调用期间未清除，被攻击者合约重入复用（tokemak redeemWithRoutes 案例）](blockchain-solidity-transient-storage-midcall-reentrant-config-reuse.md) | verified | high | 2026-12-11 |
| [Solidity 以签名字节而非消息摘要做重放去重：ECDSA 延展性/紧凑签名/任意 k 生成等价新签名绕过 nullifier](blockchain-solidity-signature-bytes-dedup-ecdsa-nonunique-replay.md) | verified | high | 2026-12-11 |
| [Solidity 内联汇编 return(0,0) 终止整个外部调用 + 优化器删除条件早退路径上的存储写入：篡改合约状态判定](blockchain-solidity-assembly-return-early-termination-optimizer-storage-write-removal.md) | verified | medium | 2026-11-14 |
| [Solidity 变量歧义命名：命名返回变量遮蔽状态变量、继承中重复声明状态变量导致读取错误槽位](blockchain-solidity-variable-shadowing-ambiguity.md) | verified | high | 2026-11-10 |
| [Solidity 只可控函数名时的选择器注入：CPcall 把 keccak256(fallback) 当 selector 调 _to.call，传 fallback=transfer 借合约身份转走代币（EVM 忽略多余参数）](blockchain-solidity-fallback-selector-name-injection-transfer-drain.md) | verified | medium | 2026-12-19 |
| [Solidity 可控 bytes 透传 this.call(data) 自调用：msg.sender 变合约自身绕过 isAuth(msg.sender) 的 src==address(this) 放行，withdraw 转空合约余额](blockchain-solidity-call-data-passthrough-selfcall-isauth-withdraw-bypass.md) | verified | medium | 2026-12-19 |
| [Solidity 合约 opcode 在线反编译还原源码：ethervm 伪代码惯用法（selector 分发、storage[keccak256] 映射槽、require/msg.value/stop/return）与 babybank 案例](blockchain-solidity-online-decompiler-pseudocode-source-recovery.md) | verified | high | 2026-11-18 |
| [Solidity 存储槽权限混淆：公开函数把 owner 槽改写为调用者，绕过乘数 setter 权限刷代币过 payforflag 门槛](blockchain-solidity-storage-slot-owner-confusion-multiplier-mint.md) | verified | high | 2026-12-14 |
| [Solidity 整数溢出造币：加法溢出绕过余额检查（SMT transferProxy）、乘法溢出把 amount 置零（BEC batchTransfer）、减法下溢（BTCR distributeBTR）](blockchain-solidity-integer-overflow-add-mul-transfer-mint.md) | verified | high | 2026-11-17 |
| [Solidity 时间锁变量 lockTime 加法溢出归零：increaseLockTime 传入 2^256-lockTime 绕过 require(now > lockTime) 提前取款](blockchain-solidity-locktime-add-overflow-bypass.md) | verified | medium | 2026-12-18 |
| [Solidity 未初始化 storage 指针从 slot0 起写：结构体局部变量依次覆盖数组长度/head/owner 全局变量（BelluminarBank）](blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite.md) | verified | high | 2026-11-18 |
| [Solidity 权限合约信任调用者传入的外部 CA：伪 verify 返回 true + delegatecall 攻击合约伪造 setLevel 返回值绕过等级校验](blockchain-solidity-user-supplied-ca-contract-delegatecall-return-trust.md) | verified | medium | 2026-11-11 |
| [Solidity 重入清空合约余额：withdraw 先 call 转账后清零，攻击合约 receive 递归提款直到余额为 0](blockchain-solidity-reentrancy-withdraw-call-before-zero-drain.md) | verified | medium | 2026-11-11 |
| [Solidity 重入重复扣减 + 0.4.x 下溢：伪造超大内部余额绕过 payforflag 门槛（babybank 题链）](blockchain-solidity-reentrancy-double-decrement-underflow-flag.md) | verified | high | 2026-11-18 |
| [Solidity 重入：splitDAO 在 balances/totalSupply/paidOut 更新前经 payOut 的 call.value 递归重入，Race-To-Empty 反复转出子 DAO 资产](blockchain-solidity-dao-splitdao-reentrancy-race-to-empty.md) | verified | high | 2026-12-20 |
| [Solidity 钱包合约：transactions.length==0 时 length-- 下溢为 -1 令任意 id 通过边界检查，叠加 submitTransaction 先写全局 tx 再校验 owner 且不清空、storage 重叠，executeTransaction 借索引别名执行偷渡的任意调用](blockchain-solidity-array-length-underflow-minus-one-global-tx-storage-alias-execute.md) | verified | medium | 2026-12-21 |
| [SpankChain 支付通道 LCOpenTimeout 重入：ETH 用 transfer() 的 2300 gas 防住重入，但发起人自选 ERC20 的 token.transfer() 回调转发全部 gas 重入，delete 通道在转账之后，32 次转出 160 ETH](blockchain-solidity-spankchain-payment-channel-lc-opentimeout-erc20-callback-reentrancy.md) | verified | high | 2026-12-20 |
| [this.balance 已含本次 msg.value 的蜜罐：multiplicate 的 msg.value >= this.balance 化为 v >= 原余额 + v，永远不成立](blockchain-solidity-honeypot-this-balance-includes-msgvalue-false-condition.md) | verified | high | 2026-12-18 |
| [tx.origin 与 msg.sender 判定被反转：经中间攻击合约调用 changeOwner，目标把 owner 改成攻击者](blockchain-solidity-txorigin-msgsender-owner-hijack.md) | verified | high | 2026-11-16 |
| [tx.origin 钓鱼：目标合约用 require(tx.origin == owner) 鉴权，攻击合约在受害者转账触发的 fallback 中调用 withdrawAll(attacker)，tx.origin 仍是受害者通过校验](blockchain-solidity-txorigin-owner-phishing-fallback-withdraw.md) | verified | high | 2026-12-19 |
| [uint 余额减法下溢：transfer 的 balances[msg.sender] - _value >= 0 恒真，转出超过持有量后余额回绕成 2^256 级巨款](blockchain-solidity-transfer-underflow-balance-wrap.md) | verified | high | 2026-11-16 |
| [代币合约 _transfer(from,to,value) 未鉴权：任意调用者自选 from 转走他人（含 INITIAL_SUPPLY 持有者）代币，过 payforflag 余额门槛](blockchain-solidity-transfer-from-unauthenticated-arbitrary-holder-drain.md) | verified | medium | 2026-12-20 |
| [代币销售购买额减手续费下溢：_value < feeAmount 时 balances += _value - feeAmount 回绕成 2^256，1 wei 经 fallback 买币后按退币价换回全部 ether](blockchain-solidity-token-sale-fee-subtraction-underflow-refund-drain.md) | verified | medium | 2026-12-20 |
| [代理 setImplementation(address) 与实现合约业务函数选择器冲突（同为 0xd784d426）：调用“安全函数”实际改掉实现地址](blockchain-solidity-proxy-selector-collision-setimplementation-hijack.md) | verified | medium | 2026-11-09 |
| [以太坊合约字节码静态分析：solc/evm disasm → 基本块与控制流图 → z3 约束求解（CALLDATASIZE→BitVec、LT→If(ULE)、JUMPI→非零/取反）检测整数溢出与重入](blockchain-solidity-evm-cfg-z3-constraint-vuln-detection.md) | verified | medium | 2026-12-18 |
| [公开 safeSendLp 未鉴权 + nested call 的 msg.sender 是合约自身：任意用户借 transfer 转走合约持仓 LP](blockchain-solidity-public-transfer-msgsender-contract-balance-drain.md) | verified | high | 2026-11-13 |
| [共享库合约未初始化 + external initWallet：only_uninitialized 只看库自身存储，任何人可把自己设为库 owner 再 kill→suicide 自毁，所有 delegatecall 它的多签钱包永久瘫痪](blockchain-solidity-uninitialized-library-external-initwallet-suicide-freeze.md) | verified | medium | 2026-12-19 |
| [区块公共变量当随机数种子可预测：block.number 奇偶 / sha3(block.timestamp)%2 / coinbase+difficulty+sender 组合抽奖均可提前算出](blockchain-solidity-block-variable-seed-randomness-predict.md) | verified | high | 2026-12-15 |
| [可写库地址 + delegatecall 存储碰撞：先用 setFirstTime 把 slot0 改成恶意库，再借恶意 setTime 覆写 owner](blockchain-solidity-delegatecall-library-slot0-owner-hijack.md) | verified | high | 2026-11-07 |
| [合约源码与链上字节码不一致：读 storage 定位关联合约、反编译未验证 bytecode 发现隐藏 require，爆破 tx.origin 地址字节后过校验](blockchain-solidity-bytecode-source-mismatch-hidden-txorigin-byte-require-brute.md) | verified | medium | 2026-12-19 |
| [合约用 private 状态变量存 changeOwner 密码：getStorageAt 按槽读出密码夺 owner，再 initSeed 重设 seed 使 seed*block.number%200000 在指定区块等于目标值](blockchain-solidity-private-password-storage-changeowner-initseed-prng-predict.md) | verified | high | 2026-12-20 |
| [固定价 ERC20 代币合约买卖价格换算乘法溢出（CVE-2018-12067/TradeTrap 类）：旧版 Solidity 无 SafeMath，owner 设 sellPrice=2^255+1 后 sell(2) 使 amount*sellPrice 回绕，只收到 2 wei；buy 的 msg.value*buyPrice 同理](blockchain-solidity-erc20-fixed-price-buy-sell-multiplication-overflow-tradetrap.md) | verified | high | 2026-12-16 |
| [多签份额累加只用 lastSigner 防相邻重复：两个合法签名交替循环即可无限累加权重越过阈值](blockchain-solidity-multisig-weight-adjacent-dedup-alternate-replay.md) | verified | high | 2026-12-11 |
| [奖池分成结算顺序缺陷：先把己方注额从总池扣掉再算 reward，分母缩小让先提款者多领甚至吞掉整个奖池](blockchain-solidity-pool-decrement-before-reward-division-overpay.md) | verified | medium | 2026-12-20 |
| [手写极简 EVM 字节码：CODECOPY+RETURN 部署仅 10 opcode 的 runtime 返回固定值](blockchain-solidity-raw-evm-init-runtime-bytecode-minimal-return.md) | verified | high | 2026-12-14 |
| [抽奖类蜜罐合约识别：play 猜数上限 10 而 shuffle 的 secretNumber 为 1~20（猜中至多 50%），owner 在 lastPlayed 一天后可 kill() 自杀取走全部余额（CryptoRoulette）](blockchain-solidity-crypto-roulette-honeypot-play-limit-owner-kill.md) | verified | high | 2026-12-17 |
| [收款回调 receive 无鉴权改写 owner：先 contribute 满足门槛再转入 ETH 触发 receive，owner 变成攻击者后 withdraw 提空](blockchain-solidity-receive-fallback-contribution-owner-hijack.md) | verified | high | 2026-11-16 |
| [无源码合约反编译后手工构造 calldata 调用未命名函数：Remix At Address、web3.js 离线签名与浏览器 console 三种发送方式](blockchain-solidity-unverified-contract-raw-calldata-interaction.md) | verified | high | 2026-12-14 |
| [无源码合约题：payforflag 三重 storage 条件拼装，用地址后缀门控的余额减法下溢绕过余额门槛](blockchain-solidity-multi-storage-condition-suffix-gated-underflow.md) | verified | high | 2026-12-14 |
| [智能合约时间戳依赖：矿工在 900 秒合法窗口内调整 block.timestamp，使 now 相关 require 通过或操纵时间戳抽奖结果](blockchain-solidity-timestamp-dependence-miner-tamper.md) | verified | medium | 2026-12-19 |
| [未初始化 UUPS/ERC1967 代理：部署时 init data 为空，攻击者抢先 initialize 成为 owner 并 mint 或升级](blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun.md) | verified | high | 2026-11-09 |
| [未开源合约逆向的链上取证：按 Etherscan 交易记录 input 的 selector 确认实际被调用的函数与参数，再用 Tools → Parity Trace → Raw traces 看历史调用 return 值反推未命名函数门槛](blockchain-solidity-etherscan-tx-history-parity-trace-return-inference.md) | verified | high | 2026-12-19 |
| [未来区块哈希随机数失效：blockhash 只保留最近 256 块，过期返回 0 使随机种子退化为常量（SmartBillions 400 ETH 案例）](blockchain-solidity-blockhash-256-blocks-zero-predict.md) | verified | medium | 2026-12-15 |
| [构造函数名拼写错误变成公开函数：函数名与合约名差一个字符（l→1 或大小写），任何人调用即可把 owner 改成自己并取走余额](blockchain-solidity-misnamed-constructor-public-owner-set.md) | verified | high | 2026-11-16 |
| [每地址一次性限额用循环 new 子合约绕过：每个新合约地址各薅一份再转账归集，单地址凑满 1,000,000 余额门槛](blockchain-solidity-address-once-limit-new-subcontract-sybil-farm.md) | verified | high | 2026-12-15 |
| [治理投票按当前持仓重复计票 + selfdestruct 重建复用 CREATE 地址：夺回锁定在旧 Burner 地址的 ERC20](blockchain-solidity-gov-vote-transfer-double-count-selfdestruct-create-reuse.md) | verified | high | 2026-12-11 |
| [空投资格用余额为 0 判断：转账清零后同一地址反复领取，循环 101 次攒够判定阈值](blockchain-solidity-airdrop-balance-zero-repeat-claim.md) | verified | high | 2026-11-18 |
| [竞猜/彩票合约 Gas 抢跑（Front-running）：观察 pending 池的 oracle 开奖交易，用更高 gas price 抢先执行下注/申领](blockchain-solidity-frontrunning-gas-price-oracle-pending.md) | verified | medium | 2026-12-15 |
| [类 dice2win 博彩合约 settleBet 可重复结算且内含 AirdropCheck：批量 new 临时合约重复结算输掉的注单领空投并归集，过 10000000 余额门槛](blockchain-solidity-bet2loss-resettle-airdrop-sybil-contract-farm.md) | verified | high | 2026-12-20 |
| [继承同名 owner 遮蔽蜜罐：子合约 owner 可被 useEmergencyCode 改掉，但父合约 onlyOwner 检查的是父槽位，withdraw 永远 revert](blockchain-solidity-honeypot-inheritance-owner-shadow-onlyowner-slot.md) | verified | high | 2026-12-18 |
| [质押合约 emergencyWithdraw 未缓存金额先清零：safeTransfer 收到 0，用户本金永久锁死](blockchain-solidity-emergencywithdraw-zero-amount-order.md) | verified | high | 2026-11-11 |
| [跨函数/跨合约重入：单函数 nonReentrant 锁挡不住共享状态的其他入口，只读重入在状态更新前让第三方合约读取旧参数获利](blockchain-solidity-cross-function-readonly-reentrancy-lock-bypass-stale-state.md) | verified | medium | 2026-11-14 |
| [透明代理存储槽冲突 + multicall 嵌套复用 msg.value：劫持 PuzzleWallet 管理员](blockchain-solidity-proxy-storage-collision-multicall-admin-hijack.md) | verified | high | 2026-11-07 |
| [链上赌场 bet 返回胜负布尔且同交易结算：包裹合约失败即 revert 只保留赢局，奖金复投倍增后签名调 reset 取款](blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage.md) | verified | medium | 2026-12-11 |
| [链式 PRNG seed=seed*block.number%N 预测：离线 BFS 找未来区块号序列，攻击合约校验 (block.number, seed) 才调 pickUp，CREATE 预计算合约地址作 player 并显式 nonce 每秒刷交易塞目标块](blockchain-solidity-chained-seed-bfs-blocknumber-sequence-attack-contract-nonce-flood.md) | verified | high | 2026-12-20 |
| [锁仓合约双钱包同地址：allocate() 对同一 allocations 槽位连续赋值，2.4 亿配额被 0.1 亿覆盖，解锁额与滞留资金错位](blockchain-solidity-vesting-wallet-address-collision-allocation-overwrite.md) | verified | high | 2026-11-11 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
