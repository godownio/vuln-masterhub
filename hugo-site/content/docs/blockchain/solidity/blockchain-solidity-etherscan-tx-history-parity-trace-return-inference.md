---
id: blockchain-solidity-etherscan-tx-history-parity-trace-return-inference
title: 未开源合约逆向的链上取证：按 Etherscan 交易记录 input 的 selector 确认实际被调用的函数与参数，再用 Tools → Parity Trace → Raw traces 看历史调用 return 值反推未命名函数门槛
type: scenario
domain: blockchain
path: blockchain/solidity
technique: etherscan-tx-history-parity-trace-return-inference
tags:
- blockchain
- ethereum
- solidity
- evm
- reverse-engineering
- etherscan
- transaction-trace
- selector
- bytecode
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:19:58+08:00'
  notes: 已对照原文及图01/02核对：ethervm.io反编译main分发、func_00CC/Withdraw/Receive伪代码，Transactions列表5笔input按selector(0x2a0f7696四次、0x9f1b3bad即Receive一次)归类，Tools→Parity Trace→Raw traces看return(0x00门槛与成功交易32字节返回值)反推gate与答案，均与原文一致；卡片已泛化且不含出处题目名/URL/合约地址；原文未给受影响版本未填；未实测
url: /docs/blockchain/solidity/blockchain-solidity-etherscan-tx-history-parity-trace-return-inference/
draft: false
kb_aliases:
- etherscan 交易记录 逆向合约
- Parity Trace Raw traces 返回值
- 历史交易 trace 反推函数
- 区块浏览器 交易输入 selector 调用情况
- 未知 selector 函数 返回 0x00 门槛
- 链上 trace 看 return value
---

## 一句话结论

对只有字节码的合约做逆向时，除了反编译伪代码，还可以直接用区块浏览器的交易记录当“现成样本”：在合约页 Transactions 列表按每笔 input 的前 4 字节 selector 统计实际被调用过的函数与参数编码形态，再打开单笔交易经 Tools → Parity Trace → Raw traces 查看该调用帧的 return——返回 `0x00` 说明没绕过条件提前返回，返回 32 字节非零值说明走通了 `return memory[...]`（其内容就是 storage 里的值/答案）；把输入与返回对照，即可反推出未命名函数的 gate 条件（如只比较参数的 `& 0xffff` 低 2 字节）与返回值含义。

## 原理

- **链上交易是公开的调用样本**：合约页 Transactions 列表对每笔与合约相关的交易给出 From / To / input。input 前 4 字节即函数 selector——即使 4byte.directory 查不到签名（显示 Unknown），同一 selector 出现几次、后面跟什么形状的参数（裸 selector、2 字节 `c1cb`、还是补成 32 字节槽的 `000...c1cb`）都一目了然，相当于免费拿到一组“别人已经发过的 calldata”。
- **从调用情况缩小范围**：统计 selector 出现次数即可知道哪些函数真正被调用过（例：未知 selector `0x2a0f7696` 被调用 4 次、`0x9f1b3bad` 即 Receive 被调 1 次，其余 selector 从未出现），逆向时优先分析这些函数及其内部调用。
- **Parity Trace Raw traces 给出返回值**：浏览器里打开某笔交易 → 工具菜单 Tools → Parity Trace → Raw traces（等价于 Geth 的 `debug_traceTransaction` / Parity 的 `trace_transaction`），能看到调用帧内部执行轨迹及该帧 return 的数据。对 `if (条件不满足) return 0x00` 形式的函数，失败的调用 trace 里 return 就是 `0x00`；成功的调用会显示完整 32 字节 `memory[...]` 返回值。
- **输入与返回对照成 oracle**：把“哪种 input 返回 0x00、哪种 input 返回非零”与伪代码里的判断（如 `if (arg0 & 0xffff != storage[0x01] & 0xffff) { return 0x00; }`）对照，可确认 gate 只比较参数低 16 位、参数是 2 字节窄类型（input 里只带 2 字节 `c1cb`、未按 32 字节填满也能被 `& 0xffff` 接住），并直接得到成功调用的那笔交易的返回值。
- **返回值即答案/状态**：成功那笔的 return 是函数 `return storage[keccak256(memory[0x00:0x40])]` 的结果——把 32 字节返回值转 ASCII/hex，就直接拿到该关卡要的答案（无需自己重新发交易）。
- **为什么成立**：EVM 的 calldata、调用帧 return 数据、storage 写入全部对全网可见，区块浏览器与归档节点把这些 trace 永久保存；未开源只能隐藏“代码怎么写”，隐藏不了“别人怎么调、返回了什么”。

## 触发条件

- 目标合约只有部署字节码/未验证源码，但已有链上交互历史（有被调用过的不同 selector 的交易）。
- 区块浏览器提供 Parity Trace / internal tx / debug trace 视图（Etherscan 系有 Tools → Parity Trace → Raw traces），或有归档节点 RPC 可调 `debug_traceTransaction`。
- 已知合约地址；分析者能看懂 selector 与 input 布局（4 字节 selector + ABI 参数，或伪代码里 `msg.data[0x04:0x24]` 的取值方式）。

## 利用步骤

1. 打开合约地址的区块浏览器页面，点 Transactions，列出与合约相关的历史交易，记下每笔的 From、input。
2. 取每笔 input 前 4 字节得到 selector，按出现次数归类（4byte.directory 能解析的显示 `Withdraw(uint256)`、`Receive()` 之类名字，查不到的记为 Unknown 并套用反编译器的 func_XXXX 命名）；同时记下参数形态（裸 selector / 2 字节参数 / 32 字节槽低 2 字节）。
3. 挑一笔重点交易进详情页，点 Tools → Parity Trace → Raw traces，查看最外层调用帧的 return（及内部子调用帧），记录它返回 `0x00` 还是完整字。
4. 对“失败返回 0x00”的几笔和“成功返回非零”的那笔做 input 对比：差异字节（如 `c1cb`）就是过 gate 需要填的参数值，其长度与位置即参数类型线索（bytes2、位掩码 `& 0xffff`）。
5. 回到反编译伪代码（ethervm.io 输出的 main() 分发与 func_XXXX / Withdraw / Receive 体），确认 `if (arg0 & 0xffff != storage[0x01] & 0xffff) return 0x00;` 与 `return storage[keccak256(msg.sender,0x02)]` 对应 trace 里的 0x00 / 非零返回值。
6. 把成功交易 return 的 32 字节按大端转 ASCII（或 `long_to_bytes`）得到答案/关键数据；若要自己复现，则按历史交易 input 的布局拼 selector + 参数发交易（搭配 calldata 构造流程）。

## PoC

```text
# 合约页 Transactions 列表里与目标合约相关的 5 笔 input（按 selector 归类）
tx1  0x2a0f7696                                   # 未知 selector，只有 4 字节，无参数
tx2  0x2a0f7696c1cb                               # selector + 2 字节参数 0xc1cb（未按 32 字节填充）
tx3  0x2a0f769600000000...000000c1cb              # selector + 补成 32 字节槽、低 2 字节 0xc1cb
tx4  0x9f1b3bad                                   # Receive()（payable）
tx5  0x2a0f769600000000...000000c1cb              # 与 tx3 同参，返回非零

# Tools -> Parity Trace -> Raw traces 的 return
tx1  -> 0x00        # func_00CC 的 gate 未过，return 0x00
tx2  -> 0x00
tx3  -> 0x00
tx4  -> (Receive：调 address(0x02).call.gas(msg.gas - 0x646e)(value)，并把 received & storage[0x01] 写入 mapping)
tx5  -> 0x0000...0033344333...  # 非零 32 字节：过 gate 后 storage[keccak256(msg.sender, 0x02)] 的值
```

结论映射：tx5 的 return 即 `storage[keccak256(msg.sender,0x02)]`，`long_to_bytes` 后转 ASCII 就是该关卡要的答案；tx2/tx3 用同一参数却返回 0x00，说明该调用者当时不满足 `arg0 & 0xffff == storage[0x01] & 0xffff`（gate 之后才 `return storage[...]`），进而把“只需低 2 字节匹配”的参数类型 bytes2 与收尾逻辑确定下来。

## 变体与关联

- **关联**：[[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]（前一步：ethervm.io 在线反编译伪代码按惯用法还原 selector 分发、storage[keccak256] mapping、`return 0x00` 等）；[[blockchain-solidity-unverified-contract-raw-calldata-interaction]]（拿到 selector/参数后手工拼 calldata 实际调用未命名函数）；[[blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery]]（伪代码不可信时手工栈推演）；[[blockchain-solidity-private-state-storage-read]]（不靠 trace，直接 eth_getStorageAt 读槽位的另一条路）。
- **变体**：浏览器没有 Parity Trace 视图时，用归档节点 RPC `debug_traceTransaction(txhash, {tracer:"callTracer"})` 或 `trace_transaction` 取同一份 return 数据；也可看 Internal Txns / Logs 面板确认子调用与事件。
- **变体**：若失败交易是 revert 而不是 return 0x00，可看 Revert Reason 或 trace 中的 revert 字节；若历史交易里有多次成功调用，比较它们 return 的差异可读出 storage 变化。
- **边界**：合约部署后从未被调用（或只有一笔部署交易）时没有样本可看，只能靠自己发交易试；trace 仅对已上链交易有效；成功交易返回的是事件日志而非 return 值时，需改看 Logs 里的 topic/data 或直接读 storage。

## 检测与防御

- 本卡是链上调查/逆向方法，本身无直接危害，severity 记为 info。
- 项目方：在区块浏览器验证并开源源码，降低“只有字节码”带来的逆向空间；不要把秘密（key、答案、口令）作为函数返回值或写入公开可读的 storage slot；敏感判断不要只依赖“参数窄类型/低位比较”这种可被观察的弱 gate。
- 监测：对同一合约同一 selector 的批量探测调用、参数逐值递增的低字节爆破（试图穷举 gate）做告警；对只被外部账户反复以不同参数试探的新部署合约保持关注。
