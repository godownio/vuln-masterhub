---
id: blockchain-solidity-online-decompiler-pseudocode-source-recovery
title: Solidity 合约 opcode 在线反编译还原源码：ethervm 伪代码惯用法（selector 分发、storage[keccak256] 映射槽、require/msg.value/stop/return）与 babybank 案例
type: scenario
domain: blockchain
path: blockchain/solidity
technique: online-solidity-decompiler-pseudocode-source-recovery
tags:
- blockchain
- ethereum
- evm
- solidity
- reverse-engineering
- decompiler
- opcode
- ctf
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V964
  verified_at: '2026-11-18T08:30:24+08:00'
  notes: 已对照原文全文与4张图核对：图01 合约地址/Ropsten/opcode 两种输入，图02 Decompilation 伪代码（length<4、除 2^224+0xffffffff 取 selector、msg.value 检查、return memory），图03 反汇编 label_0000/000C（CALLDATASIZE/LT/JUMPI、CALLDATALOAD/PUSH29/SWAP1/DIV/PUSH4/AND），图04 babybank 8 个 selector 签名（2e1a7d4d/66d16cc3/8c0320de/9189fec1/a5e9585f/a9059cbb/d41b6db6/e3d670d7）与卡内对照表逐项一致；storage[keccak256] mapping 槽 0x00/0x01、storage[0x02] owner、storage[0x03] secret、0x5af3107a4000、0x02540be400 等常量与原文伪代码一致。利用段 skipped 合理：原文止于源码还原，未构造攻击/未拿 flag。dedup_review 成立：与手工 EVM 栈推演卡工具链/案例不同，非同链。方法论卡无组件版本，affected_versions 为空。未验证点：未实际调用 ethervm 反编译；图02 selector 与案例一 opcode 不对应（原文配图如此，卡未依赖该图）。
url: /docs/blockchain/solidity/blockchain-solidity-online-decompiler-pseudocode-source-recovery/
draft: false
kb_aliases:
- Online Solidity Decompiler
- ethervm.io decompile
- 智能合约反编译
- 合约 opcode 还原源码
- Solidity 伪代码逆源码
- babybank 反编译
- 4byte selector 识别
---

## 一句话结论

只有链上 opcode 的 Solidity 合约可以先丢进在线反编译器（ethervm.io 的 Online Solidity Decompiler，支持合约地址+网络或直接贴 opcode），拿到函数签名表、伪代码与反汇编三份输出，再按固定惯用法把伪代码映射回源码：`msg.data.length < 4` + 除 2^224/掩码取 selector 是函数分发、`if (msg.value) revert` 是 nonpayable、`storage[keccak256(memory[0x00:0x40])]` 配 `memory[0x20:0x40]=0x00/0x01` 是不同 mapping 槽、`if (arg != 常量) revert` 是 `require(arg == 常量)`、`storage[0x02] & 0xff..ff` 是 address 状态变量、`stop()`/`return memory[...]` 区分有无返回值；原文用 babybank 题目完整还原出 8 个函数的合约源码。

## 原理

- **反编译器的三板斧**：ethervm.io 对字节码做控制流恢复后给出 (1) Public/Internal Methods 列表（用 4byte.directory 缓存把 4 字节 selector 还原成 `withdraw(uint256)` 等签名，未收录的显示 UNKNOWN）；(2) 类 C 伪代码（每个 selector 分支对应一个函数，storage/memory 以数组形式出现）；(3) 带标签和栈注释的反汇编。先看伪代码理解逻辑，再用签名表与反汇编核对关键分支，效率最高。
- **函数分发识别**：伪代码开头 `memory[0x40:0x60] = 0x80` 初始化空闲内存指针；`if (msg.data.length < 0x04) revert` 保证 selector 存在；`var0 = msg.data[0x00:0x20] / 0x0100...00 & 0xffffffff`（除以 2^224 后取低 4 字节）得到 selector；随后一串 `if (var0 == 0x2e1a7d4d) { ... }` 即 Solidity 的 dispatch 表，常量与 4byte 签名一一对应。
- **状态变量与 mapping 槽**：EVM 把状态变量放在 storage 的 32 字节槽位。伪代码里 `memory[0x00:0x20] = msg.sender; memory[0x20:0x40] = 0x00; storage[keccak256(memory[0x00:0x40])]` 表示 `mapping(address => uint) balance`；把 `0x00` 换成 `0x01` 就是同一合约里另一个 mapping（原文为 `level`）；`storage[0x02]`、`storage[0x03]` 这类直接下标是普通状态变量（owner、secret）。
- **类型判断**：`storage[x] & 0xffffffffffffffffffffffffffffffffffffffff` 说明该槽按 20 字节地址使用；`if (msg.sender != storage[0x02] & 0xff..ff) revert` 即 `onlyOwner`；参数上的 `& 0xff..ff` 表示 address 形参，无掩码的 `msg.data[0x04:0x24]` 多为 uint256。
- **条件与返回值**：`if (arg0 != 0x02) { revert }` 对应 `require(arg0 == 2)`；`if (var1) { revert }` 对应 nonpayable 的 `require(msg.value == 0)`；函数体以 `stop()` 结束表示无返回值，`return memory[temp:temp+0x20]` 表示返回 ABI 编码的 32 字节值；`address(msg.sender).call.gas(msg.gas).value(amount * 0x5af3107a4000)()` 是低层外部调用/转账。
- **为什么可以还原**：Solidity 编译模式相对固定（selector 分发、ABI 解码、mapping 用 keccak256(key,slot)），伪代码保留了这些结构；只要逐个函数把惯用法翻译回高级语句，再按 storage 布局补上变量声明，就能得到与原源码语义等价的合约。

## 触发条件

- 目标合约未开源或源码不可信（CTF、链上审计、蜜罐识别、确认字节码是否与已开源源码一致）。
- 能拿到部署字节码或合约地址（`eth_getCode`/浏览器复制 opcode/题目附件）。
- 分析者了解 Solidity 基本语法与 EVM storage/mapping 机制；反编译器无法处理的混淆/内联汇编部分仍需人工看反汇编。

## 利用步骤

1. 打开 Online Solidity Decompiler，输入合约地址并选择网络（如 Ropsten），或直接粘贴 opcode，点击 Decompile。
2. 在 Public Methods 列表记录所有 selector 与签名（如 `0x2e1a7d4d withdraw(uint256)`、`0x8c0320de payforflag(string,string)`）；UNKNOWN 的用 4byte.directory 反查或按已知源码/题目提示猜签名。
3. 阅读伪代码 main()：先确认 calldata 长度检查与 selector 分发顺序，列出每个分支调用的内部函数。
4. 逐函数翻译：把 `storage[keccak256(sender,0x00/0x01)]` 还原为对应 mapping，把 `storage[0x02]/[0x03]` 还原为普通状态变量；用掩码长度判断 address/uint 类型；把 `if (!=) revert` 写成 require，把 `call.gas.value` 写成 `addr.call{value:...}()` 或 `transfer`。
5. 依据调用关系补全变量声明与事件（若有 LOG 指令对应 emit），得到可读源码；原文最终还原出 owner/secret、balance/level 两个 mapping、8 个函数（含只有 owner 可调的 `xxx`）的 babybank 合约。
6. 用反汇编视图核对关键判断（selector 常量、require 比较、call 的 value/gas 顺序），确认伪代码没有误读控制流。
7. 还原源码后按源码逻辑继续审计/构造攻击合约（原文本篇止步于源码还原，攻击部分未给出）。

## PoC

babybank 案例关键还原片段（逻辑等价示意，已压缩）：

```solidity
contract babybank {
    address owner;
    uint secret;
    mapping(address => uint) balance;
    mapping(address => uint) level;

    function payforflag(string b1, string b2) public {
        require(balance[msg.sender] >= 10000000000);
        balance[msg.sender] = 0;
        owner.transfer(address(this).balance);
        emit sendflag(b1, b2);
    }
    function withdraw(uint256 amount) public {
        require(amount == 2);
        require(amount <= balance[msg.sender]);
        address(msg.sender).call.gas(msg.gas).value(amount * 0x5af3107a4000)();
        balance[msg.sender] -= amount;
    }
    function profit() public {
        require(level[msg.sender] == 0);
        balance[msg.sender] += 1;
        level[msg.sender] += 1;
    }
    function guess(uint256 number) public {
        require(number == secret);
        require(level[msg.sender] == 1);
        balance[msg.sender] += 1;
        level[msg.sender] += 1;
    }
    function transfer(address to, uint256 amount) public {
        require(balance[msg.sender] >= amount);
        require(amount == 2);
        require(level[msg.sender] == 2);
        balance[msg.sender] = 0;
        balance[to] = amount;
    }
}
```

selector 对照：`withdraw` 0x2e1a7d4d、`profit` 0x66d16cc3、`payforflag` 0x8c0320de、`guess` 0x9189fec1、`xxx` 0xa5e9585f、`transfer` 0xa9059cbb、`level` 0xd41b6db6、`balance` 0xe3d670d7。

## 变体与关联

- **手工栈推演**：反编译器输出可疑或遇到内联汇编时，按逐条栈状态推演从 opcode 手工还原；库内已有“EVM 反汇编手工栈推演”卡，本卡是工具优先、伪代码惯用法映射的另一半。
- **其他工具**：contract-library、ida-evm、porosity、ethdasm 等可交叉验证；4byte.directory 用于 selector 反查。
- **源码一致性验证**：把已开源源码重新编译后对比字节码/selector，可判断链上合约是否为同一份代码（防供应链/审计欺骗）。
- **混淆合约**：若控制流被混淆（跳转表、死代码、内联汇编），需回到反汇编与符号执行，反编译器伪代码不可全信。

## 检测与防御

- 本卡是分析/逆向方法，无直接危害；severity 记为 info。
- 防守方（项目方/审计方）应以“链上字节码为准”验证合约逻辑，检查是否存在源码未体现的隐藏函数、owner 后门或与开源仓库不一致的 selector。
- 对无法反编译或混淆严重的合约保持警惕；反编译器可能给出误导性伪代码，关键分支务必用反汇编复核。

## 备注

- 原文为智能合约安全系列的反编译篇，案例一为 set/get 存取合约，案例二为 Ropsten 上 babybank 题目合约；文章止于把 opcode 还原为源码，未给出攻击过程或 flag，故本卡不将其写成漏洞利用链。
- 反编译器输出受编译器版本与优化影响，原文演示基于 Solidity 0.4.x 风格的字节码；新版本编译器（0.8+）的分发/检查结构不同，需按同样思路重新对照。
