---
id: code-analysis-reverse-obfuscation-cpp-exception-flow-runtime-decrypt
title: C++ 异常处理控制流混淆：正常路径只抛异常/除零，真实校验在异常处理器中调用，VirtualAlloc+异或解密代码块后执行且 PEB 调试标志混入密钥
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: cpp-exception-handler-control-flow-runtime-code-decrypt
tags:
- reverse
- obfuscation
- cpp-exception
- seh
- anti-debug
- runtime-decrypt
- ida
- windows
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:11:30+08:00'
  notes: 已对照原文全文及8张截图核对，异常处理器调用sub_71BA0、XOR0xDA解密、魔改XTEA参数与BeingDebugged密钥一致，无比赛名
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-cpp-exception-flow-runtime-decrypt/
draft: false
kb_aliases:
- C++ 异常控制流混淆
- 异常处理器藏真实逻辑
- CxxThrowException 逆向
- VirtualAlloc 异或解密代码
- BeingDebugged 混入密钥
- 动态解密 XTEA
---

## 一句话结论

样本把真正的校验逻辑藏进 C++ 异常处理路径：可见函数正常调用即 `CxxThrowException` 抛 `std::runtime_error`、或执行 `5/0` 触发除零，反编译里看不到有效逻辑；异常处理器才是真正入口，它用输入值调用校验函数，而该函数又通过 `VirtualAlloc(RWX)` + `memcpy` 把数据区中的密文块拷出、抛异常让处理器逐字节异或 `0xDA` 解密成可执行代码（魔改 XTEA）再调用；PEB 的 `BeingDebugged` 被存进全局并作为密钥参数，调试/非调试两种状态对应两段密文，必须分别解密再拼接。

## 原理

- **异常作为控制流**：main 里通过函数指针/回调机制分别触发两个"假逻辑"函数——一个只调 `CxxThrowException(..., _TI2_AVruntime_error_std__)` 抛 `std::runtime_error`，另一个执行 `5 / 0` 制造除零。反编译中这两个函数都没有正常返回路径，真正处理输入的两个 32 位值（8 字符输入拆成两个 32 位数）的调用出现在异常处理汇编里（`sub_...71BA0(input1, input2)`），静态只看正常调用链会漏掉核心校验。
- **运行时代码解密**：`sub_...71BA0` 先 `VirtualAlloc(0, 0x130, MEM_COMMIT|MEM_RESERVE=0x3000, PAGE_EXECUTE_READWRITE=0x40)`，再从 `unk_...8090` `qmemcpy` 0x130（304）字节，随后再次抛异常；异常处理器在汇编中对这段缓冲区逐字节异或 `0xDA`——304 字节解密后以 `0xCC` 之类的函数边界特征出现，说明是运行时才还原的代码函数（魔改 XTEA），解密后由处理器直接调用。
- **魔改 XTEA**：解密出的函数是 XTEA 变体——delta 为 `0xF3E56`，32 轮，key 为 `{0x42CA4455, 0x8E0AE93B, 0xA569C4D0, BeingDebugged + 0x523A855B}`；识别时按 `delta` 常量与 `(v<<4)/(v>>5)` 加和异或的轮结构比对标准 XTEA，再按实际 delta/key 重写解密。
- **调试标志双重作用**：main 里检查 `PEB->BeingDebugged == 1` 会 `exit(0)`，但在另一处异常处理中，`BeingDebugged` 的值被写入全局 `dword_...8378` 并作为 XTEA 的第四段密钥——即调试器下不一定崩溃，而是用不同密钥走到另一条密文。样本为调试/非调试两种情况各准备了一段密文（分别按 `(i%10+7)`、`(i%5+3)` 逐字节异或得到字符串形式的密文），单独解非调试情况明文不完整，两段拼接才是完整输入。
- **字符串混淆**：打印信息与密文均从内存读取后按位置相关规律异或（`i%10+7`、`i%5+3`），静态搜索明文字符串会扑空，需按同样规律还原。
- **为什么必须"让异常自己跑一遍"**：解密发生在异常处理器中，执行时机与上下文由运行时异常分发决定；静态只能看到密文拷贝，正确的解密结果要么在处理器写内存处下断动态 dump，要么按处理器里的 XOR 立即数手工解密后回填。

## 触发条件

- C++ 编译的 Windows PE，反编译中出现只抛异常的函数（`CxxThrowException` + `_TI2_AVruntime_error_std__`）与故意的 `5/0` 除零。
- 存在 `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)` + `memcpy`/`qmemcpy` 从数据区拷贝固定长度块的结构，且后续该缓冲区被当作函数指针调用。
- 二进制含两段可疑密文，且密钥/参数与 `BeingDebugged`（PEB+2）相关。
- 加密函数呈 TEA/XTEA 家族结构（delta 常量、移位与加和异或混合），但 delta/key 被改动。

## 利用步骤

1. 通读 main 与回调/函数指针注册逻辑，标出"只抛异常"的函数（`CxxThrowException`、`idiv 0`）；不要试图在正常调用链里找校验，转到异常处理汇编。
2. 在异常处理代码中找到携带输入参数的调用（如 `sub_...71BA0(input1, input2)`）与被调函数里的 `VirtualAlloc(RWX)+qmemcpy` 结构，记录密文地址（`unk_...8090`）与长度（0x130）。
3. 在异常处理器写缓冲区处下断点，或按汇编中的 XOR 立即数（`0xDA`）手工解密；用 IDA 脚本把解密结果 `patch_byte` 回原地址，恢复可反编译的函数体。
4. 识别解密函数：delta `0xF3E56` 与轮结构对应魔改 XTEA；确认 key 四段常量，其中第四段来自 `PEB->BeingDebugged + 0x523A855B`。
5. 找到两段密文与各自的字符串解码规律（`i%10+7`、`i%5+3`），分别按 `BeingDebugged=0` 与 `=1` 调用解密函数，得到两段明文。
6. 拼接两段明文为完整输入，用原程序验证输出（成功提示）。
7. 若遭遇 `BeingDebugged==1` 直接 `exit` 的分支，patch 该判断或在不触发它的位置下断，让异常路径照常执行并观察密钥变化。

## PoC

IDA 侧回填解密代码块（按处理器中的 XOR 立即数改写）：

```python
import idc
ea = 0x7FF628678090            # qmemcpy 的源地址（按实际样本改）
for i in range(0x130):         # 0x130 = 304 字节
    b = idc.get_bytes(ea + i, 1)[0]
    idc.patch_byte(ea + i, b ^ 0xDA)
# 之后再反编译 sub_...71BA0 即可看到被调用的解密后函数
```

XTEA 变体识别要点（示意）：

```text
delta = 0xF3E56（非标准 0x9E3779B9）
key[3] = BeingDebugged + 0x523A855B   # 调试标志进入密钥
说明：v1/v2 各 32 位，32 轮，轮内 (v<<4 / v>>5)+key 与 sum 加和异或
```

字符串密文按位置规律解码：`enc[i] ^ (i % 10 + 7)`、`enc[i] ^ (i % 5 + 3)`。

## 变体与关联

- 变体：异常触发方式可换成空指针访问、`int 3`、非法指令等；核心一致——真实逻辑在异常分发路径里，静态正常流是诱饵。
- 变体：运行时解密可换成 `VirtualProtect` 改页属性后原地解密、RC4/AES 解密、或从资源段拷贝；识别点都是"RWX 分配/改保护 + 密文拷贝 + 后续函数指针调用"。
- 关联 [[ctf-reverse-divzero-seh-tea-rand-sum-key-patch]]：同样用除零 SEH + TEA，但该卡是异常处理器修改加密参数；本卡是异常处理器承载真实校验入口并解密/执行代码，PEB 标志进入密钥。
- 关联 [[ctf-reverse-tls-callback-exception-vm-sm3-maze]]：同为"异常/回调承载隐藏控制流"，该卡是异常事件分发 VM 指令，本卡是 C++ 异常路由到解密后的原生函数。
- 关联 [[code-analysis-reverse-anti-debug-peb-fields-patch]]：`BeingDebugged` 的定位与 patch；本卡把它作为密钥来源处理。
- 边界：异常处理器的具体注册机制（编译器 SEH 表/C++ EH/自定义回调）随编译器与写法变化；本卡按原文可观测形态归纳，未见源码级注册细节，还原时以汇编中的处理器入口为准。

## 检测与防御

- 分析视角：反编译中大量"只抛异常"的函数、`VirtualAlloc RWX + memcpy + 间接调用`、delta 非标准的 TEA/XTEA、`BeingDebugged` 参与密钥——出现任一组合应优先检查异常处理器与运行时代码解密。
- 检测视角：可在异常分发/处理器入口与 RWX 内存写入处下断或 hook，记录解密缓冲区与其后的调用目标；这类样本通常在异常处理路径才暴露校验。
- 防御/出题视角：异常控制流与运行时代码解密只能提高静态分析成本，动态跑一遍异常路径即可还原；不要把密钥/明文以可预测方式（如 `BeingDebugged`）绑定，客户端校验本身不可作为安全边界。
