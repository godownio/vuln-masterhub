---
id: ctf-reverse-c-lua-embedded-encrypted-source-memory-dump
title: C 内嵌加密 Lua 源码的逆向：luaL_newstate 断点 dump 明文、还原手写 BitXOR 并复现 random 序列通过校验
type: scenario
domain: ctf
path: ctf/reverse
technique: c-lua-embedded-encrypted-source-memory-dump
tags:
- ctf
- reverse
- lua
- c-api
- luaL_loadstring
- luaL_newstate
- memory-dump
- xor
- bitxor
- random
- ssp-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V952
  verified_at: '2026-11-18T04:47:59+08:00'
  notes: 已对照原文与 7 张图核对：luaL_loadstring/lua_pcall/lua_getfield(hndl)/random 比较/read(0,b,0x118) 与图 02 IDA 伪代码一致；图 03 GDB 在 luaL_newstate@plt 处栈上已见明文 BitXOR/hndl；图 04/05 的 rand 序列与反解数值经计算复核（1^j^5977654 三组均命中 1804289383/846930886/1681692777）；图 07 三轮通过后进入溢出分支。SSP leak 同链未重复建卡，仅引用既有卡。未执行 PoC。
url: /docs/ctf/reverse/ctf-reverse-c-lua-embedded-encrypted-source-memory-dump/
draft: false
kb_aliases:
- C 调用 Lua 逆向
- luaL_loadstring dump
- 加密 Lua 源码内存 dump
- luaL_newstate 断点
- Lua 手写 BitXOR
- random 序列复现
---

## 一句话结论

当二进制把加密的 Lua 源码读入内存、解密后交给 `luaL_loadstring`，再通过 `lua_getglobal`/`lua_pushnumber`/`lua_pcall` 调用 Lua 函数校验输入时，静态看加密文件没有意义：在解密完成后的 `luaL_newstate`/`luaL_loadstring` 处下断，从内存 dump 出明文 Lua，按 C 侧比较逻辑（`random()` 默认种子序列）反解 Lua 函数（如手写 `BitXOR`），即可构造出通过校验的输入；题目后续的栈溢出可用 SSP leak 读 flag（另见关联卡）。

## 原理

- **C 与 Lua 的交互面**：C 程序用 `luaL_loadstring(lua_State*, buf)` 把一段 Lua 源码加载为 chunk，`lua_pcall` 执行它（定义全局函数），然后用 `lua_getglobal(env, "hndl")` 取函数、`lua_pushnumber` 压入两个参数、`lua_pcall(env, 2, 1, 0)` 调用并取一个返回值、`lua_tonumber(env, -1)` 转成数字。IDA 里看到这几个 API 就能确定参数与返回值在栈上的传递方向。
- **加密只是外层包装**：源文件 `main.lua` 用逐字节 XOR（密钥数组按 `i%3` 循环，如 `{2,3,5}`）加密，解密函数与加密函数完全一致（XOR 自反）。静态打开文件只能看到乱码；但程序必须在内存中持有明文才能 `luaL_loadstring`，所以在 `enc` 返回后、`luaL_newstate`/`luaL_loadstring` 调用处下断，直接 dump 该缓冲区即可拿到完整 Lua 源码。
- **Lua 校验函数反解**：Lua 5.1 没有位运算，出题人通常手写 `BitXOR(a,b)` 逐位实现异或。本题 `hndl(i,j)` 先算 `j = BitXOR(5977654, j)`，再返回 `BitXOR(i, j)`，即 `ret = i ^ j ^ 5977654`。要让它等于目标值 `r`，反解为 `j = r ^ i ^ 5977654`；固定 `i=1` 时 `j = r ^ 1 ^ 5977654`。
- **随机数序列复现**：C 侧把 Lua 返回值与 `random()` 比较。glibc 的 `random()` 默认种子为 1，序列确定，且 `rand()` 与其共享同一序列；本地写一个只调用 `rand()` 的 C 程序即可得到前三个值，再代入上式算出每轮的 `j`。
- **后续溢出**：三轮校验通过后程序读 flag 到全局缓冲区并 `read(0, b, 280)` 到 4 字节栈缓冲区；canary 未关闭时用 SSP leak 把 argv[0] 指针覆盖成 flag 地址，崩溃信息会打印 flag（见 `binary-pwn-stack-ssp-leak-argv0-arbitrary-read`）。
- **为什么成立**：加密脚本、Lua 逻辑与 C 校验三层中，只有加密层是"不可读"的；一旦在解密后的内存边界取到明文，Lua 逻辑就是可读源码；C 侧随机数又是确定性 PRNG，整个输入校验可被完整逆算。

## 触发条件

- 二进制内嵌/读取加密的 Lua 源码，并在内存解密后交给 Lua API 执行。
- 校验逻辑在 Lua 函数中，输入与输出关系可逆（如 XOR 组合）。
- C 侧用确定性 PRNG（`random()`/`rand()` 默认种子）或固定常量比较。
- 能在本地运行程序并用 gdb/调试器在解密后断点，或能直接静态定位解密缓冲区。

## 利用步骤

1. 用 `strings`/IDA 识别 Lua 5.1 API：`luaL_loadstring`、`luaL_newstate`、`luaopen_base`、`luaL_openlibs`、`lua_getglobal`、`lua_pushnumber`、`lua_pcall`、`lua_tonumber`。
2. 找到读取脚本文件的函数与解密循环（如 XOR 密钥 `{2,3,5}`、`i%3`）；确认解密缓冲区地址与长度。
3. 在 gdb 中对 `luaL_newstate` 或 `luaL_loadstring` 下断；程序运行到断点时 `enc` 已执行完，dump 缓冲区（`dump binary memory lua_plain.bin <buf> <buf+len>`）或在栈上查看明文。
4. 阅读明文 Lua：定位校验函数（如 `hndl`）与 `BitXOR`，把它化简为 `ret = i ^ j ^ key` 形式，写出反解式。
5. 写本地 C 程序调用 `rand()`/`random()` 取前 N 个序列值，按反解式算出每轮要发送的 `(i, j)`。
6. 用 pwntools 依次发送三组输入；三轮都命中后程序进入栈溢出分支，按 SSP leak 卡构造最终 payload 读 flag。

## PoC

```python
from pwn import *
context.log_level = 'debug'
p = process('./Lua_magic')
p.recvuntil("Enter two numbers in your heart;)\n")
p.sendline("1"); p.sendline("1808823120")
sleep(1)
p.recvuntil("Enter two numbers in your heart;)\n")
p.sendline("1"); p.sendline("840963569")
sleep(1)
p.recvuntil("Enter two numbers in your heart;)\n")
p.sendline("1"); p.sendline("1684516446")
sleep(1)
# 三轮通过后进入 read(0, b, 280) 栈溢出；后续按 SSP leak 卡构造
```

```c
/* 本地复现 glibc 默认序列：rand() 与 random() 默认种子 1 同序列 */
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    for (int i = 0; i < 3; i++) printf("%d\n", rand());
    return 0;
}
/* 输出：1804289383 846930886 1681692777 */
```

```text
# 反解公式（固定 i=1）
j = r ^ 1 ^ 5977654
r1=1804289383 -> j=1808823120
r2=846930886  -> j=840963569
r3=1681692777 -> j=1684516446
```

```lua
-- dump 出的明文 Lua 核心
function BitXOR(a,b) ... end
function hndl(i,j)
    j = BitXOR(5977654,j)
    return BitXOR(i,j)
end
```

## 变体与关联

- 变体：脚本加密换成 RC4/AES 或字节码（`luaL_loadbuffer`）；思路仍是在解密/加载边界 dump，再按 Lua 字节码或源码分析。
- 变体：C 侧随机数换成 `srand(time(0))` 或自定义 LCG，需要先泄露种子或观察输出；若不可预测，则需从内存读出目标值或绕过比较。
- 关联：[[ctf-reverse-lua53-bytecode-xor-rc4]]——Lua 字节码加密与反汇编（本卡是 Lua 源码 + C API 调用面）。
- 关联：[[binary-pwn-sandbox-escape-lua51-bytecode-forloop-tvalue-fake-closure]]——Lua 5.1 字节码/VM 的利用视角。
- 关联：[[binary-pwn-stack-ssp-leak-argv0-arbitrary-read]]——本题通过校验后 `read(0,b,280)` 溢出读 flag 的最终手法。
- 边界：Lua 脚本被编译成字节码且去符号、解密在多线程/信号处理中完成难以断点、随机数不可预测、校验函数不可逆（哈希）时，本卡方法部分失效。

## 检测与防御

- 检测（针对这类 CTF 题/样本）：二进制导入 Lua API、内存中出现 `function ` 等 Lua 源码特征、解密缓冲区可直接 dump；运行期存在 `luaL_loadstring`+`lua_pcall` 调用链。
- 防御/出题加固：不要把秘密或关键逻辑只放在"加密脚本"里，内存 dump 可绕过；可用 Lua 字节码、去符号与多段解密提高门槛，但本质上仍可逆；真实产品不要把密钥/凭据嵌入客户端脚本。
