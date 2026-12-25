---
id: ctf-pwn-string-overflow-ascii-ret-skip-push-ebp
title: 字符串输入缓冲区紧贴返回地址：用可打印 ASCII 地址改写 ret，跳转失败时 +1 跳过 push ebp 序言
type: scenario
domain: ctf
path: ctf/pwn
technique: string-overflow-ascii-ret-address-skip-push-ebp
tags:
- ctf
- pwn
- reverse
- stack-overflow
- ret2text
- 32bit
- pe
- ascii-address
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1137
  verified_at: '2026-12-13T08:53:10+08:00'
  notes: 已对照原文全文与3图核对：0x402463 push ebp序言、0xc+4栈布局、ASCII地址c$@/d$@与+1跳过push ebp均与图01/正文一致；无比赛名与source字段
url: /docs/ctf/pwn/ctf-pwn-string-overflow-ascii-ret-skip-push-ebp/
draft: false
kb_aliases:
- 字符串溢出改 EIP
- ASCII 返回地址
- 可打印地址 ret
- 跳过 push ebp
- ret 地址 +1 微调
- 栈帧微调跳转
---

## 一句话结论

32 位固定基址程序中，`char buf[12]` 之后紧跟 saved EBP（共 0xc+4=16 字节），再往后就是返回地址；当输入按 C 字符串处理（`scanf("%s")`/`strlen`）只能写入可见字符时，挑选低 3 字节均为可打印 ASCII 的代码地址（如 0x00402463 → "c$@"，字符串结尾的 `\0` 天然补齐第 4 字节 0x00），把 3 个字符追加在 16 字节填充后即可覆盖返回地址改走控制流；若跳到函数首字节仍不成功，把地址 +1 进入序言之后（0x00402464 → "d$@"）再试，实测即可通过。

## 原理

- **栈布局**：32 位 x86 帧中 `char buf[12]` 占 [ebp-0xc, ebp-1]，saved EBP 占 4 字节，返回地址位于 saved EBP 之后。从 buf 起算，写满 12+4=16 字节后，后续写入正好落在返回地址上。
- **字符串约束**：输入经 `scanf("%s")` 读入并在末尾补 NUL，攻击者只能逐字符写入 0x01–0xff 中非空白字节，且最后一个写入字节后必为 0x00。32 位用户态代码地址形如 0x0040xxxx，高字节本来就是 0x00，因此只需地址低 3 字节全部落在可打印 ASCII（0x20–0x7e），如 0x00402463 → `63 24 40 00` → "c$@" + NUL。这是"只能打字符串"场景下的地址选择约束。
- **目标位置**：被覆盖的 ret 应指向能输出 flag 或绕过校验的代码位置（本题为 0x00402463 附近一段打印/读取逻辑），而不是任意可执行位置。
- **+1 序言微调**：该位置首字节是 `push ebp; mov ebp, esp; push ebx; sub esp, 34h`（图 01）。直接进入 0x00402463 会崩溃；进入 0x00402464（`mov ebp, esp`，跳过 `push ebp`）后成功。跳过 `push ebp` 会把帧基准直接设到返回地址弹出后的栈顶，相当于整帧下移一格，是 32 位下常见的"栈平衡"微调手段——遇到 ret 进函数起点崩溃而地址字节仍可控时，先试 ±1 偏移进入序言之后。
- **前提**：无 PIE/ASLR（PE ImageBase 0x400000 固定），地址可直接硬编码；缓冲区与返回地址之间没有 canary。

## 触发条件

- 32 位程序（PE/ELF），关闭 PIE 或基址固定，目标代码地址已知。
- 输入缓冲区与 saved EBP/返回地址相邻，输入函数无长度检查（`scanf("%s")`、`gets`、`strcpy`）。
- 输入以 C 字符串写入，只能携带可见字符，且末尾自动补 NUL。
- 程序中存在可以直接输出 flag 或跳过校验的代码位置，且其地址低 3 字节可打印。

## 利用步骤

1. 逆向确认栈帧：缓冲区大小 n，填充长度 = n + 4（saved EBP），返回地址从偏移 n+4 开始。
2. 在代码段中寻找目标位置，枚举低 3 字节均为可打印 ASCII 的地址（如 0x00402463）。
3. 构造 payload：n+4 字节填充 + 地址低 3 字节（小端、按 ASCII 字符书写）；字符串末尾 NUL 自动写入第 4 字节 0x00。
4. 发送输入运行；若崩溃或未达目标，把目标地址 +1（跳过 `push ebp`）再试，也可 -1 或 +2 继续微调序言位置。
5. 命中后由程序输出 flag 或被劫持的校验流程给出结果。

## PoC

```python
import struct

target = 0x00402464                     # 0x00402463 失败后 +1 跳过 push ebp
low3 = struct.pack("<I", target)[:3]
assert all(0x20 <= b <= 0x7e for b in low3), "地址低 3 字节必须可打印"

payload = b"A" * 16 + low3              # 12 字节 buf + 4 字节 saved EBP + 3 字节返回地址
print(payload.decode())                 # 交互题中作为一行输入发送；NUL 由 scanf 截断补上
```

## 变体与关联

- 若输入来自 `read`/argv 等可写任意字节的通道，则无 ASCII 约束，可直接 `p32(target)`。
- 若目标函数开头是 `push ebp; mov ebp, esp`，+1 跳过序言是首选微调；若仍崩溃，可再试 +2/+3 跳过 `push ebx` 等 callee-saved 寄存器保存。
- 与常规 ret2win 的共同点是复用固定地址代码；区别是这里返回地址必须是"能写进字符串的可见字节"，地址选择空间受可打印性限制。
- 若程序有 canary/ASLR，则需要先泄露再改写，不属于本场景。

## 检测与防御

- 编译期加栈保护（/GS、`-fstack-protector`）与 ASLR（PE /DYNAMICBASE、PIE），限制输入长度（`%11s`、`fgets`）。
- 审计关注"小缓冲区 + `scanf("%s")` + 固定基址 + 附近有直接输出 flag 的代码"这一组合。
