---
id: ctf-reverse-blackbox-bitflip-permutation-mapping-recovery
title: 无附件黑盒服务逆向：逐比特翻转输入按彩色回显定位映射位置，恢复 768 位位置换后重排密文得到明文
type: scenario
domain: ctf
path: ctf/reverse
technique: blackbox-single-bit-flip-position-permutation-recovery
tags:
- ctf
- reverse
- blackbox
- oracle
- bit-permutation
- probing
- pwn
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1088
  verified_at: '2026-12-12T21:10:57+08:00'
  notes: 已对照原文与9图核对：长度 oracle 得 flag_len=96、768 位绿色二进制回显+红色标记、逐比特清零并发探测得 768 条 i→p 映射、cipher[dict_map[i]] 重排后 From Binary 得 96 字节明文，与图 6/7/8/9 一致；正文修复了原文站点转义丢失的 /xff、/n。标题/别名/正文无比赛名与靶机地址，出处仅存 staging notes。dedup 仅 related 无重复。
url: /docs/ctf/reverse/ctf-reverse-blackbox-bitflip-permutation-mapping-recovery/
draft: false
kb_aliases:
- 无附件靶机逆向
- 单比特翻转探测映射
- 比特位置换恢复
- 彩色回显 oracle
- 黑盒比特洗牌
---

## 一句话结论

只有远程服务、没有二进制附件时，若服务对固定长度输入回显一段与之等长的二进制串、并把某个比特用颜色标记出来，可把输入全置 1 后逐位清零重发：每次哪个输出位被标色，就说明该输入位在置换中的目标位置；对全部 768 位（96 字节×8）各探测一次即恢复完整位置换，再按映射从服务固定返回的密文比特串中逐位取值，重排后按字节解码即可得到明文。

## 原理

- **黑盒即 oracle**：服务在长度校验通过后，把用户输入按一个未知的比特位置换（"dance"）嵌入到输出比特串中，并在输出里用颜色标出"你这次输入中被操作的那个比特"落到哪一位；置换本身固定、确定性。
- **差分探测恢复映射**：构造 96 字节全 1（0xff）输入，第 i 次只把第 i 个比特清零，其余保持 1；服务回显中唯一被标色的位置 p 就是输入位 i 的映射目标。由于 0 与 1 在回显中可区分（颜色/字符），一次请求就得到一条 `i → p`。
- **为什么用全 1 背景**：输入位与控制位一一对应、输出长度固定（768=96×8），全 1 背景让"被清零的那一位"在回显中最显眼，避免多位同时变化时无法定位；也便于识别解析边界。
- **重排密文**：服务每次都返回同一段 768 位密文（flag 的比特表示）并把输入位映射混在其中；恢复 `i→p` 后，对 i 从 0..767 依次取 `cipher[p_i]`（或按逆映射取值），拼回 768 位即明文比特，按 8 位一组转 ASCII 得到 flag。
- **工程要点**：768 次连接可并发（原文用 40 线程 pwn remote）快速完成；回显带 ANSI 颜色码，先正则剥离再定位；长度 oracle 先用不同长度试探（错误时回 "Wrong length"），确定 flag_len=96。

## 触发条件

- 只有远程靶机/服务，无可分析二进制；服务对输入长度有校验（如 96 字节）并在正确长度时回显等长比特串+着色标记。
- 置换固定、确定性（同一输入同一输出、标记位置稳定），且着色/字符差异可被程序解析。
- 允许大量连接（768 次量级）或在可接受时间内并发完成。
- 能获得服务在正确长度下返回的固定密文比特串。

## 利用步骤

1. 连接服务，用不同长度输入确认长度 oracle（回显 `Wrong length` 或进入下一阶段），得到正确长度 L（示例 96 字节→768 位）。
2. 提交全 1 的 0xff×L 输入，确认回显为 768 位二进制并含一个着色位置。
3. 对每个比特 i：把 0xff×L 的第 i 位清零后重发，剥离 ANSI 颜色码，记录回显中标记位置 p_i；并发收集全部 768 条 `(i, p_i)`。
4. 对服务返回的 768 位密文按 `cipher[p_i]` 重排（或按逆置换），得到明文比特串。
5. 以 8 位一组转字节/ASCII（CyberChef "From Binary" 或脚本），得到完整 flag。
6. 校验：重排结果应符合 flag 字符集；如有缺位，检查解析边界与着色定位是否偏移。

## PoC

```python
from pwn import *
from concurrent.futures import ThreadPoolExecutor
import re

HOST, PORT, L = "target", 19315, 96
ansi = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')

def probe(i):
    p = remote(HOST, PORT, timeout=15)
    p.recvuntil(b'Welcome to dance: ')
    buf = bytearray(b'\xff' * L)
    buf[i // 8] &= ~(1 << (7 - i % 8))   # 仅第 i 位清零
    p.sendline(bytes(buf))
    p.recvuntil(b'Start from 0\n')
    data = ansi.sub('', p.recvuntil(b'Checking').decode('utf-8', 'ignore'))
    p.close()
    # 回显中唯一的 0/着色位置即映射目标
    return i, [j for j, ch in enumerate(data) if ch == '0'][-1]

with ThreadPoolExecutor(max_workers=40) as ex:
    mapping = dict(ex.map(probe, range(8 * L)))

cipher = "<服务返回的 768 位密文>"
bits = ''.join(cipher[mapping[i]] for i in range(8 * L))
flag = ''.join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8))
print(flag)
```

（原文用 `change_bit` 构造输入、`find_zero_positions` 解析回显、线程池并发 768 次；解析规则按实际回显格式调整。）

## 变体与关联

- 变体：若服务用颜色而非字符差异标记，可先剥离 ANSI 码按颜色区间解析；若一次回显多个标记，可分组交叉验证映射一致性。
- 变体：置换若有偏移/分块结构，可先探测少量位识别分块大小，再按块恢复；输入位多于回显位（压缩置换）时需多组背景值求解。
- 关联：黑盒选择明文建表思路见 [[ctf-crypto-blackbox-chosen-input-mapping]]（那里恢复的是"值→字符"替换表，本卡恢复的是比特位置换）。
- 边界：置换含随机化/每次连接变化、或回显不标记位置时失效；高频连接可能被限速，需要降低并发或复用会话。

## 检测与防御

- 检测（出题/服务侧）：短时间内同一来源大量连接且输入仅个别比特不同；输入为高比例 0xff 的二进制载荷。
- 防御（出题）：置换加随机 salt/每次会话变化，回显去掉位置标记；限制连接频率与单 IP 并发。
