---
id: ctf-reverse-language-server-binary-parent-check-patch-chained-encoding-decode
title: Language Server Protocol 二进制逆向：patch 父进程 code.exe 与文件名检查，利用 completion/applyEdit 协议还原状态，按 md5 首字节回溯解码 base58/反转/递增凯撒链
type: scenario
domain: ctf
path: ctf/reverse
technique: lsp-binary-patch-chained-encoding-backtrack
tags:
- reverse
- lsp
- golang
- patching
- caesar
- base58
- backtracking
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:58+08:00'
  notes: 已对照原文 Re/flag-LS 核对：Go 1.23 LSP exe、父进程 code.exe 与 input.flag 检查可 patch、base58/反转/凯撒(偏移 13 起每次 completion +1) 三选一、结果拼 md5 首字节、applyEdit 强制改写、publishDiagnostics 回显、my.flag 回溯搜索 depth=47 与 offset 13..13+47 的 PoC 与原文脚本一致；已把“依次”修正为“分别（每轮三选一）”。
url: /docs/ctf/reverse/ctf-reverse-language-server-binary-parent-check-patch-chained-encoding-decode/
draft: false
kb_aliases:
- flag-LS
- LSP 逆向
- Language Server 校验补丁
- 递增偏移凯撒解码
- md5 首字节回溯
---

## 一句话结论

题目是一个 `.flag` 文件的 VSCode Language Server Extension（Go 1.23 编译 exe，package path 混淆但保留部分方法名）：启动时检查父进程是否为 `code.exe`、只允许打开 `input.flag`，patch 两处检查即可在本地运行；服务器对编辑器内容分别（每轮三选一）做 base58 编码、字符串反转、凯撒加密（偏移从 13 开始，每次 `textDocument/completion` 调用 +1），把结果与其 md5 首字节拼接后经 completion 返回；若用户不选补全项，会随机选一种算法加密当前内容并通过 `workspace/applyEdit` 强制改写；所有输入经 `textDocument/publishDiagnostics` 回显。逆向其 handler（按保留的方法名定位）后，对 `my.flag` 做回溯搜索：每层数据末字节是内容的 md5 首字节（校验），内容可能是上一层的 base58/反转/凯撒（偏移逐层 -1，范围 13..13+47）三种之一，逐字节剥离拼接即得 flag。

## 原理

- **LSP 协议面**：Language Server 通过 JSON-RPC（stdin/stdout 或 socket）处理 `textDocument/completion`、`workspace/applyEdit`、`textDocument/publishDiagnostics` 等；理解协议后可用自写客户端驱动、观察回显与补全内容，逆向其编码链。
- **二进制检查与 patch**：exe 启动检查父进程名（"code.exe"）与打开文件名（只允许 input.flag），不满足直接 exit；在 Go 二进制中定位字符串交叉引用即可找到检查点并 patch（NOP/改跳转）。
- **编码链（加密方向，每轮）**：`encode = base58(content)? / reverse(content)? / caesar(content, offset)` 三选一（应用层逻辑），结果附加 `md5(result)[0]` 的字符（首字节作为完整性标记），凯撒偏移从 13 起每次 completion +1；服务器混用这些让用户“选择补全项”时不断变形。
- **逆向解码（回溯）**：给定最终 `my.flag`：每层取末字节 `h` 与内容 `c`，先验证 `md5(c)[0] == h`；然后枚举三种逆变换（base58 解码、反转、按当前偏移的凯撒解密），对可行分支递归；由于偏移随层递减且层数已知（47），搜索空间 = 3×48 条分支带 md5 剪枝，可快速收敛到唯一明文。
- **验证**：md5 首字节把每层“解密是否正确”变成强校验（1/16 假阳性每层，叠加后唯一）。

## 触发条件

- 拿到 Language Server 的 exe 与加密后的 `my.flag`。
- 能 patch 二进制检查或能伪造运行环境（父进程名、文件名）。
- 编码链为有限可逆变换组合、且每层带自校验（md5 首字节类）。

## 利用步骤

1. 在 exe 中定位 "code.exe" 与 "input.flag" 字符串交叉引用，patch 父进程与文件名检查；或写脚本以 code.exe 名义拉起。
2. 按保留的方法名定位 handler（completion/applyEdit/publishDiagnostics），理清每轮变形与 md5 首字节拼接位置。
3. 对 `my.flag` 实现回溯：`search(data, depth, caesar_offset, flag)`——验证 md5 后依次尝试 base58/反转/凯撒（offset 逐层 -1），末字节拼入结果。
4. 遍历初始 offset（13..13+47），输出经 md5 全链验证的唯一明文。

## PoC

```python
import hashlib, base58

def verify(content, expected_hash):
    return hashlib.md5(content).hexdigest()[0] == chr(expected_hash)

def decrypt_caesar(s, offset):
    return ''.join(
        chr(((ord(c)-ord('a')-offset) % 26) + ord('a')) if 'a' <= c <= 'z' else
        chr(((ord(c)-ord('A')-offset) % 26) + ord('A')) if 'A' <= c <= 'Z' else
        chr(((ord(c)-ord('0')-offset) % 10) + ord('0')) if '0' <= c <= '9' else c
        for c in s).encode()

def search(data, depth, caesar_offset, flag):
    if depth == 0:
        print(flag[::-1]); return
    h, content = data[-1], data[:-1]
    if not verify(content, h): return
    r = base58.b58decode(content) if is_base58(content) else None
    if r: search(r[:-1], depth-1, caesar_offset-1, flag + chr(r[-1]))
    rev = content[::-1]
    search(rev[:-1], depth-1, caesar_offset-1, flag + chr(rev[-1]))
    cae = decrypt_caesar(content, caesar_offset)
    search(cae[:-1], depth-1, caesar_offset-1, flag + chr(cae[-1]))

for offset in range(13 + 47):
    search(my_flag, 47, offset, "")
```

## 变体与关联

- 变体：其它“编辑器插件/LSP 载体”的恶意或校验逻辑（VSCode 扩展逆向）；编码链换成 AES/自定义置换但每层带校验时回溯框架不变。
- 关联：`workspace/applyEdit` 强制改写编辑器内容也是攻击面（插件可写文件）——防御视角下 LSP 扩展的信任边界与本卡互镜。
- 边界：原文为 CTF（confidence medium）；偏移范围与层数按题目常量。

## 检测与防御

- 检测：Language Server 检查父进程/固定文件名属可疑行为；`applyEdit` 强改用户内容、`publishDiagnostics` 泄露全量输入应告警。
- 防御：编辑器侧限制扩展强制改写与诊断内容；对插件二进制做来源校验。
