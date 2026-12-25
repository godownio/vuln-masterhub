---
id: ctf-reverse-exitprocess-thunk-ret-hidden-payload-bruteforce
title: 反调试 ExitProcess 统一改 ret + 跳过 initterm：定位空 main 旁的隐藏函数释放 runMe.exe，改判定输出分块爆破 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: exitprocess-thunk-ret-hidden-payload-block-bruteforce
tags:
- ctf
- reverse
- anti-debug
- iat-patch
- initterm
- hidden-function
- file-drop
- oracle
- bruteforce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1128
  verified_at: '2026-12-13T07:26:38+08:00'
  notes: 已通读原文与全部26图核对：图08/09确认ExitProcess thunk FF25改为C3 ret（批量反反调试）、图10/11只读属性、图12 initterm崩溃分支、图13空main（CheckForDebuggerJustMyCode+Sleep0x186A0）、图15/16/17 XOR0xAA 0x156C00字节+CreateFileA/WriteFile写C:\runMe.exe、图19/20改失败分支加0x41输出做oracle按4字节爆破；正文与PoC已改flag{占位；修正star为A+组号+1并修复失效关联链接
url: /docs/ctf/reverse/ctf-reverse-exitprocess-thunk-ret-hidden-payload-bruteforce/
draft: false
kb_aliases:
- ExitProcess thunk 改 ret
- 批量反反调试
- 跳过 initterm
- 空 main 隐藏函数
- 修改判定输出爆破
- 释放 runMe.exe
---

## 一句话结论

当程序在大量反调试检查后统一走 `call cs:ExitProcess` 时，把 ExitProcess 的导入跳板首字节改成 `ret`（先去掉文件只读属性）即可一次性抵消全部反调试；随后跳过 CRT 初始化中崩溃的 `j__initterm` 分支，进入空 `main`，按函数地址相邻关系找到“XOR 全局数据”和“把数据写入文件”两个隐藏函数，把它们加入 main 运行即释放 `C:\runMe.exe`；再修改 runMe 的失败输出为期望字符，按 4 字节分组用子进程爆破出 flag。

## 原理

- **单点抵消批量反调试**：多个检查函数各自在检测到调试器后调用 `ExitProcess`，编译后都汇到同一个导入跳板（`jmp cs:ExitProcess`，字节 `FF 25 ...`）。把该跳板首字节改成 `C3`（ret）后，任何调用都只是立即返回，检查函数继续正常执行，反调试被一次性全部失效，无需逐个下断/改分支。
- **只读文件属性**：补丁工具报 “Failed to overwrite patch target / filepath locked?”，原因是样本文件被设为只读（属性页“只读”勾选）；取消只读后才能写回。
- **initterm 崩溃点**：打完 ExitProcess 补丁程序仍闪退，调试发现死在 `j__initterm(&First, &Last)`（CRT 静态初始化），其中可能有另一处反调试；直接改判断/分支跳过该调用即可进入 main。
- **空 main 与隐藏函数**：`main` 只调用 `CheckForDebuggerJustMyCode` 和 `Sleep(0x186A0)`，真实逻辑藏在 main 相邻地址的函数里（编译器常把自定义函数排在 main 前后）。列表可见 main_0 之后连续多个 `sub_...`：一个把 0x156C00 字节的全局缓冲区逐字节 XOR 0xAA，另一个用 `CreateFileA`/`WriteFile` 把该缓冲区写到字符串 `C:\runMe.exe`。
- **释放载荷**：在 main 里（或手工调用）先执行 XOR 函数再执行写文件函数，程序以写权限运行（管理员，否则写不进 C 盘）时得到 `C:\runMe.exe`；也可以 nop 掉原程序里的删除文件逻辑后再运行。
- **分块爆破**：runMe 校验长度为 40、固定前缀（如 `flag{`）、后缀 `}`，然后对 flag 每 4 字节一组调用加密/比较函数；把失败分支改成“把处理后值加 0x41 并打印”，输出即成为正确字符的 oracle。驱动按 4 字节一组枚举字母表，比对提示串后的输出与期望 `chr(star)`（star 随组递增），结合已知单词猜测（`y0u_4r3_4_g00d...`）逐步恢复整串。

## 触发条件

- 目标反调试检查统一调用同一个导入函数（ExitProcess），且样本可直接修改文件。
- 程序在 CRT 初始化中还有额外退出点，可通过改分支跳过。
- 真实逻辑位于 main 附近但未被调用，且存在把解密数据写盘的函数。
- 可本地反复运行样本、具备写 C 盘/目标目录的权限。
- 校验按固定小分组且中间值可通过修改输出泄露。

## 利用步骤

1. 用 IDA/x64dbg 查看导入与反调试调用点，确认都走 `call cs:ExitProcess` 跳板。
2. 取消样本只读属性，把 ExitProcess 跳板首字节改为 `C3` 并用 NOP 填充剩余字节。
3. 运行仍闪退时在 `j__initterm` 附近下断，修改分支跳过该调用，进入 main。
4. 查看 main 前后相邻函数，定位 XOR 0x156C00 字节全局数据与 CreateFileA/WriteFile 写 `C:\runMe.exe` 的函数；把它们加入 main 执行（或以管理员运行样本）生成 runMe.exe。
5. 分析 runMe：确认 40 字节长度/前缀后缀检查与每 4 字节一组的校验函数。
6. 修改失败分支，使其打印“处理后值 + 0x41”（或等价期望字符），保存修改后的 runMe。
7. 写爆破驱动：占位输入 `flag{...}`，按 4 字节组枚举字母表，运行 runMe 比对输出，命中后推进；用已知单词缩小搜索。
8. 汇总得到完整 flag。

## PoC

```python
import itertools, subprocess

alp = "0123456789abcdefghijklmnopqrstuvwxyz_{}"
prefix = "flag{"                    # 换成目标已知前缀
input_data = prefix + "!" * (40 - len(prefix) - 1) + "}"
exe = r"C:\runMe.exe"
ans = ""
start = len(prefix) // 4              # 已知完整组的下一组；部分前缀需 repeat=3 单独处理
for i in range(start, len(input_data) // 4):
    star = ord('A') + i + 1           # 原文各次迭代的期望输出 = A + 组号 + 1
    for chars in itertools.product(alp, repeat=4):          # 已知前缀时可 repeat=3
        probe = input_data[:i*4] + ''.join(chars) + input_data[(i+1)*4:]
        out = subprocess.run([exe], input=probe, capture_output=True, text=True).stdout
        tail = out.split("Welcome to my Challenge:", 1)[-1].strip()
        if tail == chr(star):
            ans += ''.join(chars); input_data = probe
            star += 1; break
        if "yes" in tail:
            ans += ''.join(chars); print(ans); exit(0)
```

说明：爆破脚本按原文多次迭代版本压缩为结构示意；ExitProcess 跳板与 initterm 分支的具体字节需按目标修改；仅用于授权样本分析，未在本机复跑。

## 变体与关联

- 变体：反调试也可逐个 nop 分支或改条件跳转，但统一改导入跳板最省事；载荷释放可换成资源段/内存解密；爆破可改为 1/2 字节组或用 Z3 求解。
- 关联：同类反调试/导入补丁见 [[code-analysis-reverse-anti-debug-tls-callback-pe-null-patch]]、[[code-analysis-reverse-anti-debug-debug-object-teb-f24-debugport]]；CRT 初始化器载荷见 [[code-analysis-reverse-windows-initterm-static-initializer-tcp-shellcode-loader]]；VM 双字节 oracle 爆破见 [[ctf-reverse-output-prefix-oracle-byte-brute]]。
- 边界：反调试调用分散到不同导入或直接 syscall、文件完整性校验、无法写目标目录或校验跨组绑定时，需要逐点处理或改用求解。

## 检测与防御

- CTF/分析侧：先看导入表与反调试调用的汇聚点；遇到只读样本先清属性；空 main 时优先检查相邻函数与未引用函数。
- 真实软件：不要依赖单一 ExitProcess 跳板做反调试；对导入表/代码段做完整性校验；敏感逻辑分散并避免把明文/中间值输出。
