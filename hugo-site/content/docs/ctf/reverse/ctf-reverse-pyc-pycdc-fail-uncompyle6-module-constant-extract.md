---
id: ctf-reverse-pyc-pycdc-fail-uncompyle6-module-constant-extract
title: Python 3.8 pyc 反编译回退：pycdc 输出中断改 uncompyle6，垃圾代码中只取模块级 print 常量
type: scenario
domain: ctf
path: ctf/reverse
technique: pyc-decompiler-fallback-module-const-shortcut
tags:
- ctf
- reverse
- python
- pyc
- decompiler
- uncompyle6
- pycdc
- bytecode
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:32:44+08:00'
  notes: 已对照原文与图片核对；pycdc中断换uncompyle6与base64加ROT19加倒序复算一致，明文含活动标识未写入卡
url: /docs/ctf/reverse/ctf-reverse-pyc-pycdc-fail-uncompyle6-module-constant-extract/
draft: false
kb_aliases:
- pycdc 反编译失败
- uncompyle6 反编译 pyc
- pyc 反编译工具回退
- 模块级 print 常量
- 反编译结果筛取
---

## 一句话结论

拿到 pyc 先按 magic 确认 Python 版本再选反编译器：pycdc（Decompyle++）对部分 Python 3.8 字节码只输出到一半就中断，换 uncompyle6 3.7.4 可完整还原；若反编译结果里绝大多数是与校验无关的函数（本题是大量 turtle 绘图函数），不要通读，直接定位模块级 `print(...)` 与长字符串常量——本题真实逻辑只有一行 base64 常量，再做凯撒位移（量 19）与整串倒序两层小变换即得 flag。

## 原理

- **pyc 结构与工具差异**：pyc 文件 = 版本头（3.7+ 为 16 字节）+ marshal 序列化的 PyCodeObject；反编译器把 code object 还原成源码。不同工具对新版本 opcode 的覆盖差异很大：pycdc 对 3.8 的部分控制流结构（`with`/`try` 相关的 FINALLY 块等）支持不全，可能输出若干函数后直接结束且不报显眼错误；uncompyle6 3.7.4 声明支持 3.8 字节码，能完整输出。
- **冗余代码是天然掩护**：题面用几十上百行 turtle 绘图函数占满反编译结果，真实判断只有模块末尾一条 `print('base64...')`；逐行阅读会淹没在无关函数里。
- **筛取位置**：Python 模块顶层语句在字节码里是按顺序执行的指令，模块级 `print` 调用与其常量都保留在反编译文本/`co_consts` 中；搜 `print(` 或明显的长 base64 字符串即可一步定位。
- **变换链**：打印的字符串先 base64 解码（得到含 `{`、`}` 的乱序串），再做凯撒位移——本题等价 CyberChef 的 ROT13、amount 19（字母按自身大小写前移 19，非字母不动），最后整串倒序得到 flag；注意 amount 是 19 不是 13，三层必须按相反顺序还原。
- **为什么成立**：三层都是可逆编码/替换，没有密钥与不可逆哈希；反编译拿到常量后纯离线即可还原。

## 触发条件

- 附件为 pyc/pyo，magic 显示 Python 3.8（前 4 字节按内置 magic 表核对）。
- pycdc 反编译输出不完整、中途结束或报不支持的 opcode。
- 反编译结果中存在大量与校验无关的函数，模块级有可疑长字符串常量。

## 利用步骤

1. 读文件前 4 字节 magic，与目标版本的 `importlib.util.MAGIC_NUMBER` 对照，确认 Python 版本后再选工具。
2. 先试 `pycdc target.pyc`；若输出中断或报错，换 `uncompyle6 -o out target.pyc`；仍失败时用同版本 Python 的 `dis`/`pycdas` 直接看模块级指令与 `co_consts`。
3. 在反编译文本中搜 `print(`、`if __name__`、base64 特征串，忽略前面的绘图/工具函数。
4. 按题目顺序执行逆变换：base64 解码 → 凯撒逆位移 → 倒序（或按实际加密顺序倒着做）。
5. 结果按 flag 格式确认；正向回代三层变换应还原出原常量。

## PoC

```python
import base64

s = "fVJXNjE0ODBpM2RrZmNSVzYxNDgwaTNka01BSlVPe25oc20="   # 反编译出的模块级常量
data = base64.b64decode(s).decode()        # }RW61480i3dkfcRW61480i3dkMAJUO{nhsm

def caesar(ch, n):
    if 'a' <= ch <= 'z':
        return chr((ord(ch) - 97 + n) % 26 + 97)
    if 'A' <= ch <= 'Z':
        return chr((ord(ch) - 65 + n) % 26 + 65)
    return ch

rot = ''.join(caesar(c, 19) for c in data)  # ROT13 操作、amount=19（前移）
print(rot[::-1])                            # 整串倒序即 flag
```

说明：常量与变换顺序来自题目样本，脚本已本地复算验证；最终明文为 flag 格式，卡内不写出。

## 变体与关联

- **工具回退链**：pycdc → uncompyle6 → decompyle3 → pycdas/dis 手工读字节码；版本越高越依赖对应工具是否跟进新 magic/opcode。
- **常量变体**：可疑串可能放在 `co_consts`、模块级赋值、函数默认参数或 `__doc__` 中；搜不到 `print` 时直接遍历常量表。
- **变换变体**：base64 前后可能叠加换表、ROT、倒序、XOR 单字节；全部可逆时按栈顺序倒推即可。
- **关联卡片**：[[code-analysis-reverse-unpacking-pycdas-constants-key-disassembly]]（反编译不全时用 pycdas 直读常量）、[[code-analysis-reverse-unpacking-pyc-bytecode-junk-remove-co-code-length]]（字节码被加花导致反编译失败的另一类场景）、[[ctf-reverse-printable-ascii-caesar-hidden-permutation-table]]（凯撒类变换的逆向）。
- **边界**：pyc 被加花/加密时换工具无效，需先修字节码或解密；被 PyInstaller/PyArmor 打包时要先解包。

## 检测与防御

- **解题侧**：先版本、后工具、再常量定位；不要通读反编译结果，优先看模块级语句与字符串常量。
- **检测特征**：反编译输出在某个函数中途结束、pycdc 无完整输出；源码大量无关注释/绘图代码掩护少量关键语句。
- **防御视角**：pyc 与源码级编码只是提高逆向成本，不构成保护；敏感逻辑放服务端，或使用编译型扩展并配合完整性校验。
