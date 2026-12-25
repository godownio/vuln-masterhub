---
id: binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import
title: Python3 字母黑名单 pyjail：NFKC 相似字母写 __𝑖𝑚𝑝𝑜𝑟𝑡__/system + 八进制字符串绕关键字过滤
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-nfkc-identifier-octal-string-bypass
tags:
- python
- pyjail
- sandbox-escape
- nfkc
- unicode
- identifier
- octal-escape
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V937
  verified_at: '2026-11-17T23:58:13+08:00'
  notes: 已对照原文全文及13张图核对：两道题源码、关键字清单(图11)、最终payload(图10/12含flag回显)均与卡片一致；本机验证NFKC('𝑖𝑚𝑝𝑜𝑟𝑡')→'import'且payload原始文本不含任何ASCII字母/被禁子串。Challenge1(Py2子类遍历)按既有python-jail-subclass-traversal卡跳过合理。dedup与NFKC-AST、buildclass及八进制subprocess卡触发条件不同；dup-scan无涉及
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import/
draft: false
kb_aliases:
- NFKC 相似字母 pyjail
- 字母黑名单沙盒逃逸
- __𝑖𝑚𝑝𝑜𝑟𝑡__ 绕过
- unicode 标识符注入 pyjail
- 八进制字符串绕黑名单
---

## 一句话结论

只按原始字符串过滤 ASCII 字母或关键字的 Python 3 `exec` 沙箱，可以用 NFKC 兼容字符（数学斜体、全角等）把 `__import__`、`system` 等标识符写成视觉相似但字节不同的 Unicode 形式——CPython 在词法分析时会把标识符 NFKC 归一化成 ASCII，而黑名单只检查原始输入——字符串参数再用 `\157\163` 这类八进制转义拼出 `os`、`cat flag.txt`，源码中不含任何被禁字母即可导入 os 并执行命令。

## 原理

- **Python 3 支持非 ASCII 标识符**（PEP 3131）：`𝑖`（U+1D456 MATHEMATICAL ITALIC SMALL I）、`𝑚`、`𝑝`、`𝑜`、`𝑟`、`𝑡` 等数学斜体字母都是合法标识符字符。
- **解析期做 NFKC 归一化**：CPython 在词法阶段把所有标识符转换成 NFKC 标准形再比较与识别，`__𝑖𝑚𝑝𝑜𝑟𝑡__` 被当作 `__import__`、`𝑠𝑦𝑠𝑡𝑒𝑚` 当作 `system`；归一化同样作用于关键字位置，`𝑖𝑚𝑝𝑜𝑟𝑡` 会被归一化成 `import` 关键字（`unicodedata.normalize('NFKC','𝑖𝑚𝑝𝑜𝑟𝑡') == 'import'`，本机已验证）。
- **黑名单检查对象错位**：题目用 `for n in "ABC...xyz": if n in inp: exit()` 逐字母检查原始输入，或 `if 'import' in text`/`'os' in text` 做子串检查。NFKC 只在 exec 解析时发生，黑名单看到的是 Unicode 码点，`'a'`～`'z'` 均不出现，检查全部通过。
- **八进制字符串**：Python 字符串字面量支持 `\ooo` 转义，`"\157\163"` 就是 `"os"`，`"\143\141\164\040\146\154\141\147\056\164\170\164"` 就是 `"cat flag.txt"`；源码里只有反斜杠和数字，任何字母/关键字子串过滤都看不到字符串内容。
- **为什么成立**：过滤发生在 exec 之前、针对原始文本；解释器在 exec 时重新按语言规范归一化/解析同一份文本。两者对"同一个标识符"的字节表示认知不一致，就产生了绕过。该手法对"禁全部英文字母"与"禁 import/os/system 等关键字子串"两类沙箱都有效（原文在两道题上分别验证）。
- **版本边界**：这是 Python 3 特性，Python 2 标识符仅支持 ASCII，同样写法无效；数学斜体小写 `h` 在 U+1D455 未分配，需要时用 U+210E（ℎ，NFKC→h）替代。

## 触发条件

- 目标为 Python 3 的 `input()` + `exec()` 沙箱，且过滤在原始字符串层面进行：按 ASCII 字母逐字符检查，或按关键字/函数名子串检查（如 eval/exec/import/open/os/read/system/write）。
- 沙箱没有拒绝非 ASCII 标识符，也没有在过滤前对输入做 NFKC 归一化。
- 执行环境保留完整 `__builtins__`（本手法只绕输入过滤，不绕 builtins 删除）或至少可调用 `__import__`；进程有执行系统命令的权限。

## 利用步骤

1. 判断过滤层次：提交含普通 ASCII 字母的探测语句，确认是按字符还是按关键字子串拦截。
2. 把要调用的标识符换成 NFKC 兼容字符：`__𝑖𝑚𝑝𝑜𝑟𝑡__`、`𝑠𝑦𝑠𝑡𝑒𝑚`；需要写 `import` 关键字时也可写成归一化后相同的 Unicode 形式。
3. 把字符串参数（模块名、命令、文件名）全部改写成八进制转义：`"\157\163"`→os、`"\143\141\164\040\146\154\141\147\056\164\170\164"`→cat flag.txt。
4. 组合成 `__𝑖𝑚𝑝𝑜𝑟𝑡__("\157\163").𝑠𝑦𝑠𝑡𝑒𝑚("<octal command>")` 提交，`exec` 解析时归一化并执行。
5. 若目标还按关键字子串拦截，确认 payload 的原始文本中不出现任何被禁 ASCII 子串（NFKC 字符和八进制转义天然满足）。

## PoC

原文在"禁全部英文字母"的自制题与某 pyjail 题（子串拦截 eval/exec/import/open/os/read/system/write）上均打通：

```text
__𝑖𝑚𝑝𝑜𝑟𝑡__("\157\163").𝑠𝑦𝑠𝑡𝑒𝑚("\143\141\164\040\146\154\141\147\056\164\170\164")
```

等价明文语义：`__import__("os").system("cat flag.txt")`，回显 `flag{This_Is_A_Flag}`。

辅助生成相似字母（数学斜体小写字母，U+1D44E 起，h 缺位用 U+210E）：

```python
import unicodedata
def italic(s):
    out = ''
    for ch in s:
        if 'a' <= ch <= 'z':
            cp = 0x1D44E + (ord(ch) - ord('a'))
            if cp == 0x1D455:      # 数学斜体 h 未分配
                cp = 0x210E
            ch = chr(cp)
        out += ch
    return unicodedata.normalize('NFKC', out) == s and out  # 自检归一化一致
```

（只需保证交付源码中的字符经 NFKC 后等于目标 ASCII 名；全角字母 `ｉｍｐｏｒｔ` 同样可行。）

## 变体与关联

- 变体：全角字母（`ｉｍｐｏｒｔ`、`ｏｓ`）、数学粗体/花体等任何 NFKC 兼容字母都可替换；字符串也可用 `chr()`/`bytes`/`__doc__` 切片等方式构造，八进制只是最简形式。
- 变体：同一思路可绕"关键字子串"式 WAF/沙箱（如把 `import` 写成归一化关键字形式），不限于字母逐字符过滤。
- 关联：`[[binary-pwn-sandbox-escape-buildclass-hijack-decorator-nfkc]]`（同一 NFKC 标识符原理，但场景是禁 `h/u/i/"'/` + 空 builtins + 禁括号，需要劫持 `__build_class__` 和装饰器链）、`[[binary-pwn-sandbox-escape-nfkc-ast-name-decorator-cr-bypass]]`（NFKC 绕 AST Name 原始字符串回查）、`[[binary-pwn-sandbox-escape-python-eo-blacklist-octal-subprocess]]`（八进制字符串构造的另一种字符集沙箱）、`[[binary-pwn-sandbox-escape-python-jail-subclass-traversal]]`（builtins 删除型沙箱的对象图逃逸，本卡不涉及）。
- 边界：若过滤器拒绝任何非 ASCII 字符、或先 NFKC 归一化再做黑名单、或用 AST 白名单按规范化后的名字检查，本手法失效；原文为 CTF 环境，Python 小版本对标识符归一化一致（PEP 3131 标准行为）。
- 生态关联：原文后记指出 Rust 的 `non_ascii_idents` 也允许非 ASCII 标识符（如希腊字母常量名），同类"视觉相似字符 vs 文本过滤"的差异面在 Rust 工具链中同样存在。

## 检测与防御

- 检测：对沙箱输入中出现数学字母（U+1D400–U+1D7FF）、全角字母（U+FF21–U+FF5A 等）、其他 Script 字母告警；检查源码中字符串字面量是否大量使用八进制/十六进制转义。
- 修复：过滤前先 `unicodedata.normalize('NFKC', text)` 并对归一化结果做黑名单；或直接拒绝所有非 ASCII 字符；更彻底的做法是不 exec 用户源码，改用 AST 白名单（按归一化后的标识符判定）。
- 加固：真正的隔离依赖独立低权限进程/容器/seccomp，而不是输入过滤；flag 不要放在沙箱进程可读路径。
