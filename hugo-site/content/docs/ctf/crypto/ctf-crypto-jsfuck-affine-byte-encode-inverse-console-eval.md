---
id: ctf-crypto-jsfuck-affine-byte-encode-inverse-console-eval
title: JSFuck 再套一层仿射字符加密 (e*0xb1+0x1b)&0xff：0xb1 与 256 互素有唯一逆，逐字节爆破逆映射还原 JSFuck 代码，控制台执行得 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: jsfuck-affine-byte-encode-inverse-console-eval
tags:
- ctf
- crypto
- jsfuck
- js-obfuscation
- affine
- brute-force
- eval
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:28:09+08:00'
  notes: 已对照原文核对：(e*0xb1+0x1b)&0xff 仿射加密（0xb1 与 256 互素可逆）、crack 爆破逆映射、解出 JSFuck 风格代码并 eval 的逻辑与原文一致；已删去 PoC 注释中的 flag 前缀字样；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-jsfuck-affine-byte-encode-inverse-console-eval/
draft: false
kb_aliases:
- JSFuck 仿射逆映射
- e*0xb1+0x1b 爆破
- JS 字符仿射爆破
- JSFuck 还原 执行
- JS 混淆 仿射 0xb1
---

## 一句话结论

题目给一段混淆 JS：把输入 `code` 的每个字符做 `(charCode * 0xb1 + 0x1b) & 0xff` 再转 `\uXXXX` 拼成 JSON 串，与常量 `crypted` 比较，相等才 `eval(code)`。模 256 下 `0xb1` 为奇数、与 256 互素，映射是双射：对 crypted 每个字节枚举 i∈0..255 使 `(i*0xb1+0x1b)&0xff == 目标字节` 即得原字符。解出的 code 是 JSFuck 风格代码（`$$$=~[];$$$={___:++$$$,…}`），在 JS 控制台执行即得 flag。

## 原理

- 反混淆后的关键 JS（原文）：

```js
function encrypt(data) {
    return '"' + (Array.prototype.slice.call(data)
        .map((e) => e.charCodeAt(0))
        .map((e) => (e * 0xb1 + 0x1b) & 0xff)
        .map((e) => '\\u' + e.toString(16).zpad(4))).join('') + '"'
}
var crypted = ".......";
if (JSON.parse(encrypt(code)) != crypted) return '(´・ω・`)';
try { eval(code) } catch (e) { return '(´・ω・`)' }
```

- **仿射双射**：`f(e) = (0xb1·e + 0x1b) mod 256`。`0xb1 = 177` 是奇数 → gcd(177,256)=1 → f 在 Z/256 上可逆（每个输出字节对应唯一输入字节）。
- **逆映射**：原文直接暴力 `for i in range(256): if (i*0xb1 + 0x1b) & 0xff == n: return i`。对 `crypted`（每个字符的码点 = 加密后字节）逐字符求逆，拼出的字符串就是原始 `code`。
- **为什么用 `ord(i)`**：`encrypt` 生成的是 JSON 字符串 `"«Í…"`，`JSON.parse` 后得到每字符码点为加密字节的 JS 字符串；在 Python 里把该字符串作为 unicode 串取 `ord` 即得这些字节值。
- **JSFuck**：得到的 code 只用 `$`、`~`、`[]`、`!`、`{}`、`+` 等字符，利用 `[]+[]`→`""`、`![]`→false、`!![]`→true、`~[]`→-1、`Function`/`constructor` 等拼出字符串再调 `eval`/`console.log`；作为 JS 代码在控制台执行（浏览器/Node）即打印 flag。
- 题目原始输入是一串「表情/乱码」，先丢进 JS 格式化/反混淆站（原文 tool.lu/js）才能看到上面的 IIFE 与 `encrypt`。

## 触发条件

- 题目给的是一段 JS 混淆代码（可反混淆得到校验逻辑）；
- 校验是对字符/字节的可逆闭合变换（模 256 的仿射 `a·e+b`，a 为奇数）而非哈希；
- 校验通过后 `eval(code)`，且 code 的结果可在本地 JS 环境执行。

## 利用步骤

1. 把题目代码丢进 JS 反混淆/美化工具（如 tool.lu/js）整理，读出 `encrypt` 与 `crypted`。
2. 取 `crypted` 每个字符的码点 n，枚举 i∈[0,255] 使 `(i*0xb1+0x1b)&0xff == n`，得到原字符。
3. 拼接得 `code`（JSFuck 风格）。
4. 在 JS 控制台/Node 执行该 code，打印出 flag。

## PoC

```python
def crack(n):
    for i in range(256):
        if (i * 0xb1 + 0x1b) & 0xff == n:
            return i

crypted = u'<从题目提取的 crypted 字符串>'
code = ''.join(chr(crack(ord(ch))) for ch in crypted)
print(code)          # 形如 $$$=~[];$$$={___:++$$$, ... ; $$$.$($$$.$(...))()
```

```js
// 在浏览器控制台粘贴解出的 code 执行（原文做法），输出 flag
```

## 变体与关联

- 同类 JSFuck「执行类」题：[[ctf-misc-whitespace-visible-code-hidden-whitespace-program]]、[[ctf-forensics-mp3-appended-image-bitstream-mp3stego-jsfuck]]。
- 变体：仿射换成 XOR 常数、字节加减、ROT 等同样可爆破；`a` 为偶数时不可逆，需要改从输出分布/已知前缀反推；JSFuck 可用现成反混淆（jsfuck decode）工具还原。
- 边界：若校验用哈希/不可逆变换，或 `eval` 环境被沙箱/禁 eval 则此路径失效。

## 检测与防御

- CTF 题手法；出题侧若不想让「逆映射即得到可执行代码」：用哈希校验、或让 code 在受限环境执行。
- 蓝队视角：`eval` 混淆 JS / JSFuck 是常见钓鱼/落地执行载荷形态，关注页面里 `eval` + `~[]` 组合。
