---
id: binary-pwn-sandbox-escape-python-codecs-rot13-getattr-string-filter-bypass
title: Python 沙箱只过滤字符串字面量（函数名/字典键）时：getattr(os, codecs.encode('flfgrz','rot13'))('ifconfig') 运行期还原 system；键名用 s[::-1] 反转再 a[s]
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: codecs-rot13-getattr-string-filter-bypass
tags:
- python
- pyjail
- sandbox-escape
- blacklist-bypass
- rot13
- getattr
- string-obfuscation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:56:03+08:00'
  notes: 已对照原文核对：codecs.encode('flfgrz','rot13') 配 getattr(os,...)('ifconfig') 及字典键 s[::-1] 反转绕过与原文一致；已修正 rot13 示例（open 对应 bcra）。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-codecs-rot13-getattr-string-filter-bypass/
draft: false
kb_aliases:
- codecs rot13 getattr 绕关键字过滤
- getattr(os, rot13('system'))
- 字符串字面量过滤绕过
- 反转字符串绕过 dict 键过滤
- rot13 函数名绕过黑名单
---

## 一句话结论

当沙箱只对源码里的字符串字面量做黑名单（如禁 `system`、`popen`、字典键 `time` 等词）时，可在运行期还原被禁字符串再使用：字典键被过滤就用切片反转（`s="emit"; s=s[::-1]; a[s]`）；函数名/属性名被过滤就 `getattr(os, codecs.encode("flfgrz",'rot13'))('ifconfig')`——`codecs.encode(..., 'rot13')` 在运行时把 `flfgrz` 变成 `system`，`getattr` 以字符串查属性并调用，源码中不出现被禁词。

## 原理

- **黑名单匹配的是源码文本里的字面量**：过滤器看到的是 `a['time']`、`os.system(...)` 之类的原文；只要运行时才拼出/还原出 `'time'`、`'system'`，文本里就没有被禁词。
- **rot13 是自反编码**：`codecs.encode("flfgrz", 'rot13')` → `'system'`；`codecs.encode("bcra", 'rot13')` → `'open'` 等。模块名/函数名经过 rot13 后字面量与原名无字符重合，扫描器匹配不到。
- **getattr 接受运行时字符串**：`getattr(os, codecs.encode("flfgrz", 'rot13'))('ifconfig')` 等价于 `os.system('ifconfig')`（原文实测输出了 enp9s0/lo 的网卡信息）；同理 `getattr(o, name)(...)` 可用于任何被按名字过滤的属性/函数，也绕开「按属性名写法」的静态检查。
- **字典键字符串被过滤时的反转绕过**：如果被过滤的内容是 dict 的 key 字符串（原文例子：要读 `a['time']` 但代码里 `time` 被过滤），写 `s = "emit"; s = s[::-1]; print a[s]`——`emit` 不在黑名单里，切片反转得到 `time` 再取键。
- **原文归类**：这是「关于字符串扫描过滤的通用绕过方法」——适用于过滤对象是字符串字面量而非语言能力的场景。

## 触发条件

- 沙箱对源码做字符串/关键词黑名单（禁 `system`、`popen`、`time` 等字面量），但允许 `getattr`、`codecs`（或任意编码解码函数）与普通表达式。
- 目标对象/模块在环境中可达（如已导入的 os 模块，或可枚举的 dict）。
- 原文示例为 Python 2.x；Python 3 下 `codecs.encode(str, 'rot13')` 对 str 的 rot13 在 3.x 中（`codecs.encode("flfgrz", "rot13")` 接受 str 返回 str？Py3 中 codecs.encode 对 str 仍支持 text-to-text encodings like rot13）可用 `codecs.decode(s,'rot13')`。

## 利用步骤

1. 确认过滤点：被禁的是字符串字面量（函数名/键名）。
2. 键名过滤：把目标字符串反转（`s[::-1]`）后写进代码，运行时再 `[::-1]` 还原；或用拼接/编码/切片拼回。
3. 函数/属性名过滤：把名字 rot13 编码成 `flfgrz` 等，运行期 `codecs.encode('flfgrz','rot13')` 还原，用 `getattr(obj, <还原串>)` 取到函数再调用。
4. 调用执行命令（原文 `getattr(os, ...)('ifconfig')`）。

## PoC

```python
# 函数名被关键词黑名单过滤：rot13 + getattr 还原 system
import codecs
getattr(os, codecs.encode("flfgrz", 'rot13'))('ifconfig')
```

```text
enp9s0: flags=4099<UP,BROADCAST,MULTICAST>  mtu 1500
        ether xx:xx:xx:xx:xx:xx  txqueuelen 1000  (Ethernet)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
```

```python
# 字典键字符串被过滤：反转后运行时取键
s = "emit"
s = s[::-1]
print a[s]          # 等价于 a['time']
```

## 变体与关联

- 同族「字符串黑名单绕过」卡：[[binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass]]（getattr/__getattribute__、chr/__doc__/bytes/list+dict 造串、运算符替换）、[[binary-pwn-sandbox-escape-pyjail-dict-key-slice-binascii-base64]]（dict 键名插噪 + 切片还原 + base64 解码）、[[binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import]]（NFKC 相似字母）、[[binary-pwn-sandbox-escape-python-eval-filter-bypass]]。
- rot13 用于 import 正则绕过：[[binary-pwn-sandbox-escape-python-import-regex-rot13-importlib-bypass]]。
- 边界：只对「源码文本匹配」的黑名单有效；若沙箱按运行期对象访问审计/白名单（禁用 getattr、禁 codecs 或禁止对敏感模块属性访问）则不成立。

## 检测与防御

- 检测：沙箱输入出现 `getattr(`、`codecs.encode`/`decode`、`rot13`、`[::-1]` 等动态取属性/编码特征；审计运行期对 `os.system`/`popen` 的属性访问与调用。
- 防御：不要依赖字符串黑名单——用 AST 白名单限制可调用对象/禁用 Attribute 访问与 getattr，运行时禁止 `codecs`/编码解码函数与对敏感模块的反射访问；根本方案是进程级隔离（seccomp/容器/受限 builtins）。
