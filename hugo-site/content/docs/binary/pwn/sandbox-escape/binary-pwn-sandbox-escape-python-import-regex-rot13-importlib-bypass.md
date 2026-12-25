---
id: binary-pwn-sandbox-escape-python-import-regex-rot13-importlib-bypass
title: Python 沙箱只用正则拦 import os/commands/subprocess/sys 时：改走 __import__ 或 importlib.import_module 加 rot13 编码模块名绕过源码扫描并执行命令
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-import-regex-rot13-importlib-bypass
tags:
- python
- pyjail
- sandbox-escape
- import-bypass
- rot13
- importlib
- blacklist-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:55:36+08:00'
  notes: 已对照原文核对：正则 import\s+(os|commands|subprocess|sys) 过滤下用 __import__ 或 importlib.import_module 加 rot13（pbzznaqf）绕过并 getoutput('ifconfig') 与原文一致；dedup 仅自身 duplicate，related 非同 sink。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-import-regex-rot13-importlib-bypass/
draft: false
kb_aliases:
- __import__ rot13 绕 import 过滤
- import 关键字正则黑名单绕过
- importlib.import_module 绕黑名单
- pbzznaqf rot13
- 源码扫描禁 import 绕过
---

## 一句话结论

当沙箱仅在源码文本层用正则拦截 import 语句（如 `import\s+(os|commands|subprocess|sys)`）时，可改用函数式导入 `__import__("pbzznaqf".decode('rot_13'))` 或 `importlib.import_module("pbzznaqf".decode('rot_13'))`：模块名是运行时解码出来的字符串，源码里不出现被禁词，导入成功后即可调用模块命令执行函数（原文用 `commands.getoutput('ifconfig')` 拿到命令输出）。

## 原理

- **正则只认 import 语句的文本形态**：原文的过滤是 `re.compile('import\s+(os|commands|subprocess|sys)')` 对提交源码做 `re.search`，只匹配「`import` 关键字后紧跟模块名」这种语句写法。
- **函数式导入换掉入口**：`__import__` 是内建函数，`importlib.import_module` 是标准库函数，两者都接受「模块名字符串」作为参数并走同一套 import 机制返回模块对象；参数可以是任意表达式，于是把模块名写成 rot13 编码的字符串（`commands` → `pbzznaqf`），在运行时 `.decode('rot_13')` 还原，正则匹配不到任何被禁词。
- **没有点名 importlib 的漏洞**：黑名单只列了 os/commands/subprocess/sys 四个名字，`import importlib` 本身不在禁词里，可以直接用 `importlib.import_module` 完成导入；同理可以用其他未点名但能间接执行命令的已加载模块。
- **原文实测**：Python 2.7 环境下两条路径都成功打印了 `ifconfig` 的网卡信息（enp9s0/lo 输出），说明当时的过滤只停留在源码正则，运行期的导入能力并未受限。

## 触发条件

- 沙箱对提交的 Python 源码做正则/子串黑名单，只禁 `import os|commands|subprocess|sys` 这类直接导入语句。
- 运行期仍可调用 `__import__` 或 `import importlib`（未被删除/禁用），字符串解码可用。
- 原文示例面向 Python 2.x（`str.decode('rot_13')`、`commands` 模块）；Python 3 可换 `codecs.decode(s, 'rot_13')` 与对应命令执行模块。

## 利用步骤

1. 确认源码过滤规则确实只匹配 import 语句（原文给出的正则 `import\s+(os|commands|subprocess|sys)`）。
2. 把目标模块名做 rot13 编码（如 `commands` → `pbzznaqf`）。
3. 用 `__import__("pbzznaqf".decode('rot_13'))` 取到模块对象；或先 `import importlib`，再用 `importlib.import_module("pbzznaqf".decode('rot_13'))`。
4. 调用模块内的命令执行函数（如 `getoutput('ifconfig')`）执行任意命令。

## PoC

```python
# 路径 1：__import__ + rot13 模块名
f3ck = __import__("pbzznaqf".decode('rot_13'))
print f3ck.getoutput('ifconfig')

# 路径 2：importlib.import_module + rot13 模块名
import importlib
f3ck = importlib.import_module("pbzznaqf".decode('rot_13'))
print f3ck.getoutput('ifconfig')
```

```text
# 原文实测输出（节选）
enp9s0: flags=4099<UP,BROADCAST,MULTICAST>  mtu 1500
        ether f0:xx:1c:xx:xx:71  txqueuelen 1000  (Ethernet)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
```

## 变体与关联

- 同族「源码黑名单绕过」卡：[[binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass]]（getattr/__getattribute__/chr/bytes 等字符串与符号等价改写原语）、[[binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import]]（NFKC 相似字母写 `__𝑖𝑚𝑝𝑜𝑟𝑡__`/`system` + 八进制字符串）、[[binary-pwn-sandbox-escape-pyjail-dict-key-slice-binascii-base64]]、[[binary-pwn-sandbox-escape-python-eval-filter-bypass]]（Unicode/NFKC + exec/compile）。
- 若 `__import__`/`importlib` 也被删：可走 reload builtins 恢复（[[binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery]]）或子类遍历（[[binary-pwn-sandbox-escape-python-jail-subclass-traversal]]）；若 import 被完全封死还可直接执行模块源码（[[binary-pwn-sandbox-escape-python-import-blocked-execfile-os-py-source]]）。
- 边界：原文只在 Python 2.7 交互环境下实测；若过滤器升级为禁 `__import__`/`importlib`/`.decode` 或运行期白名单导入，本手法失效。

## 检测与防御

- 检测：源码中出现 `__import__`、`importlib`、`.decode(`、rot13 特征串（如 `pbzznaqf`）；运行期用 import 钩子/审计（sys.addaudithook、sys.meta_path）记录对 commands/os/subprocess 的动态导入。
- 防御：不要只做源码正则；在运行期禁用 `__import__`/importlib 或按白名单限制可导入模块、AST 白名单校验、禁止字符串编码解码内建；根本方案是进程/容器级隔离。
