---
id: code-analysis-reverse-obfuscation-python-getattr-lambda-string-slice-hash-chunk-deobfuscation
title: Python 源码 getattr/lambda 混淆还原：lambda 隐式 append 构造列表、空串.__class__.__name__[0] 拼 hashlib 模块名、SequenceMatcher ratio==1 当判等，改打印 inputs 得每 5 字符哈希查表
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: python-getattr-lambda-string-slice-hash-chunk-deobfuscation
tags:
- reverse
- obfuscation
- python
- deobfuscation
- hashlib
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1350
  verified_at: '2026-12-17T07:26:26+08:00'
  notes: 已对照原文核对：getattr 代方法调用、lambda 以 extend 填充 inputs、(544+5j).imag=5 每5字符分块、__class__.__name__[0] 等拼 hashlib 模块名、SequenceMatcher ratio!=1.0 判等、改打印 inputs[i//5] 得5条40位SHA1十六进制并查表还原，均与原文相符；原文源码用 ... 截断，卡片 PoC 已注明为还原骨架，confidence=medium；原文未写受影响版本，未设；无 CVE；无比赛名/题目名/flag 原值。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-python-getattr-lambda-string-slice-hash-chunk-deobfuscation/
draft: false
kb_aliases:
- Python getattr 混淆
- Python lambda 混淆还原
- SequenceMatcher ratio 判等
- __class__.__name__ 字符串构造
- Python 源码混淆
- 分块哈希查表还原
---

## 一句话结论

Python 源码用三层混淆藏校验逻辑：`getattr(obj, "method")` 代替 `.method` 调用、`lambda ... getattr(列表, "extend")` 隐式填充 `inputs` 列表、用 `"".__class__.__name__[0]` 等表达式拼出 `hashlib`/`difflib` 模块名与哈希算法名，最后用 `difflib.SequenceMatcher(None, digest, inputs[i//5]).ratio() != 1.0` 代替字符串相等判断。还原时把 `getattr` 还原成点号、把字符串拼接表达式求值、把 `ratio()!=1` 判等改成打印 `inputs[i//5]`，即可得到每 5 个字符一段的哈希值，再查在线哈希库（MD5/SHA1）逐段还原输入。

## 原理

- **混淆手法一：getattr 代方法调用**：`getattr(ねこ, "extend")` 等价于 `ねこ.extend`；`getattr(temp, "update")(...)` 即 `temp.update(...)`；`getattr(__import__("difflib"), "SequenceMatcher")` 即 `difflib.SequenceMatcher`。
- **混淆手法二：先构造列表再对比**：`(lambda ねこ, _, __, ___, ____, _____, ネコ, q, k: getattr(ねこ, "extend")(...))(...)` 用 lambda 的参数绑定把一段数据 `extend` 进 `inputs` 列表——即预期的哈希值列表被拆在 lambda 的参数/默认值里，直接看源码看不见。
- **混淆手法三：用内置属性拼字符串**：`"".__class__.__name__` 是 `str`，`[0]` 取 `'s'`；`"ha" + "s" + "hl" + ...` 借助 `(3)` 等数字参与拼接出 `hashlib`、算法名等敏感字符串，避免明文出现 `hashlib`、`sha1` 等关键字。
- **判等被换成相似度**：`difflib.SequenceMatcher(None, temp.hexdigest().lower(), inputs[i // 5].decode("utf-8").lower()).ratio() != 1.0` 在 `ratio() == 1.0` 时才等于字符串完全相等，因此这一行本质是 `hexdigest().lower() == inputs[i // 5].lower()`，否则 `exit()`。
- **分块哈希**：`for i in range(0, len(flag), int((544+5j).imag)):` 中 `(544+5j).imag == 5.0`，即把输入每 5 个字符切一块，`hashlib.new(<算法>).update(flag[i:i+5].encode("utf-8"))`，与 `inputs[i // 5]` 比较。
- **为什么能这样还原**：混淆只改变了写法，没有改变数据流——所有「字符串构造」都是确定表达式、所有 getattr 的目标名都是字面量。整理后的最小代码只需修改一行：把比较条件改成打印 `inputs[i // 5]`，运行时就会把每段期望哈希打印出来；样本的哈希是 SHA1 十六进制（`hexdigest().lower()`），短明文（5 字符）可到 cmd5 / hashtoolkit 等在线库反查。

## 触发条件

- Python 源码被 `getattr`/lambda/`__class__.__name__` 等表达式混淆，但仍是可读的合法 Python 程序（未编译成 pyc/exe）。
- 校验方式是「输入分块后哈希，与常量哈希列表比较」。
- 分块明文较短（如 5 字符），在线哈希库可反查；或可用字典/爆破。
- 分析者可在本地隔离环境运行改写后的脚本。

## 利用步骤

1. 通读源码，把 `getattr(a, "b")` 手工/正则还原为 `a.b`；把 `"".__class__.__name__[0]` 之类常量表达式直接求值。
2. 识别 lambda 的作用：它执行 `inputs.extend(...)`，把隐藏的期望哈希列表放进 `inputs`。
3. 把 `SequenceMatcher(...).ratio() != 1.0 → exit()` 理解成 `!=` 判等；改为 `==` 判等并在比较前 `print(inputs[i // 5].decode("utf-8").lower())`。
4. 运行改写后的脚本（随便输入），打印出全部期望哈希（示例为 5 条 40 位十六进制串）。
5. 到 cmd5、hashtoolkit 等站点查询十六进制哈希；识别出算法为 SHA1，逐段得到 5 字符明文。
6. 按顺序拼接各段，得到完整输入。

## PoC

```python
# 整理后的骨架（原文为混淆源码，此处是还原后的逻辑）
import hashlib

inputs = [...]  # 由 lambda 隐式 extend 的期望哈希列表（还原时直接打印即可）

flag = input("> ")
for i in range(0, len(flag), 5):
    temp = hashlib.new("sha1")          # 算法名由字符串拼接表达式得出
    temp.update(flag[i:i + 5].encode("utf-8"))
    print(inputs[i // 5].decode("utf-8").lower())   # 新增：打印期望哈希
    if temp.hexdigest().lower() == inputs[i // 5].decode("utf-8").lower():
        pass   # 原逻辑为 != 时 exit()，改成 == 防退出
```

```text
# 打印出的每 5 字符 SHA1 十六进制（示例）：
26d33687bdb491480087ce1096c80329aaacbec7
1c3bcf656687cd31a3b486f6d5936c4b76a5d749
11a3e059c6f9c223ce20ef98290f0109f10b2ac6
6301cb033554bf0e424f7862efcc9d644df8678d
95d79f53b52da1408cc79d83f445224a58355b13
# 到 cmd5 / hashtoolkit 反查并拼接 → 输入原文
```

## 变体与关联

- **同类 Python 源码混淆**：`chr(round(abs(复数)))` 表达式拼接字符串、AST 级别标识符重写等；参见 [[code-analysis-reverse-obfuscation-python-chr-round-complex-string-dynamic-deobfuscation]]、[[code-analysis-reverse-obfuscation-python-ast-identifier-attribute-rename]]。
- **判等替换**：把 `==` 换成 `SequenceMatcher(...).ratio() == 1`、`hmac.compare_digest` 等；还原思路一样是找真正的比较点。
- **分块哈希**：每块明文短时查表/爆破；也可把算法识别出来后逐块离线枚举。
- **哈希长度判断算法**：40 位十六进制为 SHA1，32 位为 MD5；原文先由 cmd5 命中部分哈希确认算法，再用 hashtoolkit 补全。

## 检测与防御

- 这是逆向/代码分析场景，不针对生产系统。
- 对软件保护方：源码级混淆只增加阅读成本，明文哈希放本地就等价于明文凭据，应改用服务端校验。
- 检测（恶意样本分析）：`getattr(x, "extend")` 的 lambda、`__class__.__name__` 字符串拼接、`SequenceMatcher(...).ratio()==1` 判等是可疑混淆特征，可在 AST 层批量识别。
