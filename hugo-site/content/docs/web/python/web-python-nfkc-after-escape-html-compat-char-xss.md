---
id: web-python-nfkc-after-escape-html-compat-char-xss
title: 先 HTML 转义再 NFKC 归一化：﹤/﹥ 兼容字符在转义后被还原成 < >，绕过 XSS 过滤
type: scenario
domain: web
path: web/python
technique: nfkc-after-escape-compat-char-html-xss-bypass
tags:
- web
- python
- django
- xss
- unicode
- nfkc
- filter-bypass
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:31:59+08:00'
  notes: 已对照原文核对：escape后NFKC将U+FE64/FE65折叠为<与>，%EF%B9%A4与%EF%B9%A5编码一致；原文未给模板，输出点不二次转义为成立前提，confidence=low合理
url: /docs/web/python/web-python-nfkc-after-escape-html-compat-char-xss/
draft: false
kb_aliases:
- NFKC 绕过 XSS
- Unicode 兼容字符 XSS
- escape 后 normalize
- U+FE64 小于号
- 归一化顺序绕过 HTML 转义
- Django escape NFKC
---

## 一句话结论

当应用**先做 HTML 转义、再做 Unicode NFKC 归一化**时，转义函数只处理 ASCII 的 `& < > " '`，形如 `﹤`（U+FE64 SMALL LESS-THAN SIGN）/`﹥`（U+FE65）的兼容字符会原样通过；随后 NFKC 把 `﹤`/`﹥` 折叠成 `<`/`>`，等于在转义之后重新引入了未转义的标签字符——只要输出点不再做二次转义（模板 `|safe`、关闭 autoescape 或直接拼接 HTML），就能注入 `<script>`/`<img onerror>` 等 XSS payload。

## 原理

- **转义与归一化的作用集不同**：`html.escape`/Django `escape()` 只替换 5 个 ASCII 特殊字符；U+FE64/U+FE65 这类"小号小于/大于号"是 CJK 兼容字符，不在替换表中。
- **NFKC 的兼容折叠**：`unicodedata.normalize("NFKC", ...)` 会把兼容字符映射到规范字符——U+FE64 → U+003C `'<'`、U+FE65 → U+003E `'>'`（URL 编码 `%EF%B9%A4` / `%EF%B9%A5` 解码后即这两个字符）。
- **顺序错了**：安全流程应是"先归一化、再转义"或"归一化后重新转义"；先转义后归一化会把归一化新产生的特殊字符漏过转义，等价于在过滤器之后注入。
- **具体链路**：`user_input = escape(request.GET["p"])` → `unicodedata.normalize("NFKC", user_input)` → 交给模板渲染。输入 `﹤script﹥alert(1)﹤/script﹥` 经 escape 不变，NFKC 后变成 `<script>alert(1)</script>`。
- **成立前提**：输出点对归一化后的字符串**不再转义**（例如模板使用 `{{ my_input|safe }}`、autoescape 关闭、或视图直接拼 HTML）。若模板对值再自动转义一次，`<` 会被重新转义，XSS 不成立——原文 demo 未给出模板内容，仅断言"成功绕过 xss 防御"，本卡按机制记录该前提。
- **为什么容易写错**：业务先"净化"再"标准化"是很自然的处理顺序（先去掉危险字符再统一编码），但归一会制造新的危险字符；这是典型的"过滤器与执行层字符集不一致"问题。

## 触发条件

- 代码路径对用户输入先做 HTML 转义（`escape()`/`html.escape()`），之后又做 NFKC（或其他兼容归一化）再输出。
- 输出上下文为 HTML/JS（模板或字符串拼接），且归一化后的值在该输出点不会再被转义（`|safe`、autoescape off、直接拼接等）。
- 输入编码允许传入兼容字符（GET/POST 的 UTF-8 百分号编码即可）。

## 利用步骤

1. 审计代码顺序：搜索 `escape(` 与 `unicodedata.normalize("NFKC"` 的组合，确认归一化发生在转义之后。
2. 确认输出点是否二次转义：模板中该变量是否带 `|safe`/`mark_safe`、autoescape 是否关闭、或是否被拼进 HTML 字符串。
3. 构造兼容字符 payload：用 U+FE64/U+FE65 包裹标签，如 `﹤img src=x onerror=alert(1)﹥`；GET 时可用百分号编码 `%EF%B9%A4img src=x onerror=alert(1)%EF%B9%A5`。
4. 发送后归一化得到真实 `<img ...>`；若输出点不转义则脚本执行。
5. 若被二次转义，尝试其他兼容形式（全角字符 U+FF1C/FF1E 等）或换到 JS 字符串上下文等不受 HTML 转义影响的注入面。

## PoC

```python
from django.utils.html import escape
import unicodedata

payload = "﹤img src=x onerror=alert(1)﹥"   # ﹤img ...﹥
escaped = escape(payload)
print(escaped)                    # ﹤img src=x onerror=alert(1)﹥（未被转义）
normalized = unicodedata.normalize("NFKC", escaped)
print(normalized)                 # <img src=x onerror=alert(1)>（转义后才出现 < >）
# 前提：模板/输出点不再转义该值（|safe / autoescape off / 直接拼接）
```

```text
GET 示例：?p=%EF%B9%A4img src=x onerror=alert(1)%EF%B9%A5
```

## 变体与关联

- 变体：全角 `＜＞`（U+FF1C/FF1E）、`﹤﹥`（U+FE64/FE65）等兼容字符均可被 NFKC 折叠；NFKD/NFKC 对引号、斜杠也可能产生映射，可组合出标签/属性注入。
- 变体：转义后做大小写折叠/去重/编码转换（如 `.lower()`、URL 解码、base64 解码）同样可能重新引入危险字符，审计时统一按"归一化要在转义之前或之后重新转义"处理。
- 关联：Unicode 归一化导致标识符/长度绕过的场景见 [[web-python-unicode-normalization-identifier-collision-length]]、[[binary-pwn-sandbox-escape-unidecode-check-before-normalize-fullwidth-codegen-injection]]（同一类"检查与执行字符集不一致"问题，面向沙箱/代码生成）。
- 边界：先归一化再转义、或输出点二次转义时，本绕过失效；原文 demo 未展示模板，XSS 是否成立取决于输出点，本条 confidence=low。

## 检测与防御

- 代码层：统一顺序为"接收 → 归一化（NFKC）→ 校验/转义 → 输出"；禁止在"已转义"的字符串上再做归一化、解码等会改变字符集的操作；模板保持 autoescape 开启，避免 `|safe`。
- 框架层：使用成熟的 HTML 净化库（如 bleach/nh3）对最终输出做白名单过滤，而不是自写 escape+normalize 组合。
- 检测：审计 `normalize("NFKC"` 与转义/净化调用的先后顺序；渗透时用兼容字符探测过滤器与渲染层的一致性。
