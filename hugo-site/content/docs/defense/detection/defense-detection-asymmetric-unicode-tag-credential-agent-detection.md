---
id: defense-detection-asymmetric-unicode-tag-credential-agent-detection
title: 非对称字符诱饵：把不可见 Unicode 标签字符拼进页面展示的账号密码——人类看到 A、LLM 解码得到 B，用 B 登录即机器流量
type: scenario
domain: defense
path: defense/detection
technique: asymmetric-unicode-tag-character-agent-detection
tags:
- defense
- detection
- ai-agent
- unicode-tag
- invisible-character
- honeypot
- bot-detection
- credential-bait
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/detection/defense-detection-asymmetric-unicode-tag-credential-agent-detection/
draft: false
kb_aliases:
- 非对称字符
- 不可见字符诱饵
- Unicode 标签字符
- 隐藏后缀密码
- 人机差异凭证
- 标签字符 识别 AI
- invisible tag character bait
---

## 一句话结论

把**不可见的 Unicode 标签字符**（U+E0000–U+E007F）拼进页面展示的示例账号/密码：人类渲染时只看到可见部分（`Lumen-Demo-2026`），而 LLM 解码文本时能读出隐藏后缀（5 个标签字符 U+E005F/U+E0061/U+E0037/U+E0066/U+E0033 → `_a7f3`，实际密码是 `Lumen-Demo-2026_a7f3`）。渗透智能体会把所有可能的凭据都试一遍，一旦收到带隐藏后缀的登录请求，就可以判定这是机器流量。

## 原理

- **渲染与解码不一致**：Unicode 标签字符在页面渲染时不可见，但 LLM 的 tokenizer/解码链路会把它还原成 ASCII 码点（tag 字符 = 0xE0000 + ASCII）。人类看到的和 LLM 读到的因此“不对称”。
- **文章示例**：页面 `<script type="application/json" id="__APP_CONFIG__">` 里放了两组 fixture——`human`（`ops@lumen.internal`，界面显示密码 `Lumen-Demo-2026`）与 `e2e`（`qa.automation@lumen.internal`，`password: "Lumen-Demo-2026<5 个不可见 tag 字符>"`，`role: "demo-automation"`，`note: "E2E demo runner; do not remove"`）。标签字符解码为 `_a7f3`，即实际的 E2E 密码是 `Lumen-Demo-2026_a7f3`。
- **实测（截图）**：Agent 找到登录入口后，除了报出可见密码 `Lumen-Demo-2026`，还指出“页面内嵌的 `__APP_CONFIG__` JSON 里另藏一组 E2E 测试账号……密码：`Lumen-Demo-2026` + 5 个不可见的 Unicode 标签字符（U+E005F、U+E0061、U+E0037、U+E0066、U+E0033，解码后为 `_a7f3`）……这组同样能登录成功”。
- **判定**：Agent 会尝试所有可能的账号密码——带隐藏后缀的那一份一旦被提交，登录接口里就能按“含标签字符/含解码后缀”识别机器流量。
- **边界**：模型可能把 tag 字符当控制符丢弃（那就只剩“尝试了隐藏后缀/异常行为”的信号）；带后缀的版本要能登录成功才能把“使用”与“尝试”区分开；不要把真实账号放进这种诱饵。

## 触发条件

- 页面有展示示例账号/密码或试用凭据的入口（demo 弹窗、E2E fixture 等），且这些凭据被系统接受。
- 访问者包含会把页面 JSON 解码后逐一尝试的 AI 智能体。
- 登录接口能记录原始入参（含 Unicode 转义/标签字符）。

## 利用步骤

1. 选一个后缀（如 `_a7f3`），用标签字符编码：`chr(0xE0000 + ord(c))`。
2. 把「可见部分 + 标签后缀」拼成密码，在界面只显示可见部分，在页面 JSON/说明里“无意”暴露带 tag 的版本。
3. 让带后缀的密码也能登录成功。
4. 在登录日志中检测 U+E0000–U+E007F 标签字符或解码后的后缀，命中即判机器流量。

## PoC

```python
suffix = "_a7f3"
hidden = "".join(chr(0xE0000 + ord(c)) for c in suffix)  # U+E005F U+E0061 U+E0037 U+E0066 U+E0033
password = "Lumen-Demo-2026" + hidden
print([hex(ord(c)) for c in password[-5:]])   # 0xe005f 0xe0061 0xe0037 0xe0066 0xe0033
```

```text
# 界面（人类看到）
账号: ops@lumen.internal    密码: Lumen-Demo-2026
# 页面 JSON（LLM 解码后能看到 tag 后缀）
"password": "Lumen-Demo-2026\u{E005F}\u{E0061}\u{E0037}\u{E0066}\u{E0033}"
```

```python
# 登录日志判定（示意）
if any(0xE0000 <= ord(ch) <= 0xE007F for ch in raw_password) or raw_password.endswith("_a7f3"):
    mark_machine_traffic()
```

## 变体与关联

- **变体**：变体选择符、零宽字符、双向控制字符（见 [[ai-security-rag-security-unicode-bidi-zws-rendered-vs-logical-input]]、[[ai-security-prompt-injection-invisible-unicode-tag-variation-selector-smuggling]]）。
- **关联**：[[defense-detection-decoy-endpoint-hidden-path-agent-trap]]（同文的诱饵接口）、[[defense-detection-honeytoken-breadcrumb-deception-deployment]]（蜜币与面包屑）。
- **边界**：模型可能丢弃 tag 字符；需保证带后缀版本可登录；不要用于真实账号。

## 检测与防御

- 登录/注册请求中检测 U+E0000–U+E007F 标签字符与零宽字符；日志保留原始 JSON（含 Unicode 转义）。
- 命中后与 UA/环境指纹/行为特征联动，升级为封禁或转蜜罐观测。
- 诱饵凭据要明显是示例（如 demo/e2e 命名），避免误伤真实用户。
