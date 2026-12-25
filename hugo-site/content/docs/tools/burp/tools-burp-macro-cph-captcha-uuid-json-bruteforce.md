---
id: tools-burp-macro-cph-captcha-uuid-json-bruteforce
title: Burp 宏 + Custom Parameter Handler：验证码接口明文返回 returnCode+uuid 时自动回填 JSON 登录包，实现带验证码的密码爆破
type: scenario
domain: tools
path: tools/burp
technique: burp-macro-cph-captcha-uuid-json-replace-bruteforce
tags:
- burp
- macro
- session-handling
- captcha
- uuid
- json
- bruteforce
- intruder
- plugin
- tooling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1145
  verified_at: '2026-12-13T10:42:23+08:00'
  notes: 已对照原文全文与16张图片核对 Macro仅录制验证码请求加session规则调用CPH扩展 handler CPH两条Replace规则与去空格规则 Intruder勾选与单线程500ms延迟均与原文配置一致 无来源泄漏字段
url: /docs/tools/burp/tools-burp-macro-cph-captcha-uuid-json-bruteforce/
draft: false
kb_aliases:
- custom-parameter-handler 插件
- CPH 自动替换验证码
- 验证码答案随响应返回
- uuid 绑定验证码自动化
- JSON 登录包参数替换
- 宏 + 扩展 action handler
---

## 一句话结论

当登录接口用 `code`（验证码）+ `uuid` 做校验、而验证码接口本身在 JSON 响应里直接返回答案 `returnCode`（可能带空格）和配套 `uuid` 时，验证码保护形同虚设：用 Burp 宏在每条登录请求前 GET 验证码接口，再用 Custom Parameter Handler（CPH）插件从宏响应用正则提取 `uuid` 与 `returnCode`、去掉验证码中间的空格，并把它们回填到当前登录请求 JSON 的对应字段，Intruder 就能自动完成带验证码的密码爆破。Burp 自带宏的自定义参数提取对 JSON 支持不好，需要 CPH 补偿。

## 原理

- **验证码设计缺陷**：验证码校验依赖「服务端知道答案、客户端只能看图识别」。本例验证码接口 `GET /api/captchaImage` 的 JSON 响应里同时返回 `returnCode`（正确验证码明文）与 `uuid`（本次验证码的绑定标识），登录时回传 `code`+`uuid`；攻击者无需 OCR，只要按同一对值回填即可通过校验。
- **uuid 绑定不构成防护**：uuid 只把「这一次的验证码」与登录请求绑定，但获取验证码与登录是同一条自动化链上的两步，每次尝试前重新获取一对新的 `returnCode/uuid` 即可，绑定关系反而保证每次提交都有效。
- **Burp 宏负责刷新**：Session Handling Rule 的 Run a macro 动作在每条待发请求前执行录制好的验证码请求（只放取验证码请求，不放登录请求），保证每次尝试都有一个新鲜的验证码响应。
- **CPH 插件负责提取与替换**：Burp 宏自带的「自定义参数位置」按起止字符串/正则提取，对压缩过的 JSON 处理不佳；在宏规则中勾选「After running the macro, invoke a Burp extension action handler（CPH）」，插件会对宏的最终响应按命名分组正则提取值（`"uuid":"(?P<uuid>.*?)"`、`"returnCode":"(?P<code>([\d\s]+))"`），再把当前请求中的 `"uuid":".*?"`、`"code":".*?"` 替换为动态值。
- **空格问题**：服务端把验证码按 `"8 6 6 8"` 形式返回（字符间空格），直接回填会被判错；CPH 再建一条替换规则，把两个空格替换为空，得到 `8668`。
- **为什么能在 Intruder 中工作**：CPH 的 Options 里勾选 Intruder 后，每个 payload 请求发出前都会跑宏+替换；线程设为 1、请求间加 500ms 延迟可降低触发频率限制/验证码刷新竞争的概率。

## 触发条件

- 登录流程使用 `uuid`（或类似一次性标识）+ 验证码校验，且验证码接口与登录接口可被同一会话自动化调用。
- 验证码答案在验证码接口响应中以明文/可解析形式出现（`returnCode`、`code`、`captcha` 等字段），或可在本地 JS 中直接还原。
- 服务端未对验证码接口做频率限制/人机校验，或限制可在低速爆破下接受。
- 使用 Burp Suite（含 Jython 环境）并可从 BApp Store 安装 custom-parameter-handler。

## 利用步骤

1. 抓取登录请求，确认 JSON 字段结构：`{"username":...,"password":...,"code":<验证码>,"uuid":<标识>}`；抓取验证码请求，确认响应 JSON 包含 `returnCode`、`uuid` 等字段。
2. Burp 设置 → Sessions → Macros：新建宏 `Macro 1`，仅加入 `GET /api/captchaImage`（验证码请求），不配置提取项。
3. Sessions → Session handling rules：新增规则，Rule actions 选 Run a macro → `Macro 1`；勾选「After running the macro, invoke a Burp extension action handler」并选择 `CPH: extract replace value from the final macro response`。
4. CPH 插件中将 Verbosity 调到 4 便于看 debug 输出；新建替换规则：
   - `uuidReplace`：scope 限定 `POST /api/login`；匹配 `"uuid":".*?"`，替换为 `"uuid":"\g<uuid>"`，动态值来自宏响应正则 `"uuid":"(?P<uuid>.*?)"`。
   - `codeReplace`：匹配 `"code":".*?"`，替换为 `"code":"\g<code>"`，动态值来自宏响应正则 `"returnCode":"(?P<code>([\d\s]+))"`。
   - `blankReplace`：把验证码中的空格替换为空（本例为两个空格）。
5. CPH Options 勾选 Intruder；Logger 中确认每条登录请求的 `uuid/code` 已被替换为新值。
6. Intruder 使用 Cluster bomb，用户名与密码字典分别设为 payload，线程 1、延迟 500ms，开始爆破并按响应差异（长度/提示语）筛选成功登录。

## PoC

Burp 配置要点（按原文配置重写）：

```text
Macro: GET /api/captchaImage                     # 每条请求前执行
Session rule: Run a macro: Macro 1
              + invoke extension action handler: CPH

CPH rule uuidReplace:
  request regex : "uuid":".*?"      -> "uuid":"\g<uuid>"
  macro  regex  : "uuid":"(?P<uuid>.*?)"

CPH rule codeReplace:
  request regex : "code":".*?"      -> "code":"\g<code>"
  macro  regex  : "returnCode":"(?P<code>([\d\s]+))"

CPH rule blankReplace:
  把 code 值中的两个空格替换为空
CPH Options: 勾选 Intruder
Intruder: Cluster bomb, 1 线程, 500ms 延迟
```

## 变体与关联

- **无插件变体**：字段不是 JSON（表单/HTML 隐藏域）时，Burp 宏的「自定义参数位置」按起止字符串即可提取并回填，无需 CPH，见 [[tools-burp-macro-session-rule-refresh-onetime-csrf-token]]。
- **其他 token 同步**：CSRF token 自动同步用 [[tools-burp-csrf-token-tracker-auto-update-bruteforce]]；本卡针对验证码 + uuid 两个 JSON 字段。
- **OCR 路线**：验证码答案不在响应中、只能识别图片时，用 captcha-killer 类插件或打码平台，参见 [[tools-burp-autodecoder-captcha-killer-pitchfork-encrypted-bruteforce]]。
- **边界**：若验证码接口与登录接口的会话绑定（cookie/UA/IP 指纹强绑定）或验证码一次性且与登录提交顺序严格耦合，宏可能需要录制完整会话流程；若服务端限制验证码请求频率，低速爆破也会被中断。

## 检测与防御

- **开发侧**：验证码答案绝不能随验证码接口响应下发；应只返回图片/挑战，答案保存在服务端与会话绑定；对验证码接口与登录接口做频率限制、失败锁定、行为风控。
- **测试/审计侧**：看到 `uuid`+`code` 组合时，第一时间检查验证码接口响应体是否含答案字段；有则说明验证码可完全自动化，应作为高危设计缺陷报告。
- **检测（蓝队）**：监控「验证码接口与登录接口在时间上成对出现且比例接近 1:1」的请求序列，以及同一 IP/UA 高频获取验证码；对验证码接口单独做人机校验。
