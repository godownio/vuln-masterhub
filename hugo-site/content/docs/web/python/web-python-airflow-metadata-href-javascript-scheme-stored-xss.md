---
id: web-python-airflow-metadata-href-javascript-scheme-stored-xss
title: Airflow UI 元数据直写 link href 的伪协议存储型 XSS：provider 描述 RST 链接、Project-URL Documentation 与 Extra Links get_link 三处注入 javascript:，escape/Markup 只转义 HTML 不校验 scheme
type: scenario
domain: web
path: web/python
technique: airflow-metadata-href-javascript-scheme-xss
affected_versions: Apache Airflow < 2.9.3（CVE-2024-39863）；< 2.10.0（CVE-2024-41937，2.10.0 修复）；< 2.10.1（Extra Links 入口，2.10.1 修复）
tags:
- web
- python
- airflow
- xss
- stored-xss
- javascript-scheme
- supply-chain
cve:
- CVE-2024-39863
- CVE-2024-41937
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1152
  verified_at: '2026-12-13T12:14:23+08:00'
  notes: 已对照原文与12张截图核对：公告图明确 affected versions 为 Apache Airflow before 2.9.3，正文明确 41937 在 2.10.0、Extra Links 在 2.10.1 修复，affected_versions 填写与原文一致；providers.html、get_provider_info.py 描述、Project-URL/PKG-INFO、Extra Links get_link 四个截图证据均与正文一致；正文相关措辞已改为 bot 点击/实战表述（既有链接 id 未动）。
url: /docs/web/python/web-python-airflow-metadata-href-javascript-scheme-stored-xss/
draft: false
kb_aliases:
- CVE-2024-39863
- CVE-2024-41937
- Airflow Provider 存储型 XSS
- provider description XSS
- Project-URL Documentation XSS
- Extra Links XSS
- BaseOperatorLink get_link javascript
- _clean_description Markup href
- javascript 伪协议 href
---

## 一句话结论

Airflow 的 Web UI 会把"已安装 provider 的元数据"和"插件注册的 Extra Links"直接渲染进 `<a href>`：provider `description` 里 reStructuredText 的链接、包元数据里的 Project-URL（`Documentation`）以及 `BaseOperatorLink.get_link()` 的返回值，只要换成 `javascript:` 伪协议，就能在 Airflow 源下执行任意 JS；`escape()`/`Markup()` 只做 HTML 实体转义、不校验 URL scheme，所以拦不住这种 href 注入——三处入口分别对应 CVE-2024-39863（< 2.9.3）、CVE-2024-41937（< 2.10.0）与 2.10.1 修复的 Extra Links 变体。

## 原理

- **HTML 转义 ≠ URL scheme 校验**：`escape` 处理的是 `< > & " '` 等会破坏标签/属性结构的字符，防止参数逃逸出属性；但 `href` 的取值本身可以是 `javascript:alert(document.domain)`，它完全由合法字符组成，转义后原样保留。浏览器点击这种链接时在页面源（Airflow 管理域）执行 JS，等于存储型 XSS。
- **入口一：provider 描述里的 RST 链接（CVE-2024-39863）**：`/provider` 视图的 `_clean_description()` 先 `escape(description)`，再用 `re2` 匹配 `` `(text) <url>`__ `` 形式，把捕获到的 `url` 直接拼进 `<a href="{url}">` 并返回 `Markup`。开发者以为 escape + Markup 足够，但 URL 从未做白名单；把 provider 的 `get_provider_info.py` 中 description 改成 `` `Airbyte <javascript:alert(document.domain)>`__ `` 即注入。
- **入口二：包元数据的 Project-URL（CVE-2024-41937）**：`providers.html` 模板里 `<a href="{{ provider['documentation_url'] }}">` 直接使用 provider 的 `documentation_url`，该值来自安装包元数据（`pyproject.toml` 的 `[project.urls]` / `PKG-INFO` 的 `Project-URL: Documentation, <url>`）。把它写成 `javascript:prompt(document.domain)`，Providers 页面上的包名链接即带毒。
- **入口三：Operator Extra Links**：`ExtraLinks.tsx` 用 `<Button as={Link} href={url}>` 渲染每个 link；`url` 来自 `BaseOperatorLink.get_link()` 的返回值。自定义 `AirflowPlugin` 注册一个 `operators=[SimpleHttpOperator]` 的 link，让 `get_link` 返回 `javascript:alert(1)`，任务详情页的 "Extra Links" 按钮即触发。
- **三处共同的代码模式**：来自包/插件（攻击者可控或供应链可篡改）的字符串 → 模板/JSX 的 href 属性 → 无 scheme 白名单。修复方向都是对 URL 做 `http/https` 白名单（或使用 `urlparse` 校验并拒绝 `javascript:`/`data:`），而不是再加一层 HTML 转义。
- **威胁模型与危害**：入口一/二需要"已认证用户安装 provider 包"的能力（`pip install` 一个被篡改的 provider 包），本身已接近代码执行权限，因此官方评级低；但攻击的落点是**其他管理员/用户**的浏览器——可在 Airflow 管理域内以受害者身份触发 DAG、修改连接/变量、读取会话与敏感页面，属于持久的跨用户 XSS/CSRF 放大。入口三需要部署插件/DAG，同样以"管理员点击"为触发条件。

## 触发条件

- Airflow 版本位于受影响区间（见 affected_versions），UI 无阻止 `javascript:` 链接的 CSP（默认无）。
- 攻击者能安装/替换 provider 包（入口一/二）或部署插件、DAG（入口三），并能修改包元数据/描述。
- 受害者（通常是管理员）访问 `/provider` 页面并点击包名/描述链接，或打开对应任务的详情页点击 Extra Links 按钮。
- 浏览器允许 `javascript:` 链接执行（现代浏览器默认允许用户在点击时执行）。

## 利用步骤

1. 确认版本与入口：`airflow version` 或页面页脚；访问 `/provider` 观察 provider 列表渲染。
2. 入口一（description RST 链接）：解包任意已安装 provider（如 airbyte provider），修改 `get_provider_info.py` 的 `description` 为 `` "`Airbyte <javascript:alert(document.domain)>`__\n" ``，重新 `tar -zcvf` 打包后用 `pip install ./xxx.tar.gz` 安装；访问 `/provider` 点击该链接，弹窗证明 JS 在 Airflow 源执行。
3. 入口二（Project-URL）：修改 provider 包的 `pyproject.toml` 中 `[project.urls]` 的 `Documentation = "javascript:prompt(document.domain)"`（或 `PKG-INFO` 的 `Project-URL: Documentation, ...`），重打包安装；点击 Providers 列表中的包名链接触发。
4. 入口三（Extra Links）：在 `plugins/` 放一个 `AirflowPlugin`，定义 `BaseOperatorLink` 子类（`name = "HTTP docs"`、`operators = [SimpleHttpOperator]`、`get_link` 返回 `javascript:alert(1)`），运行带该 Operator 的 DAG，在 Grid/任务详情点击 Extra Links 按钮触发。
5. 验证执行上下文：弹窗内容为 `document.domain`（Airflow 域）即证明是源内 XSS；进一步可读取页面 DOM/CSRF token 并以受害者身份发起请求。
6. 清理：卸载恶意 provider（`pip uninstall`）或删除插件与 DAG，并检查 Airflow 元数据库中的 DAG/连接变化。

## PoC

```python
# 入口一：provider 的 get_provider_info.py
def get_provider_info():
    return {
        "package-name": "apache-airflow-providers-airbyte",
        "name": "Airbyte",
        "description": "`Airbyte <javascript:alert(document.domain)>`__\n",
        ...
    }
```

```toml
# 入口二：provider 包元数据 pyproject.toml
[project.urls]
"Documentation" = "javascript:prompt(document.domain)"
```

```python
# 入口三：plugins/my_extra_link_plugin.py
from airflow.plugins_manager import AirflowPlugin
from airflow.models.baseoperator import BaseOperatorLink
from airflow.providers.http.operators.http import SimpleHttpOperator

class HTTPDocsLink(BaseOperatorLink):
    name = "HTTP docs"
    operators = [SimpleHttpOperator]
    def get_link(self, operator, *, ti_key=None):
        return "javascript:alert(1)"

class AirflowExtraLinkPlugin(AirflowPlugin):
    name = "extra_link_plugin"
    operator_extra_links = [HTTPDocsLink()]
```

## 变体与关联

- **更多 href 渲染点**：Airflow 里任何"元数据/插件提供 URL → `<a href>`/`Link href`"的位置都可能同类（provider 链接、任务日志链接、外部视图 URL 等），审计方法是搜索模板/前端里的 `href=` 赋值来源。
- **通用伪协议 XSS**：`javascript:` 链接在 bot 点击/实战中的利用（诱导点击、外带）见 [[ctf-web-bot-report-javascript-scheme-xss-exfil]]；企业 IM/客户端的 URL scheme 处理另见 [[pentest-initial-access-overwolf-url-scheme-cef-xss-sandbox-escape-rce]]。
- **供应链语境**：provider 包通过 pip 安装，篡改包元数据即投递存储型 XSS；若包本身可执行代码，则等价于已获得服务器代码执行，XSS 的价值在于跨用户/持久化。相关供应链投递见 [[cloud-cicd-pypi-module-zip-base64-dropbox-exe]] 一类卡片。
- **修复差异**：39863 在 2.9.3 修复（对 RST 链接 URL 做校验）、41937 在 2.10.0 修复（provider 链接 scheme 校验）、Extra Links 在 2.10.1 修复；仅升级到 2.9.3 不能覆盖后两者，需按版本逐项确认。
- **边界**：严格 CSP（`default-src 'self'` 且 `script-src` 不含 `unsafe-inline`）不能阻止 `javascript:` URL 的执行（其属于 inline script 语义，需 `script-src` 明确禁 inline 才可能拦截）；HttpOnly cookie 不能防源内操作（攻击者直接以页面身份发请求）。

## 检测与防御

- **升级**：Apache Airflow 升级到 2.9.3/2.10.0/2.10.1 以上对应修复版本；升级后复测 `/provider` 与 Extra Links。
- **代码修复模式**：所有来自包元数据/插件、最终进入 href 的 URL 做 scheme 白名单（仅 http/https），拒绝 `javascript:`、`data:`、`vbscript:`；RST 渲染使用 bleach 等库的链接回调做 URL 校验；前端 `Link` 组件统一包一层安全 URL 校验。
- **供应链管控**：限制 Airflow 环境 `pip install` 权限；安装前审计 provider 包的 `get_provider_info.py`、`pyproject.toml`/`PKG-INFO` 的 Project-URL 与描述字段；使用私有镜像与哈希锁定。
- **检测**：在 Airflow 页面/模板输出中搜索 `href="javascript:`；监控 pip 安装来源与 provider 包哈希变化；对插件目录新增文件告警。
- **缓解**：为 Airflow UI 增加 CSP（虽不能完全阻止 javascript: 执行，但可限制外带与后续加载）；管理员浏览器隔离/专用配置；不随意点击 provider 页面上的外链。
- **响应**：发现恶意 provider/插件立即卸载或删除、审计该期间的管理操作（DAG 修改、连接/变量新增、用户变更），并检查元数据库与审计日志。
