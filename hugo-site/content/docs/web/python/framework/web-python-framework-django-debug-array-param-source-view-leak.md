---
id: web-python-framework-django-debug-array-param-source-view-leak
title: Django DEBUG 错误页 Traceback 源码回显泄露：数组型参数（url[]）触发异常后，技术 500 页逐帧展示源码，硬编码在机器人/视图函数里的 flag 与校验逻辑被直接读出
type: scenario
domain: web
path: web/python/framework
technique: django-debug-error-traceback-source-leak
tags:
- python
- django
- debug
- information-disclosure
- source-leak
- parameter-type-confusion
- traceback
- xss-bot
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:46:52+08:00'
  notes: 已对照原文全文与关键图（04 Django 调试页 RecieveMod/validURL 源码与 Local vars url=None、05 RunWebDriver 源码 phantomjs/add_cookie/url='http://127.0.0.1/?'+param）核对：url[] 数组参数使 req.POST.get('url') 为 None 触发 re.match TypeError 进入技术 500 页、Traceback Source 区回显源码读出硬编码 flag cookie 与 validURL 正则均与原文一致；flag 原值以 <明文 flag> 占位，无比赛/题名/团队名/作者名。dedup 候选（Local vars/settings 泄露卡）泄露区块不同，非同链。未本地复跑。
url: /docs/web/python/framework/web-python-framework-django-debug-array-param-source-view-leak/
draft: false
kb_aliases:
- Django DEBUG 源码泄露
- 调试页回显源码
- url[] 数组参数触发异常
- 参数类型混淆 触发 DEBUG 页
- Traceback Source 泄露硬编码 flag
---

## 一句话结论

Django 在 `DEBUG=True` 时，未捕获异常渲染的技术 500 页除了 Local vars / Settings，还会按栈帧逐帧展示源文件与源码行（Traceback 的 Source 区）。把本该是字符串的参数以数组语法提交（如 `url[]=xxx`）即可让视图代码抛出类型异常进入该页；原文凭此读到接收 URL 的浏览器机器人源码，其中 `browser.add_cookie({'name': 'flag', 'value': '<明文 flag>', ...})` 硬编码着 flag，同页源码还暴露了 URL 校验正则与机器人的访问逻辑。

## 原理

- **Django 技术错误页的内容**：`DEBUG=True` 时未捕获异常由 `technical_500_response` 渲染，页面依次给出异常信息、Request 信息、Traceback（每个栈帧的函数、源文件与源码行）、Local vars、Settings 等。Traceback 的 Source 区直接从磁盘读取「异常栈所涉函数」的源码行回显——这些函数哪怕是平时不对外提供的机器人模块，只要出现在异常栈里就会被展示。
- **数组参数为什么能触发**：原文的表单接收代码是 `url = req.POST.get('url'); if validURL(url): ...`，而 `validURL` 里用 `re.match(正则, url)` 校验。以数组语法 `url[]=xxx` 提交时，键名是 `url[]`，`req.POST.get('url')` 取到 `None`，`re.match(正则, None)` 抛 `TypeError`（expected string or bytes-like object）→ 未捕获 → 技术 500 页。
- **原文读到的源码**：
  - 接收函数：只接受 POST，`url = req.POST.get('url')`，`validURL(url)` 通过则调用 `RunWebDriver(url)`，返回 `{'msg': 'ok'}`。
  - `validURL`：正则要求 `http(s)://` + 主机（普通域名 / localhost / IPv4 / IPv6）+ 可选端口 + 可选路径（`(?:/?[/?]\S)*`），`re.match(...) is not None`。
  - 机器人 `RunWebDriver`：用 `webdriver.PhantomJS` 启动无头浏览器，`browser.add_cookie({'name': 'flag', 'value': '<明文 flag>', 'path': '/', 'domain': '.127.0.0.1'})`，然后 `o = urlparse(url); param = o.query; url = 'http://127.0.0.1/?' + param` 后访问——即 flag cookie 绑在 127.0.0.1 域，机器人会把提交 URL 的 query 拼到 `http://127.0.0.1/?` 后面去访问。
- **flag 怎么出来的**：原文先盲打 XSS 未收到回调，随后对接收接口做 fuzz；让异常发生在机器人函数 `RunWebDriver` 的栈帧里后，调试页源码区直接显示该函数源码，flag 明文就写在 `add_cookie` 的 `value` 里（同页 Local vars 还回显了当时传入的 `url`）。
- 次要细节：源码里对空格做了过滤，原文用 `/` 充当属性分隔符构造 `<img/src=x/onerror=eval(atob(...))>`（HTML 中 `/` 可替代属性间空格），属于该题 XSS 打法的绕过细节。

## 触发条件

- Django 应用 `DEBUG=True`，技术错误页未被网关/自定义错误页替换；
- 存在能触发未捕获异常的功能点：常见做法是用数组参数（`name[]=`）使 `.get()` 取到 `None`、或让期望字符串/对象的代码拿到 `None`/`list` 抛出类型异常；
- 异常栈帧涉及不想公开的源码（硬编码的 flag/密钥、校验逻辑、机器人/工具模块）。

## 利用步骤

1. 确认 Django 技术错误页可达（任意会抛异常的入口；`DEBUG=True` 的页面标题与样式即技术 500 页）。
2. 用数组语法提交参数（如 `url[]=xxx`）或省略/畸形提交，让 `.get()` 得到 `None`，触发 `re.match(..., None)` 一类类型异常 → 进入调试页。
3. 读 Traceback 的 Source 区（每个栈帧的源文件 + 源码行）和 Local vars：原文借此拿到 URL 接收函数、`validURL` 正则与返回结构。
4. 按泄露的源码构造能进入更深层函数的输入（满足正则、进入机器人流程），再让异常发生在该函数栈帧里（原文 fuzz 得到），调试页的源码区直接显示硬编码 flag。
5. 也可以按泄露的正则把 XSS payload 放进 query，交给机器人访问（原文盲打 XSS 未收到回调，最终走的是调试页源码泄露）。

## PoC

```http
POST /Recieve/ HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

url[]=xxx
```

响应为 Django 技术错误页：Traceback 中可见接收函数与 `validURL` 的源码行和 Local vars（`url: None`）；再对机器人函数的栈帧触发异常时，源码区显示 `RunWebDriver` 的完整函数体（含 `add_cookie` 里的 flag 明文）。

## 变体与关联

- 同源泄露区块：[[web-python-framework-django-debug-localvars-password-hash-leak]]（Local vars 泄露数据库记录/密码哈希）、[[web-python-framework-django-debug-settings-jenkins-basic-credential-leak]]（Settings 区块泄露第三方凭据）；本卡是 Traceback 的 Source 源码区泄露函数源码（含硬编码 flag 与机器人逻辑）。
- 触发变体：数组参数（`name[]=`）、缺参导致 `None`、字典/非法类型等，只要能走到未做类型校验的代码路径抛出未捕获异常即可。
- 应用场景：接收 URL 的 XSS 机器人——从泄露源码可知 flag cookie 绑在 127.0.0.1 域、机器人把 query 拼到 `http://127.0.0.1/?` 后访问，据此设计 XSS（原文用 `/` 分隔绕过空格过滤的 `<img/src=x/onerror=eval(atob(...))>` 盲打，未收到回调）。
- 边界：`DEBUG=False`、自定义 500 页、或网关拦截技术错误页时不成立；异常栈里没有任何敏感源码时也没有收益。

## 检测与防御

- 生产环境 `DEBUG=False`；自定义 500 页不输出源码/栈/配置；上线前把 DEBUG、`ALLOWED_HOSTS` 做检查项。
- 入口参数先做类型与存在性校验（`isinstance`、非空检查），避免 `None` 进入 `re.match` 等类型敏感调用；但根因仍是 DEBUG 未关闭。
- 不要把 flag/密钥硬编码在视图或机器人源码里；敏感值放配置/环境变量并限制错误页展示（`technical_500_response` 自定义模板）。
- 检测：响应中出现 `Traceback`、`Local vars`、`Django Version` 等技术 500 页特征；短时间大量触发 500 的畸形参数请求。
