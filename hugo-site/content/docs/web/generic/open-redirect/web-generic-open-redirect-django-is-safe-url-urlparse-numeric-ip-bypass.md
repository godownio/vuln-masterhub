---
id: web-generic-open-redirect-django-is-safe-url-urlparse-numeric-ip-bypass
title: CVE-2017-7233 Django is_safe_url() 跳转校验绕过：urlparse 对「非 http scheme + 纯数字 path」不拆出 scheme/netloc（两者为空即通过校验）→ 配合 https:十进制 IP（https:1029415385）经 HttpResponseRedirect 302 跳到任意外域/IP，admin 登录/登出的 next 参数同样受影响
type: scenario
domain: web
path: web/generic/open-redirect
technique: django-is-safe-url-urlparse-numeric-ip-open-redirect
tags:
- web
- open-redirect
- django
- python
- cve-2017-7233
- is-safe-url
- urlparse
- decimal-ip
- filter-bypass
cve:
- CVE-2017-7233
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1515
  verified_at: '2026-12-22T08:14:38+08:00'
  notes: 已对照原文全文核对：is_safe_url/_is_safe_url 源码与判断链；原文 urlparse 输出 https:99999999/ftp:99999999 为 scheme、netloc 皆空，http:99999999 拆出 scheme，ftp:aaaaaaa 正常拆出；is_safe_url 对 ftp:23333333333 与 https:2333333333 返回 True、http:555555555 返回 False；整数 IP 127.0.0.1==2130706433、8.8.8.8==134744072，示例 https:1029415385 经 HttpResponseRedirect 302；admin 登录/登出 next 的 _get_login_redirect_url 同样受影响；修复为 _urlparse 改用修正后的 _urlsplit；均与原文一致；作者/博客/示例站名无残留；原文无版本号未设 affected_versions；dedup 仅自身与 related（补斜杠双斜线、WebOb、Django eval 等），非同 CVE 同 sink；wiki 链接可解析。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-django-is-safe-url-urlparse-numeric-ip-bypass/
draft: false
kb_aliases:
- CVE-2017-7233
- Django is_safe_url bypass
- is_safe_url 绕过
- urlparse 纯数字 path 不拆分
- 十进制 IP 开放重定向
- 八进制 IP 跳过跳转校验
- https:1029415385
- https:2333333333
- http:2130706433
- Django admin next 参数开放重定向
---

## 一句话结论

Django 的 `django.utils.http.is_safe_url(url, host=...)` 依赖 `urlparse(url)` 判断跳转目标是否安全；但在原文复现环境里，`urlparse` 对「scheme 不是 `http` 且冒号后是纯数字」的 URL（如 `https:99999999`、`ftp:23333333333`）不会拆出 scheme/netloc（`scheme=''`、`netloc=''`，整串落到 `path`），于是 `_is_safe_url` 中「有 scheme 无 netloc 即拒」和「scheme 只能是 http/https」两条判断都被空值放过，返回 True；攻击者再把目标写成浏览器支持的整数 IP 形式（如 `https:1029415385`、`https:2130706433` 即 `127.0.0.1`），`HttpResponseRedirect` 就会输出 `Location: https:<数字>`，浏览器补全为 `https://<IP>/` 跳到任意外域/IP，形成开放重定向（CVE-2017-7233）；Django 自带 admin 的登录/登出 `next` 参数默认就调用该函数，无需开发者自行误用。

## 原理

- Django 的跳转校验入口 `is_safe_url(url, host=None, allowed_hosts=None, require_https=False)`（`django/utils/http.py`，内部 `_is_safe_url`），原文贴出的判断代码：
  ```python
  def _is_safe_url(url, host):
      if url.startswith('///'):
          return False
      url_info = urlparse(url)
      if not url_info.netloc and url_info.scheme:
          return False
      if unicodedata.category(url[0])[0] == 'C':
          return False
      return ((not url_info.netloc or url_info.netloc == host) and
              (not url_info.scheme or url_info.scheme in ['http', 'https']))
  ```
- 漏洞点在于标准库 `urlparse` 的一条启发式「冒号后全是数字时把它当端口号，因此不把冒号前部分拆为 scheme」（而 `http:` 因为走 CPython 的 `http` 专用快速分支，仍会被拆出 scheme）。原文实测输出：
  - `urlparse('http:99999999')` → `scheme='http', netloc='', path='99999999'`；
  - `urlparse('https:99999999')`、`urlparse('ftp:99999999')`、`urlparse('javascript:222222')` → `scheme='', netloc='', path='https:99999999'`（整串进入 path）；
  - `urlparse('ftp:aaaaaaa')`、`urlparse('ftp:127.0.0.1')` → 冒号后不是纯数字，正常拆出 `scheme='ftp'`。
- 对 `scheme=''`、`netloc=''` 的解析结果，`_is_safe_url` 逐条放过：`url.startswith('///')` 否；`not netloc and scheme` 因 scheme 为空为假；首字符非控制字符（`unicodedata.category` 不是 C）；最后 `(not netloc or netloc == host)` 因 netloc 为空为 True、`(not scheme or scheme in ['http', 'https'])` 因 scheme 为空为 True → 返回 True。原文输出：`is_safe_url('ftp:23333333333')` → True、`is_safe_url('https:2333333333')` → True；而 `is_safe_url('http:555555555')` → False（`http:` 被拆出 scheme，触发 `not netloc and scheme` 拒绝）。
- 仅有 `scheme=''` 的 True 还只是绕过校验；要真正跳转，冒号后必须是浏览器能识别的真实主机。浏览器支持整数形式的 IPv4：`127.0.0.1 == 2130706433`、`8.8.8.8 == 134744072`，并把 `https:<整数>` 这类特殊 scheme 无 `//` 的写法补全成 `https://<整数IP>/`。原文 PoC 用十进制 IP 的 `https:1029415385`，`is_safe_url` 通过后 `HttpResponseRedirect(url)` 输出 `Location: https:1029415385`，浏览器访问到该 IP 对应站点（原文称该 IP 为某搜索引擎的站点地址，最终跳转到该站点域名）。
- Django admin 也受影响：`django.contrib.auth.views`（原文 `_get_login_redirect_url(request, redirect_to)`）对登录成功要跳转的 `redirect_to`（即 `next` 参数）调用 `is_safe_url(url=redirect_to, host=request.get_host())`，通过后返回 `HttpResponseRedirect(...)`；退出登录同样使用该函数。因此访问 `/admin/login/?next=https:1029415385` 并正常登录，会跳到目标 IP。
- 官方公告还提到「possible XSS」：原文作者认为除非开发者把该跳转 URL 放进 `<script type="text/javascript" src="...">` 之类的特殊上下文，否则很难直接构成 XSS。
- 修复：Django 自己重构了 `urlparse`（`_urlparse`，注释「Copied from urllib.parse.urlparse() but uses fixed urlsplit() function」，改用修正后的 `_urlsplit` 做拆分），使 `https:99999999` 正确得到 `scheme='https'`，从而被 `not url_info.netloc and url_info.scheme` 分支拒绝；修复随 Django 2017-04-04 安全更新发布。

## 触发条件

- 应用使用未包含 2017-04-04 安全更新修复的 Django，并且存在「用户可控 URL 参数 → `is_safe_url()` 校验 → `HttpResponseRedirect`/`redirect` 跳转」的入口；Django admin 登录 `next` 参数和登出跳转默认即是这种入口，开发者自定义的 `?url=`/`?next=` 跳转同样会中招。
- 运行环境（原文所示 Python）的 `urlparse` 对 `https:<纯数字>` 返回 `scheme=''`、`netloc=''`（新版 Python 的 `urlparse` 行为可能已不同，需按目标实际环境验证）。
- 攻击者能把参数值构造成 `https:<十进制或八进制整数 IP>` 形式：`http:` 前缀会被 `not netloc and scheme` 拦截，需用 `https:` 等非 `http` scheme。

## 利用步骤

1. 找到走 `is_safe_url` 的跳转入口：自定义 `?url=`，或 Django admin 的 `/admin/login/?next=...`、登出 `next` 等。
2. 用常规外部 URL 确认被校验：如 `?url=http://example.com` 被拒（回首页）、`/admin/login/?next=http://example.com` 登录后回默认页而非外域。
3. 将目标 IP 换成整数形式：十进制（`127.0.0.1`→`2130706433`、`8.8.8.8`→`134744072`、原文示例 `1029415385`）或八进制纯数字，拼成 `https:<数字>`。
4. 把 `https:<数字>` 填进跳转参数：`?url=https:1029415385` 或 `/admin/login/?next=https:1029415385`。
5. `is_safe_url` 解析得 `scheme=''`/`netloc=''` 返回 True，服务端 302 `Location: https:1029415385`；浏览器补全为 `https://1029415385/`（即对应 IP）跳转成功。
6. 把该链接包装成受害者站点链接用于钓鱼或白名单外跳；同理可对任意可由整数 IP 表达的地址跳转。

## PoC

```python
from django.http import HttpResponseRedirect
from django.utils.http import is_safe_url

def BypassIsUrlSafeCheck(request):
    url = request.GET.get("url", '')
    if is_safe_url(url, host="victim.example"):
        return HttpResponseRedirect(url)
    else:
        return HttpResponseRedirect('/')
```

```text
GET /bypassIsUrlSafeCheck?url=https:1029415385 HTTP/1.1
Host: victim.example
→ 302 Found
  Location: https:1029415385
  （浏览器补全为 https://1029415385/，即十进制 IP 指向的主机；原文示例跳至该搜索引擎站点）

/admin/login/?next=https:1029415385
→ 登录成功后同样 302 到 https:1029415385（登出跳转同理）
```

原理解析输出（原文复现环境）：

```text
urlparse('https:99999999')    → ParseResult(scheme='', netloc='', path='https:99999999', ...)
urlparse('ftp:99999999')      → ParseResult(scheme='', netloc='', path='ftp:99999999', ...)
urlparse('http:99999999')     → ParseResult(scheme='http', netloc='', path='99999999', ...)
is_safe_url('ftp:23333333333')  → True
is_safe_url('https:2333333333') → True
is_safe_url('http:555555555')   → False
```

整数 IP 换算：`127.0.0.1 == 2130706433`、`8.8.8.8 == 134744072`。

## 变体与关联

- 变体：八进制整数 IP 同样是纯数字（`http://127.0.0.1 == http://2130706433 == http://0x7F000001 == http://017700000001`），保持「冒号后纯数字」即可复现同样的 urlparse 不拆分；十六进制 `0x7F000001` 含字母，`urlparse` 会正常拆出 scheme，不能用于本绕过。
- 变体：除 `https:` 以外，任意非 `http` scheme + 纯数字（原文举的 `ftp:23333333333`、`javascript:222222`）都会让 `is_safe_url` 返回 True；但要让浏览器实际跳到 HTTP 服务，需用 `https:` 这类可导航 scheme，或结合官方提到的 `<script src>` 等特殊上下文。
- 关联：[[web-generic-open-redirect-django-append-slash-double-slash-open-redirect]]（同为 Django 开放重定向，CVE-2018-14574，CommonMiddleware 补斜杠 301 输出 `//host`）、[[web-generic-open-redirect-url-parser-confusion-bypass]]（校验器与浏览器 URL 解析不一致绕白名单）、[[web-generic-open-redirect-django-static-serve-backslash-double-slash-redirect]]（同文另一枚 Django 漏洞 CVE-2017-7234，`static.serve()` 反斜杠跳转）。
- 边界：`is_safe_url` 是否会放行取决于运行环境的 `urlparse` 行为与 Django 版本；已修复 Django 会对 `scheme='https'`、空 netloc 的 URL 直接返回 False。

## 检测与防御

- 升级 Django 到包含 2017-04-04 安全更新的版本（修复方式为重写 `_urlparse` 改用修正后的 `_urlsplit`，让 `https:<数字>` 拆出 scheme 后被拒绝）。
- 应用层不要把 `is_safe_url()` 当唯一防线：跳转目标应做显式白名单（仅允许站内相对路径且必须以单个 `/` 开头、不得以 `//`/`\` 开头），或解析后校验 host 属于受控集合且 scheme 为 http/https；`require_https=True` 可用时开启。
- 若自行实现跳转校验，不要只依赖标准库 `urlparse` 的空 scheme/netloc 判断；拒绝 `scheme:` 后不含 `//` 的非常规绝对 URL 形式。
- 检测：WAF/日志对跳转参数匹配 `^[a-zA-Z][a-zA-Z0-9+.-]*:\d+$`（scheme 后仅数字，尤其 `https:<数字>`）；监控响应头 `Location` 为 `https:<纯数字>` 形式或一跳出站。
