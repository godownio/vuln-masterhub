---
id: code-analysis-source-audit-flask-view-popen-base64-backdoor
title: Flask 源码预置后门：视图函数里伪装业务变量的 popen + base64 命令，默认账号登录后触发
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: source-preplaced-popen-base64-backdoor-default-credential
tags:
- python
- flask
- backdoor
- source-audit
- popen
- base64
- default-credential
- command-execution
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1265
  verified_at: '2026-12-14T18:31:15+08:00'
  notes: 已对照原文核对：popen('echo <b64>|base64 -d|bash') 后门、@login_required、SQLite 默认账号 test/test 与编辑器页回显均与原文一致；未复跑目标环境。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-flask-view-popen-base64-backdoor/
draft: false
kb_aliases:
- 源码预置后门排查
- popen 后门
- base64 隐藏命令
- 视图函数后门
- 默认口令登录触发后门
---

## 一句话结论

拿到源码做审计时，除常规注入/上传漏洞外还要全量搜索命令执行 sink：示例后门把 `popen('echo <base64>|base64 -d|bash')` 伪装成编辑器视图里的 `bingo` 变量，命令体经 base64 编码隐藏了 `cat /flag`；函数带 `@login_required`，而 SQLite 用户表里存在默认账号（test/test），登录后访问编辑器页面即触发并把命令输出渲染回页面。

## 原理

- 后门藏在 vendored 第三方包（博客扩展的 `views.py`）的 `editor()` 视图里，而不是业务主文件 `app.py`；只审主程序会漏掉。
- `bingo = popen(...).read()` 把命令输出读入变量并传给模板，访问页面即执行；命令写成 `echo <base64>|base64 -d|bash`，静态搜索 `cat /flag`、`system` 等明文搜不到，需要先解码 base64 才能看出意图。
- `@login_required` 既是门禁也是线索：后门作者需要使用者能登录，因此凭据通常就在源码/数据库里。示例 `app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///data/ezBlog.db'`，`user` 表密码明文存储，存在默认账号 `test/test`。
- 为什么成立：源码可获取（源码交付、仓库泄露、内部审计、比赛环境），后门随应用启动加载，访问对应路由即以 Web 进程权限执行命令；输出经模板变量直接回显。
- 与运行期内存马的区别：这是源码层预置后门（重启/重新部署仍在），不是通过 SSTI/反序列化注入的 error handler 内存马；排查时要落到文件与 git 历史。

## 触发条件

- 能拿到完整源码，包括第三方/vendored 目录。
- 某个视图或工具函数中存在 `popen`/`system`/`subprocess`/`os.exec`/`eval` 等 sink，参数为编码后的命令或可疑常量。
- 后门路由受登录保护，但源码、配置或数据库中能拿到默认/弱口令。
- 应用可访问，且该视图可被已登录用户触发。

## 利用步骤

1. 全量 grep（含依赖目录）：`grep -rnE "popen|system|subprocess|os\.exec|eval\(|exec\(" --include=*.py .`。
2. 对可疑字符串解码：`echo '<b64>' | base64 -d`；同时检查 hex、`chr()` 拼接、环境变量读取等变体。
3. 确认触发路径与权限：路由、装饰器（`@login_required`）、所需角色。
4. 找凭据：看 `SQLALCHEMY_DATABASE_URI`、配置文件、迁移脚本；打开 SQLite 的 `user` 表，尝试默认账号；密码可能是明文或 MD5。
5. 登录后访问该路由（如编辑器页），命令输出会出现在响应/模板变量中；若输出不回显，改用带外或写文件命令验证。
6. 处置：删除后门代码，排查同仓库其他文件与 git 历史，轮换数据库与管理员凭据。

## PoC

后门形态（结构示意）：

```python
@login_required
def editor(post_id):
    ...
    bingo = popen('echo <base64-of-command>|base64 -d|bash').read()
    return render_template("blogging/editor.html", ..., bingo=bingo)
```

```text
$ echo Y2F0IC9mbGFnCg== | base64 -d
cat /flag
```

## 变体与关联

- 变体：后门放在 error handler、模板过滤器、CLI 命令、启动钩子或 `__init__.py`；命令经 base64/hex/ROT13 编码；输出写文件或发往外部。
- 关联：[[web-python-framework-flask-error-handler-404-rc4-backdoor]]（运行期 error handler 内存马，非源码预置）；[[pentest-initial-access-source-leaked-default-credential-same-product-mass-login]]（源码默认口令复用）。
- 边界：生产环境已删除/替换该文件，或命令输出不回显且无带外通道时，需要换验证方式。

## 检测与防御

- 检测：CI 中对 `popen`、`subprocess(shell=True)`、`eval` 做规则扫描；对 vendored 依赖与上游做 diff；监控 Web 进程派生子进程/shell。
- 防御：锁定依赖版本并校验哈希；代码评审覆盖第三方目录；最小权限运行；默认账号强制改密或删除。
