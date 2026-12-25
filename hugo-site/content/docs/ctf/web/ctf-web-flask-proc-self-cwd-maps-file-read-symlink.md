---
id: ctf-web-flask-proc-self-cwd-maps-file-read-symlink
title: Flask 文件读取被 .. 与绝对路径子串检查拦截：/proc/self/maps 摸路径、/proc/self/cwd 符号链接读 app 源码
type: scenario
domain: ctf
path: ctf/web
technique: flask-proc-self-cwd-maps-file-read-symlink
tags:
- ctf
- web
- flask
- file-read
- procfs
- proc-self-cwd
- symlink
- ctf-web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:33:27+08:00'
  notes: 已对照原文源码与截图核对 .. 与绝对路径子串两道检查、/proc/self/maps 与 /proc/self/cwd 读取路径一致；dedup 仅命中自身；未实机复现
url: /docs/ctf/web/ctf-web-flask-proc-self-cwd-maps-file-read-symlink/
draft: false
kb_aliases:
- /proc/self/cwd 读源码
- /proc/self/maps 路径泄露
- proc 符号链接 绕过 路径检查
- Flask 文件读取过滤绕过
- cwd 符号链接 任意文件读
---

## 一句话结论

Flask 的 `/static?file=` 对 `filename` 做 `os.path.join('app/static', filename)` 后读文件，但只拦 `filename.find('..') != -1 → 403` 和 `filename.find('/home/ctf/web/app') != -1 → 404`（禁绝对路径子串）。先读 `/proc/self/maps` 看进程内存映射里泄露的 Python venv/site-packages 路径摸清部署，再用 `/proc/self/cwd/app/__init__.py`、`/proc/self/cwd/app/views.py` 借 `/proc/self/cwd` 符号链接（指向进程 cwd=应用根）把源码读出来：既没有 `..`，字符串也不含被禁的绝对路径。

## 原理

- 两个检查都是**子串黑名单**：`..` 拦相对穿越；`filename.find('/home/ctf/web/app') != -1` 拦「写到真实绝对路径」的尝试（白名单只放过 `/home/ctf/web/app/static/test.js` 本身）。
- `/proc/self/cwd` 是 Linux procfs 指向当前进程工作目录（flask 启动目录=应用根）的符号链接；`/proc/self/cwd/app/__init__.py` 不含 `..`、也不含被禁的绝对路径子串，却等价于 `<cwd>/app/__init__.py` → 通过检查并读到源码。
- `/proc/self/maps` 列出进程虚拟内存映射的带路径条目（python 解释器、venv、site-packages .so/.py 路径），用来在不知道绝对路径时探测文件系统布局；`/proc/self/environ` 可能因权限不足读不到（常见 500）。
- 失败过的绕过：`/home/ctf/web_assli3fasdf/././././app`（末尾/中间的 `./` 仍会解析出真实路径，被 `os.path.abspath` 一带的检查判掉）→ 改用符号链接路径。
- 这是文件读取的「非穿越」读：靠 procfs 符号链接绕过黑名单，而不是要读隐藏文件。

## 触发条件

- Web 应用存在把用户参数当文件名读的接口（读/包含/下载/`os.path.join` 后 `open`），且进程在 Linux。
- 过滤只看 `..` 与绝对路径前缀/子串（黑名单），没有 `realpath` 后做白名单根目录校验。
- `/proc` 可读（容器默认可读 `/proc/self/cwd`、`/proc/self/maps`）。

## 利用步骤

1. 看网页/JS 提示/源码泄露知道文件接口（`/static?file=`）和过滤：`..` → 403、`/home/ctf/web/app` → 404。
2. `GET /static?file=/proc/self/maps` → 拿到 maps，看到 python3.5 的 venv 路径（如 `/home/ctf/web_assli3fasdf/python3_flask_venv/lib/python3.5/site-packages/...`）。
3. 试 `file=/home/ctf/web/app/...` 被 404（子串命中），`../` 被 403。
4. `GET /static?file=/proc/self/cwd/app/__init__.py` → 读到 `app.secret_key`、`SQLALCHEMY_DATABASE_URI` 等。
5. `GET /static?file=/proc/self/cwd/app/views.py` → 读路由逻辑（拿到后续利用点，如 `getflag`、余额判断、before_request 设 `g.flag`）。

## PoC

```text
GET /static?file=/proc/self/maps
#   -> ... /home/ctf/web_assli3fasdf/python3_flask_venv/lib/python3.5/site-packages/sqlalchemy/... 
GET /static?file=/proc/self/cwd/app/__init__.py
#   -> from flask import Flask ... app.secret_key = '<32hex>'; 'SQLALCHEMY_DATABASE_URI' = 'sqlite:////tmp/test.db'
GET /static?file=/proc/self/cwd/app/views.py
#   -> register_views(app): @app.before_request reset_account(): g.u = u; g.flag = '<flag>'; ...
```

## 变体与关联

- 关联：[[web-python-ssti-flask-file-read-secret-key-session-forge]]（也是 /proc/self/cwd 读 Flask 源码拿 secret_key，但走的是 `../../` 穿越）、[[web-python-framework-flask-proc-self-mem-secret-key-scan]]（/proc/self/maps + /proc/self/mem 内存扫描找 SECRET_KEY）、[[web-nodejs-fs-readfile-proc-symlink-filter-bypass]]（Node 版 /proc 软链绕过）、[[web-generic-file-inclusion-flask-sendfile-download-traversal]]。
- 变体：`/proc/self/root/...`（当 cwd 不在根时）、`/proc/self/fd/<n>`、`/proc/<pid>/cwd/...`、`/proc/self/exe`；过滤 `..` 但允许绝对路径时用 `realpath` 后仍落在根目录内；或 symlink 放在上传目录。
- 边界：应用 chroot/容器 cwd 不是应用根 → 改用 `/proc/1/cwd` 或 `/proc/self/root` + 绝对路径；若代码对参数 `realpath()` 后做根目录 `startswith` 白名单则失效；hidepid 限制时只能读自己进程。

## 检测与防御

- 防御：读文件前 `os.path.realpath(join(root, name))` 并确认 `commonpath([root, target]) == root`（`startswith` 要用 `os.sep` 结尾）；拒绝 `/proc`；白名单符号名或后缀；读文件用只读目录+最小权限。
- 检测：文件参数里出现 `/proc/self/`、`maps`、`cwd`、`environ`；WAF 规则匹配 `/proc`；审计日志中 404/403 后转向 proc 路径的请求。
