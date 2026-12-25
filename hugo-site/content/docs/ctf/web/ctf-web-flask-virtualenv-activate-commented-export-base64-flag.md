---
id: ctf-web-flask-virtualenv-activate-commented-export-base64-flag
title: Flask 源码题 flag 走环境变量：virtualenv 的 bin/activate 末尾留着被注释的 export 行，变量名与值都是 base64，解码即得
type: scenario
domain: ctf
path: ctf/web
technique: virtualenv-activate-commented-export-base64-disclosure
tags:
- web
- flask
- virtualenv
- activate
- environment-variable
- base64
- information-disclosure
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1338
  verified_at: '2026-12-17T00:00:33+08:00'
  notes: 已对照原文与截图核对：FLAG=os.getenv 环境变量注入、virtualenv 的 bin/activate 末尾被注释 export 行、变量名 RkxBRwo=(FLAG) 与值均为 base64 解码即得、访问路由返回 base64 flag 均与原文一致；卡片已省略路由名与 flag 值（避免比赛名入库）；无 URL/作者/文章ID；原文未给受影响版本
url: /docs/ctf/web/ctf-web-flask-virtualenv-activate-commented-export-base64-flag/
draft: false
kb_aliases:
- activate 文件藏着 flag
- virtualenv activate 注释 export
- FLAG 环境变量 base64
- 源码包环境变量泄露
---

## 一句话结论

源码里 `FLAG = os.getenv("FLAG", ...)`、某条 GET 路由直接 `jsonify({'flag': FLAG})`，题目又提供 virtualenv 环境：`echo $FLAG` 为空后翻 `env/bin/activate` 末尾，发现被注释掉的一行 `export $(echo RkxBRwo= | base64 -d)="ZW5jcnlwd...=="`——`RkxBRwo=` 解 base64 是 `FLAG`，等号右侧的值再 base64 解码就是 flag；或取消注释运行服务访问该路由。

## 原理

- 源码题避免把 flag 写死在 `.py` 里，改用环境变量注入（`os.getenv("FLAG")`），读取处为空则返回默认/空值。
- virtualenv 的 `bin/activate` 是 shell 脚本，环境变量可在其中 export；出题时用于注入 FLAG 的 export 行被注释保留在分发包里，成了信息泄露面。
- `$(echo RkxBRwo= | base64 -d)` 是命令替换：先把变量名 `FLAG` 解出来当作 export 的变量名；等号右侧的 base64 串未被解码，应用读到的环境变量值就是这串 base64（源码题里访问路由也证实返回的是 base64），再 `base64 -d` 即得原文。
- base64 只是编码不是加密，拿到后直接 `base64 -d` 即可。

## 触发条件

- 获得完整源码包/虚拟环境目录，flag 由环境变量注入。
- 源码包中保留了 virtualenv 的 `bin/activate`（或 .env、启动脚本、Dockerfile 等）及其被注释/残留的 export 语句。

## 利用步骤

1. 通读 `application.py`：确认 `FLAG = os.getenv("FLAG", ...)` 及返回 FLAG 的 GET 路由。
2. `source env/bin/activate` 后 `echo $FLAG`，为空。
3. `grep -rn FLAG env/bin/activate`（或整个 env 目录/启动脚本）找到被注释的 `export $(echo RkxBRwo= | base64 -d)="..."` 行。
4. `echo RkxBRwo= | base64 -d` 得变量名 `FLAG`；把右侧值 `echo '...' | base64 -d` 得 flag。
5. 或去掉注释并改 `FLAG = os.getenv("FLAG")`，`python application.py` 后访问该路由。

## PoC

```bash
echo RkxBRwo= | base64 -d            # -> FLAG
echo 'ZW5jcnlwd...' | base64 -d      # -> flag 明文
```

## 变体与关联

- 变体：同一思路也搜 `.env`、`Dockerfile`、`docker-compose.yml`、`start.sh`、`settings.py` 里的硬编码/注释凭据。
- 边界：若分发包只发 `application.py` 而不含 env 目录，此路径不成立。

## 检测与防御

- 不要把 flag/凭据写进 virtualenv 或其 activate 脚本；构建产物应清理本地路径与被注释的 export 行。
- 检测：源码仓库/发布包中检索 `export`、`base64`、`FLAG`、`password` 等关键字。
