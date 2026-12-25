---
id: web-generic-file-inclusion-proc-self-environ-pwd-sudo-command-gunicorn-source-path
title: 任意文件读取后定位 Flask/gunicorn 源码：/proc/self/environ 的 PWD 与 SUDO_COMMAND 指向 restart.sh，脚本里 gunicorn webapp:app 推出项目源码路径再按 flask_script 目录结构读 views.py
type: scenario
domain: web
path: web/generic/file-inclusion
technique: proc-self-environ-pwd-sudo-command-gunicorn-source-path
tags:
- file-read
- proc
- environ
- linux
- flask
- gunicorn
- source-disclosure
- recon
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:29:26+08:00'
  notes: '已对照原文与截图 29-32 核对：/proc/self/environ 截图第 9 行 PWD=/home/app-user/webapp、第 11 行 SUDO_COMMAND=./restart.sh；restart.sh 第 18 行 nohup .../bin/gunicorn webapp:app -b 127.0.0.1:15000 --access-logfile ... > web_2.out；webapp.py 为 from flask_script import Manager, Shell, Server / from app import create_app / manager.add_command(runserver, Server(...))；views.py 第 92 行注释 # flag in mysql curl@localhost database:security table:flag，均与卡片一致。无来源 URL/文章 ID/比赛名/flag 明文，domain 与 path 首段一致（web/generic/file-inclusion），affected_versions 未设正确；dedup 自命中 1 条，related 为 /proc/1/environ 读环境 flag 与 /proc/self/mem 扫 SECRET_KEY，读文件与后链不同，判 new 成立。'
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-proc-self-environ-pwd-sudo-command-gunicorn-source-path/
draft: false
kb_aliases:
- /proc/self/environ 定位源码
- SUDO_COMMAND=./restart.sh
- gunicorn module:app 推源码路径
- flask_script 目录结构
- 任意文件读后找 app/main/views.py
- PWD 环境变量找项目目录
---

## 一句话结论

在只有「任意文件读取」原语（含 rogue MySQL 读客户端文件等）时，读 `/proc/self/environ` 可直接看到 Web 进程的 `PWD=/home/app-user/webapp` 与 `SUDO_COMMAND=./restart.sh`；按此读启动脚本得到 `nohup ... gunicorn webapp:app -b 127.0.0.1:15000 ...`，由 gunicorn 的 `模块名:app` 推出入口文件 `/home/app-user/webapp/webapp.py`；确认是 flask_script（`Manager`/`create_app`）后，按 Flask 项目目录结构依次读 `app/__init__.py`、`app/main/__init__.py`、`app/main/views.py`，拿到业务源码与 flag 位置提示（注释 `# flag in mysql ... database:security table:flag`）。

## 原理

- `/proc/self/environ` 是当前进程的环境变量块（NUL 分隔），`PWD` 给出进程工作目录（项目根），`SUDO_COMMAND` 显示通过 sudo 执行的原命令（如 `./restart.sh`）——比盲猜目录高效。
- 读 `restart.sh` 能看到真正启动命令：`gunicorn <module>:<app>`；gunicorn 的 `module` 就是项目根下的 Python 模块名（`webapp:app` → `webapp.py` 中的 `app` 对象）。
- 读入口文件可知 Web 框架结构：`from flask_script import Manager`、`from app import create_app`、`manager.add_command("runserver", Server(...))` → 典型 flask_script 工厂模式项目，源码在 `app/` 包：`app/__init__.py`（create_app）、`app/main/__init__.py`（蓝图）、`app/main/views.py`（路由视图）。
- 任一步读失败仍可回退 `/proc/self/cmdline`、`/proc/1/cmdline`、报错页面等继续定位。

## 触发条件

- 存在任意文件读取/下载原语（LFI、下载接口、rogue MySQL LOAD DATA LOCAL INFILE 等）；
- 目标为 Linux，`/proc` 可读；
- Web 进程由脚本/gunicorn/flask_script 启动，环境变量与启动脚本可读。

## 利用步骤

1. 读 `/proc/self/environ`：找 `PWD`（项目根）、`SUDO_COMMAND`（启动脚本）、`VIRTUAL_ENV` 等。
2. 读 `restart.sh`/`start.sh` 等启动脚本，得到 `gunicorn <module>:app`。
3. 读 `<PWD>/<module>.py`（如 `webapp.py`），确认是 `flask_script` 工厂模式。
4. 按 Flask 结构读 `app/__init__.py`、`app/main/__init__.py`、`app/main/views.py`，找路由/flag 线索（如 `# flag in mysql ... database:security table:flag`）。
5. 继续读数据库/历史文件（如 `/root/.mysql_history`）或按源码找其它接口。

## PoC

```text
/proc/self/environ          # PWD=/home/app-user/webapp, SUDO_COMMAND=./restart.sh
/home/app-user/webapp/restart.sh
/home/app-user/webapp/webapp.py
/home/app-user/webapp/app/__init__.py
/home/app-user/webapp/app/main/__init__.py
/home/app-user/webapp/app/main/views.py
```

```text
# restart.sh 内容
nohup /home/app-user/webapp/webapp/bin/gunicorn webapp:app -b 127.0.0.1:15000 --access-logfile ... > web_2.out 2>&1 &
```

## 变体与关联

- 既有卡：`web-generic-file-inclusion-proc-1-environ-env-flag-read`（/proc/1/environ 读 FLAG 环境变量）；`web-generic-file-inclusion-download-proc-cmdline-config-credential-reuse`（/proc/self/cmdline 找配置文件路径）；`file-read-mlocate-ibd-credential-harvest`（mlocate.db 定位）。
- 变体：gunicorn 名称 `module:app`、uwsgi `--module`；Flask 常见结构 `app/main/views.py`、`app/models.py`。
- 边界：环境变量被清理/以服务方式启动无 PWD、启动脚本不可读时回退 cmdline 或 `environ` 的 `_=`。

## 检测与防御

- 检测：读取 `/proc/self/environ`、`*.sh` 启动脚本、`app/main/views.py` 的异常访问；大批量对应用目录探测。
- 防御：Web 进程最小权限；不在环境变量/启动脚本中暴露敏感；限制任意文件读取；生产关闭 debug/源码暴露，文件夹与启动脚本权限收紧（0600）。
