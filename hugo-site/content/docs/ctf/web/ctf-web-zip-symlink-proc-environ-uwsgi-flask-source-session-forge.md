---
id: ctf-web-zip-symlink-proc-environ-uwsgi-flask-source-session-forge
title: zip 软链接任意文件读 → /proc/self/environ 的 UWSGI_INI/PWD 定位 uwsgi-nginx-flask 应用主程序 → 读源码 SECRET_KEY 伪造 Flask session
type: scenario
domain: ctf
path: ctf/web
technique: zip-symlink-proc-environ-uwsgi-flask-source-session-forge
tags:
- ctf
- web
- flask
- zip
- symlink
- file-read
- proc
- environ
- uwsgi
- session-forge
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:19:45+08:00'
  notes: 已对照原文 nginx 配置、environ 输出与路径核对；未复现。
url: /docs/ctf/web/ctf-web-zip-symlink-proc-environ-uwsgi-flask-source-session-forge/
draft: false
kb_aliases:
- zip 软链接 读 /proc/self/environ
- UWSGI_INI 定位 flask 主程序
- uwsgi-nginx-flask environ 路径
- 软链接 任意文件读 伪造 session
- environ PWD 随机目录 读源码
- zip symlink Flask SECRET_KEY 伪造
---

## 一句话结论

上传入口接受 zip 并在服务端解压时保留软链接：包里放指向 `/etc/passwd`、`/proc/self/environ` 的软链接条目，解压后应用把链接当普通文件读取/提供访问，即得到任意文件读。用 `/proc/self/environ` 定位应用——`UWSGI_ORIGINAL_PROC_NAME=/usr/local/bin/uwsgi`、`UWSGI_INI=/app/…ini`、`PWD=/app/hard_t0_guess_…`（随机目录）、`PYTHONPATH=/app`、`STATIC_PATH=/app/static`——据此拼出 Flask 主程序 `/app/<随机目录>/<随机名>_main.py`，读源码拿 `SECRET_KEY` 与会话字段后伪造 session cookie 得到 flag。

## 原理

- **zip 软链接**：zip 条目可以带 Unix symlink 属性（`zip --symlinks` 打包 `ln -s /etc/passwd link`）；服务端解压若不拒绝链接类型，会在解压目录里创建 `link -> /etc/passwd`。此后任何对该路径的读取（展示、下载、静态服务）都由内核跟随链接落到目标文件。
- **为什么读 `/proc/self/environ`**：Linux 下 `/proc/self/environ` 是当前进程的环境变量块（NUL 分隔）。uwsgi-nginx-flask 类镜像会暴露：`UWSGI_ORIGINAL_PROC_NAME=/usr/local/bin/uwsgi`、`UWSGI_INI=/app/it_is_hard_t0_guess_the_path_….ini`、`PWD=/app/hard_t0_guess_….`、`PYTHONPATH=/app`、`STATIC_PATH=/app/static`、`LISTEN_PORT=80` 等——直接给出应用根目录与 uwsgi 入口 ini；`PWD` 带随机目录名，省去盲猜。
- **由 environ 到源码**：`PYTHONPATH=/app` 与 `PWD`/`STATIC_PATH` 表明 Flask 代码在 `/app`；按目录名拼出主模块（本例 `…/hard_t0_guess_also_df45v48ytj9_main.py`）读源码。
- **伪造 session**：Flask 客户端 session 是 `SECRET_KEY` 签名的 JSON；读到源码里的 `SECRET_KEY` 与会话键（如 username）后，用 flask-session-cookie-manager 签一个管理员会话即可。
- **容器组合线索**：原文另贴 nginx 主配置（`daemon off; include /etc/nginx/conf.d/*.conf;`），与读 environ 得到的 uwsgi 后端对得上（前端 nginx + 后端 uwsgi 的镜像）。
- **原文边界**：文章只写“zip软连接读取文件”“读 proc/self/environ”“读 …_main.py，伪造session就拿到flag了”，上传/读取的具体接口路径与 session 键名未贴出。

## 触发条件

- 上传点接受 zip/tar 且在服务端解压，解压不拒绝/不过滤符号链接条目；
- 解压后的文件可被读取、下载或作为静态资源访问（服务器跟随软链接）；
- 目标为 Linux，`/proc` 可读，Web 进程环境变量里有路径线索（uwsgi/gunicorn 启动）；
- Flask `SECRET_KEY` 硬编码在可读源码里，且会话只靠签名（未用服务端存储/二次校验）。

## 利用步骤

1. 制作软链接 zip：`ln -s /etc/passwd passwd; zip --symlinks read.zip passwd`；上传并触发解压，访问/读取解压后的 `passwd` 链接 → 读到 `/etc/passwd`（确认 www-data 等账号）。
2. 换目标为 `/proc/self/environ`（同一手法）：读环境变量，取 `PWD`、`UWSGI_INI`、`PYTHONPATH`、`STATIC_PATH`。
3. 拼源码路径：`/app/<PWD 目录名>/<…>_main.py`（例 `/app/hard_t0_guess_n9f5a95b5ku9fg/hard_t0_guess_also_df45v48ytj9_main.py`），同样用软链接读出 Flask 源码。
4. 在源码里找 `SECRET_KEY`、会话中使用的键与判断管理员的逻辑。
5. 用 `SECRET_KEY` 伪造 session cookie，访问带权限页面拿 flag。

## PoC

```bash
# 1) 软链接 zip（zip 需 --symlinks 才保留链接条目）
ln -s /proc/self/environ environ
zip --symlinks env.zip environ
# 上传 env.zip -> 解压后访问/下载 environ 链接，读出 NUL 分隔的环境变量
# 关键值示例（uwsgi-nginx-flask 镜像）：
#   UWSGI_ORIGINAL_PROC_NAME=/usr/local/bin/uwsgi
#   UWSGI_INI=/app/it_is_hard_t0_guess_the_path_….ini
#   PWD=/app/hard_t0_guess_n9f5a95b5ku9fg
#   PYTHONPATH=/app   STATIC_PATH=/app/static   LISTEN_PORT=80

# 2) 换目标再上传，读 Flask 主程序
ln -s /app/hard_t0_guess_n9f5a95b5ku9fg/hard_t0_guess_also_df45v48ytj9_main.py main.py
zip --symlinks main.zip main.py

# 3) 读源码取 SECRET_KEY 与会话键后伪造（flask-session-cookie-manager）
# decode: <cookie>  ->  encode: -s <SECRET_KEY> -t '{"username":"admin"}'
```

## 变体与关联

- **软链接解压读文件通用卡**：[[web-generic-file-upload-archive-symlink-extract-read-write]]、[[web-generic-file-upload-image-zip-polyglot-symlink-read]]（图片头 + zip 多语义）、[[ctf-web-docx-zip-symlink-php-filter-zlib-flag-read]]、[[web-generic-file-upload-7zip-cve-2025-55188-symlink-cron-rce]]。
- **/proc/self/environ 定位源码**：[[web-generic-file-inclusion-proc-self-environ-pwd-sudo-command-gunicorn-source-path]]（gunicorn + restart.sh 变体）、[[ctf-web-flask-proc-self-cwd-maps-file-read-symlink]]（/proc/self/maps + cwd）、[[web-python-framework-flask-proc-self-mem-secret-key-scan]]（/proc/self/mem 扫 SECRET_KEY）。
- **Flask session 伪造**：[[ctf-web-flask-secret-key-session-cookie-forge-balance]]、[[web-python-ssti-flask-file-read-secret-key-session-forge]]、[[web-python-framework-flask-session-weak-secret-bruteforce-forge-enum]]。
- **变体**：读不到 environ 可换 `/proc/self/cmdline`、`/proc/1/cmdline`、`/proc/self/maps`；zip 被拒可换 tar（默认保留链接）或 tar.gz。

## 检测与防御

- 解压前检查归档条目类型，拒绝符号链接/硬链接/设备文件（zip 遍历 external_attr 判 `S_IFLNK`），并限制解压目录只按普通文件白名单读取；
- 文件读取接口对解压目录做 realpath 校验，禁止跟随链接越出根目录（`O_NOFOLLOW` + realpath 前缀校验）；
- 收敛 /proc 暴露：容器内避免让低权用户读到敏感环境变量；`SECRET_KEY` 不入源码（环境注入并控制可读性）；
- 检测：上传归档内出现 symlink 条目、解压目录出现指向 /proc、/etc 的链接应告警。
