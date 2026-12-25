---
id: web-php-bt-panel-lfi-admin-path-defaultdb-credential-takeover
title: 任意文件读取读宝塔面板 admin_path.pl 隐藏安全入口与 default.db 管理员 MD5：破解后登录面板终端 getshell
type: scenario
domain: web
path: web/php
technique: bt-panel-lfi-admin-path-defaultdb-credential-takeover
tags:
- baota
- bt-panel
- lfi
- arbitrary-file-read
- credential
- panel-takeover
- md5
- getshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1233
  verified_at: '2026-12-14T08:34:15+08:00'
  notes: 已对照原文全文与3张图核对；图01 filename 穿越读 /etc/passwd 成功、图02 8888 安全入口校验失败、图03 破解后登录面板打开终端，均与卡内步骤一致；admin_path.pl 与 default.db 路径、MD5 反查、面板终端 root 执行与原文一致；原文无宝塔版本，affected_versions 未填正确
url: /docs/web/php/web-php-bt-panel-lfi-admin-path-defaultdb-credential-takeover/
draft: false
kb_aliases:
- 文件读取拿宝塔面板
- admin_path.pl 安全入口
- 宝塔 default.db 读密码
- LFI 宝塔面板接管
- 宝塔面板隐藏入口
---

## 一句话结论

应用存在任意文件读取时，无需服务器 root 也能接管同主机宝塔面板：读 `/www/server/panel/data/admin_path.pl` 得到隐藏安全入口路径，读 `/www/server/panel/data/default.db`（SQLite）导出 users 表管理员密码哈希，离线破解 MD5 后登录面板，再用面板「终端/计划任务」以 root 执行命令 getshell。

## 原理

- 宝塔面板为防扫描默认隐藏安全入口，随机路径保存在 `data/admin_path.pl`；直接访问 8888 端口会提示「安全入口校验失败」，不知道路径无法登录。
- 面板管理员账号存放在 `data/default.db` 的 `users` 表，`username`/`password` 字段；原文版本 `password` 为可直接反查的 MD5，登录时面板查询该表比对。
- 任意文件读取（原文为后台编辑上传图片处的图片读取接口，`filename` 参数可穿越）可读任意路径文件，于是同时拿到「隐藏入口」与「凭据库」两把钥匙。
- 面板登录成功后自带终端与计划任务，均以 root 运行，等价于服务器命令执行。

## 触发条件

- 目标 Web 应用存在任意文件读取，且读取进程对 `/www/server/panel/data/` 下文件有读权限（面板与 Web 同主机）。
- 面板 8888 端口可从攻击侧访问，未做额外网络隔离。
- `users` 表密码哈希可破解（弱口令/常见值，原文直接 cmd5 反查成功）。

## 利用步骤

1. 用任意文件读取先读 `/etc/passwd`、`/root/.bash_history`，确认系统环境、部署路径与运维习惯（原文先读 history 建立系统画像）。
2. 端口扫描发现 8888 端口宝塔面板，直访返回「安全入口校验失败」。
3. 读 `/www/server/panel/data/admin_path.pl` 获取隐藏安全入口，拼出完整登录 URL。
4. 读 `/www/server/panel/data/default.db` 并保存到本地，用 Navicat/SQLite 工具打开 `users` 表，取出管理员用户名与 password 哈希。
5. MD5 反查/离线破解得到明文，登录面板。
6. 通过面板「终端」或「计划任务」执行命令，获得 root 权限 shell。

## PoC

```
GET /<图片读取接口>?filename=../../../../etc/passwd HTTP/1.1
GET /<图片读取接口>?filename=../../../../www/server/panel/data/admin_path.pl HTTP/1.1
GET /<图片读取接口>?filename=../../../../www/server/panel/data/default.db HTTP/1.1
```

拿到入口路径后访问 `http://target:8888/<admin_path>` 登录；`default.db` 用 SQLite 打开 `users` 表取哈希反查。原文截图确认：读取 `/etc/passwd` 成功、8888 显示安全入口校验失败、破解后成功登录面板并打开宝塔终端。

## 变体与关联

- 不同面板版本 `password` 可能为加盐哈希，需按 `users` 表已有行格式处理；更老版本存在 `data/default.pl` 明文/默认口令文件。
- 面板端口与绑定域名还可从 `data/port.pl`、`data/domain.conf` 读取，用于确认访问地址。
- 已有卡覆盖另外两条宝塔接管路径：已获 root 时离线篡改 `default.db` 插入管理员（web-php-bt-panel-default-db-user-table-admin-takeover）；默认/弱口令登录后用计划任务反弹 shell（web-php-bt-panel-default-credential-scheduled-task-reverse-shell）。本卡是「文件读取直接取凭据」的无 root 路径。

## 检测与防御

- 根治任意文件读取：对读取路径做白名单/规范化校验，禁止 `../` 穿越与绝对路径。
- 面板数据目录与 Web 应用隔离，`default.db`/`admin_path.pl` 权限收紧到面板进程专用账号（600/700），避免 Web 进程可读。
- 面板使用强口令、开启面板 SSL、改默认端口、启用二次验证；8888 端口不对公网开放。
- 检测：Web 访问日志中出现指向 `panel/data/default.db`、`admin_path.pl` 或大量 `../` 的请求；面板登录来源 IP 异常；`users` 表哈希在外部泄露/被反查。
