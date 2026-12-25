---
id: defense-hardening-nginx-return-405-backup-archive-dotfile-deny
title: Nginx 用两条正则 location 返回 405 拒绝备份/归档/配置/日志后缀与点文件下载：兜底阻断 .bash_history、.git、.sql、.tar.gz 等敏感文件被 Web 直接访问
type: scenario
domain: defense
path: defense/hardening
technique: nginx-regex-location-deny-backup-dotfile-suffix
tags:
- defense
- hardening
- nginx
- backup-file
- dotfile
- source-disclosure
- web
- config
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:12:37+08:00'
  notes: 已对照原文核对：原文第 4 点两条 Nginx location（后缀正则与点文件正则均 return 405）与原文逐字一致；部署前查 accesslog 的提醒、405 为原文所选拒绝码的说明准确；dedup 复核 top 候选均为攻击侧 Nginx 卡，非同链；domain 与 path 首段一致、cve 为 []、无 sources 字段、无赛事名；原文无受影响版本，affected_versions 留空正确。未验证点：未在实机 Nginx 上加载规则复测。
url: /docs/defense/hardening/defense-hardening-nginx-return-405-backup-archive-dotfile-deny/
draft: false
kb_aliases:
- nginx 禁止下载备份文件
- nginx 屏蔽 .bash_history
- nginx 屏蔽点文件
- return 405 拒绝 .sql .tar.gz .bak
- nginx 防源码包泄露
- nginx 禁止访问 .git .svn
- nginx 正则 location 屏蔽后缀
---

## 一句话结论

在 Nginx server 块里加两条正则 location：凡路径以 `.bak/.jpa/.rar/.sql/.tar/.gz/.zip/.conf/.tgz/.bz2/.log` 结尾，或路径中出现 `/.` 的点文件（`.bash_history`、`.git/`、`.svn/`、`.env` 等），一律 `return 405`；即可在 Web 入口兜底拒绝源码包、数据库导出、压缩包、配置、日志与 shell 历史等敏感文件的直接下载。

## 原理

- Nginx 的 `location ~` 是正则匹配，命中后执行 `return 405`，请求直接结束，不再进入静态文件模块，磁盘上的真实文件不会被读到。
- 第二条 `location ~ /\..*` 是未锚定的正则：URI 中只要出现 `/.` 就匹配，因此 `/.bash_history`、`/www/.git/config`、`/.svn/entries`、`/.env` 这类以点开头的隐藏文件/目录都会被挡下。
- 第一条 `.*\.(bak|jpa|rar|sql|tar|gz|zip|conf|tgz|bz2|log)$` 匹配以这些后缀结尾的路径。这些后缀对应备份文件（`.bak`、`.sql`）、归档包（`.zip`、`.tar`、`.gz`、`.tgz`、`.rar`、`.bz2`）、配置文件（`.conf`）与日志（`.log`），正常站点一般不需要在 Web 根目录对外提供下载；原文还特别提到 Web 目录或用户家目录下的 `.bash_history` 被直接访问的问题。
- 405（Method Not Allowed）只是原文选用的拒绝码，换成 `403`/`404` 效果等价；`404` 不暴露「文件存在但被拒」这一信息。
- 该规则只拦经过 Nginx 的 HTTP 访问，属于纵深防御兜底；源头上仍应避免把备份/源码包/隐藏文件放进 Web 可见目录。

## 触发条件

- 站点由 Nginx 提供静态文件服务，且可能存在被放进 Web 可访问目录的备份、归档、配置、日志或点文件。
- 有 Nginx 配置修改与 reload 权限。
- 部署前须核对 accesslog，确认没有正常业务在下载这些后缀的文件（原文明确提醒以免影响正常业务）；若确有正常下载，需放行对应路径或删减后缀。

## 配置步骤

1. 先统计现有访问日志里这些后缀的请求，确认对业务的影响（原文提醒部署前看 accesslog）：
   `grep -E '\.(bak|jpa|rar|sql|tar|gz|zip|conf|tgz|bz2|log)$' access.log | awk '{print $7}' | sort | uniq -c | sort -rn | head`
2. 在目标站点 server 块中加入两条正则 location，`nginx -t` 通过后 `nginx -s reload`。
3. 用 curl 请求已存在的 `.sql`/`.bak` 文件或 `/.bash_history`，确认返回 405 且不再回显文件内容。
4. 回归静态资源与正常下载业务，确认无误伤。

## PoC

```nginx
# 拒绝备份/归档/配置/日志等后缀文件直接下载
location ~ .*\.(bak|jpa|rar|sql|tar|gz|zip|conf|tgz|bz2|log)$ {
    return 405;
}

# 拒绝以点开头的隐藏文件/目录（.bash_history、.git、.svn、.env 等）
location ~ /\..* {
    return 405;
}
```

验证：

```bash
curl -i http://<site>/.bash_history   # 期望 405
curl -i http://<site>/backup.sql      # 期望 405
curl -i http://<site>/www.zip         # 期望 405
```

## 变体与关联

- 返回码变体：`return 403;` 或 `return 404;`（404 更隐蔽）。
- 大小写：`location ~` 区分大小写，如需覆盖 `.BAK` 等大写后缀改用 `location ~*`。
- 点文件规则可收窄为显式清单：`location ~ /\.(git|svn|hg|env|bash_history|DS_Store)`；若站点需要 `.well-known`（证书验证等），单独加 `location ^~ /.well-known/ { }` 放行。
- 原文后缀里的 `jpa` 按原文保留（疑似笔误），可按需替换/补充为 `jar`、`jsp`、`swp`、`old` 等；规则只是兜底，发布流程应根本禁止把备份与隐藏文件写入 Web 目录。
- 对应攻击面参考：编辑器备份文件（如 `index.php~`）直接下载、`.DS_Store` 目录结构泄露、`.git` 目录暴露、`.bash_history` 泄露等，参见 [[pentest-recon-gedit-tilde-backup-source-disclosure]]、[[pentest-recon-ds-store-directory-listing-disclosure]]、[[pentest-recon-git-directory-exposure-source-recovery]]。

## 检测与防御

- 检测：访问日志中出现对 `.bak/.sql/.tar.gz/.zip/.conf/.log` 或 `/.git`、`/.bash_history`、`/.env` 等路径的 405/403 请求，通常意味着扫描器或攻击者在找备份/泄露文件，应告警并溯源。
- 防御：发布流程禁止把备份、源码包、隐藏文件放进 Web 根目录/用户家目录；Web 服务以最小权限运行；Nginx 规则只作兜底。
- 上线前评估业务影响（原文提醒），上线后关注 405 日志是否误伤正常下载。
