---
id: web-php-framework-thinkphp-s-param-config-get-unauth-read
title: ThinkPHP 5.x 兼容模式 s 参数类名注入：.|think\config/get 未授权读取应用配置（database 账号口令等）
type: scenario
domain: web
path: web/php/framework
technique: thinkphp-s-param-class-inject-config-get-read
tags:
- php
- thinkphp
- framework
- config-disclosure
- class-injection
- unauthorized
- credential-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V899
  verified_at: '2026-11-17T10:24:33+08:00'
  notes: 已对照 9262 原文与图片核对：payload ?s=.|think\config/get&name=database.username 与原文完全一致（图08 回显 root），database.password 回显为空（图09，卡已注明配置为空/env 覆盖不代表入口失效），原文环境 ThinkPHP 5.0.22 与卡一致；点号路径读配置（Config::get('database.username')）与 .|think\config 路由类名解析的描述与同参数 invokefunction 卡的路由缺陷解释相符；常见可读配置项清单与关联卡引用正确。dedup：与既有 web-php-framework-thinkphp-5x-invokefunction-captcha-rce（相似度 0.116）等 ThinkPHP 卡均 related——同为 s 参数类名注入缺陷，但 sink 为 think\Config::get 信息泄露、非命令执行，非同一条利用链；已确认既有 captcha/file_put_contents/_method 等卡不含 config/get、database.username、think\config 内容，属库内空白场景，独立成卡成立。原文仅给目标环境版本 5.0.22，未设 affected_versions（正确，不猜）。PoC 未复跑。
url: /docs/web/php/framework/web-php-framework-thinkphp-s-param-config-get-unauth-read/
draft: false
kb_aliases:
- ThinkPHP 配置读取
- ?s=.|think\config/get
- think\config get database.username
- TP5 s 参数类名注入
- ThinkPHP 未授权读配置
---

## 一句话结论

ThinkPHP 5.x 兼容模式 URL 的 `s` 参数（`?s=模块/控制器/操作`）在解析控制器名时会把 `.|think\config` 中的分隔符还原成命名空间，直接实例化 `think\Config` 并调用 `get` 操作，于是 `/?s=.|think\config/get&name=database.username` 这类请求在完全未授权的情况下即可读取应用配置项；`name` 支持点号路径，可逐个读出数据库账号、口令、主机等敏感配置，为后续连库、横向或二次利用提供凭据。它与同参数上的 `invokefunction` RCE 属同一路由解析缺陷的两个利用面。

## 原理

- ThinkPHP 5 兼容模式把 `?s=模块/控制器/操作` 解析为路由：控制器名允许点号/反斜杠分隔以支持命名空间。传给 `s` 的值 `.|think\config` 在控制器解析阶段被替换为类名 `think\Config`（`|`、`.` 等分隔符等价于命名空间分隔符），于是攻击者可以指定**框架自带的任意类**作为"控制器"。
- 操作名 `get` 对应类方法 `Config::get($name)`；`name=database.username` 使用配置读取的点号路径语法，返回 `config` 数组中 `database.username` 的值。整个过程只经过路由解析与反射调用，没有登录/权限校验，任何能访问站点的请求都能触发。
- 这与 `s=index/\think\app/invokefunction&function=call_user_func_array&vars[0]=system...` 是同一类问题：`s` 参数允许注入类名/方法名，只是一个落在 `think\Config::get` 上读配置，一个落在 `invokefunction` 上执行任意函数。
- 常见可读配置：`database.hostname`、`database.username`、`database.password`、`database.database`、`database.hostport`、缓存/Redis、邮件、第三方 API 密钥、`app_debug` 等；读到的数据库口令可直接连库或以同口令尝试横向。
- 原文环境为 ThinkPHP 5.0.22；`database.username` 回显 `root`，`database.password` 回显为空（目标配置中该值即为空或经环境变量覆盖），说明能否读到口令取决于配置实际内容，但入口本身始终可用。

## 触发条件

- 目标为 ThinkPHP 5.x，且启用了兼容模式 `?s=` 参数路由（未强制路由、未在入口过滤 `s` 参数）。
- `think\Config` 类可被路由解析实例化（默认框架自带类，通常成立）。
- 需要读取的配置项存在且非空（口令为空时读不到，可改读其他配置项）。

## 利用步骤

1. 指纹确认 ThinkPHP 5.x 及小版本（报错页、`/index.php` 图标、响应头等），原文环境为 5.0.22。
2. 读取数据库用户名：`GET /?s=.|think\config/get&name=database.username`，回显 `root` 即入口成立。
3. 依次读取 `database.password`、`database.hostname`、`database.database`、`database.hostport` 等；某个 key 为空时换其他配置项（缓存/邮件/第三方密钥）。
4. 用读到的数据库凭据直连数据库，或利用同口令在其他服务上横向。
5. 若还需要命令执行，同参数可切换 `s=index/\think\app/invokefunction&function=call_user_func_array&vars[0]=system&vars[1][]=whoami`（见关联卡）。

## PoC

```http
GET /thinkphp/public/?s=.|think\config/get&name=database.username HTTP/1.1
Host: 192.168.10.25

# 响应正文：root
```

```http
GET /thinkphp/public/?s=.|think\config/get&name=database.password HTTP/1.1
# 响应为空（目标该配置项为空/被 env 覆盖，不代表入口失效）
```

## 变体与关联

- 变体：`name` 支持任意点号路径，可读 `app_debug`、`cache.*`、`mail.*` 等；控制器分隔符也可用点号/反斜杠的等价形式。
- 变体：同参数的 `invokefunction` 任意函数调用（命令执行）与 `call_user_func_array` 组合，见 `[[web-php-framework-thinkphp-5x-invokefunction-captcha-rce]]`。
- 关联：ThinkPHP 5.0.22/5.1.29 的 RCE 与配置读取共享同一 `s` 参数解析缺陷，实际打点时可先读配置再决定是否直接上 RCE。
- 边界：强制路由（`route_must`）或把 `s` 参数交给严格过滤的环境，该直达入口不成立；此时优先测试 invokefunction 变体。

## 检测与防御

- 检测：访问日志中 `?s=` 值包含 `|`、`\`、`.` 拼接类名（如 `.|think\config`、`\think\app`）或 `name=database.`、`name=cache.` 等配置路径；同一来源短时间内枚举多个 `name`。
- 检测：响应中出现数据库用户名/主机等配置值，或 `invokefunction`、`call_user_func_array` 等关键字。
- 防御：升级修复版本/改用强制路由；入口处拒绝 `s` 参数中的反斜杠与竖线；WAF 对 `s=.*(\\|\||\.\|)` 做规则拦截。
- 加固：数据库口令使用最小权限账号，配置项通过环境变量管理并避免明文堆叠敏感信息；开启 `app_debug=false`。

## 备注

原文为内网靶场实战：先 nmap 发现 80 端口（ThinkPHP 5.0.22），用 `?s=.|think\config/get&name=database.username` 读到 `root`、`database.password` 回显为空；随后以 invokefunction RCE 拿到命令执行并写 webshell，进入内网横向（psexec、DSRM 后门等步骤均已被现有卡覆盖）。配置读取场景此前在库内无卡，经核验员在 9262 标 needs_extraction 后补提取。PoC 未复跑。
