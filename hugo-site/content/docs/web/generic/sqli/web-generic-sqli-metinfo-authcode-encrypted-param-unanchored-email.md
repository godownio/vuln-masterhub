---
id: web-generic-sqli-metinfo-authcode-encrypted-param-unanchored-email
title: MetInfo 6.2.0 加密参数绕过全局过滤 + is_email 正则缺起始锚点：找回密码 p 参数 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: metinfo-authcode-encrypted-param-unanchored-email-sqli
tags:
- php
- cms
- metinfo
- sqli
- encrypted-param
- regex
- filter-bypass
- time-based
- authcode
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1262
  verified_at: '2026-12-14T17:23:28+08:00'
  notes: 已对照原文与图01-05核对：auth_key=met_webkeys、authcode 加密参数绕过全局过滤、is_email 正则缺 ^（/[\w-]+@[\w-]+\.[a-zA-Z\.]*[a-zA-Z]$/）、p 经 decode 后进 get_user_by_email，PoC（123@qq.com' and sleep(5)-- 1@qq.com 自加密）与原文一致；doval() 笔误已改为 dovalid()。未验证点：未在本环境复现；6.2.0 为原文测试版本、未给受影响区间，affected_versions 保持为空。
url: /docs/web/generic/sqli/web-generic-sqli-metinfo-authcode-encrypted-param-unanchored-email/
draft: false
kb_aliases:
- MetInfo 6.2.0 SQL注入
- getpassword p 参数注入
- is_email 正则未锚定
- authcode 加密参数绕过过滤
- 找回密码邮箱注入
- met_webkeys 泄露利用
---

## 一句话结论

MetInfo 6.2.0 的找回密码接口把 `p` 参数经 `auth->decode` 解密后直接当邮箱使用，加密参数在解密前不经过全局过滤；而邮箱校验 `is_email()` 的正则 `/[\w-]+@[\w-]+\.[a-zA-Z\.]*[a-zA-Z]$/` 缺少起始锚 `^`，只要字符串里存在合法邮箱子串就返回 true。攻击者用泄露的 `met_webkeys` 自行加密 `123@qq.com' and sleep(5)-- 1@qq.com` 作为 `p` 传入，即可让注入片段进入 `get_user_by_email()` 的 SQL 查询，完成时间/布尔盲注。

## 原理

- **加密参数不经过全局过滤**：MetInfo 的全局参数过滤针对明文 request 数据；`p` 在进入业务前是 `authcode` 密文，`auth->decode($_M['form']['p'])` 解密后才作为 `$email` 使用，因此全局过滤看不到也拦不住解密后的注入片段。
- **authcode 与 key**：`auth` 类的 `$auth_key = $_M['config']['met_webkeys']`，`decode/encode` 调用 Discuz 风格 `authcode($str, operation, $this->auth_key.$key)`（XOR + base64 + 过期时间 + md5 校验）。`met_webkeys` 由 `config/config.inc.php` 从 `config/config_safe.php` 读取，SVN/源码泄露或备份泄露即可获得；有了 key 就能用同一算法自行加密任意 payload。
- **is_email 正则缺锚点**：`preg_match('/[\w-]+@[\w-]+\.[a-zA-Z\.]*[a-zA-Z]$/', $email)` 只锚定结尾，没有 `^`，`preg_match` 只要在字符串任意位置找到匹配即返回 1。`123@qq.com' and sleep(5)-- 1@qq.com` 末尾的 `1@qq.com` 满足 `$` 结尾，中间的 SQL 片段被放行。
- **注入点**：`getpassword.class.php` 的 `dovalid()` 在 `$email` 非空且提交了 `password` 时调用 `$this->userclass->get_user_by_email($email)`，该函数把邮箱拼进 SQL；`123@qq.com' and sleep(5)-- ` 闭合引号后即可用 `sleep()` 做时间盲注。需要 `met_user` 表中存在 `123@qq.com` 这个已注册用户——只有命中该邮箱的行时 `sleep()` 才会被求值。
- **为什么成立**：数据在「密文/明文」和「校验/拼接」两个边界上都发生了表示不一致：过滤作用于密文，校验只看子串，而 SQL 拼接使用未转义的完整明文。

## 触发条件

- 目标为 MetInfo 6.2.0（原文测试版本；未给出受影响区间）。
- 能获得 `config_safe.php` 中的 `met_webkeys`（原文经 `.svn/` 目录泄露源码与配置）或其它等价 key 泄露。
- 目标开放找回密码接口 `/member/getpassword.php`（`c=dovalid`），且 `met_user` 表中有攻击者可注册/已知的邮箱账号。
- 全局过滤对密文参数不生效（加密参数在业务层解密后使用）。

## 利用步骤

1. 通过 `.svn/` 等泄露获取源码与 `config/config_safe.php` 的 `met_webkeys`。
2. 用 `authcode` 算法（key 取 `met_webkeys` + 空 key）加密 payload：`123@qq.com' and sleep(5)-- 1@qq.com`。
3. 请求 `GET /member/getpassword.php?lang=cn&c=dovalid&p=<密文>&password=password`。
4. 观察响应时间：若约 5 秒，说明注入生效；把 `sleep(5)` 换成布尔条件/子查询，逐位盲注数据库数据（如 `met_config` 中的 `met_member_force`、管理员口令哈希）。
5. 用取得的配置/口令进入后台，或继续扩大注入影响。

## PoC

```php
// 自加密 payload（key 为泄露的 met_webkeys，第二 key 默认空）
$p = urlencode(authcode("123@qq.com' and sleep(5)-- 1@qq.com", 'ENCODE', $met_webkeys, 0));
```

```http
GET /member/getpassword.php?lang=cn&c=dovalid&p=<urlencode 后的密文>&password=password HTTP/1.1
Host: <target>
```

```text
# 正常请求即时返回“没有此用户”；注入成功时响应延迟约 5 秒
```

说明：原文给出了完整的 authcode 实现（Discuz 风格 XOR/base64）与实测延时成功的请求；`123@qq.com` 必须是已注册用户，否则命中不到行、`sleep()` 不求值。

## 变体与关联

- 变体：`is_email` 的 payload 可改为布尔盲注（`' and (select ...)=1-- 1@qq.com`）或报错注入；末尾的 `1@qq.com` 只为满足正则的 `$` 结尾。
- 变体：其它 `$auth->decode` 使用点（profile/register/username 等）若同样先解密后拼接，也可用相同思路测试。
- 关联：[[web-generic-sqli-aes-cbc-encrypted-param-sqlmap-custom-tamper]]（AES-CBC 加密参数注入的另一实现）、[[web-generic-sqli-prefix-regex-cross-param-comment-union-limit]]（正则未锚定/前缀校验类缺陷）、[[web-generic-sqli-metinfo-parameter-admin-two-point]] 与 [[web-generic-sqli-metinfo-search-para-base64-blind]]（同 CMS 其它注入入口）。
- 边界：拿不到 key、目标版本对解密后数据再做过滤、`is_email` 补上 `^`、`get_user_by_email` 使用预处理时失效。

## 检测与防御

- 检测：找回密码请求的 `p` 参数为异常长密文；解密后出现 `'`、`--`、`sleep(`、`and` 等 SQL 片段；同一来源短时间大量找回密码请求且响应耗时呈盲注规律。
- 防御：解密后的数据必须重新走输入校验与参数化查询（预处理语句）；`is_email` 使用 `^...$` 两端锚定并配合 `filter_var`；全局过滤不要作为唯一防线。
- 加固：移除 `.svn/` 等源码/配置泄露面；`config_safe.php` 移出 Web 根或加访问控制；定期轮换 `met_webkeys`；找回密码接口加频率限制与验证码。
