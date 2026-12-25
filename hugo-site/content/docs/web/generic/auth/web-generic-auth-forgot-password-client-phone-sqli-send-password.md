---
id: web-generic-auth-forgot-password-client-phone-sqli-send-password
title: 找回密码把账号密码发到请求里提交的手机号：不回查库内绑定手机，用 SQL 注入（' or '1'='1）绕过用户名+手机号匹配校验，密码短信发到攻击者手机接管账号
type: scenario
domain: web
path: web/generic/auth
technique: forgot-password-client-phone-sqli-send-password
tags:
- auth
- password-reset
- forgot-password
- sqli
- sms
- phone
- account-takeover
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1521
  verified_at: '2026-12-22T10:08:00+08:00'
  notes: 已对照原文文字核对：忘记密码校验用户名+手机号的 SQL 由请求参数拼接，校验通过后把密码发到请求提交的手机号；在可注入参数处以单引号闭合的 or 1=1 恒真条件绕过匹配校验、密码短信发到攻击者手机，与原文伪代码及布尔注入（参数 mobile、prename、loginName）一致；原文 25 张外部图床图片未下载，卡内已注明实际 payload 为截图且字段名为示意，confidence=medium；目标系统名与作者名未入卡；affected_versions 未设。
url: /docs/web/generic/auth/web-generic-auth-forgot-password-client-phone-sqli-send-password/
draft: false
kb_aliases:
- 忘记密码 手机号 可控
- 找回密码 发送密码 到手机
- 忘记密码 SQL 注入 绕过手机校验
- 密码短信 发到攻击者手机
- forgot password phone SQLi
---

## 一句话结论

某 JSP 系统的找回密码接口要求输入用户名+手机号，校验通过后把账号密码发送到「请求中提交的手机号」而不是数据库里绑定的手机号；在手机号/用户名字段用 SQL 注入（`' or '1'='1`）让 `select * from user_table where username='...' and phone='...'` 恒真命中该用户，即可在不掌握原绑定手机的情况下，把管理员密码短信发到攻击者自己的手机上，完成账号接管（原文随后用拿到的管理员口令登录后台，上传 jspx webshell）。

## 原理

- 忘记密码流程（原文推测的伪代码）：
  ```
  username=get(用户名);
  phone=get(手机号码);
  query_str="select * from user_table where username='"+username+"' and phone='"+phone+"'";
  res=mysql_query(query_str);
  if(res) send_pw_to_phone(phone,...); else return error;
  ```
- 两个缺陷叠加：
  1. **发送目标来自请求参数**：校验通过后 `send_pw_to_phone(phone, ...)` 用的是客户端提交的 `phone`，而不是数据库里该用户绑定的手机号——只要验证通过，密码就发到攻击者填的号码。
  2. **校验 SQL 可注入**：`username`/`phone` 直接拼进 SQL，在该接口的参数（原文列出参数 mobile、prename、loginName；类型 boolean）注入 `' or '1'='1` 等布尔条件，即可让查询恒有结果、跳过「手机号必须匹配」的约束。
- 两者结合：手机号处填自己的号码、在可注入参数处用 `' or '1'='1` 使 `res` 为真 → 系统把该账号密码发到攻击者手机。
- 原文提到 sqlmap 不能识别该注入点，且注入语句受限只能取部分信息，作者自写程序枚举出了 MySQL 用户；说明该注入是布尔型盲注，需按布尔条件自行判断。

## 触发条件

- 系统存在找回密码功能：输入用户名+手机号，校验后把密码（或重置信息）发送到手机。
- 手机号取自请求参数而非库内记录。
- 查询用户名/手机号的 SQL 存在可注入的参数（原文参数 mobile、prename、loginName，布尔型）。
- 知道一个存在的用户名（原文通过 Google 搜索关键词 + 登录处回显验证用户名存在：admin 不存在，xXXx 存在）。
- 能收到发往攻击者手机的短信。

## 利用步骤

1. 枚举有效用户名：Google 搜关键词拿到疑似账号，用登录框尝试（不存在与存在的用户回显不同）确认 xXXx 存在。
2. 找到忘记密码页面（原文 `http://XXXXX/XXXX/XXXX.jsp`），确认参数（mobile、prename、loginName 等）。
3. 测试 SQL 注入：参数处加 `' or '1'='1` 观察布尔差异（原文 sqlmap 无法识别，需手工/自写脚本）。
4. 在手机号处填攻击者自己的号码，在用户名/手机号参数注入 `' or '1'='1` 使 `select * from user_table where username='...' and phone='...'` 命中该用户。
5. 校验通过后系统把密码短信发到攻击者手机，得到管理员密码。
6. 用管理员账号登录后台（原文随后在后台文件上传处用 .jspx 绕过黑名单写 webshell）。

## PoC

```
# 伪代码（原文）
username = get(用户名); phone = get(手机号码);
query_str = "select * from user_table where username='" + username + "' and phone='" + phone + "'";
res = mysql_query(query_str);
if (res) send_pw_to_phone(phone, ...); else return error;
```

```
# 核心思路（username/phone 为示意字段名，原文参数为 mobile/prename/loginName）：phone 填攻击者手机号，在可注入参数处用恒真条件
username=xXXx&phone=<攻击者手机号>' or '1'='1
```

（原文实际请求与 payload 均在截图中，截图托管域名已失效无法查看；原文 URL 显示注入形式为 `...jsp?prename=XXXX=1' or '1'='1`，参数为 mobile,prename,loginName，布尔型。）

## 变体与关联

- 变体：手机号处直接填攻击者号码并用 `' or '1'='1` 闭合；或用 `' or '1'='1'-- -` 注释掉后面条件；或用户名填已存在账号、手机号处 `' or 1=1#`。
- 关联：同类找回密码逻辑缺陷（把密码/重置码发送到客户端可控地址）可参考 KB 的找回密码/密码重置类卡片；本卡特点是「发送目标来自请求参数」+「SQL 注入过校验」的组合。
- 关联：原文同一目标的前端登录 DES 加密把 key 放客户端并在 HTTP 明文传输（可解密），以及未加密的改密接口可作旧密码校验爆破 oracle（原文爆 6000+ 弱口令未命中），均未展开为独立卡。
- 边界：需要系统存在该找回密码逻辑；短信网关可送达攻击者手机；注入点为布尔盲注。

## 检测与防御

- 防御：找回密码的发送目标必须取数据库里该用户绑定的手机号，绝不使用请求参数；SQL 全部参数化；找回密码接口加限速/验证码。
- 检测：找回密码接口参数含 `'`、`or`、`--`、`#` 等注入特征；同一 IP 对找回密码接口的高频请求；请求手机号与库内绑定手机不一致的找回请求。
- 应急：如被利用，重置相关账号密码、检查短信发送日志。
