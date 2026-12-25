---
id: web-generic-auth-session-fixation-config-param-attribute-control
title: 会话固定：config 参数把任意键值写入 session（含 JSESSIONID），诱导管理员绑定攻击者会话后复用其认证态执行预置命令
type: scenario
domain: web
path: web/generic/auth
technique: session-fixation-config-param-session-attribute-control
tags:
- web
- java
- servlet
- session
- session-fixation
- auth-bypass
- command-injection
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1215
  verified_at: '2026-12-14T05:07:25+08:00'
  notes: 已对照原文全文与 10 张图核对：图03 显示预置 last_command=ls 在会话固定后执行返回目录列表；config 参数 key@value 合并进 session、config=JSESSIONID@...&save_session=yes 固定会话、validBasicAuthHeader 依赖 session Authorization 属性、管理员口令验证后复用会话等均与原文一致。与既有会话属性预置卡为不同链路。无日号与作者包名。未执行 PoC。
url: /docs/web/generic/auth/web-generic-auth-session-fixation-config-param-attribute-control/
draft: false
kb_aliases:
- 会话固定攻击
- session fixation
- config 参数写 session
- JSESSIONID 会话绑定
- save_session 固定会话
- last_command 会话命令执行
---

## 一句话结论

应用把请求参数 `config` 按 `键@值` 解析后合并进当前 session，并支持 `save_session=yes` 让服务端采用指定的 `JSESSIONID`；攻击者先在自己已知的会话里预置 `last_command`，再把携带 `config=JSESSIONID@<攻击者会话ID>&save_session=yes` 的链接发给管理员。管理员点击后其浏览器被绑定到攻击者已知的会话 ID，随后完成的口令验证把 `Authorization` 写入该会话，攻击者复用同一会话即可通过鉴权并触发「执行上次命令」功能，执行自己预置的 shell 命令。

## 原理

- **session 属性被请求参数直接写入**：`LoadConfig` 把 `config` 按分隔符拆成 key-value 对并合并进 `HttpSession`，属性名和值完全由请求控制（示例 `?config=last_command@ls` 设置 `last_command=ls`）。
- **会话 ID 可控即会话固定**：`config=JSESSIONID@<值>&save_session=yes` 把 `JSESSIONID` 作为 session 属性写入，并让服务端把该值当作会话标识使用（响应/后续请求沿用该 ID）。攻击者可以先选定一个自己知道的 ID，受害者点击链接后服务端把受害者的会话状态挂到这个 ID 上——典型的 session fixation。
- **认证态存在 session 里**：`validBasicAuthHeader()` 检查 session 的 `Authorization` 属性（或 `passwd` 参数校验通过后写入该属性），只要 session 中有正确值即视为已认证；认证态没有与登录事件或用户主体强绑定。
- **预置命令 + 复用会话**：攻击者预先在自己控制的会话里写入 `last_command`；受害者（管理员）验证后，其 `Authorization` 进入同一会话；攻击者带同一 `JSESSIONID` 访问 `?home=yes`，既通过认证检查，又让「execute last command」执行会话中存储的命令（命令注入 sink）。
- **为什么成立**：三个缺陷叠加——请求可写任意 session 属性（包括会话 ID）、认证只依赖 session 属性、特权功能执行 session 中的用户可控字符串。缺少其中任一（如登录后强制更换 session ID、认证态与主体绑定、命令白名单）链即断。

## 触发条件

- 应用允许通过请求参数设置 session 属性，且属性名可包含 `JSESSIONID` 或等价会话标识；存在 `save_session` 一类开关让服务端采用该 ID。
- 受害者（管理员）会点击攻击者构造的同站链接，并在此前后完成登录/口令验证，使认证态写入被固定的会话。
- 特权功能（如「执行上次命令」）从 session 读取用户可控的命令字符串并执行。
- 攻击者能保存并重放受害者的会话 ID（同站、无额外设备/IP 绑定）。

## 利用步骤

1. 攻击者访问应用取得自己的 `JSESSIONID`（记为 SID），并通过 `?config=last_command@ls` 把待执行命令写入会话。
2. 构造链接 `?config=JSESSIONID@<SID>&save_session=yes`（必要时先自行访问一次让服务端把该 ID 设为可用），发送给应用管理员，诱导其点击，使管理员的会话被绑定到 SID。
3. 管理员按正常流程完成口令验证（如 `?home=yes&passwd=<正确口令>`），`Authorization` 被写入当前会话（即 SID 对应的会话）。
4. 管理员点击第 2 步链接，服务端将管理员会话切换到攻击者已知的 SID。
5. 攻击者携带 SID 访问 `?home=yes`：认证检查通过，且「execute last command」执行第 1 步预置的 `ls`；把 `last_command` 换成任意命令即可在目标上执行。
6. 若会话在登录后被服务端强制轮换，或链接要求管理员未登录状态，需按目标逻辑调整时序（先点击链接再登录，或利用登录后不换 ID 的窗口）。

## PoC

```http
# 1) 攻击者建立已知会话并预置命令（last_command=ls）
GET /<应用路径>?config=last_command@ls HTTP/1.1
Host: target
# 响应 Set-Cookie: JSESSIONID=<SID>（攻击者记录 SID）

# 2) 发给管理员的固定链接：把会话 ID 设为 SID 并保存
GET /<应用路径>?config=JSESSIONID@<SID>&save_session=yes HTTP/1.1
Host: target

# 3) 管理员完成口令验证（会话被固定为 SID 后，认证态进入该会话）
GET /<应用路径>?home=yes&passwd=<正确口令> HTTP/1.1
Host: target

# 4) 攻击者复用 SID：通过认证并执行预置命令
GET /<应用路径>?home=yes HTTP/1.1
Host: target
Cookie: JSESSIONID=<SID>
```

```java
// 认证只依赖 session 属性
private boolean validBasicAuthHeader(HttpServletRequest request){
    HttpSession session = request.getSession(true);
    String auth = (String)session.getAttribute("Authorization");
    if (auth != null && auth.equals("<正确口令值>")) { return true; }
    else if ("<正确口令值>".equals(request.getParameter("passwd"))) {
        session.setAttribute("Authorization", "<正确口令值>");
        return true;
    }
    return false;
}
```

说明：原文用两个浏览器分别扮演攻击者与管理员，最终攻击者以固定会话通过验证并执行了预置的 `ls`（页面返回目录列表）；会话 ID 为演示值，未在本机复跑。

## 变体与关联

- **与「属性预置」的区别**：[[web-generic-auth-session-attribute-prefill-public-endpoint-bypass]] 是服务端公开接口主动写入鉴权属性、无需受害者；本卡是攻击者控制会话 ID 后由受害者自己写入认证态，触发条件与利用顺序不同。
- **同族会话攻击**：[[web-generic-auth-sessionfilter-username-cache-key-session-hijack]]（会话键取值不当导致劫持）、[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]（客户端侧会话数据伪造）。
- **变体**：`config` 参数名/分隔符可换成 JSON、base64 等解析形式；固定点可改为 URL 重写（`;jsessionid=`）、Cookie 注入、`save_session` 之外的 `setId` 接口；命令执行 sink 可换成模板/文件写入等。
- **边界**：登录成功后服务端强制 `changeSessionId()`、会话与用户主体/IP/UA 绑定、`JSESSIONID` 属性被过滤、命令执行有白名单时，本链不成立。

## 检测与防御

- **代码层**：禁止把请求参数直接合并进 session；会话 ID 只能由容器生成，登录成功后强制轮换（`changeSessionId`）；认证态与登录事件、用户主体强绑定，不用普通属性存在性判断。
- **功能层**：「执行命令」类特权功能必须做命令白名单与二次鉴权，不读取 session 中的用户可控字符串作为命令。
- **检测**：同一 `JSESSIONID` 先后出现「攻击者预置属性」与「管理员登录/验证」事件；请求参数中出现 `config=JSESSIONID`、`save_session` 等固定会话特征；登录后会话 ID 未变化；异常来源复用管理员会话。
- **加固**：设置 `HttpOnly`/`Secure`/`SameSite` Cookie；对固定链接类操作要求重新认证；监控会话 ID 在客户端间异常流转。
