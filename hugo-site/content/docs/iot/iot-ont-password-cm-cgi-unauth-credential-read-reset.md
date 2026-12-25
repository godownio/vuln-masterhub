---
id: iot-ont-password-cm-cgi-unauth-credential-read-reset
title: 某系列光猫 password_CM.cgi 无鉴权读取并可重置管理员密码：GET 直接返回 password_username/password_pass，POST password_pass 即写入新密码
type: scenario
domain: iot
path: iot
technique: ont-cgi-password-cm-unauth-credential-disclosure-and-reset
tags:
- iot
- router
- gateway
- ont
- cgi
- credential-disclosure
- auth-bypass
- password-reset
- firmware
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1498
  verified_at: '2026-12-22T01:45:34+08:00'
  notes: 已对照原文全文核对：password_CM.cgi 按 REQUEST_METHOD 分流(POST→setpassword，之后执行 getpassword)；getpostdata.cgi/urldecode.cgi 解析 POST，case password_pass 赋值并经两处 sed 占位还原为 & 与 !，password_username 分支被注释；getpassword 经内部配置命令读取用户名/密码并输出 password_username/password_pass 等 JSON；原文直接访问页面即可取账号密码、POST 可改密。品牌/固件配置名/占位串已匿名化。外链图已失效，卡片仅依据正文源码、不依赖图内细节。原文未给固件版本，affected_versions 未设为合理。已移除指向不存在草稿卡的链接及含型号名的链接，改为同系列文字表述。dedup 仅自身命中，其余 related(其它设备未授权改密/越权改密、同系列 telnet.cgi 命令注入卡)，非同链。未复现 PoC。
url: /docs/iot/iot-ont-password-cm-cgi-unauth-credential-read-reset/
draft: false
kb_aliases:
- 光猫 password_CM.cgi 未授权改密
- 光猫密码明文 JSON 泄露
- password_pass 参数改密
- CGI 无鉴权读写管理员密码
---

## 一句话结论

某系列光猫的 `password_CM.cgi` 与其它 CGI 一样没有鉴权：GET 请求直接把管理员账号与明文密码以 JSON（`password_username`、`password_pass`）返回；POST 提交 `password_pass=<新密码>` 就通过设备内部的配置读写命令把管理员密码改成攻击者指定的值，二者结合可直接取得 Web 管理后台。

## 原理

- **CGI 逻辑**：`password_CM.cgi` 按 `REQUEST_METHOD` 分流，POST 时调用 `setpassword`，之后仍执行 `getpassword`（原文：“执行完后获取帐号密码，当然了，直接访问此页面也是可以获取帐号密码的”）。
- **读密码（GET）**：`getpassword()` 用设备内部配置命令分别读取 `…UserName` 和 `…Password` 两项（`$INTER_WEB get <配置项>`，去掉分隔符与尾部 `&`），然后输出：
  `{"RETURN":{"success":true},"PASSWORD":{"password_username":"…","password_pass":"…",…}}`
  没有任何身份校验 → 未授权泄露管理员明文凭据。
- **改密码（POST）**：`setpassword()` 用 `getpostdata.cgi <CONTENT_LENGTH>` 读 POST 体、`urldecode.cgi` 解码，按 `&`/`=` 解析键值；`case` 命中 `password_pass` 就把值赋给 `PASSWORD`（再经两处 `sed` 把占位串还原为 `&` 与 `!` 两个字符），最后 `$INTER_WEB set <密码配置项> "$PASSWORD"` 写入。原 `password_username` 分支已被注释掉，账号改不了。
- **为什么成立**：脚本无权限校验、无来源/CSRF 校验，POST 参数直接成为新密码；改密后的同一响应还会回显当前账号密码，可当场确认。

## 触发条件

- 目标为该套 CGI+SH 管理面的光猫/家庭网关，Web 管理面可达。
- `password_CM.cgi` 不做鉴权（原文固件源码无权限校验）。
- POST 的 `Content-Length` 正确，`getpostdata.cgi` 才能读全请求体。

## 利用步骤

1. GET `http://<gateway>/cgi-bin/password_CM.cgi`，从 JSON 取 `password_username`（管理员账号）与 `password_pass`（管理员密码）。
2. 用该凭据登录 Web 管理后台；如需改密，POST 同一路径 `password_pass=<新密码>`（含 `&`/`!` 时按脚本占位串规则编码，见源码两行 `sed`）。
3. 登录后台后接其它 CGI 利用（如命令执行、上传）。

## PoC

```http
GET /cgi-bin/password_CM.cgi HTTP/1.1
Host: <gateway>
```

```http
POST /cgi-bin/password_CM.cgi HTTP/1.1
Host: <gateway>
Content-Type: application/x-www-form-urlencoded

password_pass=NewPass123
```

原文给出的执行结果是外链截图（图片已失效），正文只给出脚本源码，无完整 HTTP 响应示例。

## 变体与关联

- **占位串变体**：脚本用两行 `sed` 把密码里的特定占位串还原成 `&` 与 `!`，不同固件占位串可能不同；读源码这两行即可确定提交格式。
- **凭据泄露变体**：同家族设备的其它 CGI（如 baseinfoSet 类接口）同样会输出账号密码，可先经该类接口取得或确认凭据。
- **未授权改密类**：对照 [[iot-dlink-dir823g-hnap1-setpasswdsettings-unauth-password-change]] 等其它设备的未授权改密入口。
- **配套利用**：拿后台后接同系列设备 telnet.cgi 的 InputCmd 命令执行点（写 .sh 后执行）与 [[iot-ont-uploadcgi-multipart-arbitrary-file-upload-uploadpath]]（任意文件上传）。

## 检测与防御

- **检测**：未登录状态下 GET/POST `/cgi-bin/password_CM.cgi`；响应含 `password_pass` 明文 JSON；随后以新密码登录后台、短时间改密。
- **防御**：给 CGI 接口加会话鉴权；去掉明文返回密码的 JSON（掩码或仅登录后返回）；改密要求旧密码与会话；管理面不暴露到公网。
