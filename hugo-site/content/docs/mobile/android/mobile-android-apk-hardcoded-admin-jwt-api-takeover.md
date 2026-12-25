---
id: mobile-android-apk-hardcoded-admin-jwt-api-takeover
title: APK 静态反编译提取硬编码后端域名与管理员 JWT：直接以 Admin 身份调用管理接口
type: scenario
domain: mobile
path: mobile/android
technique: apk-static-hardcoded-admin-jwt
tags:
- android
- apk
- apktool
- static-analysis
- hardcoded-credentials
- jwt
- token-leak
- admin-takeover
- mobile
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1098
  verified_at: '2026-12-13T00:57:47+08:00'
  notes: 已对照原文全文及31张图核对；apktool反编译grep域名与authorizations提取Admin JWT、二次认证读日志链路一致，示例域名已泛化为example.com
url: /docs/mobile/android/mobile-android-apk-hardcoded-admin-jwt-api-takeover/
draft: false
kb_aliases:
- APK 硬编码管理员令牌
- smali const-string 中的 JWT
- apktool 反编译 grep 子域名
- Authorization 关键字过滤 smali
- 客户端测试 token 泄露
---

## 一句话结论

目标对外分发的 APK 里常打包着后端 API 域名、员工邮箱乃至测试用的管理员 JWT；`apktool d` 反编译后分别对业务域名和 `authorization` 关键字做 grep，就能一次性拿到隐藏子域、Swagger 地址与 `role: Admin` 的 JWT，随后把它填进 `Authorization` 头即可越过普通注册用户的权限，直接调用管理接口。

## 原理

- APK 是纯客户端代码，打包时的字符串常量、资源 XML 和 smali 字节码都会原样留在包内。后端地址（`http://mywalletv1.example.com/api/v1/...`）、网络白名单（`network_security_config.xml` 的 `<domain>`）和协助工单邮箱等，都是开发者硬编码进来的。
- 开发/联调阶段为了方便，常把一枚长期有效的管理员 JWT 以 `const-string` 形式写进管理页 Activity 的 smali（例如 `AdminActivities.smali`）；该 token 的 payload 直接暴露 `"role":"Admin"`，且 `exp` 可以远在未来。
- JWT 是自包含的 Bearer 凭证：服务端只验证签名与过期时间，不校验“是否由官方客户端发出”，所以任何拿到该 token 的人都被当作管理员。APK 一旦可公开下载，token 就等于泄露。
- 反编译后的产物结构化程度高，用域名、`authorization`、`token`、`http` 等关键词 grep 比逐个文件翻找快得多；`network_security_config.xml` 和 `strings.xml` 还能额外给出子域与提示文案。

## 触发条件

- 目标提供 APK 下载（官网、应用商店、靶场附件等），且 APK 未做强混淆或字符串加密。
- APK 内硬编码了后端域名/接口地址，或残留了开发测试用的管理员 token。
- 对应 API 仍接受该 token（未过期、未轮换、签名密钥未更换）。
- 攻击者能从 APK 的域名/子域线索中解析到实际可达的 API 主机。

## 利用步骤

1. 获取 APK（如官网 Download 按钮），执行 `apktool d app.apk` 反编译到同名目录。
2. 对业务主域名 grep：`grep -R -i '<主域名>' ./`，从 `res/xml/network_security_config.xml`、`strings.xml` 与 smali 中提取子域名、API 路径（login/register/profile 等）和员工邮箱。
3. 缩小 token 搜索范围：`grep -R -i 'authorizations' ./`，重点看 `*AdminActivities.smali`、`*TransactionActivity*.smali`；`const-string vN, "eyJ..."` 即 JWT。
4. Base64url 解码 JWT 的 payload 段，确认 `role`、`id`、`exp`；把 token 填入 Swagger 的 Authorize 或直接作为 `Authorization: <token>` 头请求管理接口。
5. 用管理员身份访问普通用户无权访问的功能（用户列表、日志读取等），验证权限提升。

## PoC

```bash
apktool d app.apk
grep -R -i 'example.com' ./
# 命中：support@example.com、api.example.com、swagger.example.com
grep -R -i 'authorizations' ./
# 命中 AdminActivities.smali 中 const-string v3, "eyJhbGciOiJIUzI1NiIs..."
```

```bash
# 解码 payload 段确认角色（eyJpZCI6MSwicm9sZSI6IkFkbWluIi... -> {"id":1,"role":"Admin",...}）
python -c "import base64,json,sys; p=sys.argv[1].split('.')[1]; print(json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4))))" '<JWT>'
# 以管理员身份调用管理接口
curl -X GET "http://<api>/api/v1/admin/list/users" -H "Authorization: <JWT>"
```

## 变体与关联

- 变体：用 `jadx` 代替 apktool 反编译后再 grep；对 `strings.xml`、`assets/`、`res/raw/` 中的配置/证书/密钥做同类搜索。
- 变体：除 JWT 外，APK 中还可能硬编码 API 签名盐、AES/DES 密钥、云存储 AK/SK，见 `mobile/android` 下签名逆向与硬编码密钥系列卡。
- 关联：[[web-generic-file-inclusion-log-reader-log-file-name-traversal-ssh-key]]（同一链路中，用泄露的管理员 JWT 打通日志读取接口的任意文件读取）。
- 边界：token 已过期/已轮换、JWT 校验了设备绑定或 mTLS 时，单靠泄露的 token 不成立；强字符串加密会降低 grep 命中率，但不改变“客户端不应持有管理凭证”的本质。

## 检测与防御

- 防御：绝不在客户端打包管理员/长期凭证；测试 token 使用独立环境与短有效期；上线前对 APK 做密钥与凭证扫描（如 mobsf、gitleaks 类规则）。
- 防御：后端对管理接口做角色与来源双重校验，管理员操作走独立认证体系；JWT 设置短 `exp` 并支持吊销。
- 检测：监控管理接口的调用来源（同一 token 从非官方客户端/IP 调用、异常地理位置、短时间批量操作）；对 APK 分发物做定期敏感字符串审计。
