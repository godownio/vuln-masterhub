---
id: mobile-android-firebase-rtdb-insecure-rules-public-read
title: Firebase Realtime Database 安全规则配置不当：从 APK 资源提取数据库 URL 后经 REST 接口未授权读取全部数据
type: scenario
domain: mobile
path: mobile/android
technique: firebase-rtdb-open-rules-apk-url-rest-read
tags:
- android
- firebase
- cloud
- misconfiguration
- data-disclosure
- rest
- mobile
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1096
  verified_at: '2026-12-12T23:05:12+08:00'
  notes: 已通读全文并核对图15/16：jadx中databaseUrl拼接与strings.xml firebase_database_url=https://allsafe-8cef0.firebaseio.com/、GET /.json返回flag与secret、PUT test.json返回Permission denied，与卡片一致；无比赛名无来源字段；原文未给受影响版本不设versions；未复跑curl。
url: /docs/mobile/android/mobile-android-firebase-rtdb-insecure-rules-public-read/
draft: false
kb_aliases:
- Firebase 数据库未授权访问
- Firebase Security Rules 配置错误
- firebaseio.com 数据泄露
- google-services.json 泄露数据库地址
- Realtime Database 公共读
---

## 一句话结论

当 Android 应用把 Firebase Realtime Database 的 URL（`https://<projectId>-default-rtdb.firebaseio.com`）写进字符串资源/`google-services.json`，而控制台的安全规则处于测试模式或对公共开放时，任何拿到 APK 的人都能从资源里提取该 URL，用一条 `curl https://<url>/.json?print=pretty` 未授权读取整库 JSON 数据；是否需要认证完全取决于 `.read`/`.write` 规则，本例读开放（返回 flag/secret）、写被拒绝。

## 原理

- **URL 的组成是确定的**：Firebase SDK 按 `databaseUrl = "https://" + app.getOptions().getProjectId() + "-default-rtdb.firebaseio.com"` 拼接默认库地址；`projectId` 来自 `google-services.json`，实践中也常被直接写进 `res/values/strings.xml`（如 `firebase_database_url`）。这两处都在 APK 内，逆向/解包即可获取，不是秘密。
- **安全规则才是访问控制边界**：Realtime Database 的读写由数据库规则（JSON 中的 `.read`/`.write` 表达式）决定，而不是 URL 的隐蔽性。控制台“测试模式”默认给 `auth != null` 或到期前的全开放规则；开发者忘记收紧、或为调试改成 `true`，就会出现公共读写。
- **为什么 REST 能直接打**：Firebase RTDB 暴露 REST 接口，任意 HTTP 客户端把 `.json` 追加到数据库根即可读写；`print=pretty` 只是格式化输出。请求不经过 App，也不需要任何 Android 权限或登录态；如果规则允许读，返回体就是整棵 JSON 树。
- **测试模式不等于可写**：本例 `GET /.json` 成功返回 `flag`/`secret`，而 `PUT /test.json` 返回 `Permission denied`——说明规则可能只开放了读或写其中一侧，验证时要分别测 GET 与 PUT，不能因为写失败就否定泄露。
- **影响**：数据库里通常是用户资料、聊天、订单、令牌等业务数据；攻击者可批量拉取，若写开放还能篡改/污染数据。真实案例中多家 App 因该配置泄露用户数据库。

## 触发条件

- APK 内可找到 Firebase 数据库 URL（`strings.xml`、`google-services.json`、反编译常量）。
- 数据库规则允许未认证读或写（测试模式残留、`".read": true`/`".write": true`、仅按路径做宽松匹配）。
- 项目未启用 Firebase App Check（或 App Check 未强制），否则 REST 请求会被拒。
- 数据库仍在线且规则未被收紧。

## 利用步骤

1. 解包/反编译 APK，检索 `firebaseio.com`、`firebase_database_url`、`google-services.json`，拿到数据库根 URL（或从 `projectId` 拼出）。
2. `curl 'https://<url>/.json?print=pretty'` 测试未授权读；返回 JSON 即成功。
3. 用 `curl -X PUT -d '"test"' 'https://<url>/test.json?print=pretty'` 测试未授权写；返回 `Permission denied` 说明只读开放。
4. 按返回的 JSON 树逐层遍历敏感节点（用户、订单、token、配置），必要时对疑似节点单独 GET。
5. 记录证据（时间、URL、返回摘要），不要写入或破坏生产数据。

## PoC

```bash
# 从 APK 中找 URL
# jadx-gui 搜索 firebaseio.com / strings.xml 中 firebase_database_url
#   <string name="firebase_database_url">https://<project>-default-rtdb.firebaseio.com</string>

# 未授权读取整库
curl 'https://<project>-default-rtdb.firebaseio.com/.json?print=pretty'

# 测试写权限（无副作用的小节点）
curl -X PUT -d '"test"' 'https://<project>-default-rtdb.firebaseio.com/test.json?print=pretty'
```

## 变体与关联

- **只泄露 projectId**：`google-services.json` 里 `project_info.project_id` 可直接拼出默认库域名；某些项目还用区域后缀（`firebaseio.com` 之外的 region URL）。
- **其它 Firebase 服务**：Firestore 的 REST（`https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/...`）、Storage 桶的公开读（`https://firebasestorage.googleapis.com/...`）同理取决于规则/IAM，可一并测试。
- **App Check**：启用并强制 App Check 后，拿 URL 直接 curl 会被拒；需要真机 App 的 attestation token 才能继续。
- **边界**：规则正确（默认 deny、按 `auth.uid` 限制）时该链不成立；URL 暴露本身不是漏洞。

## 检测与防御

- **开发侧**：规则默认拒绝，按用户/路径最小授权；测试模式规则设置到期时间并纳入发布检查；生产库启用 App Check 与备份。
- **检测**：数据库访问审计中出现大量来自非 App 的 REST GET（User-Agent 为 curl/python 等）、单 IP 遍历全库；规则文件变更记录中出现 `".read": true`/`".write": true`。
- **响应**：发现公开规则后立即收紧规则、轮换库中可能泄露的令牌，并评估数据外带范围。
