---
id: cloud-cloud-iam-mobile-credentials-api-operation-swap-s3-putobject-upload
title: App 内嵌 AWS 凭证签发接口的 X-Amz-Target operation 替换：把 getTransientQueue 换成静态分析找到的 getUploadCredentialsV2，换取 S3 写入临时凭证并向私有日志桶上传任意文件
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: mobile-app-aws-credential-api-operation-swap-s3-putobject
tags:
- cloud
- aws
- sts
- s3
- temp-credential
- mobile
- android
- jadx
- api-reverse
- credential-issuance
- s3-upload
- file-upload
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:39:01+08:00'
  notes: 已对照原文全文与图 01-05 核对：图01 jadx 源码树 com.amazon.ihm.fence 与 FenceClient；图02 initializeConnection 中 X-Amz-Target=com.amazon.ihmfence.coral.IhmFenceService. + operation、Cookie .amazon.com；图03 FenceCall 列表 getPaymentPreferenceV2/getUploadCredentialsV2（红框）/getPaymentInstrumentsV2/vetAndSetPaymentPreference；图04 LoggingUploadService import GetUploadCredentialsV2Input；图05 飞行模式 NoNetworkException 日志。与原文一致：getTransientQueue 返回 accessKeyId/secretAccessKey/sessionToken+SQS url+约1.5秒 timeout、脚本同进程衔接使用、换 operation 得 S3 写凭证、s3BucketName=ihm-device-logs-prod、boto3 仅 upload_file(PutObject) 成功、上传后无其它操作权限（卡已按 medium 并注明边界）。匿名化：原文机构/来源名未入卡（已 grep），App 以'某零售 App'表述，PoC 头部值占位；原文脚本里 X-Amz-DevicePlatform 为 ios，卡内最小化 PoC 写 android（与图02 App 实际请求一致），值均占位。未验证点：未复跑请求；'隐藏 operation 未做调用方区分'为原文链路推断。
url: /docs/cloud/cloud-iam/cloud-cloud-iam-mobile-credentials-api-operation-swap-s3-putobject-upload/
draft: false
kb_aliases:
- X-Amz-Target operation 替换
- getUploadCredentialsV2
- getTransientQueue
- IhmFenceService
- App 内嵌 AWS 临时凭证接口
- Android App AWS 凭证接口逆向
- S3 PutObject 临时凭证滥用
- 移动端 STS 凭证签发接口
---

## 一句话结论

某零售 App 的 Android 客户端通过 `X-Amz-Target: ...IhmFenceService.<operation>` 头调用自家 AWS 风格后端服务；默认 operation `getTransientQueue` 只返回约 1.5 秒有效的 SQS 临时凭证，但用 jadx 反编译客户端、在 `FenceClient` 类里枚举出隐藏 operation `getUploadCredentialsV2` 后，仅改请求头重放即可换到能对私有 S3 日志桶执行 `s3:PutObject` 的临时凭证，脚本用 boto3 成功向该桶上传任意文件（无读/列/删权限）。

## 原理

- **operation 由请求头分发**：App 的 API 请求发往后端端点（形如 `https://<api-host>/ihmfence`），请求头 `X-Amz-Target: com.<org>.ihmfence.coral.IhmFenceService.<operation>` 决定调用哪个后端方法，响应为 JSON。抓包看到的默认 operation 是 `getTransientQueue`，其响应 JSON 含 `accessKeyId`/`secretAccessKey`/`sessionToken`（AWS STS 临时凭证）、`url`（SQS 队列 URL，形如 `https://sqs.<region>.amazonaws.com/<account>/DeviceQueue*<customer id>*<device id>`）与 `timeout`（约 1.5 秒）。
- **凭证极短命 → 必须自动化**：`timeout` 只有约 1.5 秒，手工在控制台里粘贴根本来不及。原文用 Python 脚本在同一进程里先 POST 取凭证，随即用返回的 accessKey/secretKey/sessionToken 调 STS/SQS API；用这组凭证只能对响应中那一条 SQS 队列做轮询/删除消息，其余权限测试均失败。
- **X-Amz-Target 值指向 Java 类名 → 静态分析枚举 operation**：该 Android App 用 Java 编写，`X-Amz-Target` 里的服务名对应反编译后的 `com.amazon.ihm.fence` 包。jadx 反编译 APK 后搜索 `getTransientQueue`，找到 `GetTransientQueueInput/Output` 与核心服务客户端类 `FenceClient`；该类里每个 operation 都是一个 `FenceCall(this, "<operation 名>", ...)` 实例（截图可见 `getPaymentPreferenceV2`、`getUploadCredentialsV2`、`getPaymentInstrumentsV2`、`vetAndSetPaymentPreference` 等），即**整个 operation 列表直接写在客户端里**。
- **换 operation 即换凭证权限**：把原请求的 `X-Amz-Target` 值改成 `...IhmFenceService.getUploadCredentialsV2` 后重放，响应再次给出 `accessKey`/`secretKey`/`sessionToken`（与 timeout）——这一次凭证的用途是上传。
- **从代码确认凭证用途与目标资源**：搜索 `GetUploadCredentialsV2Input` 的使用方，命中 `LoggingUploadService`（`com.amazon.ihm.richard.logging`，import 了 GetUploadCredentialsV2Input/Output）；其 `onCreate` 中 `this.s3BucketName = "ihm-device-logs-prod"`。该桶公共权限已锁死（非公开桶），所以这组凭证是 App 上传日志的唯一通道。
- **凭证权限实测（AWS 侧配置问题）**：用 boto3 以返回的三件套构造 S3 client（region 取 App 使用的 us-west-2），逐项测试 S3 权限——列举/读取等都失败，但 `upload_file('./test.txt', '<bucket>', 'test.txt')` 成功，说明签发给客户端的 STS 角色策略至少包含对日志桶的 `s3:PutObject`，且该 operation 对"任何能构造该请求的客户端"都签发凭证（服务端正向信任客户端，属 AWS 侧权限配置过宽）。
- **为什么算漏洞**：该桶本是私有桶，正常只有 App 后台生成的短期凭证能写入；攻击者绕过了"凭证只给可信 App 使用"的假设——后端 operation 分发只看请求头字符串，隐藏 operation 未做调用方区分；一旦签发即获得向私有桶写任意对象的原语（原文明确：上传后无法对该桶做任何其它操作，即只证明 PutObject）。
- **原文对后果的讨论**：可向桶里灌垃圾文件占用存储（成本型影响），或"感染日志 / 污染已上传文件导致恶意数据被执行"（原文措辞为可能，未给出实证）。可确认的原语是：**向私有 S3 日志桶任意上传对象**。

## 触发条件

- 目标移动 App 使用 AWS 风格的服务接口，operation 由 `X-Amz-Target`（或等价的 action/service 头）在请求中指定，服务端按该头分发且不校验 operation 与调用方身份的匹配。
- 客户端类里存在返回 AWS STS 临时凭证的 operation（如 getTransientQueue / getUploadCredentialsV2），且更高权限的 operation 名可从静态分析中恢复。
- 能抓到/构造出 App 调用该服务所需的头部与 Cookie（正常 App 使用 + 代理抓包即可获得）；原文未展示绕过 App 登录态之外额外的鉴权门槛。
- 签发凭证的 STS 角色对该桶有 `s3:PutObject`（或其它写权限），且返回的凭证有效期极短，需脚本化衔接使用。
- 目标桶非公开可写（否则无需凭证），但凭证签发接口可被任意调用方请求。

## 利用步骤

1. **抓包**：在 Android 设备上装代理（Burp）拦截 App 请求——原文甚至在门店内用热点实抓顾客 App 流量；找出带 `X-Amz-Target` 头、响应含 `accessKeyId/secretAccessKey/sessionToken` 的请求，记下请求头与 Cookie 结构。
2. **脚本化衔接**：写 Python 脚本先发该请求取凭证，再在同一进程内立刻用凭证调 AWS API（应对秒级 `timeout`），先用响应里的 SQS `url` 验证凭证有效（轮询/删除消息），确认权限范围。
3. **静态分析扩面**：`jadx` 反编译 APK，搜索 `X-Amz-Target` 中的服务名/operation 名，定位服务客户端类（如 `FenceClient`），列出它构造的全部 `FenceCall` operation 名，挑出看起来高权限的（如 `getUploadCredentialsV2`）。
4. **替换 operation 重放**：在 Burp 重发器中把 `X-Amz-Target` 的 operation 部分替换为目标 operation，观察响应是否返回新的凭证三件套。
5. **回溯消费方**：在反编译代码里搜 `GetUploadCredentialsV2Input` 的 import/使用点，找到 `LoggingUploadService` 及 `s3BucketName` 常量（目标桶名）。
6. **用 boto3 测权限并上传**：以凭证三件套 + region 构造 S3 client，先测 `list_objects` 等（通常失败），再 `upload_file('./test.txt', '<bucket>', 'test.txt')`——原文此处成功，证明可向桶内写任意文件。
7. 向厂商报告；修复方式是对 operation 做调用方鉴权并收敛 STS 角色权限。

## PoC

最小化请求结构（原文脚本的头部保留，值用占位符）：

```python
import boto3, requests

r = requests.post('<api-host>/ihmfence', headers={
    'Content-Type': 'application/json',
    'Content-Encoding': 'amz-1.0',
    'x-amz-access-token': '<app-access-token>',
    'X-Amz-DeviceId': '<device-id>',
    'X-Amz-DevicePlatform': 'android',
    'X-Amz-AppBuild': '<build>',
    'X-Amzn-AppVersion': '1.0.0',
    'X-Amz-Target': 'com.amazon.ihmfence.coral.IhmFenceService.getUploadCredentialsV2',
}, cookies={'session-id': '<session-id>', 'session-token': '<session-token>',
            'at-tacbus': '<at-tacbus>', 'ubid-tacbus': '<ubid-tacbus>'},
   data='{}')
obj = r.json()   # {'accessKey': ..., 'secretKey': ..., 'sessionToken': ..., 'timeout': ...}

s3 = boto3.resource('s3',
    aws_access_key_id=obj['accessKey'], aws_secret_access_key=obj['secretKey'],
    aws_session_token=obj['sessionToken'], region_name='us-west-2')
s3.meta.client.upload_file('./test.txt', 'ihm-device-logs-prod', 'test.txt')
```

要点：默认 `getTransientQueue` 响应只有 ~1.5 秒有效期的凭证且仅限一条 SQS 队列；把 `X-Amz-Target` 换成 `getUploadCredentialsV2` 后，同样三件套即可 `PutObject` 到 `ihm-device-logs-prod`。`list_objects` 等其它 S3 权限均不通过。

原文还观察到：App 日志以 `ERRORDIALOG_<Month>_<DD>_<YYYY>_<HH:MM:SS>_log.gz` 命名（.gz 内为同名去扩展名文本），上传 S3 后本地删除；飞行模式下可让 App 生成并保留日志文件，日志文本格式简单可改。

## 变体与关联

- 同族卡：[[cloud-cloud-iam-frontend-sign-replay-uploadossdata-sts-bucket-takeover]]（前端签名接口签发 STS → 对象存储接管，权限更大含列举/读取）；本卡是移动端 operation 替换 + 凭证权限仅 PutObject 的更窄形态。
- 通用化：任何把 AWS/GCP/阿里云 STS 凭证"按需签发"给客户端的接口（上传凭证接口、STS 直发接口、预签名 URL 接口），都应检查 operation/参数是否可被客户端改写、签发角色的最小权限与资源范围。
- 相关 Android 逆向方法：[[mobile-android-app-reverse-api-endpoint-guess-pagination-enumeration]]、[[mobile-android-c2-api-md5-salt-signature-replay]]（API 逆向与重放的同族思路）。
- 边界：原文明确“上传后无法对该桶执行任何其他操作”，因此本卡确认的原语限于向私有桶写对象；"污染日志导致执行"等未给出实证，不应当作已证明的利用链。

## 检测与防御

- **服务端**：对每个 operation 做调用方授权（不只依赖客户端自带的头）；把 `getUploadCredentialsV2` 之类的凭证签发 operation 收敛到最小角色（只给确需的 `s3:PutObject` 前缀限制，而非整桶可写）；按会话/设备绑定 STS 签发的权限与条件（aws:SourceIp、前缀等）。
- **凭证侧**：STS 会短命但可反复签发，必须限制签发频率与可签发范围；配置 S3 桶策略要求 PutObject 带前缀条件，开启对象版本与访问日志。
- **检测**：App 后端日志中出现非 App 客户端特征的 `X-Amz-Target`（如 getUploadCredentialsV2 被异常高频调用）；S3 服务器访问日志/CloudTrail 中同一 STS 凭证的异常 PutObject；桶内出现非日志格式对象。
- **客户端**：不要把高权限 operation 名与参数完整暴露在客户端也能靠混淆/服务端鉴权兜底；安全评估时对所有 operation 做逐一权限测试。
