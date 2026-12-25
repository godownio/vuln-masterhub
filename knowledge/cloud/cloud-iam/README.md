# 云 IAM

## 这层是什么

权限提升、角色链、跨账号与策略缺陷。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [App 内嵌 AWS 凭证签发接口的 X-Amz-Target operation 替换：把 getTransientQueue 换成静态分析找到的 getUploadCredentialsV2，换取 S3 写入临时凭证并向私有日志桶上传任意文件](cloud-cloud-iam-mobile-credentials-api-operation-swap-s3-putobject-upload.md) | verified | high | 2026-12-20 |
| [AWS Cognito 角色信任策略缺 aud 条件：攻击者自有身份池经 AssumeRoleWithWebIdentity 跨账号扮演受害角色](cloud-cloud-iam-cognito-trust-policy-missing-aud-cross-account-assume.md) | verified | medium | 2026-12-13 |
| [AWS IAM 危险权限组合提权：CreateAccessKey、CreateLoginProfile、AttachUserPolicy 与 PassRole](cloud-cloud-iam-aws-dangerous-permission-privesc.md) | verified | medium | 2026-11-05 |
| [AWS IAM 策略版本提权：CreatePolicyVersion --set-as-default 绕过 SetDefaultPolicyVersion 权限设为默认管理员策略](cloud-cloud-iam-aws-policy-version-default-privesc.md) | verified | medium | 2026-12-12 |
| [AWS Lambda 运行时临时凭证利用：env 外带 AK/SK/SESSION_TOKEN，按执行角色权限停控 EC2 与 SSM 执行命令](cloud-cloud-iam-lambda-runtime-temp-credential-ec2-ssm.md) | verified | high | 2026-11-15 |
| [AWS 后门角色持久化：新建角色 trust 策略只信任后门用户 + 附加 AdministratorAccess，用后门用户的长期 AK 反复 sts assume-role 换管理员临时凭证](cloud-cloud-iam-aws-backdoor-role-assume-role-persistence.md) | verified | high | 2026-11-08 |
| [AWS 后门身份自建：create-user + attach-user-policy AdministratorAccess + create-access-key 形成独立于原凭证轮换的持久管理员 AK](cloud-cloud-iam-aws-backdoor-user-key-persistence.md) | verified | high | 2026-11-08 |
| [Azure AD 普通用户目录全量枚举：Webmail SSO 会话进入 Azure 门户 + AZ CLI az ad list 导出用户/组/成员/应用/服务主体](cloud-cloud-iam-entra-portal-azcli-directory-enum.md) | verified | high | 2026-12-20 |
| [Azure AD 访客账号自邀后门：普通用户新建 Guest 并邀请可控邮箱，双向同步的 Azure AD Connect 可把该账号回流本地域登录 VPN 并注册 MFA](cloud-cloud-iam-entra-guest-self-invite-backdoor-hybrid-sync.md) | verified | medium | 2026-12-20 |
| [Azure PowerShell TokenCache.dat 明文令牌窃取：从用户 .Azure 目录读取 AccessToken/RefreshToken 复用云端资源](cloud-cloud-iam-azure-powershell-tokencache-plaintext-token.md) | verified | medium | 2026-11-13 |
| [CloudFormation GetTemplateSummary 的 TemplateURL 指向攻击者 S3 XML：服务内部 HttpClient 二次匿名拉取并解析触发 XXE，读 IMDS 取得服务内部账号凭据](cloud-cloud-iam-cloudformation-gettemplatesummary-templateurl-s3-xxe-imds-service-creds.md) | verified | medium | 2026-12-13 |
| [CloudFormation 模板 Lambda 表达式在服务内部环境执行并泄露 platformCredentials：借 EventBridge PutRule/PutTarget 新建 CloudTrail 事件规则，把其它租户凭据送进攻击者 Lambda](cloud-cloud-iam-cloudformation-lambda-expression-platform-credentials-eventbridge-rule-credential-theft.md) | verified | medium | 2026-12-13 |
| [CodeCommit 分支与提交历史挖掘硬编码 AK/SK：list-repositories/get-commit/get-differences/get-file 读取 dev 分支源码中的云凭据](cloud-cloud-iam-codecommit-branch-commit-history-secret-mining.md) | verified | high | 2026-11-13 |
| [Cognito 认证角色信任策略只校验 aud 未校验 amr：匿名身份 GetOpenIdToken 后 AssumeRoleWithWebIdentity 取得认证角色临时凭证](cloud-cloud-iam-cognito-auth-role-missing-amr-openid-token-assume.md) | verified | high | 2026-12-13 |
| [Cognito 身份池匿名/用户池开放注册取 AWS 临时凭证：用 Lambda 参数 SSRF 读 /proc/self/environ 获取环境变量 AK/SK](cloud-cloud-iam-cognito-unauth-userpool-lambda-ssrf-env.md) | verified | medium | 2026-11-13 |
| [Elastic Beanstalk 实例角色凭据的默认 S3 权限：AWSElasticBeanstalkWebTier 允许写 elasticbeanstalk-<region>-<account-id> 桶，上传 cmd.php 到应用源桶 getshell](cloud-cloud-iam-elasticbeanstalk-role-s3-bucket-webshell-rce.md) | verified | medium | 2026-12-17 |
| [Elastic Beanstalk 源 S3 桶写 webshell 不直接生效：借 CodePipeline（S3 源）/重建/克隆/新建环境触发重新部署得 RCE](cloud-cloud-iam-elasticbeanstalk-source-bucket-codepipeline-redeploy-rce.md) | verified | medium | 2026-12-17 |
| [Entra Connect Sync_* 账户滥用：私有 Azure AD Synchronization API 重置混合用户密码](cloud-cloud-iam-entra-connect-sync-account-password-reset-private-api.md) | verified | high | 2026-11-07 |
| [Entra ID DSA 角色隐藏持久化：Directory Synchronization Accounts 赋权、查询与移除](cloud-cloud-iam-entra-connect-dsa-role-hidden-persistence.md) | verified | high | 2026-11-07 |
| [Entra ID 会话接管：注入 ESTSAUTH/ESTSAUTHPERSISTENT Cookie 复用已认证云会话](cloud-cloud-iam-entra-id-session-cookie-replay.md) | verified | high | 2026-11-07 |
| [Entra ID 动态组 Guest 自动入组：User.Invite.All 邀请外部账号继承组上的应用角色](cloud-cloud-iam-entra-dynamic-group-guest-invite-app-role.md) | verified | high | 2026-11-06 |
| [Entra ID 管理员同意链：common 端点枚举租户 ID + Graph 查 redirect_uri + adminconsent 获取应用权限](cloud-cloud-iam-entra-tenant-id-redirect-uri-adminconsent.md) | verified | high | 2026-11-06 |
| [iam:PassRole + lambda:CreateFunction 提权：创建绑定高权限角色的函数并触发，读 /proc/self/environ 窃取执行角色临时凭证](cloud-cloud-iam-lambda-passrole-createfunction-env-credential.md) | verified | high | 2026-12-11 |
| [Lambda 环境变量泄漏长期 AWS AK：enumerate-iam 枚举权限后从 Secrets Manager 读取敏感值](cloud-cloud-iam-lambda-env-ak-enumerate-secrets-manager.md) | verified | medium | 2026-11-12 |
| [lambda:UpdateFunctionCode 篡改既有函数提权：替换代码为读 /proc/self/environ 外带，配合 AddPermission 授予调用后窃取函数角色凭证](cloud-cloud-iam-lambda-updatefunctioncode-invoke-credential.md) | verified | high | 2026-12-11 |
| [lambda:UpdateFunctionConfiguration 提权：PYTHONWARNINGS+BROWSER 环境变量注入命令执行，或改绑高权限角色](cloud-cloud-iam-lambda-updatefunctionconfiguration-env-injection.md) | verified | medium | 2026-12-11 |
| [Laravel 调试页泄露阿里云 AK/SK 后调 ECS CreateCommand + InvokeCommand：云助手以 root 在实例上执行 base64 反弹 shell](cloud-cloud-iam-aliyun-ak-ecs-create-invoke-command-reverse-shell.md) | verified | high | 2026-11-20 |
| [Nacos 配置详情泄露阿里云 OSS AK/SK：控制台/oss-browser 接管存储桶](cloud-cloud-iam-nacos-config-aliyun-ak-sk-oss-takeover.md) | verified | medium | 2026-11-08 |
| [Okta AD Agent 接管：DPAPI 解密 AgentToken 后走内部 API，nextAction 捞明文口令 / actionResult 批准任意登录](cloud-cloud-iam-okta-ad-agent-token-dpapi-credential-capture-skeleton-key.md) | verified | high | 2026-11-09 |
| [Okta 委托认证 Silver Ticket：用代理账户 AES 密钥为任意用户伪造 TGS，浏览器提交即认证为受害者](cloud-cloud-iam-okta-delegated-auth-silver-ticket-aes-any-user.md) | verified | high | 2026-11-09 |
| [Okta 委托认证（Agentless DSSO）：dig/LDAP 发现 Kerberos SPN，注入 AD 用户 TGS 直接登录 Okta 并绕过 MFA](cloud-cloud-iam-okta-agentless-dsso-kerberos-tgs-login.md) | verified | high | 2026-11-09 |
| [Okta 注册恶意 SAML IdP：自签证书 + 客户端转发 SSO URL 劫持，伪造任意用户断言免凭据登录](cloud-cloud-iam-okta-malicious-saml-idp-assertion-any-user.md) | verified | high | 2026-11-09 |
| [Okta 管理员伪造 AD Agent：借 AD Agent OAuth 客户端换取 api_token，内部 API 注册假连接器后捕获/批准任意认证](cloud-cloud-iam-okta-fake-ad-agent-admin-oauth-token-registration.md) | verified | high | 2026-11-09 |
| [S3 备份泄露 SSH 私钥 + EC2 GetPasswordData：解密 Windows 实例 Administrator 口令，登录后取实例内 .aws 凭据并导出 ntds.dit](cloud-cloud-iam-s3-ssh-key-ec2-getpassworddata-windows-admin.md) | verified | high | 2026-11-13 |
| [S3 桶匿名枚举 + shared 目录脚本/export.xml 凭据泄露 → 换管理员 AK/SK 读取 admin/flag.txt](cloud-cloud-iam-s3-anonymous-enum-export-xml-privilege-escalation.md) | verified | high | 2026-11-08 |
| [S3 桶名规律爆破获取桶内源码硬编码 AK/SK：SSM Parameter Store 取次级凭据后调用 Lambda 读取 flag](cloud-cloud-iam-s3-bucket-name-brute-source-ssm-lambda.md) | verified | high | 2026-11-13 |
| [S3 桶策略只校验 aws:SourceVpce 时，用泄露凭证预签名并经 VPC 内 SSRF 读取私有对象](cloud-s3-presigned-url-vpce-bypass.md) | verified | high | 2026-11-05 |
| [S3 桶策略用 ForAllValues:StringLike 限定 aws:PrincipalArn：匿名请求条件键缺失真空为真，绕过 ListBucket 限制](cloud-cloud-iam-s3-forallvalues-principalarn-absent-vacuous-list-bypass.md) | verified | high | 2026-12-13 |
| [SNS 主题订阅条件 StringLike 后缀匹配绕过：HTTP 端点 URL 路径携带 @域名 通过校验并接收主题通知](cloud-cloud-iam-sns-subscribe-endpoint-wildcard-path-bypass.md) | verified | high | 2026-12-13 |
| [SQS 队列策略对 Principal:* 开放 ReceiveMessage：匿名接收消息读取队列中的敏感数据](cloud-cloud-iam-sqs-queue-policy-anonymous-receive-message.md) | verified | high | 2026-12-13 |
| [STS Policy 注入黑名单绕过：字符串双写与 JSON Unicode 转义恢复被过滤的 Action/通配符](cloud-cloud-iam-sts-policy-injection-filter-bypass-unicode.md) | verified | medium | 2026-11-05 |
| [STS Policy 注入：可控 Object Key 进入 AssumeRole 会话 Policy 导致临时凭据越权](cloud-cloud-iam-sts-policy-injection-object-key.md) | verified | high | 2026-11-05 |
| [ThinkCMF 后台插件设置泄露七牛云 AK/SK：qshell/SDK 验证后接管 48.92GB 存储空间并跨子域读取文件](cloud-cloud-iam-thinkcmf-qiniu-ak-sk-bucket-takeover.md) | verified | high | 2026-11-08 |
| [URL 签名接口接收完整对象 URL 再解析出 bucket/key：构造畸形地址（如 https://.x./<bucket>）让解析结果错位成路径式 Bucket 根，签出可列全桶的预签名 URL](cloud-cloud-iam-signed-url-url-parser-confusion-bucket-root-listing.md) | verified | medium | 2026-12-21 |
| [临时 URL 签名重定向接口：创建 s3_key 可控的记录（s3_key=/），GET /files/<random_key> 即 302 跳到 Bucket 根签名 URL → 列出全桶对象](cloud-cloud-iam-temp-signed-redirect-s3-key-root-bucket-listing.md) | verified | high | 2026-12-21 |
| [云工作负载凭据的 IAM 策略自助枚举与危险权限判定](cloud-cloud-iam-workload-role-policy-selfcheck.md) | verified | high | 2026-11-05 |
| [从公开 S3 桶枚举 AWS Account ID：AssumeRole + 桶策略权限 oracle（s3-account-search）](cloud-cloud-iam-s3-account-id-enumeration-assumerole-oracle.md) | verified | high | 2026-11-08 |
| [免 iam:PassRole 的默认服务角色提权：仅 Create/Read 权限即从云服务实例取默认角色 STS（CodeStar / Azure Functions）](cloud-cloud-iam-default-service-role-sts-without-passrole.md) | verified | low | 2026-12-13 |
| [公开 S3 备份泄漏 AK → DynamoDB scan 拖用户表 → hashcat 破解 → AWS 控制台口令喷洒接管账号](cloud-cloud-iam-s3-backup-ak-dynamodb-scan-console-password-spray.md) | verified | high | 2026-11-13 |
| [前端 JS 泄露阿里云长期 AK/SK：OSS 桶枚举、ECS 导入与云资产接管](cloud-cloud-iam-frontend-js-alibaba-ak-sk-cloud-takeover.md) | verified | medium | 2026-11-07 |
| [前端签名可复现的 OSS 上传配置接口：伪造 MD5 签名获取阿里云 STS 并接管对象存储](cloud-cloud-iam-frontend-sign-replay-uploadossdata-sts-bucket-takeover.md) | verified | high | 2026-11-09 |
| [华为云 OBS 桶策略 SourceIp 限制绕过：伪造 X-Forwarded-For 内网地址即可列对象](cloud-obs-bucket-policy-sourceip-xff-spoof-bypass.md) | verified | high | 2026-11-13 |
| [搜索引擎批量发现泄露的 AWS AK/SK 并接管云权限](cloud-cloud-iam-aws-access-key-leak-search-engine-takeover.md) | verified | high | 2026-11-05 |
| [未授权接口泄露阿里云 OSS AK/SK：oss2 验证、Bucket 枚举与生产报表 PII 取证](cloud-cloud-iam-oss-ak-sk-leak-bucket-pii-proof.md) | verified | high | 2026-11-05 |
| [泄露 AK 缺少 SK：sts get-access-key-info 反查账号 ID，口令复用登录 AWS 控制台读 Secrets Manager 并连 RDS 取数](cloud-cloud-iam-access-key-info-account-id-password-reuse-console.md) | verified | high | 2026-11-13 |
| [泄露 AWS AK → Secrets Manager 取外部供应商口令 → CloudShell 凭据 → 借 trust policy 中可见的 ExternalId 扮演高权角色](cloud-cloud-iam-leaked-ak-secretsmanager-cloudshell-assume-role-external-id.md) | verified | high | 2026-11-13 |
| [泄露的某云 AKSK 创建 IAM 子账户加入管理组接管控制台](cloud-iam-obs-aksk-subaccount-console-takeover.md) | verified | high | 2026-12-22 |
| [泄露阿里云 AccessKey 接管内网 RDS：RDS OpenAPI 开通外网连接串并把白名单改成 0.0.0.0/0，再用泄露库口令直连数据库](cloud-cloud-iam-aliyun-ak-rds-public-connection-whitelist-takeover.md) | verified | medium | 2026-11-20 |
| [签名接口直接对用户提交的待签字符串 to_sign（SigV4 string-to-sign）返回 AWS 签名：自造任意请求并套用该签名，可调用此 Access Key 有权限的任何 AWS 服务（不止 S3）](cloud-cloud-iam-arbitrary-to-sign-request-signing-any-aws-service.md) | verified | high | 2026-12-21 |
| [腾讯云 AK/SK 经 tccli CAM 创建管理员子用户并登录控制台接管](cloud-cloud-iam-tencent-cam-subuser-console-takeover.md) | verified | high | 2026-11-12 |
| [腾讯云临时凭据权限枚举与 CVM 强制重置 root 密码](cloud-cloud-iam-tencent-temp-credential-cvm-password-reset.md) | verified | medium | 2026-11-05 |
| [自定义 URL 签名接口把用户可控 key 拼进对象路径后签名：key=../../../ 路径穿越让签名对象变成 Bucket 根，拿到可列出整个 Bucket（含他人私有对象名）的预签名 GET URL](cloud-cloud-iam-signed-url-key-traversal-bucket-root-listing.md) | verified | high | 2026-12-21 |
| [被控主机配置泄露云 AK/SK 后沿对象存储横向：可读桶内旧版备份 tar.gz 的开发环境配置泄露高权限实例密钥对（key-pair），再读取全部桶的源码、证书私钥与业务数据](cloud-cloud-iam-host-config-key-object-storage-backup-keypair-escalation.md) | verified | medium | 2026-12-21 |
| [阿里云临时凭证经 CF 工具列权与 OSS 搜刮后接管控制台：cf alibaba console 创建 RAM 后门用户](cloud-cloud-iam-aliyun-temp-credential-cf-console-takeover.md) | verified | high | 2026-11-09 |
| [阿里云高权限 AK 手工 aliyun CLI 创建 RAM 管理员后门用户：CreateUser + CreateLoginProfile + AttachPolicyToUser 并规避 CF 工具特征告警](cloud-cloud-iam-aliyun-ak-manual-ram-admin-backdoor-evade-alert.md) | verified | medium | 2026-12-11 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
