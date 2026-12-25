# 云安全

## 这层是什么

云原生、容器、Kubernetes、CI/CD 与 IAM。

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

- [Kubernetes](k8s/README.md) —— 集群、RBAC、Admission、逃逸与供应链。
- [容器](container/README.md) —— Docker、runc、镜像与运行时逃逸。
- [Serverless](serverless/README.md) —— 函数计算、事件注入与权限。
- [CI/CD](ci-cd/README.md) —— 流水线、凭据、供应链与投毒。
- [云 IAM](cloud-iam/README.md) —— 权限提升、角色链、跨账号与策略缺陷。
- [云元数据](metadata/README.md) —— 元数据服务、SSRF 与临时凭证。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AWS EFS 挂载目标安全组全开：用 describe-* 拿到 NFS IP，在受控 EC2 上直接 mount 共享文件系统](cloud-efs-mount-target-open-security-group-nfs-mount.md) | verified | high | 2026-11-08 |
| [Azure 域控磁盘快照离线提取 NTDS 哈希：快照→托管磁盘→挂载受控 VM→secretsdump 解出域账号与 krbtgt 哈希](cloud-azure-dc-osdisk-snapshot-secretsdump-ntds.md) | verified | high | 2026-12-14 |
| [DynamoDB 无鉴权：list-tables/scan 明文导出用户口令表，凭据直登 SSH 横向移动](cloud-dynamodb-unauth-scan-credential-ssh-lateral.md) | verified | high | 2026-11-08 |
| [EC2 UserData 持久化：写入 cloud-init 的 scripts-user, always 让脚本每次重启都以 root 执行（后门反弹/公钥/任意命令）](cloud-ec2-userdata-cloud-init-always-persistence.md) | verified | high | 2026-11-08 |
| [EC2 后门入口开路：新建安全组 + authorize-security-group-ingress 0.0.0.0/0，再用 modify-instance-attribute --groups 整体替换实例安全组](cloud-ec2-security-group-full-open-instance-replace.md) | verified | high | 2026-11-08 |
| [MinIO CVE-2025-31489：STREAMING-UNSIGNED-PAYLOAD-TRAILER + aws-chunked 跳过签名校验任意写桶，覆盖模型/数据集投毒 AI 供应链](cloud-minio-cve-2025-31489-unsigned-trailer-arbitrary-bucket-write-poison.md) | verified | high | 2026-12-10 |
| [Prometheus 未授权管理 API：status/flags 探测后调用 tsdb snapshot/delete_series 快照或删除监控数据](cloud-prometheus-unauth-admin-api-tsdb-snapshot-delete.md) | verified | medium | 2026-11-13 |
| [S3 POST 上传策略的 Content-Type starts-with 条件可绕过（空串，或 image/jpeg 前缀接 ;text/html），再叠加 $key 前缀无路径分隔符/公共路径 + acl public-read + 无 content-disposition：在 Bucket 域上传并内联渲染 text/html → 存储型 XSS 与 AppCache 清单劫持](cloud-s3-post-policy-weak-content-type-key-prefix-html-upload-bucket-xss-appcache.md) | verified | medium | 2026-12-21 |
| [S3 WRITE_ACP 权限滥用：改写对象/桶 ACL 把 FULL_CONTROL 授予自己实现接管](cloud-s3-write-acp-acl-takeover.md) | verified | medium | 2026-11-12 |
| [S3 兼容端点无鉴权：伪造凭证 awscli 匿名列桶，向映射 Web 根目录的桶上传 PHP 获得 RCE](cloud-s3-unauth-endpoint-php-upload-rce.md) | verified | high | 2026-11-08 |
| [S3 存储桶名称释放后劫持软件更新源与供应链](cloud-s3-released-bucket-name-update-channel-hijack.md) | verified | medium | 2026-11-05 |
| [S3 版本控制下匿名 list-object-versions：下载旧版 auth.js 恢复已删除凭据，并用旧版机密 xlsx 取数](cloud-s3-versioning-hidden-old-object-credential-recovery.md) | verified | high | 2026-11-13 |
| [S3/对象存储浏览器直传 POST 策略的条件 starts-with $key 为空串：任意 key 都通过校验，可向 Bucket 任意路径上传并覆盖已有对象](cloud-s3-post-policy-empty-key-prefix-arbitrary-object-overwrite.md) | verified | high | 2026-12-21 |
| [Theia/VS Code 系云 IDE 沙箱隐藏终端后的逃逸：命令面板 Task: Run Selected Text 打开任务终端执行任意命令](cloud-ide-theia-command-palette-task-run-selected-text-terminal-escape.md) | verified | high | 2026-12-14 |
| [云 API 未公开版本研究：dogfood 接口 + Proto over HTTP 枚举 googleOptions，借 Type Provider GSLB transport 打内部 SSRF](cloud-deployment-manager-dogfood-proto-http-gslb-internal-ssrf.md) | verified | high | 2026-11-18 |
| [云 API 网关 VPC 内网域名跨租户出网：让无 EIP/NAT 的实例经平台大内网回连攻击者](cloud-apigw-vpc-internal-domain-egress-bridge.md) | verified | medium | 2026-12-13 |
| [云 PaaS 内部 RPC 网关泛调用：gRPC APIHost 下调 stubby.GetStubId / stubby.Send 调任意 /<SERVICE>.<METHOD>，ServerStatus.GetServices 枚举服务，缺可选 PB 字段的报错差异作隐藏方法 oracle](cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle.md) | verified | medium | 2026-12-21 |
| [云 PaaS 沙箱内直调内部 Remote API：向 link-local 169.254.169.253:10001/rpc_http 发 PB 消息，request_id 填反射取到的 security ticket，可调 app_identity_service 等内部服务换 OAuth token](cloud-paas-remote-api-rpc-http-security-ticket-internal-call.md) | verified | medium | 2026-12-21 |
| [云 PaaS 非生产沙箱环境访问：上传手动缩放版本后，向平台前端域名发请求并把 Host 头改为 <project>.prom-<qa|nightly>.sandbox.<域名> 进入 staging/测试环境（内部 API 在此可达）](cloud-paas-nonprod-sandbox-host-header-manual-scaling.md) | verified | medium | 2026-12-21 |
| [云 Shell cloudshell_go_get_repo 经 go-import 克隆恶意 hg 仓库：CVE-2019-3902 符号链接+子仓库越界写文件劫持 cloudshell_open 调用的 cut 命令](cloud-cloudshell-go-get-mercurial-symlink-subrepo-cut-hijack.md) | verified | medium | 2026-12-14 |
| [云 Shell 一键链接 cloudshell_working_dir 指向仓库内嵌裸仓库：cloudshell_open 的 git checkout 执行 hooks 脚本导致代码执行](cloud-cloudshell-working-dir-bare-repo-hooks-checkout-rce.md) | verified | high | 2026-12-14 |
| [云 Shell 一键链接：cloudshell_git_repo 克隆恶意仓库 + open_in_editor 触发语言服务器导入执行 __init__.py](cloud-cloudshell-git-repo-open-in-editor-language-server-init-rce.md) | verified | medium | 2026-12-13 |
| [云 Shell 自定义镜像"不受信任模式"逃逸：容器内仍可达宿主 docker.sock，chroot 宿主后用户持久主目录盘仍挂载，可窃取 home 与凭据](cloud-cloudshell-untrusted-image-docker-sock-escape-persistent-home.md) | verified | medium | 2026-12-14 |
| [云数据库 PostgreSQL 多租户隔离链：CREATEROLE 授予 pg_execute_server_program → COPY FROM PROGRAM → 容器提权/逃逸，跨租户取决于实例间网络隔离](cloud-postgresql-multitenant-role-copy-program-container-isolation.md) | verified | medium | 2026-12-13 |
| [云服务 CNAME 悬空子域名接管（subdomain takeover）：子域 CNAME 指向已释放云主机名，攻击者注册同名 Azure Traffic Manager 子域接管并获得同源任意 JS](cloud-subdomain-takeover-dangling-cname-trafficmanager-register.md) | verified | high | 2026-12-16 |
| [云服务影子资源抢注：预注册跨 region 可预测 S3 桶名，篡改 CloudFormation 模板注入可扮演的管理员角色](cloud-shadow-resource-s3-bucket-squatting-template-injection.md) | verified | medium | 2026-12-13 |
| [公共 RDS 快照还原到自建 VPC + 改主密码 + psql 连接读取业务/flag 数据](cloud-public-rds-snapshot-restore-master-password-data-loot.md) | verified | high | 2026-11-08 |
| [公开 EBS 快照（createVolumePermission=all）→ 创建卷挂载 EC2 → 文件系统挖硬编码 AK/SK](cloud-public-ebs-snapshot-volume-mount-credential-loot.md) | verified | high | 2026-11-08 |
| [公网可访问 RDS + 弱口令：nmap mysql-brute 命中 dbuser:123 直连数据库拖库](cloud-public-rds-open-weak-password-flag.md) | verified | high | 2026-11-13 |
| [华为云 OBS 桶 ACL 对 Everyone 授予 WRITE_ACP：匿名 PUT /?acl 改成 FULL_CONTROL 后接管读权限](cloud-obs-bucket-acl-write-acp-anonymous-takeover.md) | verified | high | 2026-11-13 |
| [华为云 OBS 桶枚举：NoSuchBucket / AccessDenied / ListBucketResult 三态差分定位存在桶](cloud-obs-bucket-existence-enumeration-differential.md) | verified | high | 2026-11-13 |
| [华为云 OBS 桶策略与桶 ACL 冲突：ListBucket 关闭但 ACL 允许匿名仍可列对象](cloud-obs-bucket-policy-acl-conflict-anonymous-list.md) | verified | high | 2026-11-13 |
| [华为云 OBS 防盗链 Referer 白名单绕过：请求头补白名单 Referer 即可下载受保护对象](cloud-obs-hotlink-referer-whitelist-bypass.md) | verified | high | 2026-11-13 |
| [只读 PaaS 沙箱里运行自带二进制：静态链接后随应用上传，运行时复制到 /tmp 并 chmod +x 再执行（如 nmap、自写 gRPC 客户端）](cloud-paas-readonly-sandbox-tmp-exec-uploaded-binary.md) | verified | medium | 2026-12-21 |
| [对象存储 Bucket ACL 配置错误：公共读 ListObject 目录遍历与公共读写 PUT 上传](cloud-object-storage-bucket-acl-misconfig.md) | verified | high | 2026-11-05 |
| [对象存储 Bucket 删除后 CNAME 悬空导致自定义域名接管](cloud-object-storage-dangling-cname-bucket-takeover.md) | verified | high | 2026-11-05 |
| [对象存储公共写 + response-content-type 覆盖：上传 HTML 后强制按 text/html 解析触发存储型 XSS](cloud-object-storage-response-content-type-xss.md) | verified | high | 2026-11-05 |
| [对象存储可变元数据跨身份隐蔽信道：Object Tagging 与未完成 Multipart ListParts 分片长度编码](cloud-object-storage-metadata-covert-channel-tagging-multipart.md) | verified | medium | 2026-11-05 |
| [悬空 A 记录子域接管：开发子域离线后旧 IP 被释放，联系主机商（邮件+电话）重新租回同一 IP 即可接管子域](cloud-subdomain-takeover-dangling-a-record-provider-ip-reclaim.md) | verified | medium | 2026-12-18 |
| [托管 Java 运行时启动参数泄露：native 库 .init_array 构造函数接收 (argc, argv, envp) 抓启动器参数，--api_call_deadline_map 暴露内部服务名单](cloud-paas-jvm-argv-capture-init-array-internal-api-list.md) | verified | medium | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
