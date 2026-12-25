# JWT

## 这层是什么

算法混淆、密钥爆破、kid/jku 注入。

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
| [CVE-2019-11076 Cribl UI 硬编码 HS256 密钥且认证仅验签：伪造 cribl_auth Cookie 调用脚本执行 API 未授权 RCE](web-generic-jwt-cribl-hardcoded-secret-unauth-rce.md) | verified | high | 2026-12-14 |
| [CVE-2022-29266 APISIX jwt-auth：给 HS256 consumer 发 RS256 令牌，401 错误消息回显原始 secret](web-generic-jwt-apisix-jwt-auth-rs256-error-secret-leak.md) | verified | high | 2026-11-15 |
| [CVE-2024-43441 Apache HugeGraph 硬编码 HS256 密钥：伪造 user_name/user_id 令牌冒充 admin（user_id=-30）读取 /auth/users](web-generic-jwt-hugegraph-hardcoded-secret-token-forgery.md) | verified | high | 2026-11-08 |
| [Go math/rand 固定种子派生 JWT 密钥：任意文件下载泄露 key.go 源码后离线复算（或枚举千位前缀）伪造 admin 令牌](web-generic-jwt-go-mathrand-derived-secret-forgery.md) | verified | high | 2026-12-11 |
| [HS256 弱密钥字典爆破后签发任意 JWT](web-generic-jwt-weak-hmac-key-bruteforce.md) | verified | high | 2026-11-05 |
| [InfluxDB 1.x 空 shared-secret 伪造 JWT：默认空字符串作 HMAC 密钥，签发任意用户令牌并创建管理员](web-generic-influxdb-empty-shared-secret-jwt-admin-forgery.md) | verified | medium | 2026-11-17 |
| [JWT exp 过期声明未被校验：过期令牌仍通过认证长期有效](web-generic-jwt-exp-not-validated.md) | verified | medium | 2026-11-13 |
| [JWT jku 头劫持：服务端从攻击者 JWKS 取公钥验签](web-generic-jwt-jku-header-hijack.md) | verified | high | 2026-11-05 |
| [JWT jku 指向本地上传目录：无需出网，上传 JWKS 后用配套私钥伪造 ES256 令牌](web-generic-jwt-jku-local-upload-jwks-es256-forgery.md) | verified | high | 2026-12-13 |
| [JWT jwk 头注入：服务端信任令牌内嵌公钥，攻击者自带密钥伪造管理员](web-generic-jwt-jwk-header-injection.md) | verified | high | 2026-11-05 |
| [JWT kid 头注入：SQL UNION 控制验签密钥](web-generic-jwt-kid-injection.md) | verified | high | 2026-11-05 |
| [JWT kid 绝对路径读取源码取硬编码密钥：黑名单只挡打印不挡加载](web-generic-jwt-kid-absolute-path-source-key-disclosure.md) | verified | high | 2026-11-06 |
| [JWT Payload 明文携带密码哈希：解码后离线破解并直接登录](web-generic-jwt-payload-password-hash-leak.md) | verified | high | 2026-11-05 |
| [JWT RS256 弱公钥伪造：两枚合法令牌恢复模数 n，RsaCtfTool 分解私钥后直接以 RS256 签任意身份](web-generic-jwt-rs256-weak-public-key-factor-private-forge.md) | verified | medium | 2026-12-13 |
| [JWT sub 声明拼进 SQL：弱密钥重签后 sub 用 ' or '1'='1 拖全表、再换目标 uuid 冒充身份](web-generic-jwt-sub-claim-sqli-impersonation.md) | verified | high | 2026-12-13 |
| [JWT 以用户密码作 HS256 密钥：枚举 userId 后离线/在线爆破口令接管教师账号](web-generic-jwt-password-as-hmac-key-bruteforce.md) | verified | medium | 2026-11-05 |
| [JWT 算法混淆伪造 isAdmin + token 内 home 用 URL 对象编码路径写入，覆盖 Express 路由文件 RCE](web-generic-jwt-confusion-admin-home-url-write-route-rce.md) | verified | medium | 2026-11-15 |
| [JWT 自写校验的解析差异：验签用倒数第二段、返回用第二段，四段 token 伪造特权声明](web-generic-jwt-multi-segment-verify-payload-mismatch.md) | verified | high | 2026-11-08 |
| [JWT 载荷自带签名密钥：token 内 secret 字段即 HS256 验签密钥，重签 type=admin 伪造管理员令牌](web-generic-jwt-payload-secret-claim-hs256-key-forge-admin.md) | verified | medium | 2026-12-19 |
| [koa/JWT 密钥查找弱类型绕过：secretid 传空数组通过数值范围检查但 secrets[[]] 取到 undefined，触发 node jsonwebtoken 空 secret 回退 alg none 伪造 admin](web-generic-jwt-empty-array-secretid-jsonwebtoken-none.md) | verified | high | 2026-11-17 |
| [lin-cms-springboot 固定 token-secret + identity 取数据库自增 id：把 identity 改成 1 自签 access token 直取管理员接口（CVE-2022-32430）](web-generic-jwt-lin-cms-fixed-secret-identity-claim-privilege-escalation.md) | verified | high | 2026-11-08 |
| [lin-cms-springboot 多实例共用同一 token-secret：在一个站点登录拿到的 Bearer token 可直接访问另一站点的管理接口](web-generic-jwt-lin-cms-shared-secret-cross-instance-token-reuse.md) | verified | high | 2026-11-08 |
| [NocoDB JWT 密钥明文存 nc_store + is_api_token 旁路 token_version：伪造 super-admin Token](web-generic-jwt-nocodb-store-secret-is-api-token-forgery.md) | verified | high | 2026-11-05 |
| [PyJWT 变异 PEM 绕过 HMAC 公钥防护：CR/缩进/折叠公钥当对称密钥伪造 JWT](web-generic-jwt-pyjwt-mutated-pem-hmac-guard-bypass.md) | verified | high | 2026-11-05 |
| [RS256→HS256 算法混淆：用公钥当 HMAC 密钥伪造 JWT](web-generic-jwt-rs256-hs256-confusion.md) | verified | high | 2026-11-05 |
| [Spring Boot @PassToken demo 接口 getUserToken 泄露硬编码 defaultSecret 签发的 JWT：任意用户身份伪造](web-generic-jwt-demo-passtoken-getusertoken-defaultsecret-forgery.md) | verified | high | 2026-11-12 |
| [ZPan ≤ v1.6.5 硬编码 JWT 密钥 "123" 伪造管理员，详情接口未脱敏窃取 OSS AK/SK](web-generic-jwt-zpan-hardcoded-secret-oss-credential-leak.md) | verified | high | 2026-11-07 |
| [从 Go 服务端二进制提取硬编码 HS256 密钥，伪造 role=admin 的 JWT](web-generic-jwt-go-binary-hardcoded-secret-admin-forgery.md) | verified | high | 2026-11-06 |
| [小智 ESP32 管理平台：JWT 未配置时回退硬编码 HS256 密钥，可伪造 admin 令牌](web-generic-jwt-xiaozhi-default-hs256-secret-forgery.md) | verified | high | 2026-11-05 |
| [无公开公钥时用两个 RS256 JWT 恢复公钥并做 HS256 算法混淆](web-generic-jwt-rs256-hs256-confusion-key-recovery.md) | verified | high | 2026-11-05 |
| [服务端完全不验证 JWT 签名时直接篡改 sub/role 提权](web-generic-jwt-unverified-signature-payload-tamper.md) | verified | high | 2026-11-05 |
| [服务端接受 alg:none 时无签名伪造 JWT 提权](web-generic-jwt-alg-none-bypass.md) | verified | high | 2026-11-05 |
| [注册时打开 /dev/random 不关闭 + ulimit 偏小：耗尽文件描述符使 JWT 密钥退化为 10 位时间戳并离线爆破](web-generic-jwt-dev-random-fd-exhaustion-timestamp-bruteforce.md) | verified | high | 2026-12-13 |
| [登录后页面明文回显 JWT 签名密钥：普通账号拿到 SECRET 后在 jwt.io 改 payload 为 username=admin 重签 auth cookie 即管理员](web-generic-jwt-logged-in-page-secret-disclosure-admin-token-forgery.md) | verified | high | 2026-12-20 |
| [示例配置硬编码 JWT SECRET_KEY，用公开默认值伪造 admin 令牌](web-generic-jwt-example-config-hardcoded-secret.md) | verified | medium | 2026-11-05 |
| [自定义令牌把验签公钥放进第 4 段：攻击者自带密钥对自签自验，冒充任意用户（含 admin）](web-generic-token-client-supplied-public-key-forgery.md) | verified | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
