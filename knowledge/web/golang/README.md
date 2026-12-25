# Go Web

## 这层是什么

Go Web 框架、模板、反序列化与依赖漏洞。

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
| [1Panel /files/save 任意文件写入：path/content 全可控，写 /root/.ssh/authorized_keys 换 SSH 登录（CVE-2023-39966）](web-golang-1panel-files-save-arbitrary-file-write-authorized-keys.md) | verified | high | 2026-11-11 |
| [1Panel files 接口未校验 path：/download/bypath 与 /loadfile 任意文件下载/读取（CVE-2023-39965 / CVE-2023-39964）](web-golang-1panel-files-path-arbitrary-read-download.md) | verified | high | 2026-11-11 |
| [1Panel hosts/firewall/ip 命令注入：address/port 拼进 firewall-cmd 单引号命令，登录用户可执行系统命令（CVE-2023-37477）](web-golang-1panel-firewall-ip-command-injection-cve-2023-37477.md) | verified | high | 2026-11-11 |
| [Cloudreve 存储策略指向本地目录：专家模式导入原始目录后用 Web 文件管理改写本机文件，篡改 Aria2 on-download-complete 钩子触发命令执行](web-golang-cloudreve-storage-policy-local-path-aria2-hook-rce.md) | verified | medium | 2026-12-13 |
| [CVE-2018-18925/18926 Gogs/Gitea 会话路径穿越：go-macaron FileProvider 按 sessionid 分段 path.Join 拼文件路径不过滤 ../，release 附件上传伪造 gob session 并在 i_like_gogits cookie 中穿越即登录任意用户（含管理员），可经 git hooks 执行命令](web-golang-gogs-gitea-go-macaron-session-filepath-traversal-release-attachment-session-forgery-rce.md) | verified | medium | 2026-12-20 |
| [Gin 中间件校验失败只 return 未 c.Abort()：IP 白名单形同虚设，未授权触达命令拼接接口 RCE](web-golang-gin-middleware-missing-abort-authz-bypass-rce.md) | verified | high | 2026-11-11 |
| [Gitea 1.4.0 LFS 未授权任意文件读取：PostHandler 调 requireAuth 后漏写 return 致匿名可为任意仓库创建 LFS 对象，oid 用 4 个点（....custom/conf/app.ini）经 transformKey 的 filepath.Join 路径穿越读 app.ini 拿 LFS_JWT_SECRET](web-golang-gitea-lfs-posthandler-missing-return-oid-traversal-arbitrary-file-read.md) | verified | high | 2026-12-21 |
| [Gitea 1.4.0 LFS 竞争条件伪造管理员会话到 RCE：用 LFS_JWT_SECRET 伪造 JWT，oid 指向 data/sessions 目录让 LFS Put 写出 .tmp 会话文件，Content-Length 虚报 150000 卡住 Put 使 defer 未删、i_like_gitea cookie 读到伪造管理员会话，建仓设 update git hook 执行命令](web-golang-gitea-lfs-put-tmp-content-length-race-session-forgery-hook-rce.md) | verified | high | 2026-12-21 |
| [Gitea CVE-2019-11229：仓库镜像地址经 gopkg.in/ini.v1 写出 CRLF 注入 .git/config 的 core.sshCommand，同步时 git remote update 执行命令](web-golang-gitea-cve-2019-11229-mirror-address-crlf-git-config-sshcommand-rce.md) | verified | high | 2026-12-15 |
| [Gitea 已认证账户 RCE：任意账号在低于 1.27.1 的版本执行命令（CVE-2026-60004）](web-golang-gitea-authenticated-rce-cve-2026-60004.md) | verified | low | 2026-11-05 |
| [Gitea/Gogs CVE-2018-20303 上传文件名目录穿越：UploadRepoFiles 用 path.Join(dirPath, upload.Name) 拼 targetPath 时未过滤 ../，可跨目录写任意可写文件——覆盖 session 目录下自身 session 文件伪造管理员身份，再以 git hook 完成 RCE](web-golang-gitea-gogs-cve-2018-20303-upload-repofiles-name-traversal.md) | verified | medium | 2026-12-18 |
| [Go 1.22+ ServeMux 编码斜杠 %2F 双视图解析导致路径穿越读取](web-golang-servemux-encoded-slash-path-traversal.md) | verified | high | 2026-11-04 |
| [Go filepath.Join/Clean 目录遍历误区：.. 在相对 base 下保留、绝对 base 下仍可逃出基目录](web-golang-filepath-join-clean-traversal-misconception.md) | verified | medium | 2026-11-08 |
| [Go HRMS 用 user_cookie 第三段直接选库且不校验身份：构造 Cookie 未授权查询全员薪资、身份信息与口令哈希](web-golang-hrms-cookie-branch-db-selection-unauth-query.md) | verified | high | 2026-12-10 |
| [Go idna 纯 ASCII Punycode 标签解码漏判绕过域名校验](web-golang-golang-idna-ascii-punycode-validation-bypass.md) | verified | high | 2026-11-04 |
| [Go net/http Handler 内存马：RCE 后动态注册隐藏路由实现无文件 WebShell](web-golang-http-handler-memshell-runtime-route.md) | verified | medium | 2026-11-05 |
| [Go os.Executable 符号链接配置劫持：Windows/macOS 从链接目录读取被篡改配置](web-golang-os-executable-symlink-config-hijack.md) | verified | medium | 2026-11-08 |
| [Go pongo2 SSTI 操控 gin.Context：FormFile+SaveUploadedFile 任意文件写，覆盖 Flask 源码借 debug 热重载 RCE](web-golang-pongo2-gin-context-saveuploadedfile-debug-reload-rce.md) | verified | high | 2026-11-13 |
| [Go text/template SSTI 调出结构体方法：{{.Curl "gopher://..."}} 打本机 PUT 接口改配置，把任意文件读成“签名”回显](web-golang-text-template-method-call-curl-gopher-ssrf-localfile.md) | verified | high | 2026-11-09 |
| [Go text/template 拼接注入后 {{.Method "cmd"}} 反射调用结构体 exec 方法命令执行](web-golang-text-template-method-exec-rce.md) | verified | high | 2026-11-13 |
| [Go text/template 注入 funcMap 暴露 exec：B64Decode 包裹命令绕过输入过滤执行](web-golang-go-template-funcmap-exec-b64decode-rce.md) | verified | medium | 2026-11-07 |
| [Go text/template 注入利用 echo.Context 方法链读文件：Filesystem.Open + Read 成数字数组、Seek 跳过前缀 + Stream 直接回显](web-golang-go-template-echo-context-filesystem-read.md) | verified | high | 2026-11-11 |
| [Go Web 借 sh -c 调 mysql CLI 的命令注入：搜索参数与 adminSID Cookie 拼进 SQL 双引号，闭合单引号后执行系统命令](web-golang-exec-command-sh-c-mysql-command-injection.md) | verified | medium | 2026-12-14 |
| [Go 上传编译服务把 multipart 文件名拼进 javac 命令行：文件名即命令注入](web-golang-multipart-filename-javac-shell-command-injection.md) | verified | medium | 2026-11-08 |
| [Go 博客链：SQLi 读 jwt_secret 伪造 admin JWT，text/template 方法调用 Configure/Ping 命令注入](web-golang-gopherblog-sqli-jwt-template-method-rce.md) | verified | high | 2026-11-06 |
| [Go 在线代码执行服务 import 黑名单只检查第一个 import 块：双 import 块把 os/exec 放进第二块绕过过滤并 go run 执行](web-golang-eval-import-blacklist-first-block-bypass.md) | verified | high | 2026-12-11 |
| [Go 应用 session 以 gob 序列化存文件且 sessionid 未过滤 ../：在头像上传处上传伪造 gob session（username=admin, UID=1）文件，sessionid 带 ../ 指向它即伪造 admin](web-golang-gob-session-file-forgery-avatar-upload-sessionid-traversal.md) | verified | medium | 2026-12-19 |
| [Go 应用自更新通道劫持：overseer 从 MinIO 拉取 update 二进制，覆盖对象即可热重载执行恶意程序](web-golang-overseer-minio-update-binary-hijack-rce.md) | verified | high | 2026-12-12 |
| [Go 编码视图校验与解码视图路由的授权前缀绕过](web-golang-escaped-vs-decoded-path-authz-bypass.md) | verified | high | 2026-11-04 |
| [Go 编译服务 cgo Polyglot：宏定义改写与 #include/.incbin 编译期读取任意文件](web-golang-cgo-polyglot-compile-time-file-read.md) | verified | high | 2026-11-05 |
| [Go 编译服务无出网外带：CC 注入把 /readflag 输出写入构建目录，再用 go:embed 编入二进制下载](web-golang-build-cc-inject-go-embed-offline-flag-exfil.md) | verified | high | 2026-12-12 |
| [Go 编译服务环境变量注入：用户可控 env 覆盖 CC，cgo 构建期以 shell 执行任意命令](web-golang-build-env-cc-injection-command-exec.md) | verified | high | 2026-11-06 |
| [Gogs CVE-2022-0415：上传文件时 tree_path 可设为 .git，覆盖 .git/config 注入 core.sshCommand 触发 RCE](web-golang-gogs-cve-2022-0415-upload-file-tree-path-git-config-sshcommand-rce.md) | verified | high | 2026-11-15 |
| [Gogs UpdateRepoFile 符号链接绕过 .git 校验写入 core.sshCommand 导致 RCE（CVE-2025-64111）](web-golang-gogs-updaterepofile-symlink-git-config-rce.md) | verified | high | 2026-11-05 |
| [Gogs 上传文件名 SanitizePath 单次 strings.Replace 绕过：非递归删一次 ../ 与 ..\ 后，....//、..././ 之类嵌套序列仍还原出 ../ 继续目录穿越（CVE-2018-20303 首次修复绕过）](web-golang-gogs-sanitizepath-single-replace-dotdot-bypass.md) | verified | medium | 2026-12-18 |
| [Gogs 仓库文件编辑/UpdateRepoFile 跟随符号链接写入 hooks/pre-receive：push 触发钩子 RCE（CVE-2024-56731 / CVE-2025-8110）](web-golang-gogs-hooks-prereceive-symlink-write-rce.md) | verified | high | 2026-11-05 |
| [Gogs 内置 SSH 服务器 env 请求参数注入：环境变量名设为 --split-string 经 env -S 执行任意命令（CVE-2024-39930）](web-golang-gogs-ssh-env-split-string-argument-injection.md) | verified | high | 2026-11-07 |
| [Gogs 符号链接任意文件删除 + Git 仓库上溯劫持：删除 .git/HEAD 触发 core.sshCommand RCE](web-golang-gogs-symlink-delete-git-head-sshcommand-rce.md) | verified | high | 2026-11-07 |
| [gorilla/sessions securecookie 空 SESSION_KEY：用空密钥自签 session-name 冒充 admin](web-golang-gorilla-sessions-empty-key-session-forgery.md) | verified | high | 2026-11-13 |
| [GORM 结构体条件零值被忽略：空 token/id 使 WHERE 条件整段丢失，查询返回首条记录](web-golang-gorm-struct-zero-value-where-drop.md) | verified | high | 2026-11-11 |
| [Harbor CVE-2019-16097 注册接口批量赋值：POST /api/users 附加 has_admin_role=true 未授权创建管理员](web-golang-harbor-cve-2019-16097-has-admin-role-register-privesc.md) | verified | high | 2026-12-14 |
| [Nginx-UI 证书导入 /api/cert 任意文件写入：路径与内容不校验，写 authorized_keys、/etc/crontab 或覆盖 app.ini 的 StartCmd 换 RCE（CVE-2024-23827）](web-golang-nginx-ui-cert-add-arbitrary-file-write.md) | verified | high | 2026-11-12 |
| [Ollama /api/generate 用户可控 template 注入：Go text/template 读取 .System/.Messages/.Tools 并操纵提示词](web-golang-ollama-template-param-go-ssti-data-leak.md) | verified | high | 2026-11-06 |
| [Python lower() 与 Go JSON 大小写折叠差异：ſ 解锁 ops 并注入 curl -F 参数](web-golang-unicode-casefold-json-field-curl-arg-injection.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
