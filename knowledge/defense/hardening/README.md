# 加固

## 这层是什么

系统、应用、云与供应链加固。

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
| [Agent 配置变更自动审批的权限依据必须来自当前真实可执行能力：exec 可调用性校验、autoApproveChanges 优先级与父路径重叠、写盘前实时复核与 runtimeOwned 活配置读取](defense-hardening-agent-config-approval-exec-authority-recheck.md) | verified | high | 2026-12-25 |
| [AgentDock 1.2.0 修复机制与加固：升级≠安全（不配 AGENTDOCK_SERVER_URL 仍被裸反代打穿）；开 AGENTDOCK_AUTH_TOKEN 或 OAuth + 把 AGENTDOCK_SERVER_URL 配成真实对外地址让 403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE 生效；代理层注入 X-Forwarded-For/Forwarded 并校验 Host/Origin；servers.json 查 stdio 条目；不用免密 sudo 账号运行](defense-hardening-agentdock-runtime-api-auth-server-url-proxy-forwarded-headers.md) | draft | high | 2026-12-25 |
| [AI 智能体场景边界与工具权限加固：意图-内容双层校验、场景-工具绑定与思考过程监控](defense-hardening-ai-agent-scene-boundary-tool-permission.md) | verified | medium | 2026-11-07 |
| [Apache 上传/可写目录目录级禁用 PHP 执行：RemoveHandler/RemoveType + php_flag engine off + FilesMatch 拒绝](defense-hardening-apache-directory-disable-php-execution.md) | verified | high | 2026-11-13 |
| [ASP.NET 动态编译注入 RCE（CVE-2026-142748）修复与缓解顺序：按 .NET Framework 版本核对补丁下限 + AppContextSwitchOverrides 关闭旧式路径处理 + requestFiltering 黑名单 + machineKey 轮换 + 4688 命令行审计](defense-hardening-aspnet-dynamic-compile-rce-patch-switch-filter-machinekey-audit.md) | draft | high | 2026-12-25 |
| [ASP.NET 配置加固：aspnet_regiis -pa 授权 RSA 密钥容器（NetFrameworkConfigurationKey）后 -pe 加密 web.config 的 connectionStrings 与 system.web/machineKey，或改 Trusted_Connection + 应用池自定义身份消除明文口令](defense-hardening-aspnet-webconfig-connectionstring-machinekey-rsa-encrypt.md) | verified | medium | 2026-12-15 |
| [CI/CD 防依赖投毒加固：锁文件 + SHA-256 强制锁定、新版本冷却期与发布来源/构建证明核验、对实际安装 wheel 与镜像层的离线静态门禁、id-token 最小化与构建/部署环境隔离、限制 Runner 出网与元数据访问](defense-hardening-cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-isolation.md) | draft | high | 2026-12-25 |
| [Credential Guard 哈希防护边界：域凭据移入 LSAISO 但 SAM 不受保护，Win10 Pro 实测未生效，且禁用 NTLMv1 使 Internal Monologue 失效](defense-hardening-credential-guard-hash-extraction-boundary.md) | verified | medium | 2026-12-14 |
| [Django OWASP Top 10 加固基线：ORM/execute 参数化、HTTPS 与安全 Cookie、PBKDF2 哈希、sensitive_variables、permission_required、DEBUG=False、模板自动转义、XML 禁 DTD、序列化校验与安全日志](defense-hardening-django-owasp-top10-baseline-settings.md) | verified | high | 2026-12-16 |
| [ELF 同名符号替换的分层加固：hidden、RTLD_LOCAL、-Bsymbolic 与 AT_SECURE 的边界](defense-hardening-elf-symbol-interposition-mitigation.md) | verified | high | 2026-11-05 |
| [Fastjson 不能升级时的三层加固：关 JDK 远程 Codebase 与 trustSerialData、关 autoType 并开 SafeMode、必须用 @type 时改走 addAccept 白名单](defense-hardening-fastjson-autotype-three-layer-jndi-trustcodebase-whitelist.md) | verified | medium | 2026-11-09 |
| [IFUNC 重定向的分层防御：AT_SECURE、静态链接、符号隐藏与审计](defense-hardening-ifunc-resolver-injection.md) | verified | high | 2026-11-05 |
| [JAR 重打包后的签名校验边界与发布前验签](defense-hardening-jar-signature-repackage-verification.md) | verified | high | 2026-11-04 |
| [Java Agent + Javassist hook Bootstrap 系统类 ProcessBuilder.start：先触发类加载再 retransform，注入代码调用 agent 类需 appendToBootstrapClassLoaderSearch](defense-hardening-java-agent-javassist-hook-bootstrap-processbuilder.md) | verified | high | 2026-11-14 |
| [Java RASP 通防的 sink hook 布局与盲区：FileInputStream/JNDI/ProcessImpl/ObjectInputStream/SpEL/MySQL 六类 hook 及 native 绕过](defense-hardening-java-rasp-sink-hookpoints-limits.md) | verified | high | 2026-11-07 |
| [Java 反序列化修复落点：resolveClass look-ahead 过滤必须加在真正 readObject 的 ObjectInputStream 上，放在 Action 层 getRequestData()/instanceof 之后再过滤无效](defense-hardening-java-deser-fix-location-resolveclass-objectinputstream.md) | verified | high | 2026-12-21 |
| [JEP 290 序列化过滤（Java 反序列化加固）：ObjectInputFilter.checkInput 按 serialClass/arrayLength/depth/references/streamBytes 返回 ALLOWED/REJECTED/UNDECIDED，全局 jdk.serialFilter 用 maxdepth/maxrefs/maxbytes/maxarray 与类名通配（! 为拒绝），RMI Registry/DGC 有内置白名单并可用 registryFilter/dgcFilter 扩展](defense-hardening-jdk-jep290-objectinputfilter-serialization-filter.md) | verified | medium | 2026-12-20 |
| [Landlock 沙箱本地 UNIX 套接字 IPC 收敛：关诊断口、独立 /tmp 挂载、拆 UID、seccomp-bpf 禁 AF_UNIX，附 ABI v9 启用与 AUDIT_ARCH 校验要点](defense-hardening-landlock-sandbox-unix-socket-ipc-isolation.md) | verified | high | 2026-12-25 |
| [MiniFilter 拦截 DLL/EXE 镜像加载：IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION 预回调按 PAGE_EXECUTE + PID/路径拒绝，FltReadFile 做 PE 校验](defense-hardening-windows-minifilter-acquire-section-block-image-load.md) | verified | medium | 2026-11-12 |
| [MiniFilter 文件/目录保护驱动：IRP_MJ_CREATE + IRP_MJ_SET_INFORMATION 预回调按 PID/路径/属性拒绝访问与删改](defense-hardening-windows-minifilter-file-directory-protection.md) | verified | medium | 2026-11-12 |
| [MLflow 第三方 Scorer 反序列化 RCE 的部署面加固与只读基线自检：版本 ≥ 3.17.0、EUID 非 0、四个 scorer 包目录不可写、MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false，配合只读根文件系统与对象存储](defense-hardening-mlflow-scorer-deserialization-baseline-posture-check.md) | verified | high | 2026-12-25 |
| [Nginx 用 add_header 下发 CSP script-src 白名单防运营商注入劫持：script-src 'self' 'unsafe-inline' 'unsafe-eval' *.example.com 拦截非白名单域外链注入 JS，report-uri 审核误拦，彻底方案是 HTTPS](defense-hardening-csp-script-src-whitelist-block-operator-injection.md) | verified | medium | 2026-12-21 |
| [Nginx 用两条正则 location 返回 405 拒绝备份/归档/配置/日志后缀与点文件下载：兜底阻断 .bash_history、.git、.sql、.tar.gz 等敏感文件被 Web 直接访问](defense-hardening-nginx-return-405-backup-archive-dotfile-deny.md) | verified | medium | 2026-12-21 |
| [SQL 网关的 AST 白名单不能替代输出校验：deparse 结果重解析 guard、扩展协议绑定参数、只读最小权限账号、嵌套依赖版本扫描与命令序列告警](defense-hardening-sql-gateway-ast-whitelist-deparse-output-reparse-guard.md) | verified | high | 2026-12-25 |
| [Windows 关闭 135/139/445 端口加固（MS17-010/WannaCry 防护）：NetBT\Parameters 写 SMBDeviceEnabled=0 并取消文件与打印机共享关 445、netsh 加 deny445 入站规则、dcomcnfg 关 DCOM 关 135、禁用 TCP/IP 上的 NetBIOS 关 139，netstat 复核](defense-hardening-windows-close-445-135-139-smb-netbios-dcom.md) | verified | medium | 2026-12-22 |
| [Windows 内核进程保护驱动：ObRegisterCallbacks 剥离句柄危险权限 + 进程创建回调自动保护子进程](defense-hardening-windows-kernel-process-protection-ob-callback.md) | verified | medium | 2026-11-07 |
| [交互式登录缓存次数设为 0 使 mimikatz lsadump::cache 无 DCC2 凭据可抓：代价是域控不可达时域用户无法登录](defense-hardening-windows-domain-cached-credential-cache-zero.md) | verified | medium | 2026-11-17 |
| [内核提权缓解：每进程预占 0xbad0b0b0 用户区域并把 VAD 从 MMVAD_SHORT 换成加固的 MMVAD_LONG（NoChange/OneSecured/CommitCharge=MM_MAX_COMMIT），阻止 TypeIndex=1 伪条目伪造 OBJECT_TYPE 提权](defense-hardening-windows-bad0b0b0-page-vad-protect-typeindex-mitigation.md) | verified | medium | 2026-12-20 |
| [内核池溢出缓解 PoolBloater：IAT Hook ExAllocatePoolWithTag 把请求大小随机膨胀 r×POOL_GRANULARITY，破坏溢出偏移精度与相邻池块碰撞](defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation.md) | verified | medium | 2026-12-20 |
| [内核池溢出缓解 PoolSlider：IAT Hook ExAllocatePoolWithTag 把返回指针随机前移进填充字节，并在 ExFreePoolWithTag 释放前按 0x10 重新对齐防 BAD_POOL_HEADER](defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift.md) | verified | medium | 2026-12-20 |
| [勒索样本互斥量免疫：样本以「m+硬盘序列号」建单实例互斥量，预先创建同名互斥量使其启动即退出](defense-hardening-windows-ransomware-mutex-disk-serial-immunization.md) | verified | medium | 2026-12-22 |
| [模板引擎二次解析类注入的收敛：签名与 SQL 黑名单只覆盖 template，拼接后的 ajaxDivId 却被再次 ParseAsync 当模板执行——校验集必须覆盖执行集](defense-hardening-stl-template-second-parse-check-execute-set-mismatch.md) | verified | high | 2026-12-25 |
| [清空「调试程序」用户权限阻断 mimikatz privilege::debug：无 SeDebugPrivilege 时 RtlAdjustPrivilege 报 c0000061](defense-hardening-windows-sedebugprivilege-remove-mimikatz.md) | verified | medium | 2026-11-17 |
| [用 ASM 在 ClassFileTransformer 里插入 hook 调用：visitCode + 局部变量表下标规则定位表达式/命令参数](defense-hardening-rasp-asm-visitcode-hook-localvar-index.md) | verified | high | 2026-11-08 |
| [缓解 Mimikatz 风格攻击：WDigest 禁用、LSA RunAsPPL、禁用可逆加密、受限管理模式+NLA、缓存登录=0、Protected Users、Credential Guard 与 SMB 签名](defense-hardening-mimikatz-style-credential-dump-mitigation-checklist.md) | verified | medium | 2026-12-17 |
| [自主 Agent 抗提示注入的信任边界加固：数据→执行形态拦截、出站白名单、把 Agent 自身纳入资产模型与凭据隔离](defense-hardening-agent-prompt-injection-trust-boundary-execution-separation.md) | draft | medium | 2026-12-25 |
| [钓鱼附件视觉欺骗防御：扩展名显示、bidi/零宽净化、LNK 深度解析与渲染隔离](defense-hardening-phishing-filename-visual-spoof.md) | verified | medium | 2026-11-07 |
| [驱动注册 RegistryCallback 拦截注册表键创建/重命名保护启动项](defense-hardening-windows-registry-callback-key-protection.md) | verified | medium | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
