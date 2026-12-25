# Python 反序列化

## 这层是什么

pickle、PyYAML、jsonpickle 等反序列化风险。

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
| [base64 + pickle.loads 入口只加 64 字节长度上限：protocol 0 的 INST 最短串 24 字节（base64 后 32 字符）照样 RCE，长度限制不构成任何防护](web-python-deserialization-pickle-minimal-payload-under-length-limit.md) | verified | high | 2026-11-08 |
| [Bottle 下载接口只拦连续 ../../ 与 ../ 前缀：./.././../ 交错穿越读 secret.txt，再伪造签名 Cookie 触发 pickle 反序列化 RCE](web-python-bottle-download-interleaved-dotdot-traversal-secret-pickle-cookie-rce.md) | verified | high | 2026-12-10 |
| [Bottle 签名 Cookie 的 secret 泄露导致 Pickle 反序列化 RCE](web-python-deserialization-bottle-signed-cookie-pickle-rce.md) | verified | high | 2026-11-06 |
| [ComfyUI LoadTrainingDataset 裸调 torch.load：无认证上传恶意分片 + /prompt 触发反序列化 RCE（CVE-2026-68771）](web-python-deserialization-comfyui-loadtrainingdataset-torch-load-pickle-rce.md) | verified | high | 2026-11-05 |
| [Cookie 值 base64 解码后直接 pickle.loads：客户端可控的未签名反序列化 RCE](web-python-deserialization-cookie-base64-pickle-loads-rce.md) | verified | high | 2026-12-14 |
| [Django FileBasedCache 远程投毒链：上传/复制/触发三接口写入 .djcache 触发 Pickle RCE](web-python-deserialization-django-filecache-upload-copy-trigger-pickle-rce.md) | verified | high | 2026-11-06 |
| [Django signed_cookies + PickleSerializer：SSTI 泄露 SECRET_KEY 后伪造签名 session cookie，借 getattr 绕过 RestrictedUnpickler 执行命令](web-python-deserialization-django-signed-cookies-pickle-serializer-getattr.md) | verified | high | 2026-12-14 |
| [Django 文件缓存投毒触发 Pickle 反序列化 RCE](web-python-deserialization-django-file-cache-pickle-rce.md) | verified | high | 2026-11-05 |
| [Django 视图 str.format 注入泄露 SECRET_KEY：format 属性链读 settings，再伪造 signed_cookies PickleSerializer sessionid 反序列化 RCE](web-python-deserialization-django-format-injection-secret-key-pickle-session-rce.md) | verified | medium | 2026-12-15 |
| [Feast Kubernetes materializer 用 yaml.load(Loader=yaml.Loader) 解析 /var/feast 配置：可控 YAML 在 Worker Pod 执行命令](web-python-deserialization-feast-kubernetes-materializer-yaml-load-rce.md) | verified | high | 2026-11-06 |
| [Flask token pickle 反序列化：__reduce__ eval 注册 after_request 钩子实现命令回显](web-python-deserialization-flask-pickle-after-request-command-echo.md) | verified | high | 2026-11-07 |
| [Flask 打点链：__pycache__ 泄露 pyc 取 SECRET_KEY 伪造 admin 会话，上传文件名穿越投毒 pickle 文件触发 RCE](web-python-deserialization-flask-pyc-secret-upload-traversal-pickle-rce.md) | verified | high | 2026-12-14 |
| [Flask 路径穿越泄露签名密钥：伪造 HMAC 签名 Cookie 触发 pickle 反序列化 RCE（INST opcode 绕黑名单）](web-python-deserialization-flask-path-traversal-signed-cookie-pickle-rce.md) | verified | high | 2026-11-08 |
| [flask_session Redis 后端 session 值 pickle.loads：session cookie 的 sid 直接当 Redis 键后缀（默认不验签），任意写入该键（如 Lua 注入）的 pickle 即触发反序列化 RCE](web-python-deserialization-flask-session-redis-pickle-serializer-cookie-sid-rce.md) | verified | medium | 2026-12-21 |
| [GPT Academic CVE-2024-31224：persistent_cookie 直接 base64+pickle.loads 反序列化 RCE（3.64–3.73）](web-python-deserialization-gpt-academic-persistent-cookie-pickle-rce.md) | verified | high | 2026-11-10 |
| [jsonpickle 令牌反序列化：WAF 只封 py/reduce 时改走 py/object + subprocess.Popen + py/newargsex 直接起进程](web-python-deserialization-jsonpickle-token-popen-newargsex-cmdi.md) | verified | medium | 2026-11-09 |
| [jsonpickle 反序列化绕 WAF：用 __main__.FORBIDDEN.clear 清空服务端黑名单再执行 subprocess](web-python-deserialization-jsonpickle-forbidden-list-clear-bypass.md) | verified | high | 2026-11-07 |
| [jsonpickle 标签层绕过：黑名单封禁 py/reduce、py/tuple、py/function 时改用 py/newargsex｜py/newargs｜py/initargs 传参、py/set 代 tuple、py/type 代 function，并用 builtins.bytes+map 在 cls.__new__ 处触发](web-python-deserialization-jsonpickle-tag-swap-newargsex-map-bytes-rce.md) | verified | high | 2026-11-09 |
| [jsonpickle 标签面利用：py/mod、py/function、py/type 泄露模块全局与 WAF 黑名单，py/object 挑可调用对象直达 RCE](web-python-deserialization-jsonpickle-tag-surface-info-leak-rce.md) | verified | high | 2026-11-08 |
| [jsonpickle 黑名单把 nt/posix/popen/tuple/reduce 全封死时：改挑"有返回值"的 callable（subprocess.getoutput、linecache.getlines）配 py/newargsex + py/set，借业务回显字段把输出带回来](web-python-deserialization-jsonpickle-return-value-callable-field-echo.md) | verified | high | 2026-11-09 |
| [JWT 错误回显泄露 HS256 密钥前缀与字符集，尾部两位爆破伪造 admin 后经 PyYAML object/new 执行命令](web-python-deserialization-jwt-key-hint-brute-pyyaml-sandbox-rce.md) | verified | high | 2026-11-07 |
| [lykops 运维系统 Redis 用户信息缓存 pickle.loads：源码硬编码/默认 Redis 口令（1qaz2wsx）可写 lykops:userinfo 键，访问登录页即触发前台 RCE](web-python-deserialization-redis-userinfo-cache-pickle-login-rce.md) | verified | high | 2026-11-18 |
| [MindsDB BYOM 模型 pickle 反序列化 RCE：inhouse handler 上传 + train 注入 __dict__ + predict 触发](web-python-deserialization-mindsdb-byom-model-pickle-rce.md) | verified | high | 2026-11-06 |
| [MLflow 第三方 Scorer 反序列化：/ajax-api/3.0/mlflow/scorer/invoke 在主进程同步 model_validate_json，third_party_scorer_data.module 走 startswith 包前缀白名单 + PEP 420 隐式命名空间包，importlib.import_module 执行注入 .py 的顶层代码（CVE-2026-116692）](web-python-deserialization-mlflow-third-party-scorer-import-module-prefix-pep420-rce.md) | verified | high | 2026-12-25 |
| [numpy.loads 对不可信数据反序列化即 pickle RCE（CVE-2019-6446）：非 npy 输入回退 pickle.load](web-python-deserialization-numpy-loads-pickle-rce.md) | verified | high | 2026-12-14 |
| [pdfminer CMapDB pickle 反序列化：PDF /Encoding 名 #2F 路径穿越加载攻击者上传的 .pickle.gz](web-python-deserialization-pdfminer-cmap-pickle-encoding-path-traversal.md) | verified | high | 2026-11-07 |
| [pickle + types.CodeType 接管任意函数：关键字黑名单 WAF 下的文件读取与 RCE](web-python-deserialization-pickle-codetype-function-hijack.md) | verified | high | 2026-11-05 |
| [pickle __reduce__ 调 Flask render_template 把反序列化变成 SSTI：上传目录位于 template_folder，短 payload 同时绕长度与黑名单](web-python-deserialization-pickle-reduce-render-template-ssti.md) | verified | high | 2026-11-09 |
| [Pickle _Unpickler.persistent_load 劫持：BUILD 把 persistent_load 设为 posix.system，BINPERSID 触发命令](web-python-deserialization-unpickler-persistent-load-system.md) | verified | high | 2026-11-06 |
| [Pickle BUILD 调用 __setstate__ 执行命令：NEWOBJ 创建实例避开类 __dict__ 的 mappingproxy 只读](web-python-deserialization-pickle-build-setstate-newobj-instance-rce.md) | verified | high | 2026-11-11 |
| [Pickle GLOBAL 引用模块对象并 BUILD 篡改全局变量通过对象比较校验](web-python-deserialization-pickle-global-module-state-tamper-bypass.md) | verified | high | 2026-11-12 |
| [Pickle map 惰性迭代触发：map.__new__ 包住 eval/exec，再用 tuple.__new__/bytes.__new__ 消费迭代器执行](web-python-deserialization-pickle-map-new-lazy-iterator-exec.md) | verified | high | 2026-11-11 |
| [Pickle REDUCE 被过滤时的调用替代：用 INST/OBJ 构造调用链，dir/reversed/next 仅靠 c+i](web-python-deserialization-pickle-inst-obj-reduce-filter-bypass.md) | verified | high | 2026-11-11 |
| [pickle 内嵌 marshal 序列化 code 对象 + types.FunctionType：不依赖 __reduce__ 的任意代码执行](web-python-deserialization-pickle-marshal-functiontype-code-exec.md) | verified | medium | 2026-11-15 |
| [pickle 单条 GLOBAL 载荷直接调 flask.templating.render_template_string 变 SSTI：模板内嵌 __subclasses__ 循环找 catch_warnings，经 __repr__.im_func.func_globals.linecache.os.system 反弹 shell](web-python-deserialization-pickle-flask-render-template-string-ssti.md) | verified | medium | 2026-12-21 |
| [pickle 反序列化 exec 覆盖应用全局 HMAC 密钥：流拼接同请求伪造签名 cookie 绕过完整性校验](web-python-deserialization-pickle-exec-global-key-overwrite-hmac-cookie-forge.md) | verified | high | 2026-12-14 |
| [pickle 反序列化基础 payload 构造：__reduce__ 返回 (os.popen, (cmd,)) 生成恶意 pickle，或协议 0 GLOBAL/REDUCE 最小 opcode 载荷 cos system](web-python-deserialization-pickle-reduce-payload-generator-opcode.md) | verified | high | 2026-12-22 |
| [pickle 反序列化用描述器协议吞掉权限赋值：把类自身设为 __set__ 使实例成为描述器，业务 privileged=False 被 __set__ 调用吞掉](web-python-deserialization-pickle-descriptor-setattr-swallow-bypass.md) | verified | high | 2026-12-14 |
| [Pickle 字符串 opcode 转义绕过关键字检测：V 的 \u 与 S 的 \x 让明文关键字不出现在载荷里](web-python-deserialization-pickle-vs-string-escape-waf-bypass.md) | verified | high | 2026-11-11 |
| [Pickle 字符串替换型防护的两类绕过：删除 os 时双写 ooss 复还原，替换-检查不一致时把 o/s 操作码拼成 os 藏在被替换副本里](web-python-deserialization-pickle-replace-waf-doublewrite-check-mismatch.md) | verified | high | 2026-12-13 |
| [pickle 字节黑名单禁 os/sys/system/popen：用协议 0 的 builtins.eval + pty.spawn 反弹 shell](web-python-deserialization-pickle-blacklist-eval-pty-spawn.md) | verified | high | 2026-12-13 |
| [pickle 用 new.classobj 伪造 __module__='os' 的 'system' 类：实例经 __getinitargs__ 带出命令元组，反序列化 INST 指令解析到真 os.system 并直接调用](web-python-deserialization-pickle-new-classobj-getinitargs-inst-call.md) | verified | medium | 2026-12-21 |
| [pickle 白名单只放行 sys 时的绕过：把 sys.modules['sys'] 重绑为 modules 再重绑为 os，GLOBAL('sys','system') 即执行命令](web-python-deserialization-pickle-sys-modules-self-rebind.md) | verified | high | 2026-11-08 |
| [Pickle 短黑名单绕过：pydoc.pipepager(text, cmd) 在 60 字节内执行命令](web-python-deserialization-pickle-pydoc-pipepager-short-blacklist-bypass.md) | verified | high | 2026-11-06 |
| [Pickle 绕过重写的 find_class：从 globals 取回原始 pickle.loads，用 BINBYTES 传 bytes 二次反序列化](web-python-deserialization-pickle-loads-reentry-binbytes-bypass.md) | verified | medium | 2026-11-11 |
| [pickle 黑名单漏掉 subprocess：手工 GLOBAL/REDUCE opcode 直接 subprocess.run("bash","-c",...) 反弹](web-python-deserialization-pickle-blacklist-miss-subprocess-run-opcode.md) | verified | high | 2026-11-08 |
| [pickle 黑名单禁用命令执行时改用 builtins.open 读写文件：把 /flag 内容写回被 /src 回显的源码文件](web-python-deserialization-pickle-builtins-open-read-write-echo-bypass.md) | verified | high | 2026-11-08 |
| [pickle 黑名单绕过：SourceFileLoader.get_source 作为任意文件读取 sink](web-python-deserialization-pickle-blacklist-sourcefileloader-get-source-file-read.md) | verified | high | 2026-12-13 |
| [pker 语法到 pickle opcode 的映射：GLOBAL/INST/OBJ/属性赋值/索引赋值/return 六类原语与可写不可读约束](web-python-deserialization-pker-opcode-primitives.md) | verified | high | 2026-11-08 |
| [PLY yacc 未文档化 picklefile 参数直接 pickle.load：文件路径可控即反序列化 RCE（CVE-2025-56005）](web-python-deserialization-ply-yacc-picklefile-rce.md) | verified | medium | 2026-11-05 |
| [Python 2 pickle 借 input() 的 eval 特性执行代码：setattr(sys,'stdin',StringIO.StringIO(代码)) 后再 GLOBAL __builtin__.input 触发](web-python-deserialization-pickle-py2-input-stringio-stdin-eval.md) | verified | medium | 2026-12-21 |
| [Python merge 污染改写模块全局：JWT 密钥被换后伪造 admin 令牌，pickle 白名单被改成 builtins.eval 后反序列化 RCE](web-python-deserialization-merge-pollution-unpickler-whitelist-jwt-rce.md) | verified | high | 2026-12-13 |
| [Python pickle 使用被反序列化对象自带的 secret 验签，攻击者自签名后 pickle.loads RCE](web-python-deserialization-pickle-self-secret-signature-bypass.md) | verified | medium | 2026-11-05 |
| [Python pickle/_pickle/pickletools 解析差异：4 字节 payload 分别控制 5 类校验通过/失败](web-python-deserialization-pickle-parser-differential-checks.md) | verified | high | 2026-11-07 |
| [Python 服务备份码先 ROT13 再 base64 解码后 pickle.loads：__reduce__ 返回 platform.popen 反弹 shell](web-python-deserialization-backup-code-rot13-base64-pickle-loads-reduce-platform-popen.md) | verified | high | 2026-12-17 |
| [PyTorch distributed RPC PythonUDF 反序列化：master 端 UnpickledPythonCall 调 internal.deserialize 的 unpickler.load 触发 RCE](web-python-deserialization-pytorch-rpc-pythonudf-unpickler-rce.md) | verified | high | 2026-11-07 |
| [PyYAML %TAG 指令绕过关键字 WAF：linecache.getline + posixpath.join 读取 /flag](web-python-deser-pyyaml-tag-directive-waf-bypass-linecache.md) | verified | high | 2026-11-06 |
| [PyYAML 5.1 之前默认 yaml.load 即 UnsafeConstructor：!!python/object/apply|new 直接调用任意可调用对象执行命令](web-python-deserialization-pyyaml-default-loader-object-apply-rce.md) | verified | high | 2026-11-07 |
| [PyYAML FullConstructor 限制绕过：object/new + map/eval、type.extend、__setstate__ 与 update 四条构造链](web-python-deserialization-pyyaml-fullconstructor-bypass-object-new.md) | verified | medium | 2026-11-06 |
| [PyYAML python/name 引用模块 SECRET_PIN：绕过 is 身份比较登录](web-python-deserialization-pyyaml-python-name-identity-bypass.md) | verified | high | 2026-11-06 |
| [PyYAML 反序列化关键字黑名单：命令整体 URL 编码 + urllib.parse.unquote 运行时解码绕过](web-python-deserialization-pyyaml-blacklist-urlencode-unquote-exec.md) | verified | high | 2026-11-08 |
| [RestrictedUnpickler 仅放行 numpy：numpy.loadtxt/fromfile 成为任意文件读取 sink](web-python-deserialization-restricted-unpickler-numpy-loadtxt-file-read.md) | verified | high | 2026-11-06 |
| [RestrictedUnpickler 只白名单放行应用自身模块：手写 pickle 用 NEWOBJ+BUILD 的 slotstate setattr 改 `game` 类属性，覆盖 curr_ticket 绕过猜数字校验](web-python-deserialization-restricted-unpickler-app-class-state-tamper.md) | verified | high | 2026-12-15 |
| [RestrictedUnpickler 放行 builtins.getattr：动态取属性绕过 find_class 允许列表并执行命令](web-python-deserialization-restricted-unpickler-getattr-bypass.md) | verified | high | 2026-11-05 |
| [RestrictedUnpickler 空模块白名单下的 __import__ 劫持：把 find_class 的 __import__ 换成模块 __getattribute__，模块属性指向 __builtins__ 后 GLOBAL 取到 eval](web-python-deserialization-restricted-unpickler-import-hijack-module-getattribute.md) | verified | medium | 2026-12-13 |
| [ruamel.yaml load 默认不安全加载器：!!python/object/apply:os.system 反序列化直接执行命令](web-python-deserialization-ruamel-yaml-load-unsafe-object-apply-rce.md) | verified | medium | 2026-11-14 |
| [scrapy-redis 调度队列 pickle 注入：向 spider:requests zset 写入 __reduce__ 恶意对象，爬虫取出即反序列化 RCE](web-python-deserialization-scrapy-redis-requests-zset-pickle-rce.md) | verified | high | 2026-11-20 |
| [Twisted 协议服务 AuthToken 头 base64+cPickle.loads 在 HMAC 校验前反序列化：__reduce__ 返回 subprocess.Popen 直接 RCE](web-python-deserialization-auth-token-header-pickle-loads-before-hmac-rce.md) | verified | medium | 2026-12-17 |
| [vLLM PyNcclPipe KV 传输网络 pickle 反序列化：未校验 recv_obj 直接 loads 导致 RCE（CVE-2025-47277）](web-python-deserialization-vllm-pynccl-pipe-network-pickle-rce.md) | verified | high | 2026-11-06 |
| [Webhook SSRF 变形 IP 绕过 + gopher 打未授权 Redis：改写 Django 缓存 Session 触发 Pickle 反序列化 RCE](web-python-deserialization-django-redis-session-gopher-pickle-rce.md) | verified | high | 2026-11-06 |
| [签发改 RS256、验签允许 HS256：用公钥当 HMAC 密钥伪造 admin 令牌，再让服务端 pickle.loads 令牌里的 introduction 声明](web-python-deserialization-jwt-claim-base64-pickle-admin.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
