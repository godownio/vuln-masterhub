# Python Web

## 这层是什么

Python 反序列化、SSTI、框架与依赖漏洞。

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

- [Python 反序列化](deserialization/README.md) —— pickle、PyYAML、jsonpickle 等反序列化风险。
- [Python SSTI](ssti/README.md) —— Jinja2、Mako、Tornado 模板注入。
- [Python 框架](framework/README.md) —— Flask、Django、FastAPI 等框架漏洞。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Airflow UI 元数据直写 link href 的伪协议存储型 XSS：provider 描述 RST 链接、Project-URL Documentation 与 Extra Links get_link 三处注入 javascript:，escape/Markup 只转义 HTML 不校验 scheme](web-python-airflow-metadata-href-javascript-scheme-stored-xss.md) | verified | high | 2026-12-13 |
| [Base64 解码服务解析差异：Python b64decode 在 `=` 处截断绕过白名单，shell base64 拼接后执行命令](web-python-base64-padding-parser-differential-command-injection.md) | verified | high | 2026-11-07 |
| [Bottle TEMPLATE_PATH 污染：把模板查找路径改为 /proc/self/ 后 template('environ') 读取进程环境变量](web-python-bottle-template-path-pollution-proc-environ-read.md) | verified | medium | 2026-12-10 |
| [ComfyUI-Impact-Pack /upload/temp 文件名目录穿越任意写：写 custom_nodes/git/__init__.py 或 ComfyUI-Manager 启动脚本实现 RCE（CVE-2024-21575）](web-python-comfyui-impact-pack-upload-filename-traversal-startup-rce.md) | verified | high | 2026-11-07 |
| [ComfyUI-Manager /manager/get_openart_auth 等接口未授权读写第三方凭据：明文返回 OpenArt/Matrix/YouML 密钥](web-python-comfyui-manager-unauth-thirdparty-credential-endpoints.md) | verified | high | 2026-11-06 |
| [ComfyUI-Manager 3.37 security_level=weak 放行高权限接口：上传 config.ini + git_url 克隆恶意节点 + reboot 触发 RCE（CVE-2025-67303）](web-python-comfyui-manager-weak-config-git-clone-reboot-rce.md) | verified | high | 2026-11-05 |
| [ComfyUI-Manager CRLF 注入 security_level=weak + reboot + git_url 安装恶意节点：克隆仓库的 install.py 在安装阶段执行 RCE](web-python-comfyui-manager-crlf-security-level-weaken-install-py-rce.md) | verified | high | 2026-11-06 |
| [ComfyUI-Manager CVE-2026-22777：ConfigParser CRLF 注入 git_exe 配置劫持 GitPython 触发 RCE](web-python-comfyui-manager-cve-2026-22777-configparser-crlf-git-exe-rce.md) | verified | high | 2026-11-06 |
| [ComfyUI-Manager QVD-2026-2759：/snapshot/restore 路径穿越 + userdata 写入恶意快照，重启恢复时安装远程仓库执行 install.py](web-python-comfyui-manager-snapshot-restore-path-traversal-qvd-2026-2759.md) | verified | medium | 2026-11-06 |
| [CVE-2020-11978 Apache Airflow 示例 DAG 命令注入：Web UI 直接触发 example_trigger_target_dag 并注入 dag_run.conf.message，BashOperator 模板拼接导致命令执行](web-python-airflow-cve-2020-11978-example-dag-dagrun-conf-command-injection.md) | verified | high | 2026-11-21 |
| [CVE-2023-25691 Apache Airflow Google Cloud SQL Provider：sql_proxy_version 未过滤拼进下载 URL，路径穿越从公开 GCS 桶取恶意 ELF 并以代理身份执行](web-python-airflow-cve-2023-25691-cloud-sql-proxy-version-url-path-traversal-rce.md) | verified | high | 2026-11-14 |
| [Directory Listing 泄露 Python 服务源码：上传接口保存名/路径可控，覆盖请求处理中动态 import 的模块文件（showDump.py 的同名函数）后访问对应接口，触发 import 执行任意 Python 代码拿反弹 shell](web-python-upload-overwrite-dynamic-import-module-rce.md) | verified | high | 2026-12-21 |
| [Django 登录接口对 base64 参数 eval 导致未授权 RCE（chkid/chkport）](web-python-django-login-eval-base64-user-input-rce.md) | verified | high | 2026-11-05 |
| [eval 双参数引号模板拼接：单字符参数补引号闭合，27 字符上限下用 Tab 代空格分段写 shell 脚本](web-python-eval-type-param-quote-break-chunked-script-rce.md) | verified | high | 2026-12-14 |
| [eval 解析 JSON 时的 f-string 注入：字符串值写成 f"...{__import__('os').system(...)}..." 不闭合引号即执行任意表达式（Python 3.6+）](web-python-eval-json-fstring-expression-injection.md) | verified | high | 2026-12-22 |
| [Flask /proxy SSRF 全字母黑名单：@0:8080 userinfo 改写主机 + 二次 URL 编码与二进制串绕过，JSON 对象 name 类型混淆后打 SQLite 注入](web-python-flask-ssrf-proxy-letters-blacklist-double-encode-json-dict-sqli.md) | verified | high | 2026-12-10 |
| [Flask config 对象污染：merge 写入 config.filename 导致任意文件读取](web-python-flask-config-object-pollution-filename-file-read.md) | verified | medium | 2026-11-06 |
| [Flask eval 字符黑名单下的 %c 字符串构造：eval 返回路径给 open() 读出任意文件](web-python-eval-percent-c-char-blacklist-file-read.md) | verified | high | 2026-12-13 |
| [Flask merge 原型链污染改写 jinja_env 定界符与 secret_key：flag 模板用 [# #] 时伪造会话读 flag](web-python-flask-merge-pollution-jinja-delimiter-secret-key.md) | verified | high | 2026-12-13 |
| [js2py CVE-2024-28397 沙盒逃逸：Object.getOwnPropertyNames 泄露 PyObjectWrapper，沿 __subclasses__ 找到 subprocess.Popen 执行命令](web-python-js2py-cve-2024-28397-pyobjectwrapper-subclasses-popen-escape.md) | verified | high | 2026-11-08 |
| [JSON Unicode 转义绕过前置 WAF：检查原文、json.loads 后还原敏感字符串](web-python-waf-json-unicode-escape-bypass.md) | verified | high | 2026-11-05 |
| [Jupyter Notebook 未授权访问：Terminal 直接执行任意命令](web-python-jupyter-notebook-unauth-terminal-rce.md) | verified | high | 2026-11-14 |
| [MLflow artifact_location 接受 file:// 任意本地目录：create_experiment 只拦 runs:/，create_run 自动派生 <run_id>/artifacts，upload-artifact 只校验相对路径并自动 mkdir，可向服务进程可写目录写入任意文件（CVE-2026-116692 链路上游）](web-python-mlflow-artifact-location-file-scheme-arbitrary-dir-write.md) | verified | high | 2026-12-25 |
| [pydash.set_ 反斜杠转义绕过「_.」过滤：__class__\\.__init__ 既避开字符串检查又按点分割进入 dunder 链](web-python-pydash-set-backslash-dot-path-escape-bypass.md) | verified | high | 2026-11-09 |
| [pydash.set_ 路径穿越导致 Python 类属性、模块全局与 Flask/Jinja 配置污染](web-python-pydash-set-attribute-path-pollution.md) | verified | high | 2026-11-05 |
| [Python eval/exec 拼接表达式注入：可控参数拼入待求值字符串，注释截断后缀执行任意表达式](web-python-eval-exec-concat-expression-injection.md) | verified | high | 2026-12-14 |
| [Python merge 污染模块全局 __file__：源码回显路由变任意文件读取](web-python-merge-globals-file-source-echo-arbitrary-read.md) | verified | medium | 2026-11-08 |
| [Python PIL/Pillow 按文件头把伪装 PNG 识别为 EPS 并调用 Ghostscript：借 CVE-2017-8291 dSAFER 绕过经图片上传实现命令执行（Image.open/load 触发 gs）](web-python-pil-pillow-eps-ghostscript-cve-2017-8291-upload-rce.md) | verified | medium | 2026-12-22 |
| [Python 代码执行 WAF 绕过：关键字拆分与动态属性构造](web-python-waf-bypass-dynamic-attribute-keyword-split.md) | verified | high | 2026-11-05 |
| [Python 代码执行 WAF 绕过：编码与 Unicode 归一化](web-python-waf-bypass-encoding-unicode-normalization.md) | verified | high | 2026-11-05 |
| [Python 原型链污染篡改 Werkzeug 错误页 description：经 __spec__ 取 sys.modules，全站错误页文案持久污染（该渲染点转义使 XSS 不成立）](web-python-prototype-pollution-werkzeug-errorpage-description-pollution.md) | verified | medium | 2026-12-13 |
| [Python 属性污染改 os.path.pardir：绕过 Jinja split_template_path 的 .. 检查读取模板目录外文件](web-python-attribute-pollution-ospath-pardir-jinja-traversal-bypass.md) | verified | medium | 2026-11-13 |
| [Python 标识符 NFKC 归一化：方法名折叠覆盖与兼容字符压缩长度](web-python-unicode-normalization-identifier-collision-length.md) | verified | high | 2026-11-05 |
| [Python 沙箱任意文件写逃逸：向 site-packages 写 .pth/sitecustomize.py，宿主解释器启动前自动执行](web-python-sandbox-site-packages-pth-sitecustomize-escape.md) | verified | high | 2026-11-06 |
| [Python 用 assert 实现的安全检查在 -O/PYTHONOPTIMIZE 下被剥除：错误凭据直接通过鉴权](web-python-assert-security-check-stripped-optimize-mode.md) | verified | high | 2026-12-13 |
| [Python 类属性污染：__class__.__base__ 注入 execute_method 经 eval 执行](web-python-class-pollution-execute-method-eval.md) | verified | medium | 2026-11-06 |
| [Python 运行时函数劫持：用 types.CodeType 替换 __code__](web-python-codetype-function-code-hijack.md) | verified | high | 2026-11-05 |
| [Python 递归 merge 属性污染：config.filename 改为 /flag 后任意文件读取](web-python-recursive-merge-config-filename-arbitrary-read.md) | verified | high | 2026-11-06 |
| [Python 递归合并污染函数 __kwdefaults__：篡改关键字默认参数伪造返回值绕过业务校验](web-python-recursive-merge-function-kwdefaults-pollution.md) | verified | high | 2026-12-13 |
| [Python 递归合并类污染：__class__.__base__ 改类属性与 __init__.__globals__ 篡改全局（提权/SECRET_KEY/RCE）](web-python-recursive-merge-class-pollution-globals-rce.md) | verified | high | 2026-11-05 |
| [re.match 关键词黑名单未开 DOTALL：换行把 union/select 放到第二行即绕过（对比 re.search）](web-python-regex-match-newline-blacklist-bypass.md) | verified | high | 2026-12-13 |
| [Searchor 2.4.0 eval 注入：engine/query 拼进 eval 的 search() 调用，闭合单引号后加 __import__('os').system() 即可未授权 RCE（2.4.2 修复）](web-python-searchor-eval-engine-query-import-os-system-rce.md) | verified | high | 2026-11-13 |
| [tempfile.NamedTemporaryFile 的 prefix/suffix 不做路径过滤：用户可控前缀用 /../ 把临时文件写到任意目录](web-python-tempfile-prefix-suffix-path-traversal.md) | verified | medium | 2026-12-13 |
| [上传目录穿越写 .pth 到 site-packages：任意 Python 启动即执行](web-python-upload-traversal-pth-sitepackages-rce.md) | verified | high | 2026-11-06 |
| [先 HTML 转义再 NFKC 归一化：﹤/﹥ 兼容字符在转义后被还原成 < >，绕过 XSS 过滤](web-python-nfkc-after-escape-html-compat-char-xss.md) | verified | low | 2026-12-13 |
| [在线 Python 教学沙箱只让改函数签名：把表达式写进默认参数，def 定义期求值即执行任意代码](web-python-function-signature-default-arg-def-time-rce.md) | verified | high | 2026-12-20 |
| [递归 merge 把伪造 session 并入对象：经 __init__.__globals__ 改写模块全局，再拼接进 render_template_string 触发 SSTI](web-python-flask-merge-session-globals-template-string-ssti.md) | verified | medium | 2026-12-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
