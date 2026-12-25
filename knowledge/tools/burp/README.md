# Burp Suite

## 这层是什么

插件、拦截、扫描与扩展。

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
| [autoDecoder + Flask 中间层 + Sekiro 浏览器 JSRPC：不还原前端 AES 算法，运行时调用页面加解密函数实现 Burp 请求/响应透明加解密](tools-burp-autodecoder-flask-sekiro-jsrpc-body-encrypt-decrypt.md) | verified | high | 2026-11-11 |
| [autoDecoder 内置加解密主体 + 正则提取：表单与 JSON 两种密文载体的配置差异，覆盖固定 AES key、服务端下发不变 key、RSA 公钥单向加密三类登录爆破](tools-burp-autodecoder-builtin-regex-form-json-rsa-login.md) | verified | high | 2026-11-08 |
| [autoDecoder 接口加密与 captcha-killer-modified 双插件串联：Pitchfork 按扩展生成验证码、按脚本实时 md5 加密口令爆破加密登录口](tools-burp-autodecoder-captcha-killer-pitchfork-encrypted-bruteforce.md) | verified | medium | 2026-11-09 |
| [autoDecoder 接口加解密通道接本地 Flask 重算防重放签名头：逆向前端 Timestamp/NonceStr/Signature 三元组后 Repeater/Intruder 自动改包](tools-burp-autodecoder-header-antireplay-sign-resign.md) | verified | high | 2026-12-13 |
| [autoDecoder 自定义加解密脚本：Flask /encode /decode 接口、bytes/str 与 Base64 编码、PKCS 填充及 JSON 字段处理](tools-burp-autodecoder-flask-custom-encrypt-decrypt-script.md) | verified | high | 2026-11-07 |
| [Autorize 双账号越权检测：把高权请求的认证头替换为低权账号重放，按状态码与响应长度对比判定](tools-burp-autorize-low-priv-cookie-idor-compare.md) | verified | medium | 2026-11-17 |
| [Burp Auth Analyzer 魔改支持跨站越权：按修改后的 Host 头 buildHttpService 重建 IHttpService 再 makeHttpRequest](tools-burp-auth-analyzer-plus-cross-site-authz.md) | verified | high | 2026-11-14 |
| [Burp Compare Site Maps 双账号越权排查：高权/低权账号分别浏览录制站点地图后对比差异，定位权限控制缺失的页面](tools-burp-compare-site-maps-two-account-authz-diff.md) | verified | medium | 2026-12-21 |
| [Burp CSRF Token Tracker 自动同步参数 Token：首次重放必须携带有效未用 Token，之后可连续爆破](tools-burp-csrf-token-tracker-auto-update-bruteforce.md) | verified | high | 2026-11-15 |
| [Burp HaE 自定义正则被动标记与提取流量中的云 AccessKey/敏感字段：提取分组必须加括号、scope/exclude 配置与 20+ 厂商 AK 正则集](tools-burp-hae-regex-accesskey-sensitive-highlight.md) | verified | medium | 2026-11-11 |
| [Burp Jython 插件按域名/路径丢弃请求（Request Dropper）：IHttpListener 过滤 + ITab 配置面板 + 空请求替换](tools-burp-jython-request-dropper-http-listener.md) | verified | high | 2026-11-09 |
| [Burp Montoya API 自研扩展最小骨架：BurpExtension 初始化、Suite Tab 注册与 ContextMenuItemsProvider 右键菜单](tools-burp-montoya-extension-skeleton-suite-tab-context-menu.md) | verified | high | 2026-11-08 |
| [Burp Non-HTTP Extension + Proxifier HTTP 隧道：把 App 的非 HTTP TCP 流量接进 Burp 拦截、改包与重放](tools-burp-non-http-extension-proxifier-tcp-intercept.md) | verified | high | 2026-11-18 |
| [Burp Repeater 当 socket.io (Engine.IO polling) 客户端：sid 绑定会话（无效请求 400 Session ID unknown 即杀会话）+ `<长度>:<载荷>` 帧，用宏取新 sid + Check session is valid 会话规则自动回填 sid/Cookie](tools-burp-socketio-polling-repeater-macro-session-rule-sid.md) | verified | high | 2026-12-20 |
| [Burp Sequencer 会话令牌随机性测试：清除 Cookie 重新认证取 Set-Cookie 响应送入 Sequencer，约 10000 次采样判断 token 可预测性](tools-burp-sequencer-session-token-randomness-test.md) | verified | medium | 2026-12-21 |
| [Burp SignMe 插件用 GraalVM JS 规则重算 Hash 签名与时间戳：把「签名错误」的支付接口变成可改包可爆破的明文接口](tools-burp-signme-graalvm-js-rule-hash-sign-replay.md) | verified | high | 2026-11-08 |
| [Burp 代理检测与指纹消除：http://burp/favicon.ico 跨域 img onload 探测，及删 favicon/代理例外/关闭 Web 接口三种规避](tools-burp-favicon-proxy-detection-removal.md) | verified | high | 2026-11-09 |
| [Burp 宏 + Custom Parameter Handler：验证码接口明文返回 returnCode+uuid 时自动回填 JSON 登录包，实现带验证码的密码爆破](tools-burp-macro-cph-captcha-uuid-json-bruteforce.md) | verified | high | 2026-12-13 |
| [Burp 宏 + Session Handling Rule 刷新一次性 CSRF Token：先 GET 取 token 再自动回填业务请求参数](tools-burp-macro-session-rule-refresh-onetime-csrf-token.md) | verified | high | 2026-11-15 |
| [Burp 宏 + Token Extractor 刷新请求头 Token：JSON 接口下发 accessToken 时自动替换头值后爆破登录](tools-burp-token-extractor-header-token-refresh.md) | verified | high | 2026-11-15 |
| [Burp 特征对抗：报错页、Sec-WebSocket-Extensions 缺失与 JA3 TLS 指纹的消除/伪装](tools-burp-errorpage-websocket-ja3-fingerprint-evasion.md) | verified | high | 2026-12-10 |
| [BurpCrypto ExecJs 搭配 webpack/ESM 产物抠取 md5 函数：按 import 别名定位 export 真名，逐请求重算签名并整体构造请求体](tools-burp-burpcrypto-execjs-webpack-md5-function-extract-sign.md) | verified | high | 2026-11-10 |
| [Burpy + execjs 自动重签前端加签接口：_msgid UUID 重生成与 MD5 排序签名回填双重编码 body](tools-burp-burpy-execjs-sign-resign-msgid.md) | verified | medium | 2026-11-14 |
| [Burpy：Burp 经 PyRO 调用 Python 脚本自动加解密请求/响应（Burpy 类接口与三个常见报错）](tools-burp-burpy-pyro-python-auto-encrypt-decrypt.md) | verified | high | 2026-11-07 |
| [Galaxy + JsRpc 透明加解密与动态签名：Burp hook 自动改包重放](tools-burp-galaxy-jsrpc-auto-encrypt-decrypt-sign.md) | verified | high | 2026-11-08 |
| [Galaxy Montoya HttpHook 四段拦截 + 动态密钥捕获：/api/getSecret 响应解析后自动加解密](tools-burp-galaxy-http-hook-dynamic-key-capture.md) | verified | high | 2026-11-08 |
| [Hermes Agent 接入 Burp MCP：WSL 端口桥接、Origin 403 与异步 SSE 排障](tools-burp-hermes-mcp-wsl-sse-integration.md) | verified | high | 2026-11-05 |
| [JS Hook + 本地 Bridge + Burp 扩展：不还原算法直接加解密 Web 流量](tools-burp-js-hook-bridge-traffic-encrypt-decrypt.md) | verified | high | 2026-11-06 |
| [jsEncrypter 自定义 AES 模块：扣 crypto-js 加密函数，用 PhantomJS 为 Burp Intruder 实时加密登录口令](tools-burp-jsencrypter-aes-ecb-phantomjs-intruder-encrypt.md) | verified | high | 2026-11-17 |
| [mitmdump addon 断点调试：用 Python 启动器内嵌调用 mitmdump([...]) 启动，-s 脚本即可在 IDE 下断点](tools-burp-mitmdump-addon-launcher-breakpoint-debug.md) | verified | high | 2026-11-12 |
| [mitmproxy 上下游双代理链把 AES-CBC 加密接口还原成明文，再用 Yakit 热加载 codec.AESCBCEncryptWithPKCS7Padding + x"{{payload(phone)}}" fuzztag 批量加密字典爆破手机号](tools-burp-mitmproxy-dual-chain-aes-cbc-yakit-hotload-phone-bruteforce.md) | verified | high | 2026-11-09 |
| [OneScan 递归目录扫描 + 代理被动流量：逐层拼接字典并把扫描 GET 改造成 POST，配合摘头/替头批量初筛未授权与越权](tools-burp-onescan-recursive-dir-scan-proxy-unauth-screen.md) | verified | high | 2026-11-08 |
| [三段式分段混合加密（MD5 校验段+DES-ECB 密文段+RSA 包裹密钥段，0x1d 分隔）逆向与自研 Burp 扩展透明加解密](tools-burp-segmented-md5-des-rsa-encryptdata-java-extension.md) | verified | high | 2026-11-14 |
| [前端 JS 断点还原 URL 参数签名（排序+固定盐 MD5）并写自研 Burp 扩展逐请求重算 api_sign](tools-burp-js-debug-sign-reverse-java-extension-resign.md) | verified | high | 2026-11-14 |
| [加密 API 测试代理链：上下游 mitmproxy 透明解密/重签，绕过防重放与 AES 参数加密](tools-burp-encrypted-api-proxy-decrypt-resign.md) | verified | high | 2026-11-06 |
| [加密/自定义包装 body 的 Burp+xray 联动扫描：autoDecoder 解密并改写成纯 JSON 交给 xray，burp2 还原包装并重加密后发给服务端](tools-burp-autodecoder-xray-encrypted-body-adapter-scan.md) | verified | high | 2026-11-13 |
| [加密接口测试 Burp 插件：基于 chunked-coding-converter 的 Transfer.encoding 统一做 AES 加密 + RSA 私钥签名，xray 联动时按段切换 Content-Type](tools-burp-chunked-converter-aes-rsa-sign-xray-content-type.md) | verified | high | 2026-11-16 |
| [本地安全控件提供加解密 HTTP 接口时：抓 loopback 定位 encrypt/decrypt 服务，Burp 解密标签 + mitmproxy 上游加密实现明文改包](tools-burp-local-security-control-encrypt-decrypt-plaintext-proxy.md) | verified | medium | 2026-12-13 |
| [自研 Burp Montoya + PyRO 桥接插件：ProxyRequestHandler 拦截加解密 + watchdog 热加载 Python + config 分项目](tools-burp-montoya-pyro-python-hot-reload-bridge.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
