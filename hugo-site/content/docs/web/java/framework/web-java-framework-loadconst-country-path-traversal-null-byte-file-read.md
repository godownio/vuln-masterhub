---
id: web-java-framework-loadconst-country-path-traversal-null-byte-file-read
title: Java 展现框架 loadConst 接口路径穿越：country 参数拼入 i18n 资源文件名，../ 穿越 + %00 截断 .properties 后缀读取任意文件（旧 JDK NUL 截断）
type: scenario
domain: web
path: web/java/framework
technique: locale-country-param-i18n-properties-path-traversal-null-byte-read
tags:
- java
- web-framework
- path-traversal
- arbitrary-file-read
- null-byte
- locale
- i18n
- resource-bundle
- input-validation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1476
  verified_at: '2026-12-21T15:15:31+08:00'
  notes: 已对照原文核对：.d Servlet 映射与 ActionHandler.invokeAction 拆 controller/action、doLoadConst 取 language/country 经 LocaleHelper.getLocale 调 new Locale 并缓存、getConstByteArray 走 ResourceManager.getBundle 与 createBundle 拼 i18n/<baseName>_<lang>_<country>.properties（!exists 时回退 i18n/<baseName>.properties）、PropertyResourceBundle 逐条输出 var key="value"; 并以 application/octet-stream/const.js 返回、原文 country=CN/../../...%00 构造请求均与原文源码一致；框架/厂商/作者标识已匿名为占位符（卡内无产品名）；NUL 截断与 Locale country 大写化为提炼者本机补充分析（原文未提 JDK 版本，PoC 中 JDK 版本边界以本机实测为准）；原文未给受影响版本，未设 affected_versions；dedup=new
url: /docs/web/java/framework/web-java-framework-loadconst-country-path-traversal-null-byte-file-read/
draft: false
kb_aliases:
- loadConst 路径穿越
- language/country 参数路径穿越
- i18n properties 资源路径穿越
- '%00 截断 .properties 后缀'
- Java Locale 参数任意文件读取
- country 参数目录遍历读文件
- const.js 任意文件读取
---

## 一句话结论

某商业 Java Web 展现框架的国际化常量接口（`<controller>.loadConst.d?language=<l>&country=<c>`）把请求参数 `language`/`country` 直接 `new Locale(language, country)` 并拼进资源文件名 `i18n/<baseName>_<language>_<country>.properties`，没有任何字符过滤；攻击者在 `country` 里注入 `../` 穿越目录，再在末尾加 `%00` 让旧版 JDK 在 NUL 处截断路径、丢弃追加的 `.properties` 后缀，即可把任意文件当资源文件读取并随 `const.js` 响应返回（原文给出构造请求）。

## 原理

- **入口**：`.d` 后缀由框架 Servlet 映射处理；`ActionHandler.invokeAction` 按 servletPath 拆名：最后一个点后为扩展名（`d`），再往前的点拆出 `controllerName.actionName`（如 `<controller>.loadConst` → 控制器 + action `loadConst`），反射调用对应 `do<Action>` 方法。
- **业务**：`doLoadConst` 用请求参数 `language`、`country` 调 `LocaleHelper.getLocale(language, country)`（内部 `new Locale(language, country)`，并按 `language_country` 缓存），再 `getConstByteArray(locale)` → `ResourceManager.getBundle("<baseName>", locale)`。
- **路径拼接（sink）**：`ResourceManager.createBundle` 里 `path = "i18n" + "/" + baseName + "_" + locale.getLanguage() + "_" + locale.getCountry() + ".properties"`，交给 `FileLoader.setFile(path)`；`!loader.exists()` 时回退到 `i18n/<baseName>.properties`，否则 `getInputStream()` 读文件 → `PropertyResourceBundle(in)`。`language`/`country` 上没有 `../` 过滤或白名单，`country=CN/../../...` 拼出的路径直接离开 `i18n` 目录。
- **为什么加 `%00`**：路径尾部会被追加 `.properties`，直接穿越读不到真实文件。JDK 7 及更早的 `File`/本机 `stat`/`open` 在路径中的 NUL 字节处截断，`...txt\0.properties` 被当作 `...txt` 处理，`exists()` 返回 true 且能打开（本机 JDK 7u21 实测；JDK 8u20 起对含 `\0` 的路径抛 `Invalid file path`）。
- **Locale 大小写规范化**：JDK 的 `new Locale(language, country)` 会把 country 整体 `toUpperCase()`、language 转小写，因此 `country` 中注入的目录段与文件名都会变成大写；Linux 大小写敏感需目标文件为大写名，Windows 不区分大小写可直接命中。
- **回显**：读到的文件被 `PropertyResourceBundle` 按 `.properties` 解析，逐条写成 `var <key>="<escapeJavaScript(value)>";` 的 JS 常量，以 `application/octet-stream`（`const.js`）返回——内容对攻击者可见（按 `=`/`:` 切分成 key/value，无分隔符的行成为空值 key，非 ASCII 字符受 properties 的 ISO-8859-1 读取影响）。

## 触发条件

- 目标为使用该框架的应用，`.d` Servlet 映射启用且 `loadConst` action 可访问（原文 PoC 未携带任何认证信息）。
- 应用代码为 `createBundle` 直接拼接 `locale.getCountry()` 的版本（原文审计对象为 V5 代产品）。
- 服务运行在 JDK 7 及更早版本，文件路径中的 NUL 字节会被本机层截断（JDK 8 起报错）。
- 攻击者可控制 `language`/`country` 查询参数。

## 利用步骤

1. 确认入口：`/<app>/<fw>/<controller>.loadConst.d?language=zh&country=CN`。
2. 估算目录深度：路径形如 `i18n/<baseName>_<language>_<country>.properties`，在 `country` 中从 `CN/` 起补足 `../` 穿越到目标目录。
3. 在末尾给出目标文件路径并追加 URL 编码的 NUL（`%00`）截断 `.properties`。
4. 按 `Locale` 大写化规则处理目标文件名（Linux 上要写成大写形式）。
5. 发送 GET，从返回的 `const.js`（`var ...="...";` 行）中读取文件内容。

## PoC

```http
GET /<app>/<fw>/<controller>.loadConst.d?language=zh&country=CN/../../../../../../../../../../../../../../aaacasdsd.txt%00 HTTP/1.1
Host: target:8080
Accept: */*
Connection: close
```

（原文 PoC 的示例应用路径与控制器名已脱敏为占位符；原文示例文件名为小写，实际受 `Locale.getCountry()` 大写化影响，Linux 上需为大写文件名如 `AAACASDSD.TXT`。）

NUL 截断行为的最小验证（本机 JDK 7u21；JDK 8u20+ 均抛异常）：

```java
new java.io.File("i18n/x.txt\u0000.properties").exists();           // JDK7u21: true  (截断为 i18n/x.txt)
new java.io.FileInputStream("i18n/x.txt\u0000.properties");          // JDK7u21: 可读
new java.io.File("i18n/x.txt\u0000.properties").getCanonicalPath();  // JDK8u20+: IOException: Invalid file path
```

## 变体与关联

- 同 sink 家族：把用户输入拼进资源/配置/模板文件路径的 Java 框架接口（`i18n`、`messages_xx.properties` 等）都可尝试 `../` 加 `%00` 截断后缀（依赖旧 JDK）。
- `language` 与 `country` 都可控，穿越段可放在任一参数中；拼接里 `_` 与 `.properties` 后缀的位置决定截断方式。
- 与 web/java/framework 下 Mojarra JSF 资源路径穿越（CVE-2013-3827）、Spring Cloud Config 路径穿越（CVE-2020-5405/CVE-2020-5410）、spring-boot-actuator-logview（CVE-2021-21234）等同族，都是未校验参数直拼文件路径。
- 缓存：同一 `language_country` 结果会缓存在 `constMap`，重复请求不重复读盘。
- 边界：JDK 8 起含 NUL 的路径直接报错无法利用；若 FileLoader 对路径做了归一化/白名单或 locale 参数经过校验则链不成立；原文只给出构造请求，未附响应截图。

## 检测与防御

- 防御：不要把 locale 等用户输入直接拼进文件路径；对 `language`/`country` 做 `^[a-zA-Z]{2}$` 白名单；升级 JDK 8 及以上。
- 检测：访问日志中 `country`/`language` 含 `../`、`%00`/`\0` 或带文件扩展名的请求；`loadConst.d` 出现非 `xx_YY` 形态参数的高频请求。
- 排查：审计同类资源加载代码是否以 `locale.getLanguage()/getCountry()` 拼文件路径。
