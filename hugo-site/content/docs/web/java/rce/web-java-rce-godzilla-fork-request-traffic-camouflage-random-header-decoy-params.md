---
id: web-java-rce-godzilla-fork-request-traffic-camouflage-random-header-decoy-params
title: 哥斯拉二开请求流量伪装：客户端随机 UA/Accept、去掉 Cookie 拼接尾分号、在 POST 请求体（pass 参数前后）追加图片/JS 诱饵参数，弱化固定请求指纹
type: scenario
domain: web
path: web/java/rce
technique: godzilla-fork-request-traffic-camouflage-random-header-decoy-params
tags:
- java
- jsp
- webshell
- godzilla
- traffic-evasion
- waf-bypass
- ids
- evasion
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1061
  verified_at: '2026-12-11T04:36:17+08:00'
  notes: 已对照原文与全部15张图核对：固定UA/Accept(图05/08)、两次连接UA/Accept随机变化(图06-07)、Cookie拼接尾分号源码(图10)与请求Cookie尾分号(图08)、cookie生成格式源码、诱饵参数迭代(图12-14)与findStr截取(图15)、EKP百度分享页响应var Re5595c_config(图16)。已修正卡片将诱饵参数误写为追加在POST URL：原文实际修改leftTextArea/rightTextArea请求体前后缀，抓包请求行无查询串、诱饵在请求体内(图14)，同步修正标题/一句话结论/原理/PoC/检测描述；staging草稿已同步。dedup首选仅本卡自身，与伪404 findStr卡为请求侧vs响应侧互补，理由成立；dup-scan未涉及本卡。原文未给受影响版本，affected_versions未设置正确
url: /docs/web/java/rce/web-java-rce-godzilla-fork-request-traffic-camouflage-random-header-decoy-params/
draft: false
kb_aliases:
- 哥斯拉请求流量伪装
- 随机 UA 规避 webshell 检测
- 诱饵参数 webshell
- Cookie 尾分号指纹
- Godzilla 二开请求头
---

## 一句话结论

标准哥斯拉客户端的请求指纹高度固定：每次连接使用同一组 User-Agent/Accept、Cookie 由代码按 `name=value;` 拼接而在行尾多一个分号、请求体是固定参数名的长 Base64；对客户端二开，把 UA/Accept 改为从常见浏览器字符串池随机取值、去掉 Cookie 行尾分号、把请求体前后缀文本区（left/right，原文为 POST 体而非 URL）改为 `image=<时间戳>.jpg&`、`&source=loader.js` 这类仿前端资源加载的诱饵参数，可在 AES 协议与连接功能完全不变的前提下打散请求侧静态特征，降低被基于固定头/固定参数格式签名的 webshell 流量检测命中的概率。

## 原理

- **固定特征的来源**：`ShellSetting.initAddShellValue` 负责初始化请求头文本区（默认写死一组 Firefox/84 的 UA/Accept/Accept-Language）与请求体前后缀文本区；Cookie 在发送前由 CookieManager 遍历 cookie store、按固定格式字符串拼接（每个 `name=value;`，所以行尾始终多一个分号）。这些确定性产物加上 `pass=<Base64(AES(...))>` 的单参数请求体，构成稳定的请求侧指纹。
- **随机头为什么有效**：签名/规则检测通常匹配具体 UA+Accept 组合或“每次都相同”的统计特征；改为每次连接从常见浏览器 UA 池与 Accept 池随机取值后，同一木马连续两次连接的头部不再一致（原文抓包对比两次连接 UA/Accept 均变化），固定串匹配失效。
- **诱饵参数为什么有效**：客户端把 `leftTextArea`/`rightTextArea`（请求体前缀/后缀）改为诱饵参数，最终请求体形如 `image=1741155329774.jpg&a=<Base64(AES(...))>&source=loader.js`——服务端只从请求体中读取配置的 `pass` 参数（本例 `a`），前后缀不参与协议解析，可随意追加；这样 POST 体在流量侧更像页面在提交图片/JS 资源加载参数，而不是“动态页 + 单参数长 Base64”的典型管理流量。原文抓包中请求行始终是 `POST /test/index.jsp`，URL 不带查询串，诱饵全部位于请求体。注意参数拼接必须满足 `&` 分隔与 `参数名=值` 成对，原文迭代两次才成功（先漏 `&`、后只拼了裸文件名，最终改为 `source=loader.js` 形式）。
- **边界**：只改变请求外观，AES 密文、参数值的高熵/长度、首包大后续包小的会话行为仍在；Cookie 头、头顺序等仍可能与真实浏览器不一致（头顺序问题另见既有卡）。响应侧同样需要配合伪装，见关联的伪页面/自定义标记卡与 EKP 解密卡。

## 触发条件

- 使用或可二开 Godzilla_ekp 类分支客户端（能反编译 jar、重新编译并生成配套 JSP 马）。
- 目标存在可写入的 JSP WebShell；目标检测设备依赖请求侧固定特征（固定 UA/Accept、固定 Cookie 形态、固定参数名）而非行为建模。
- 允许客户端与目标之间用代理抓包验证（原文用 Burp 8888 代理观察请求变化）。

## 利用步骤

1. 反编译 Godzilla_ekp jar 并在 IDE 中建工程引入依赖（原文 JDK 1.8 环境）。
2. 改 `initAddShellValue`：准备常见浏览器 UA 数组与 Accept 数组，每次初始化随机取一组写入 headers 文本区；Accept-Language 可保持常见值。
3. 改 Cookie 拼接格式：把遍历 cookie store 时的 `name=value;` 模板去掉行尾 `;`，消除固定尾分号。
4. 把请求体前后缀文本区（left/right）改为诱饵参数，如 `image=<当前时间戳>.jpg&` 与 `&source=loader.js`，保证 `&` 与 `参数名=` 完整成对。
5. 重新编译客户端，生成/连接 JSP 马；用代理抓两次连接，确认 UA/Accept 每次不同、Cookie 无尾分号、请求体带图片/JS 诱饵参数，且客户端仍能正常回显命令。
6. 按需叠加响应侧伪装（伪 HTML/伪 404/WAF 页面 + 自定义 findStr 标记）与载荷层混淆，形成完整规避链。

## PoC

```text
# 修改后客户端发出的请求（示意；原文实测连接成功）
POST /test/index.jsp HTTP/1.1
User-Agent: <每次从常见浏览器 UA 池随机>
Cookie: JSESSIONID=<无行尾分号>
Accept: <每次从 Accept 池随机>
Content-Type: application/x-www-form-urlencoded

image=1741155329774.jpg&a=<Base64(AES(命令))>&source=loader.js
```

对照：未修改时两次连接 UA/Accept 完全相同、Cookie 行尾带 `;`、请求体只有单参数 `a=<Base64>` 无诱饵参数。

## 变体与关联

- 响应侧伪装（同一 EKP 分支路线，互补）：[[web-java-rce-godzilla-jsp-404-fake-response-findstr-custom-marker]]（伪 404 页 + 客户端 `findStr` 换自定义前后缀，抹掉 md5 前后 16 位）、[[defense-forensics-godzilla-ekp-jsp-traffic-decode]]（EKP 响应用 `var Re<md5(pass+key)[:5]>_config` 包裹密文，以及双 Base64 请求格式的解密视角）。
- 头顺序仍是特征：[[pentest-c2-godzilla-okhttp-header-order-host-fingerprint-evasion]]（`HttpURLConnection` 无法控制头顺序，需换 OkHttp 并按浏览器顺序 addHeader）；随机 UA/Accept 不能解决头顺序指纹，两者应叠加使用。
- 载荷/协议层混淆：[[web-java-rce-jsp-webshell-orderclassloaders-uuencode-traffic-evasion]]（uuencode/字符替换/伪 zip 响应）、[[web-php-rce-godzilla-railfence-custom-cryption-traffic]]（自定义 Cryption）。
- 边界：检测设备若做参数形状、会话行为与响应结构分析，仅靠请求侧随机化不足以规避；`xc`/`pass` 静态仍是离线解密的前提。

## 检测与防御

- 检测：同一 JSP/JSPX 被 POST 且参数值呈长 Base64/高熵；UA、Accept 在会话间跳变且与站点整体分布不符（或与其余头顺序、Cookie 形态矛盾）；POST 体同时出现 `image=*.jpg`、`source=*.js` 等资源名参数与长 Base64 参数；Cookie 缺少内容管理系统常见的尾分号或与该站点 cookie 形态不符；结合响应结构（HTTP 200/404 但正文含长 Base64 与脚本变量）与文件侧 `String xc=`、`pass=`、`ClassLoader#defineClass` 联合判断。
- 防御：检测规则不要绑定固定 UA/固定参数名，改用协议形状与行为基线（首包体积、重复连接模式、参数熵）；限制 JSP 写入与执行、修复上传入口；文件完整性校验；拿到马样本后离线解密流量、还原攻击链。
