---
id: tools-burp-jsencrypter-aes-ecb-phantomjs-intruder-encrypt
title: jsEncrypter 自定义 AES 模块：扣 crypto-js 加密函数，用 PhantomJS 为 Burp Intruder 实时加密登录口令
type: scenario
domain: tools
path: tools/burp
technique: burp-jsencrypter-aes-ecb-phantomjs-intruder-payload
tags:
- burp
- intruder
- jsencrypter
- phantomjs
- crypto-js
- aes
- ecb
- frontend-encryption
- bruteforce
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V895
  verified_at: '2026-11-17T08:08:44+08:00'
  notes: 已对照原文与 24 张图核对：图09 证实 key=CryptoJS.enc.Utf8.parse("o7H8uIM2O5qv65l2")、AES ECB、Pkcs7、toString 输出，与卡一致；图11 证实 test/TestScript/AES 下 crypto-js.js+jsEncrypter_aes.js；图12 证实 jsEncrypt 用同 key/mode/padding 且 new_payload=encrypted.toString()（原文注释曾用 ciphertext.toString()，截图中已改）；图13 证实 123456→s2ypDtQpq5F/4xvZUu9HxA== 与服务端密文一致，流程完整可用。图16-24 的 Shiro 部分（rememberMe=deleteMe→默认 key→内存马→蚁剑 CUSTOM+ver 参数）与库内 Shiro-550 卡同链，worker 跳过成立。未复跑；原文无受影响版本。
url: /docs/tools/burp/tools-burp-jsencrypter-aes-ecb-phantomjs-intruder-encrypt/
draft: false
kb_aliases:
- jsEncrypter AES 模块
- Burp 插件前端加密
- PhantomJS 加密服务
- CryptoJS AES ECB 爆破
- 登录参数前端加密
- jsEncrypter_aes.js
---

## 一句话结论

当登录接口的用户名/口令由前端 JS 用 CryptoJS AES-ECB（硬编码密钥、PKCS7、Base64 输出）加密时，可在 jsEncrypter 插件中新增 AES 模块：复制 crypto-js.js 依赖、在 jsEncrypter_aes.js 的服务端 `jsEncrypt()` 中用相同 key/mode/padding 加密，PhantomJS 在本地 1664 端口提供加密服务，Burp Intruder 即可把字典明文实时替换为合法密文进行口令爆破。

## 原理

- 前端加密的 key、模式、填充、输出编码全部存在于浏览器 JS 中（本例 `CryptoJS.enc.Utf8.parse("o7H8uIM2O5qv65l2")`、`CryptoJS.mode.ECB`、`CryptoJS.pad.Pkcs7`、`encrypted.toString()` 输出 Base64，无 IV），因此可以完全复现为本地加密服务。
- jsEncrypter 是 Burp Intruder 的 payload 处理器：Intruder 每个请求把占位符明文 POST 给本地 PhantomJS 服务，插件在 JS 里调用目标站点同一套加密函数，返回密文写回请求。
- 插件自带 sha256/sha1/md5/RSA 等模块模板，但没有 AES：新建 `AES/` 目录并放入 `crypto-js.js`（从 sha256 模块复制）与自定义 `jsEncrypter_aes.js`，后者用 `phantom.injectJs` 加载依赖并实现 `jsEncrypt(payload)`。
- 加密结果与浏览器抓包一致（`123456` → `s2ypDtQpq5F/4xvZUu9HxA==`），说明算法、key、填充、编码全部对齐后，爆破流量与服务端预期格式无差别。
- 本质：前端加密只是提高抓包阅读成本，不是访问控制；服务端仍必须做限速、锁定与验证码校验。

## 触发条件

- 登录/查询接口的参数由前端 JS 加密，且能从 F12 或源码中定位加密函数与密钥。
- 本地能运行 PhantomJS（若插件版本改用其它运行时则相应替换），Burp 装有 jsEncrypter。
- 服务端未对失败次数、频率、验证码或 IP 做有效限制（否则只能做低速/分布式测试）。

## 利用步骤

1. Burp 抓登录包，确认参数被加密（如 `username=...&password=s2ypDtQpq5F/4xvZUu9HxA==`）。
2. F12 全局搜索 `crypt`、`username`、`password`、`AES`、`encrypt`，定位加密函数，记录 key、模式（ECB/CBC）、填充（Pkcs7）、输出（Base64/Hex）及是否有 IV。
3. 在 jsEncrypter 的 `test/TestScript/` 下新建 `AES/`，复制 `crypto-js.js`，按模板复制 `jsEncrypter_aes.js`。
4. 在 `jsEncrypter_aes.js` 顶部 `phantom.injectJs('crypto-js.js')`，在 `jsEncrypt(payload)` 内实现：
   `var key=CryptoJS.enc.Utf8.parse("<key>");`
   `var encrypted=CryptoJS.AES.encrypt(CryptoJS.enc.Utf8.parse(payload), key, {mode:CryptoJS.mode.ECB,padding:CryptoJS.pad.Pkcs7});`
   `new_payload=encrypted.toString(); return new_payload;`
5. 命令行运行 `phantomjs.exe jsEncrypter_aes.js`，确认监听 `127.0.0.1:1664`。
6. Burp 的 jsEncrypter 标签填 Host `127.0.0.1`、Port `1664`，Connect 后点 Test，用明文 `123456` 验证输出与浏览器一致。
7. Intruder 的 payload 处理选 jsEncrypter，加载用户名字典/口令字典，开始爆破；按响应长度/关键字筛选成功登录。
8. 若目标使用 CBC，需同时复现 IV（固定或随机、是否随包传输）；若输出为 Hex 或大写，按 `encrypted.ciphertext.toString()` 等对应写法调整。

## PoC

`jsEncrypter_aes.js` 核心：

```javascript
var fs = require('fs');
var webserver = require('webserver');
server = webserver.create();
var host = '127.0.0.1';
var port = '1664';
phantom.injectJs('crypto-js.js');

function jsEncrypt(burp_payload){
    var new_payload;
    const key = CryptoJS.enc.Utf8.parse("o7H8uIM2O5qv65l2"); // 16位
    const srcs = CryptoJS.enc.Utf8.parse(burp_payload);
    encrypted = CryptoJS.AES.encrypt(srcs, key, {
        mode: CryptoJS.mode.ECB,
        padding: CryptoJS.pad.Pkcs7
    });
    new_payload = encrypted.toString(); // Base64 输出
    return new_payload;
}
// server.listen(host+':'+port, ...) 接收 POST 的 payload 字段并返回密文
```

测试对照：`123456` 加密后应为 `s2ypDtQpq5F/4xvZUu9HxA==`（与抓包一致）。

## 变体与关联

- 变体：CBC 模式需同步 IV；`ciphertext.toString()` 输出 Hex；`CryptoJS.enc.Base64.stringify(encrypted.ciphertext)` 指定编码。
- 变体：除 jsEncrypter 外，可用 autoDecoder/Burpy/Pyro 等插件把加密步骤挂到请求链，见 [[tools-burp-autodecoder-captcha-killer-pitchfork-encrypted-bruteforce]]、[[tools-burp-burpy-pyro-python-auto-encrypt-decrypt]]。
- 关联：前端加密逆向定位与扣函数方法见 [[code-analysis-reverse-frontend-request-response-encryption-automation]]。

## 检测与防御

- 检测：登录请求中同一字段的值长度固定、Base64/Hex 特征明显；单个 IP 高频登录失败；加密参数来自公开 JS 算法。
- 防御：不要把安全寄托在前端加密；服务端强制限速、失败锁定、验证码与异常登录检测；敏感接口使用 TLS 与签名时间戳。
- 加固：密钥不应硬编码在前端 JS；如必须前端加密，使用非对称算法并定期轮换，且服务端仍做完整校验。
