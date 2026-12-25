---
id: code-analysis-reverse-obfuscation-pyexecjs-whole-bundle-adaptation
title: 前端加密 JS 整文件复用：PyExecJS 直接加载站点打包 chunk，补浏览器全局桩、ESM 转 CommonJS、修 Windows gbk 后免扣函数构造加密请求
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: pyexecjs-whole-bundle-reuse-adaptation
tags:
- javascript
- reverse
- frontend-encryption
- pyexecjs
- webpack
- esm
- api-automation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1106
  verified_at: '2026-12-13T02:47:15+08:00'
  notes: 已对照原文与5图核对：a9->new l5/setPublicKey/encryptLong、c=$(b,x.value)、vue-chunks哈希chunk、window/navigator桩与ESM转CommonJS及gbk三适配均一致；整包复用路线与既有扣函数卡不重复
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-pyexecjs-whole-bundle-adaptation/
draft: false
kb_aliases:
- 调用网页JS解决前端加密
- PyExecJS 整文件复用
- webpack chunk 直接运行
- execjs navigator window 补桩
- ESM 转 CommonJS execjs
- pyexecjs gbk 编码报错
---

## 一句话结论

当接口参数由前端打包 JS 加密（本例为 JSEncrypt 风格的 `setPublicKey`+`encryptLong`，调用形如 `c=$(payload, 公钥)`）时，可以不走"扣出单个函数"的路线，而是把加密函数所在的 webpack/ESM chunk 及其依赖整文件下载下来，用 PyExecJS 直接编译运行；只需补三类环境适配——前置 `window`/`navigator` 浏览器全局桩、把 `import`/`export` 改写成 CommonJS、在 Windows 上修正 `subprocess.Popen` 的 gbk 编码——即可在 Python 里调用站点自己的加密函数，批量构造合法加密请求。

## 原理

- **整文件复用的前提**：前端加密算法与密钥必须存在于浏览器可执行的 JS 中；把打包产物原样搬到 Node 运行时，等价于复刻浏览器的计算环境，省去人工逆向算法（AES 模式/填充、RSA 分段长度、拼接顺序）的时间，也避免自己实现时细节不一致导致服务端拒绝。
- **定位加密入口**：抓包找请求中的密文字段（如 `param`）与服务标识（`serviceId`），在 Sources 全局搜索该值/参数名，命中业务代码中 `c = $(JSON.stringify(e), x.value); d = {param: c, serviceId: ...}` 一类调用；再跟进被调函数（本例 `a9`：`const n = new l5; n.setPublicKey(t); return n.encryptLong(e)`），确认它是 JSEncrypt 风格的 RSA 长文本加密。加密函数的类与依赖 chunk 常带每次刷新都变化的 hash 后缀（如 `tree-BbjKWDWs.js`、`vue-chunks-WsRpQ3eS.js`），要按当次页面实际加载的文件名下载，连同 `import` 依赖一起保存。
- **为什么需要浏览器全局桩**：打包产物在顶层可能直接引用 `window`、`window.document`、`navigator.userAgent` 等浏览器对象；Node/pyexecjs 中没有这些全局，执行会在编译/初始化阶段抛 `ReferenceError: window is not defined`。在源码前拼接最小桩即可：
  - `var window = {}; window.document = {};`
  - `var navigator = { userAgent: 'Python-ExecJS', appVersion: '1.0' };`
  注意桩要放在 bundle 代码之前，且用 `var` 声明避免与包内同名变量冲突。
- **为什么要 ESM→CommonJS**：站点用 `import {K as x} from "./module.js"` / `export {Jt as K}` 组织 chunk，而 PyExecJS 背后的 Node 运行时在该执行方式下不支持 ESM 语法，会报模块加载/导出相关错误。逐文件改写：
  - `export { Jt as K, $t as a };` → `module.exports = { K: Jt, a: $t };`
  - `import { K as x, a as K } from "./module.js";` → `const { K: x, a: K } = require('./module.js');`
  改写后各 chunk 即可被 `require` 串联，导出名与业务代码里的别名保持不变。
- **为什么要修 gbk**：Windows 下 PyExecJS 通过 `subprocess.Popen` 与 Node 通信，默认按系统代码页（gbk）解码输出，遇到 UTF-8 字符会抛 `UnicodeEncodeError: 'gbk' codec can't encode character`。在 import execjs 之前把 `subprocess.Popen` 用 `partial(..., encoding="utf-8")` 包一层即可。
- **调用形态**：`execjs.compile(桩 + bundle).call('re', json.dumps(payload), 密钥)`；站点函数签名是 `(明文, key)`，密钥即页面传给 `setPublicKey` 的公钥/密钥参数，需与抓包时一致。
- **为什么成立**：加密只是把服务端可解密的变换放在前端执行，算法与密钥对浏览器透明；整文件复用让攻击者借用同一次页面加载的代码与密钥，服务端无法区分请求来自浏览器还是 Python。

## 触发条件

- 目标接口参数由前端 JS 加密/签名，加密调用可在浏览器断点或全局搜索中定位。
- 加密函数及其依赖 chunk 可下载（静态资源无鉴权/防下载限制），且不依赖浏览器专有 API（除可桩化的 window/navigator/document 外）。
- 本机有 Node 运行时供 PyExecJS 使用；加密所用密钥/公钥可从页面代码或响应中取得。
- 接口允许自动化访问（无验证码、风控可接受），且加密参数是访问接口的唯一门槛。

## 利用步骤

1. 抓包确认密文字段与 `serviceId` 等固定标识；在 DevTools 搜索该标识，命中最深一层的加密调用（本例 `c=$(b, x.value)`）。
2. 跟进加密函数定义（`new l5`、`setPublicKey`、`encryptLong`），确认算法族与参数顺序；在当前页面 Network 面板记录实际加载的 chunk 文件名（含 hash）。
3. 下载加密函数所在 chunk 及其 `import` 的全部依赖文件。
4. 改写所有 `import`/`export` 为 `module.exports`/`require`；文件名与相对路径保持一致。
5. Python 脚本中先 `subprocess.Popen = partial(subprocess.Popen, encoding="utf-8")`，再 `execjs.compile(浏览器全局桩 + bundle 代码)`，调用加密函数：`ctx.call('re', json.dumps(p), '密钥')`。
6. 将返回的密文填入请求字段（如 `param`）并带上 `serviceId` 发包；若服务端从"解密失败/参数错误"变为业务响应，说明加密复刻成功，可进入批量枚举/爆破。
7. chunk 的 hash 名每次刷新可能变化，重跑脚本前重新抓取文件名；若站点有反调试/混淆，先处理再复用。

## PoC

```python
import subprocess
from functools import partial
subprocess.Popen = partial(subprocess.Popen, encoding="utf-8")   # 修 Windows gbk
import execjs, json, requests

navigator = "var navigator = { userAgent: 'Python-ExecJS', appVersion: '1.0' };"
window = "var window = {}; window.document = {};"

with open('tree-BbjKWDWs.js', 'r', encoding='utf8', errors='ignore') as f:
    jscode = f.read()

ctx = execjs.compile(window + '\n' + navigator + '\n' + jscode)

def encodehash(p):
    return ctx.call('re', json.dumps(p), '密钥')   # 站点自己的加密函数

payload = {"identityMethod": ["Mobile Number", "Email"], "identityType": "xx", "account": "user1"}
data = {"param": encodehash(payload), "serviceId": "100012"}
print(requests.post('https://target/api', json=data, headers=headers).json())
```

ESM→CommonJS 改写示例：

```javascript
// 原：export {Jt as K, $t as a, Xt as h};
module.exports = { K: Jt, a: $t, h: Xt };

// 原：import {K as x, a as K, h as q} from "./module.js";
const { K: x, a: K, h: q } = require('./module.js');
```

## 变体与关联

- **扣函数路线**：只提取加密/签名函数并用 execjs 调用，需按 `ReferenceError` 逐个补依赖，见 [[code-analysis-reverse-obfuscation-js-sign-execjs-dependency-patch]]；整文件路线省去依赖分析，但需要处理浏览器全局与模块语法。
- **通用前端加密自动化流程**（断点定位、算法识别、请求/响应双层加密、PyExecJS 发请求）：[[code-analysis-reverse-frontend-request-response-encryption-automation]]；本卡补充的是"不扣函数、整包运行"的适配细节。
- **webpack/ESM 产物按 import 别名定位函数**：[[tools-burp-burpcrypto-execjs-webpack-md5-function-extract-sign]]（面向 BurpCrypto 的删 export 做法）；本卡是 PyExecJS 多文件 require 改造。
- **浏览器环境桩的另一种写法**：Node 下可用 `window = this; navigator = this;` 一行桩（见 [[code-analysis-reverse-obfuscation-jquery-ajax-rsa-aes-keyscript-automation]]）；当 bundle 顶层只做属性读取时更省事，若需要 `window.document` 等对象再按本卡展开。
- **边界**：加密函数依赖 WebCrypto、DOM、Canvas 等无法简单桩化的 API 时，需要 jsdom/浏览器运行时或退回扣函数；chunk 名每次刷新变化、混淆/反调试、密钥服务端下发且一次性绑定时，脚本化成本上升。

## 检测与防御

- **服务端**：前端加密不能替代服务端校验；对枚举/爆破目标加验证码、频率限制、设备指纹与签名 nonce（服务端下发、一次性、带时间窗），让"复用页面 JS 重算密文"无法直接批量重放。
- **检测**：同一 IP/UA（如固定 Python-ExecJS 之类的异常 UA）在短时间内对同一接口发起大量结构一致的加密请求，密文长度/格式高度规律；请求头与浏览器指纹不匹配；chunk 静态资源被非浏览器客户端高频下载后再出现脚本化请求。
- **蓝队排查**：前端加密思路用于防护时，应把密钥/公钥与用户会话绑定并轮换，监控解密失败率与枚举式业务参数变化。
