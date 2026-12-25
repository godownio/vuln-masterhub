---
id: tools-burp-local-security-control-encrypt-decrypt-plaintext-proxy
title: 本地安全控件提供加解密 HTTP 接口时：抓 loopback 定位 encrypt/decrypt 服务，Burp 解密标签 + mitmproxy 上游加密实现明文改包
type: scenario
domain: tools
path: tools/burp
technique: local-security-control-crypto-service-plaintext-testing
tags:
- burp
- mitmproxy
- encryption
- proxy
- loopback
- security-control
- api-testing
- idor
- tooling
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1182
  verified_at: '2026-12-13T18:55:03+08:00'
  notes: 已对照原文与全部 4 张图片核对：127.0.0.1 加解密接口抓包（<-loopback>）、控件 encrypt_and_mac/decrypt 明文密文流程、Burp 扩展+mitmproxy 上游架构均一致。原文 decrypt/encrypt 以 pass 省略、2 个越权无细节，medium 合理；非组件漏洞不设 affected_versions。
url: /docs/tools/burp/tools-burp-local-security-control-encrypt-decrypt-plaintext-proxy/
draft: false
kb_aliases:
- 安全控件加解密接口
- 127.0.0.1 encrypt decrypt 控件
- loopback 流量抓包
- <-loopback> 代理
- Burp 消息编辑器解密标签
- mitmproxy 上游代理重新加密
- 加密报文明文测试
---

## 一句话结论

目标站点由浏览器安装的本地安全控件完成报文加解密，而控件把 `encrypt`/`decrypt` 以 `127.0.0.1` 上的 HTTP(S) 接口暴露：代理放行 loopback（`<-loopback>`）抓到这些请求后，无需逆向算法，直接把控件接口当加解密服务——Burp 消息编辑器插件调 `decrypt` 把请求/响应还原成明文供 Repeater 修改，mitmproxy 作为 Burp 的上游（靠近服务器一侧）调 `encrypt` 把修改后的明文重新加密，形成可读可改的明文测试通道。

## 原理

- **本地安全控件模型**：银行/政务类站点的前端 JS 不实现算法，而是把明文 POST 给本机安全控件（如 `..._encrypt_and_mac`），拿回密文与 hash；响应方向再调 `..._decrypt` 还原。算法与密钥都在本地控件进程里，前端只负责转发。
- **抓不到 loopback 的解法**：浏览器/系统代理默认对 `127.0.0.1`、`localhost` 直连不走代理；在浏览器代理插件（SwitchyOmega 等）的“不代理地址”中加入 Chromium 语法 `<-loopback>`，即可让本机回环流量也进入 Burp。
- **关键突破点是不逆向算法**：控件对任意本机调用者提供加解密能力，等价于一个可利用的加密 oracle。抓到 `...encrypt_and_mac`、`...decrypt` 两个接口的 URL、请求 body（明文字符串/JSON）与返回结构（密文 + hash）后，测试工具直接复用它们。
- **代理分工**：Burp 负责交互与修改；解密展示用 Burp 扩展（`IMessageEditorTabFactory` 自定义标签）实现——`setMessage` 时解析 body JSON 取密文字段（如 `enStr`）调控件 `decrypt` 换成明文，编辑后回写。原文在 Burp 内直接“明文请求自动加密”没有成功，改用 mitmproxy 作为 Burp 的上游代理（请求路径 Burp → mitmproxy → 服务器）：mitmproxy addon 匹配目标 host/path 的 JSON 请求，发现 `enStr` 是明文时调控件 `encrypt` 写回密文再转发，并跳过 js/png/jpg 等静态资源。
- **为什么成立**：服务端只校验密文合法性与 hash，客户端加密不构成授权边界；只要能把合法密文送上去，业务参数（用户 ID、查询条件）即可任意修改，越权/逻辑缺陷随之暴露。
- **边界**：控件需已安装且接口可调用（通常仅本机、无调用方鉴权）；控件为 HTTPS 时需让工具信任其证书；若控件对调用做进程签名校验、一次性挑战或与会话绑定，桥接可能受阻；加解密链路只解决“能不能改包”，最终漏洞仍是服务端授权缺失。

## 触发条件

- 目标 Web 应用依赖本地安全控件（银行/政务/招投标等场景常见）对请求/响应做加密或签名。
- 控件在本机暴露可调用的 `encrypt`/`decrypt` HTTP(S) 接口，且接口不校验调用方身份或只做同源限制。
- 测试者能安装控件、配置浏览器代理并允许代理 loopback、能为 mitmproxy 安装 CA。
- 目标接口本身存在越权或业务逻辑缺陷（加密从来不是授权防护）。

## 利用步骤

1. 安装控件后打开 DevTools 网络面板，按关键字 `encrypt`/`decrypt` 或主机 `127.0.0.1` 过滤，定位控件的加解密请求，记录 URL、请求体格式与返回 JSON 字段（密文、hash）。
2. 在代理插件的不代理地址中加入 `<-loopback>`，让 Burp 能看到浏览器与控件之间的回环请求。
3. 写薄封装调用控件接口：`decrypt(密文) -> 明文`、`encrypt(明文) -> 密文+hash`（把文章插件里的 `pass` 方法替换为对控件 URL 的 HTTP 调用）。
4. Burp 扩展实现 `IMessageEditorTabFactory`/`IMessageEditorTab`：在 Repeater/Proxy 消息的标签页里把 body 的密文字段解密展示，编辑后构建新请求消息。
5. 启动 mitmproxy addon：监听 Burp 上游代理端口；对匹配的目标 host/path（POST JSON），若加解密字段仍是明文（含冒号/大括号等特征），调用控件 `encrypt` 写回密文，再转发服务器；跳过 `.js/.png/.jpg/.jpeg` 等静态资源。
6. 在 Repeater 中修改业务参数（用户标识、查询条件、分页等）发送；服务端收到的是合法密文，越权/逻辑测试即可进行，响应在 Burp 解密标签中查看。
7. 按常规越权思路枚举/替换对象标识，原文用该方法发现 2 个越权。

## PoC

Burp 解密标签的最小骨架（Python 扩展，`decrypt` 调控件接口）：

```python
from burp import IBurpExtender, IMessageEditorTabFactory, IMessageEditorTab
from javax.swing import JTextArea, JScrollPane
import json

# decrypt/encrypt: 调用本地安全控件接口的薄封装，原文以 pass 省略
class BurpExtender(IBurpExtender, IMessageEditorTabFactory):
    def registerExtenderCallbacks(self, callbacks):
        self.callbacks = callbacks
        self.helpers = callbacks.getHelpers()
        callbacks.registerMessageEditorTabFactory(self)

    def createNewInstance(self, controller, editable):
        return DecryptTab(self, controller, editable)

class DecryptTab(IMessageEditorTab):
    def __init__(self, ext, controller, editable):
        self.ext, self.current = ext, None
        self.text = JTextArea()
    def getTabCaption(self): return "Encrypt And Decryption"
    def getUiComponent(self): return JScrollPane(self.text)
    def isEnabled(self, content, isRequest): return True
    def setMessage(self, content, isRequest):
        self.current = content
        self.original = ""
        if content is None:
            self.text.setText("")
            return
        info = self.ext.helpers.analyzeRequest(content) if isRequest \
               else self.ext.helpers.analyzeResponse(content)
        body = content[info.getBodyOffset():].tostring().decode('utf-8', 'replace')
        j = json.loads(body)
        j["enStr"] = decrypt(j["enStr"])   # 调本地安全控件 decrypt 接口
        self.original = json.dumps(j, indent=4)
        self.text.setText(self.original)
    def getMessage(self):
        # 返回编辑后的明文消息；密文化由 mitmproxy 上游代理完成
        if self.current is None or self.text.getText() == self.original:
            return self.current
        info = self.ext.helpers.analyzeRequest(self.current)
        return self.ext.helpers.buildHttpMessage(
            info.getHeaders(), self.text.getText().encode('utf-8'))
    def isModified(self):
        return self.text.getText() != self.original
    def getSelectedData(self): return self.text.getSelectedText()
```

mitmproxy 上游加密 addon（Burp 的 upstream proxy 指向它）：

```python
from mitmproxy import http
import json

def request(flow: http.HTTPFlow) -> None:
    if flow.request.host == "targetHost" and not check_suffix(flow.request.path) \
       and "targetPath" in flow.request.path and flow.request.method == "POST":
        if "application/json" in flow.request.headers.get("content-type", ""):
            body = flow.request.json()
            if ":" in body["enStr"]:                 # 明文特征
                body["enStr"] = encrypt(body["enStr"])  # 调本地安全控件 encrypt 接口
                flow.request.set_text(json.dumps(body))

def check_suffix(url):
    return url.split('.')[-1].lower() in ['js', 'png', 'jpg', 'jpeg']
```

代理链：浏览器 → Burp(:8080) → mitmproxy（Burp 的 upstream proxy）→ 目标服务器；控件接口由 Burp 扩展与 mitmproxy 共同调用。

## 变体与关联

- **同类代理链**：[[tools-burp-encrypted-api-proxy-decrypt-resign]]（上下游 mitmproxy 规则链透明解密/重签，加密源是前端 JS 还原的算法/密钥；本卡加密源是本地安全控件 HTTP 服务，靠 loopback 抓包与接口复用，不逆向算法）。
- **前端函数复用变体**：[[code-analysis-reverse-dynamic-key-encrypted-api-idor]]（断点固定动态 key、复用页面加密函数）。
- **变体**：控件为 HTTPS 时需信任控件证书；也可把 Burp 与 mitmproxy 合并为单侧处理（mitmproxy 同时解密/加密，全流量交给 Repeater 类工具）；Burp 中“明文自动加密”也可改用 Proxy listener 实现而非 upstream 代理。
- **边界**：控件接口做调用方校验（进程签名、绑定浏览器扩展）或一次性挑战时桥接失败；无法代理 loopback 的环境需换 Hosts/驱动层方案。

## 检测与防御

- **服务端**：客户端加密与本地控件只提供机密性/完整性假象，授权必须在服务端按会话校验对象归属；接口对参数中的用户/对象标识做服务端绑定。
- **控件侧**：加解密接口限制调用来源（校验进程签名/浏览器扩展 ID）、绑定一次性挑战，避免成为任意本机程序可用的加密 oracle。
- **检测**：本机对控件接口的高频调用与非常规调用方（EDR/组件日志）；同一会话密文请求参数模式异常、批量枚举对象标识；代理环境下密文被重新加密后参数发生变化的业务日志比对。
