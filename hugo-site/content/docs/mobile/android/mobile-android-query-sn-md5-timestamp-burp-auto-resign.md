---
id: mobile-android-query-sn-md5-timestamp-burp-auto-resign
title: Android 接口查询参数时间戳签名逆向与 Burp 扩展自动重算：addSnToParams 添加 appid + t（秒级时间戳）+ sn=MD5(appid+固定盐+t)，Java 扩展在 processHttpMessage 里按 Host 过滤并重写 t/sn，重放不再手算签名
type: scenario
domain: mobile
path: mobile/android
technique: android-query-sn-md5-timestamp-burp-auto-resign
tags:
- android
- mobile
- burp
- sign
- md5
- timestamp
- query-param
- replay
- java-extension
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T22:55:14+08:00'
  notes: 已对照原文全文与 19 张截图核对：addSnToParams 的 appid=AndroidWear、t=MyTimeUtils.getTimestamp()（10 位秒级时间戳）、sn=MD5("AndroidWear65cbcdeef24de25e5ed45338f06a1b37"+t) 与源码截图一致；04.png 抓包 POST /mobile/verify?mobile=...&appid=AndroidWear&sn=...&t=1512438403 与正文一致，复算确认 MD5(salt+"1512435403")=该 sn（与 t 差 3000s，原文未解释）；12/13.png 的 Java Burp 扩展（registerHttpListener、按 Host indexOf 过滤、Utils.getTimestamp()+10000、buildParameter/updateParameter 重写 t/sn、setRequest）与 PoC 一致；smali 关键词 verify 定位 LoginReg2_Activity→XHttpApi.getVerify→addSnToParams 的流程与原文一致。verifier 复核判定与既有卡 mobile-android-login-codesign-md5-burp-auto-resign 不是同一场景：既有卡是请求头 codeSign=MD5(body+nonce+固定串+毫秒ts) 大写、Frida hook 定位、Burp Python 扩展重建 body、改包爆破；本卡是查询参数 sn=MD5(固定串+秒级t)、smali 静态定位、Burp Java 扩展按参数更新、时间戳过期重签，触发/过程/环境均不同，按 append_scenario 保留入库（原草稿曾被误 reject，经复核恢复）。dedup 仅 related 非 duplicate。未在本机运行扩展。
url: /docs/mobile/android/mobile-android-query-sn-md5-timestamp-burp-auto-resign/
draft: false
kb_aliases:
- 查询参数 sn 签名
- t 时间戳签名
- addSnToParams
- Burp 自动更新 t/sn
- buildParameter updateParameter 重签
- smali 搜 verify 定位签名函数
---

## 一句话结论

App 调 `XHttpApi.getVerify` → `addSnToParams(params)` 给请求加 `appid`、`t=<秒级时间戳>`、`sn=MD5("AndroidWear" + 固定盐 + t)` 三个查询参数；服务端会校验时间戳新鲜度，重放/改包前得重算 `t` 与 `sn`。写一个 Burp Java 扩展（`registerExtenderCallbacks` 里 `registerHttpListener(this)`，`processHttpMessage` 只处理 Host 含目标域名的请求），遍历参数：遇到 `t` 用当前时间戳（原文 `Utils.getTimestamp() + 10000`）重建、遇到 `sn` 按同一公式重算，再 `helpers.updateParameter` 写回——加载后重放数据包就不用再手算签名。

## 原理

- **定位签名函数**：把 dex 转 smali，在 Android Killer 里用 `verify`（也可用 `sn`）关键字搜——`verify` 命中少。结果指向 `LoginReg2_Activity.smali` 里调 `XHttpApi->getVerify(...)`。
- **调用链（JEB）**：`LoginReg2_Activity.onCreate` 取手机号 → `XHttpApi.getVerify(phone, callback)`：`new RequestParams(ServerConfig.getMobileUrl() + "/verify")` → `params.addQueryStringParameter("mobile", arg4)` → `params = XHttpApi.addSnToParams(params)` → `x.http().post(params, arg5)`。
- **addSnToParams**：
  - `arg4.addQueryStringParameter("appid", "AndroidWear")`
  - `String time_stamp = String.valueOf(MyTimeUtils.getTimestamp())`
  - `arg4.addQueryStringParameter("sn", StringUtil.getMd5("AndroidWear65cbcdeef24de25e5ed45338f06a1b37" + time_stamp))`
  - `arg4.addQueryStringParameter("t", time_stamp)`
- **抓包样例（04.png）**：`POST /mobile/verify?mobile=...&appid=AndroidWear&sn=<32位hex>&t=1512438403 HTTP/1.1`，Host 为目标域名，`Content-Type: application/x-www-form-urlencoded`，`Content-Length: 0`。
- **为什么需要重签**：签名含时间戳，服务器还会检测时间戳；过一段时间后旧包就失效，每次测试都要重算 `t`/`sn`，手工很麻烦。
- **Burp 扩展（Java）**：`registerExtenderCallbacks` 里 `callbacks.setExtensionName("monitor_http")`、`this.helpers = callbacks.getHelpers()`、`callbacks.registerHttpListener(this)`；`processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo)` 中只处理请求：`helpers.analyzeRequest(messageInfo)`，`if (analyzeReq.getUrl().getHost().indexOf("<目标域名>") > -1)` 才处理；`String time_stamp = String.valueOf(Utils.getTimestamp() + 10000)`；遍历 `List<IParameter> paralist`：
  - `key.equals("t")` → `helpers.buildParameter(key, time_stamp, para.getType())` → `new_Request = helpers.updateParameter(new_Request, newPara)`；
  - `key.equals("sn")` → `helpers.buildParameter(key, Utils.getMd5("AndroidWear65cbcdeef24de25e5ed45338f06a1b37" + time_stamp), para.getType())` → `updateParameter`；
  - 最后 `messageInfo.setRequest(new_Request)`。
- **原文疑点**：04.png 抓包的 `sn` 按公式复算对不上 `t=1512438403`——`MD5(salt + "1512435403")` 才等于该 `sn`（正好差 3000s），说明这张抓包里 `sn` 与 `t` 不是同一次计算（原文未解释）；公式本身以 11.png 的 `addSnToParams` 源码为准。另外 `+10000` 的用意与服务端时间窗大小原文未说明；扩展是否实测成功原文也只写「加载扩展，以后重放数据包，就不用管签名的问题了」。

## 触发条件

- App 的 HTTP 接口带时间戳 + 客户端可复算的对称摘要签名（本例为查询参数 `t` 与 `sn`，MD5(固定串 + 时间戳)）。
- 服务端校验 `t` 的新鲜度（过期即拒）。
- 能反编译 smali 定位签名函数；有 Burp + Java 扩展环境。

## 利用步骤

1. Burp 代理抓 `/mobile/verify` 包，看 `sn`、`t`、`appid` 参数。
2. Android Killer 搜 `verify`（或 `sn`）→ `XHttpApi.getVerify` → `addSnToParams`（JEB 看源码）。
3. 记下 `sn = MD5("AndroidWear" + "<32位盐>" + t)`，`t` 为秒级时间戳。
4. 写 Burp 扩展：监听 HTTP 请求 → 按 Host 过滤 → 重写 `t` 与 `sn` → `setRequest`。
5. 加载扩展后，Repeater/Intruder 重放该接口不用再手工算签名。

## PoC

```java
// 原文 12/13.png 的 Java Burp 扩展骨架（主机名以 <目标域名> 代替）
public class BurpExtender implements IBurpExtender, IHttpListener {
    private IExtensionHelpers helpers;
    private IBurpExtenderCallbacks callbacks;
    private PrintWriter stdout;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        callbacks.setExtensionName("monitor_http");
        this.helpers = callbacks.getHelpers();
        this.callbacks = callbacks;
        this.stdout = new PrintWriter(callbacks.getStdout(), true);
        this.callbacks.registerHttpListener(this);
    }

    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
        if (!messageIsRequest) return;
        IRequestInfo analyzeReq = this.helpers.analyzeRequest(messageInfo);
        if (analyzeReq.getUrl().getHost().indexOf("<目标域名>") < 0) return;

        List<IParameter> paralist = analyzeReq.getParameters();
        String time_stamp = String.valueOf(Utils.getTimestamp() + 10000);   // 原文
        for (IParameter para : paralist) {
            String key = para.getName();
            if (key.equals("t")) {
                IParameter newPara = this.helpers.buildParameter(key, time_stamp, para.getType());
                messageInfo.setRequest(this.helpers.updateParameter(messageInfo.getRequest(), newPara));
            } else if (key.equals("sn")) {
                String sn = Utils.getMd5("AndroidWear65cbcdeef24de25e5ed45338f06a1b37" + time_stamp);
                IParameter newPara = this.helpers.buildParameter(key, sn, para.getType());
                messageInfo.setRequest(this.helpers.updateParameter(messageInfo.getRequest(), newPara));
            }
        }
    }
}
```

## 变体与关联

- [[mobile-android-login-codesign-md5-burp-auto-resign]]：请求头 codeSign = MD5(body+nonce+fixed+ts) + Frida hook + Burp Python 扩展自动重签。
- [[mobile-android-encrypted-body-sign-nonce-timestamp-replay-bypass]]：HMAC(body+timestamp+nonce) + AES 体加密 + AutoDecoder。
- [[mobile-android-native-fixed-key-sorted-params-md5-sign-replay]]：native 固定 key 排序参数 MD5 签名重放。
- 同文 TCP 部分：[[mobile-android-tcp-port-search-rc4-base64-decrypt]]。
- 边界：本例 `sn` 只依赖时间戳（不绑定其他参数/body），所以只需让 `t` 新鲜即可；若服务端把其他参数也纳入签名、强制一次性 nonce 或更短时间窗，需要相应调整重算逻辑。

## 检测与防御

- **检测**：同一 `sn` 搭配不同 `t`，或 `t` 固定不变被大量重放；`t` 明显超前（如 +10000）；来自 Burp 默认 UA 的高频请求。
- **防御**：签名覆盖全部参数 + body；加一次性 nonce/短时间窗；固定盐/密钥不要留在客户端可离线复刻的位置；服务端做频率与风控校验。
