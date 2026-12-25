---
id: mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription
title: Joker 家族 Pioneer SMS 样本剖析：midi→png 两阶段 Dex 投放、自定义+DES 双重加密 C2 门控与泰国 AIS 定向订阅/短信窃取
type: scenario
domain: mobile
path: mobile/android
technique: joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription
tags:
- android
- malware
- joker
- dex
- dynamic-loading
- des
- c2
- sms
- subscription-fraud
- thailand-ais
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V995
  verified_at: '2026-11-21T20:10:22+08:00'
  notes: 已对照原文与所读截图核对：midi→png两阶段OSS投放、DexClassLoader加载com.antume.Cantin->buton、C2 161.117.83.26/k3zo/B9MO、DES/ECB/PKCS5Padding与error_code门控、run()九类JS指令、AIS requestOtp订阅、TokenThief、libtls_arm+WebSocket xchat均一致；核对时修正卡内DES IV HEX为原文3064333333343536（原缺两位）；与Joker Beauty卡为同族不同样本，dedup_review理由成立；无sources/作者/文章ID，无声明受影响版本。21-24为家族统计截图，按图片预算策略性未读。
url: /docs/mobile/android/mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription/
draft: false
kb_aliases:
- Joker 家族分析
- Bread 木马
- Pioneer SMS 样本
- com.pios.pioneer.messenger.sms
- PioneerSMS.midi
- jiujiu.png
- rockmanpc OSS 载荷
- DES 双重加密 C2
- error_code 门控
- Saurfang SharedPreferences
---

## 一句话结论

Joker（Bread）家族 2020 年经 Google Play 分发的 Pioneer SMS（`com.pios.pioneer.messenger.sms`，10K+ 安装）采用「midi→png」两级媒体扩展名伪装、从阿里云 OSS 级联下载 zip 并动态加载 classes.dex 的方式投放恶意模块；恶意模块以自定义+DES/ECB 双重加密与 `error_code` 门控同 C2 通信，通过 WebView 的 `@JavascriptInterface run(action, arg)` 分发发送短信、取最新短信 PIN、任意 HTTP、拨号等 9 类指令，按 SIM 运营商定向——泰国 AIS 用户被强制走 SP 订阅扣费，其他用户短信被窃取上传，并对 Vodafone/DTAC 等 SP 页面做响应字段（old→new）劫持把订阅收益转向攻击者。

## 原理

- **两阶段媒体伪装投放**：外壳 APK 在 Google Play 上以正常短信应用出现（静态检出率低），运行后先 `GET https://rockmanpc.oss-us-east-1.aliyuncs.com/yellow/PioneerSMS.midi`（实际是 zip，响应 Content-Type `application/octet-stream`，约 5KB），第一级 Dropper 再请求 `https://rockmanpc.oss-us-east-1.aliyuncs.com/yellow/jiujiu.png`（伪装成图片、内含 `classes.dex` 的压缩包），校验 HTTP 200 后落盘，由 DexClassLoader 动态加载并调用入口方法 `com.antume.Cantin->buton`。媒体/图片扩展名 + 阿里云 OSS 托管使载荷绕过商店审核与静态扫描；恶意逻辑与外壳分离，主 APK 可保持"干净"。
- **C2 双重加密与门控**：通信为自定义加解密再套一层 `DES/ECB/PKCS5Padding`（IV/KEY 以硬编码字符串字节参与，原文给出 IV HEX `3064333333343536`、KEY HEX `6662616533323734`），密文以 POST 发往 `http://161.117.83.26/k3zo/B9MO`（响应 Content-Type text/plain、应用以 JSON 解析）。上报字段用于筛选受害者：`serial`（设备序列号或首次安装时间戳）、`iso`（MCC+MNC）、`os_version`、`pkg`、`mt`（是否已有 READ_SMS 权限）、`mobile`（移动数据是否开启）、`sms`（是否已有 SEND_SMS 权限）。C2 返回 `error_code`：非 0 则该设备不触发任何恶意行为（按国家/权限定向投毒，降低被抽样分析概率）；为 0 则下发 `device_id`/`app_id`/`p_u_u`/`r_d`/`s_r_c` 存入名为 `Saurfang` 的 SharedPreferences，并下发 `pair:"<number>::<content>"` 直接向指定号码发送短信。
- **WebView JS 桥指令分发**：恶意模块向 WebView 注入 JS（`runJS`），并暴露 `@JavascriptInterface public String run(String action, String arg)`，按 action 分发：`addComment`（添加注释）、`sleep`、`getPin`（循环 `getLastSMS()` 从最新短信提取 PIN 确认码）、`setContent`（设置回传给 p_u_u URL 的数据）、`submit`（解析 JSON 中的 url/data 发回 C2）、`sendSms`（发短信，带 SEND_SMS 权限检查）、`post`/`get`（任意 URL、headers、base64 选项的 HTTP 请求）、`callPhone`（ACTION_CALL 拨打 `tel:`）。C2 下发 `js_code` 与命令数组，由 WebView 执行 JS 驱动订阅流程；代码中还会等待 `idgw.vodafone.com/authorize/` 页面出现，说明流程针对运营商授权页编排。
- **运营商定向与变现**：
  - 非泰国 AIS 用户：`thiefSMS` 把短信正文列表封装后发 C2（按返回 status 轮询后续任务），即短信/PIN 窃取。
  - 泰国 AIS 用户：解析 AIS 订阅页字段（`id="msisdn-4g-box"` 的 MSISDN、`tdID`、`ch`、`sessionID`），POST 到 `http://ss1.mobilelife.co.th/requestOtp` 发起订阅/OTP 请求，等待 20 秒看是否收到短信 PIN 确认，强行完成 SP 订阅造成扣费。
  - 浏览网页时 `TokenThief` 用 `CookieManager.getCookie(url)` 取 Cookie，与 token/id/ua/begin/end 一起 POST 给 C2，窃取登录态。
  - SP 页面响应劫持（本样本"激进"的新点）：`webHijack` 对 `https://events.sp.vodafone.com`、pay365、泰国 DTAC 等 SP 页面资源做响应改写——删除页面的 `btnSubmit.click()` 自动提交逻辑、随机化 `window.screen.width/height` 等指纹（规避风控/检测），并把响应中的 `old_Array[i]` 字段替换为 C2 下发的 `new_Array[i]`，使页面上显示的短信接收号码/参数变成攻击者控制的 SP 服务号，用户以为在订阅官方服务，扣费收益实际归木马作者。详细手法另见 [[mobile-android-webview-sp-billing-response-hijack-old-new]]。
- **ELF + WebSocket 持久通道**：从 `https://vremote.oss-ap-southeast-1.aliyuncs.com/libtls_arm` 下载 ELF，`Runtime.exec("/system/bin/chmod 744 ...")` 后执行；该二进制是 v-remote 类工具（`vremote -s ip -p port -k key`），通过 WebSocket（`Sec-Websocket-Protocol: xchat`）建立远控通道。

## 触发条件

- 用户在 Google Play/第三方商店安装该应用并授予短信/电话权限（样本以 Android 6.0.1 Dalvik 环境运行，低版本安装即授予敏感权限）。
- 设备可访问阿里云 OSS 载荷地址与 C2；C2 依据上报的 `iso`（MCC/MNC）、权限字段返回 `error_code=0` 才会下发任务。
- 样本标识：MD5 `8f3e2ae23d979adfb714cd075cefaa43`，包名 `com.pios.pioneer.messenger.sms`，证书指纹 `1a1f8513e81dc69b5f31d3fb81db360d33a21fb7`，加固方式为 Dex 加密。

## 利用步骤

1. **商店投放**：正常短信应用外壳上架，下载后主 APK 只执行下载与加载逻辑，恶意行为不在商店包内。
2. **一级下载**：抓包可见 `GET /yellow/PioneerSMS.midi`（zip 魔数 `PK`，Content-Type application/octet-stream）——内容是 Dropper。
3. **二级下载**：Dropper 内 `downloadDexFile` 请求 `/yellow/jiujiu.png`（伪装图片的 zip，内含 `classes.dex`）。
4. **动态加载**：落盘后 DexClassLoader 加载，调用 `com.antume.Cantin->buton` 启动恶意模块。
5. **C2 注册与门控**：上报设备/权限字段；`error_code != 0` 即静默退出；为 0 时保存下发标识（Saurfang）并执行 `pair` 短信指令。
6. **指令驱动**：C2 下发 js_code/命令数组，WebView 注入 JS 后经 `run()` 分发 `sendSms`/`getPin`/`post`/`get`/`submit`/`callPhone` 等动作，自动完成号码注入、短信上行与 PIN 回填。
7. **定向变现**：AIS 用户走 `requestOtp` 强制订阅；其他用户短信上传；SP 页面响应被 old→new 替换，收益转向攻击者；同时窃取 Cookie/token。
8. **持久远控**：下载 `libtls_arm` 并 chmod/exec，建立 WebSocket 通道。
9. **分析/取证路径**：jadx 反编译主 APK 搜 OSS URL、`DexClassLoader`、`downloadDexFile`；从 `jiujiu.png` 解出 `classes.dex` 单独反编译，检索 `@JavascriptInterface`、`error_code`、`requestOtp`、`getLastSMS`、`old_Array/new_Array`、`chmod 744` 等特征串即可复现完整链路。

## PoC

无可用 PoC（恶意样本，原文为静态与抓包分析，样本未执行）。核心证据为抓包与反编译片段：设备上报 JSON `{"serial":"...","iso":"","os_version":23,"pkg":"com.pios.pioneer.messenger.sms","mt":true,"mobile":false,"sms":true,...}` 与响应 `{"error_code":183}`、DES 加密函数、`run()` 分发代码、AIS `requestOtp` 构造代码。

IOC（短摘）：C2 `http://161.117.83.26/k3zo/B9MO`；其他 IP `161.117.62.127`、`47.74.179.177`；载荷 `rockmanpc.oss-us-east-1.aliyuncs.com/yellow/PioneerSMS.midi`、`/yellow/jiujiu.png`；ELF `vremote.oss-ap-southeast-1.aliyuncs.com/libtls_arm`。

## 变体与关联

- 同家族对照 [[mobile-android-joker-beauty-wallpaper-dex-webview-sms]]（2023 年 Beauty Wallpaper HD 变体）：相同点是「外壳 APK + 远程 DEX 动态加载 + WebView JS 桥 + 短信操作 + SP 订阅欺诈」的家族骨架；差异点：本样本为两级 midi→png 级联投放、`run(action,arg)` 命名式 JS 接口、自定义+DES 双重加密与 error_code 门控、AIS 定向订阅、SP 页面 old→new 响应劫持与 ELF WebSocket 通道，而 2023 变体是单级 `abc.png-v265.tmp` 下载、Message.what 数字指令状态机、`moSend/injectNumber` 等桥方法名。两者样本、C2、协议与变现细节均不同，各自独立成卡。
- 关联：Android 恶意样本静态剖析方法可参考 AhMyth/Anubis/Ermak/DroidJack 指令映射类卡片（[[mobile-android-ahmyth-rat-static-command-map]] 等）；动态加载类投机巧参见 [[mobile-android-first-gen-dex-shell-apk-tail-append-header-fix]]。
- 家族趋势：Joker 自 2016-12 首次捕获，至 2020 年扩展到 13000+ 样本，多次以百万级下载量的正常应用外壳上架 Google Play；样本间主要变化为包名/证书、载荷扩展名、加密方式与指令集合。

## 检测与防御

- **端侧**：监控「从非商店/OSS 下载 .midi/.png 等媒体扩展名文件 → 随即 DexClassLoader/InMemoryDexClassLoader 加载」的组合；监控应用目录内 ELF 落盘并 `chmod 744`/exec；短信类应用申请 READ_SMS+SEND_SMS 且后台自动向 SP 号码上行短信；WebView 注入 JS 并用 JavascriptInterface 暴露短信/拨号/HTTP 能力。
- **网络侧**：密文 POST 到裸 IP 路径（`/k3zo/B9MO`）、请求体为十六进制/无分隔密文、固定 DES 弱密钥特征；非浏览器发起 `ss1.mobilelife.co.th/requestOtp`；`error_code` 型 JSON 响应。
- **分析侧**：对 OSS bucket 路径做公开可读监控与样本留存；VirusTotal 低检出样本可用「媒体扩展名 zip + OSS 域 + Joker 特征串」写 YARA；样本 MD5/IOC 见上。
- **防御**：应用商店加强安装后动态行为检测（侧载 DEX、ELF 执行）；用户最小化短信权限、避免小众应用；运营商对 requestOtp 增加设备指纹/UA 与频控校验；企业 MDM 禁止动态代码加载与未知来源安装。
