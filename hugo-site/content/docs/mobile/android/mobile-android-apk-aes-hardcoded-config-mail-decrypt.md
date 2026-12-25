---
id: mobile-android-apk-aes-hardcoded-config-mail-decrypt
title: Android 恶意 APK 硬编码 AES 配置解密：弱 key=MD5(123456)、IV 取 key 前 16 字节，还原收/发件邮箱与口令
type: scenario
domain: mobile
path: mobile/android
technique: android-apk-hardcoded-aes-config-decrypt
tags:
- android
- apk
- jadx
- aes
- hardcoded-key
- config-extraction
- forensics
- malware
- email
- exfiltration
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:39:27+08:00'
  notes: 已对照原文与23张图核对：包名 com.lxlxlx.luoliao、MainActivity 中硬编码 key E10ADC3949BA59ABBE56E057F20F883E、SSleye 参数与解出的邮箱/口令/座机均与截图一致；key/IV 的确切字节解释未验证（本地复跑未得原明文，helper 实现未展开），confidence 由 high 下调为 medium 并修正过度表述
url: /docs/mobile/android/mobile-android-apk-aes-hardcoded-config-mail-decrypt/
draft: false
kb_aliases:
- 恶意 APK 硬编码 AES 配置
- E10ADC3949BA59ABBE56E057F20F883E
- MD5(123456) 当 AES key
- ZeroPadding Base64 解密密文串
- APK 收件邮箱 发件邮箱 口令提取
- jadx 定位解密函数
---

## 一句话结论

手机检材里潜伏的窃密 APK（本例为微信聊天中收到的安装包，包名 `com.lxlxlx.luoliao`）把收/发件邮箱、邮箱口令、作者联系电话等配置以 AES 密文硬编码在 dex 常量里；用 jadx 反编译后定位向解密函数传参的调用点，取出硬编码 key（`E10ADC3949BA59ABBE56E057F20F883E`，恰为 `MD5("123456")`）与 IV（取 key 前 16 字节），按 AES/CBC/ZeroPadding/Base64 离线解密每个密文字符串，即可还原“收件邮箱 1304567895@gmail.com、发件邮箱 temp1234@gmail.com、口令 qwer123456、作者座机 40085222666”等完整窃密配置。

## 原理

- **恶意功能必须在客户端完成**：窃密 App 要把数据发到攻击者邮箱，SMTP 收/发件地址与口令只能硬编码在客户端；为避免明文被字符串扫描，作者用 AES 加密后再放进代码常量。
- **解密调用点直接暴露 key**：反编译 `MainActivity` 可见形如 `b.a.a.a(<cipher>.getBytes(), "E10ADC3949BA59ABBE56E057F20F883E".getBytes())` 的调用——第二个参数就是硬编码 key；实例中对该类用 SSleye 按 AES/CBC/ZeroPadding/Base64、密码 `E10ADC3949BA59ABBE56E057F20F883E`、偏移量（IV）`E10ADC3949BA59AB` 解密成功；但 helper 类源码未在原文展开，工具对“密码/偏移量”字段的确切字节解释（ASCII 串、十六进制摘要或派生）需以反编译实现为准——按上述参数直接用 Python 复现未得到原明文，说明 key/IV 的构造方式仍待确认。
- **弱口令习惯**：`E10ADC3949BA59ABBE56E057F20F883E` 正是 `MD5("123456")`，攻击者把常见弱口令的 MD5 直接当 AES key；遇到硬编码 key 时先对照常见弱口令哈希，往往能直接解释参数来源。
- **字符串常量即密文列表**：`ArrayList` 中逐个 add 的 Base64 串（如 `kbLBbvDVygh5Cp13y6bk7A==`、`sdEHP/sn3FH3JsjpW0pJf8kVH5loexLf5yCliIbyZ4Y=`）分别对应发件邮箱、收件邮箱、口令、电话；逐个用同一 key/IV 解密即可（原文用在线工具逐条解出 `1304567895@gmail.com`、`temp1234@gmail.com`、`qwer123456` 与含 `40085222666` 的提示语）。发送函数（如 `b.b.a.g.a`）接收同一组参数，进一步印证配置用途。
- **为什么能取证成功**：客户端加密的密钥与算法都在 APK 里，逆向可完全复算；AES/CBC + ZeroPadding + Base64 是常见组合，SSleye 等在线工具箱可直接按参数解密；本地以 Python/openssl 复现时须先确认 key/IV 的实际构造（见 PoC 说明）。

## 触发条件

- 取得手机检材或备份，能够提取已安装/聊天收到的 APK 文件；或直接拿到可疑 APK 样本。
- APK 未做强混淆/加固，或能脱壳得到 dex；`jadx` 可正常反编译出常量与调用点。
- 配置解密依赖硬编码 key/IV（而不是服务端下发或设备指纹派生），可用静态分析还原。
- 仅限授权取证与样本分析。

## 利用步骤

1. 在检材中定位可疑安装包（本例从微信聊天附件记录找到 `滴滴滴.apk`，提取后查看 `AndroidManifest.xml` 得包名 `com.lxlxlx.luoliao`，主 Activity 申请 READ_SMS 等敏感权限）。
2. 用 jadx 打开 APK，搜索解密函数调用：形如 `x.x.x.a(<密文>.getBytes(), "<key>".getBytes())`，记录 key 与回调类。
3. 进入 helper 类确认算法参数：AES 模式（CBC）、填充（ZeroPadding）、编码（Base64）、IV（本例为 key 前 16 字节）。
4. 收集 dex 中所有 Base64 密文串（`ArrayList.add` 列表、`u0`/`u1` 等字段），逐个按同一 key/IV 解密。
5. 按语义归类：收件邮箱、发件邮箱、邮箱口令、作者联系电话、发送函数名；结合发送逻辑（`SMTP`/`JavaMail` 调用）确认闭环。
6. 记录 IOC 并输出取证结论；用弱口令哈希表对照 key，判断作者是否使用常见口令派生。

## PoC

```python
from base64 import b64decode
from Crypto.Cipher import AES

key = b"E10ADC3949BA59ABBE56E057F20F883E"   # 来自反编译调用点的硬编码 key，= MD5("123456").upper()
iv = key[:16]                               # 原文在线工具使用的偏移量：key 前 16 字符
for ct in ["<从 dex 提取的 Base64 密文1>", "<密文2>", "<密文3>"]:
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(b64decode(ct))
    print(pt.rstrip(b"\x00"))
# 若 key/IV 不是字符串字面量而是十六进制/摘要，先按代码中的构造方式还原字节再解
```

```java
// 反编译中看到的关键调用（节选，示意）
try {
    ArrayList arrayList = new ArrayList();
    arrayList.add(new String(b.a.a.a(mainActivity.u0.getBytes(),
        "E10ADC3949BA59ABBE56E057F20F883E".getBytes())));
    ...
}
```

说明：原文用在线加解密工具（SSleye）按上述参数逐条解密并获得结果，未展示 helper 类内部实现；复现时应以反编译得到的实际 key/IV/模式为准，不要硬套本示例。

## 变体与关联

- **配置明文型**：不加密、直接在 config 类写 C2 IP/端口或邮箱，见 [[mobile-android-androrat-karma9874-config-jobscheduler-forensics]]。
- **其他加密配置家族**：DES/两阶段 dex 配置见 [[mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription]]；多源外传的 RAT 见 [[mobile-android-bitter-photos-apk-rat-multisource-exfil]]。
- **手机内自加密文件的口令找回**：同一检材中用户自己的加密文件，其口令也可能硬编码在对应 App 里，见 [[mobile-android-encrypted-files-app-hardcoded-password-buildconfig]]。
- **通用 AES 硬编码 key 识别思路**：先看 key 是否为常见弱口令的 MD5/哈希，再看 IV 是否取 key 片段；否则按算法参数穷举模式/填充组合。

## 检测与防御

- **取证/检测**：手机应用列表中出现来源不明的聊天附件 APK；反编译后出现 `AES/CBC/ZeroPadding`、`getBytes()` 传硬编码 32 位十六进制串、SMTP/JavaMail 发送调用；网络侧向 Gmail SMTP/25/465/587 的外联。
- **防御**：不要安装聊天中直接收到的 APK；应用商店与安装来源管控；对出站 SMTP/邮件端口做异常检测；恶意样本侧无有效防护（客户端加密不构成保护），分析端应默认所有硬编码密文可解。
- **边界**：若 APK 使用加固/白盒或 key 由服务端动态下发，静态解密会失败，需要动态 hook 或在授权前提下抓取运行时密钥。
