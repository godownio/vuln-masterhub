---
id: mobile-android-specific-number-call-recording-post-call-exfil
title: Android 银行木马按指定号码录音：监视全部呼叫，命中预设号码的来电/去电即开始记录会话，通话结束后不久把录音内容回传攻击者
type: scenario
domain: mobile
path: mobile/android
technique: android-specific-number-call-recording-post-call-exfil
tags:
- android
- malware
- banker
- call-recording
- audio
- monitoring
- exfiltration
- mobile
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:49:32+08:00'
  notes: 已对照原文核对：后台监视所有呼叫，指定号码来电或去电时开始记录会话，通话结束后不久把会话内容发送给攻击者；原文未给号码配置/录音 API/回传通道，卡片已标注。未验证点：未接触样本。
url: /docs/mobile/android/mobile-android-specific-number-call-recording-post-call-exfil/
draft: false
kb_aliases:
- 指定号码通话录音
- 按号码触发录音
- 通话录音回传木马
- 来电去电号码监控
- Android call recording banker
---

## 一句话结论

该 Android 银行木马（Trojan-Banker.AndroidOS.Faketoken 新变种样本，MD5 CF401E5D21DE36FF583B416FA06231D5）在后台"默默的监视所有的呼叫"：当某个指定电话号码打来电话、或用户拨打该电话号码时，木马开始记录这次会话，并在对话结束后不久把记录的会话内容发送给攻击者——只对特定号码选择性录音，降低暴露面并聚焦高价值通话。

## 原理

- **持续监视呼叫**：木马启动后隐藏应用图标并常驻后台，监视设备上的所有呼叫（原文同时提到它监视用户启动的应用，见覆盖钓鱼卡）。
- **按号码选择性触发**：原文描述"在接收到某个电话号码打来电话或者接收到用户拨打电话给某个电话号码后，恶意软件便开始记录会话"——录音不是对所有通话默认开启，而是命中与"某个电话号码"的呼入或呼出后才开始。对攻击者而言，只录指定号码可控制数据量与被发现风险，并聚焦高价值目标（如与银行、客服或特定联系人的通话）。
- **通话结束后回传**：会话结束后不久，木马把记录的会话内容发送给攻击者（原文未说明是即时上传录音文件还是先存后传）。
- **为什么成立**：Android 应用在获得录音/通话状态相关权限后可监听通话状态并在通话期间用音频 API 录音；木马的"监视所有呼叫 + 按号码筛选 + 通话后外传"把敏感通话内容持续送到攻击者手里，可被用于后续社工、冒充或诈骗。
- **原文未给出**：目标号码的配置方式（内置或 C&C 下发）、使用的录音 API、录音文件格式/存放位置与回传通道等实现细节；相关截图未随文提供。

## 触发条件

- 设备已安装并运行该木马，具备录音与通话状态监听所需权限。
- 出现与指定号码的来电或去电（命中呼入/呼出）。
- 通话结束，设备可联网以回传录音内容。

## 利用步骤

（按原文样本行为还原）

1. 木马在设备后台保持运行，持续监视所有呼叫。
2. 指定号码来电或用户拨打该号码 → 木马开始记录会话。
3. 通话结束 → 木马在不久后把录音内容发送给攻击者。
4. 攻击者获得与指定号码的通话内容。

## PoC

无 PoC：原文仅为行为描述，未给出代码、目标号码配置或回传协议。

## 变体与关联

- [[mobile-android-spyware-mediarecorder-call-recording-prefix-db2-post-callid]]：Triout 间谍软件用 `MediaRecorder` 把通话录到 `.db2` 并 POST 呼叫事件；本卡强调的是"指定号码触发录音 + 通话结束后回传录音内容"的选择性监听模式。
- [[mobile-android-backdoor-real-user-gate-call-duration-install-time-days]]：以真实用户/通话时长/安装天数作为执行门槛（另一类通话相关行为）。
- 同家族的覆盖钓鱼（[[mobile-android-banker-overlay-fake-ui-card-binding-apps]]）与短信拦截类卡可组合成完整信息窃取面。

## 检测与防御

- 检测：应用同时申请 `RECORD_AUDIO` 与电话状态相关权限；后台进程在通话开始/结束时启动录音；通话结束后出现音频文件/大流量外传；系统麦克风使用指示或隐私审计日志异常；与特定号码的通话后马上有网络外联。
- 防御：限制录音与通话状态权限授予；及时升级 Android 版本并关注系统对后台麦克风/通话录音的限制；企业 MDM 管控与安装来源审查；网络侧检测异常外传；用户侧关注异常耗电与麦克风提示。
