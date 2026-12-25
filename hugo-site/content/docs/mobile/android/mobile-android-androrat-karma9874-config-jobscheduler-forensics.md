---
id: mobile-android-androrat-karma9874-config-jobscheduler-forensics
title: AndroRAT（karma9874）木马取证：伪装 Google Service Framework 的 reverseshell2 样本配置、JobScheduler 持久化与 C2 证据
type: scenario
domain: mobile
path: mobile/android
technique: androrat-karma9874-config-jobscheduler-forensics
tags:
- android
- malware
- rat
- androrat
- forensics
- job-scheduler
- c2
- apk
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:30:16+08:00'
  notes: 已对照原文 Q29-38 及图45/46/49/50/51/54核对：应用名 Google Service Framework、包名 com.example.reverseshell2、MD5 23a1527d…、config 类 IP=92.67.33.56/port=8000/icon=true、服务端 - By karma9874 与 Got connection、camList/takepic 1 前置摄像头存 /root/AndroRAT/Dumps/、JobInfo(123).setPersisted(true).setPeriodic(900000L)、mistat.xml IMEI 865372026366143、浏览器 Directory listing http://192.168.180.107:6262/ 均与原文/图一致；与 DroidJack/SandroRAT、AhMyth 及 sms-interceptor 卡为不同家族。未执行样本。
url: /docs/mobile/android/mobile-android-androrat-karma9874-config-jobscheduler-forensics/
draft: false
kb_aliases:
- AndroRAT 取证
- reverseshell2
- com.example.reverseshell2
- Google Service Framework 伪装木马
- Android RAT 配置提取
- JobScheduler 持久化取证
---

## 一句话结论

包名 `com.example.reverseshell2`、应用名伪装成 "Google Service Framework" 且带梆梆加固的 APK 是开源 AndroRAT（karma9874 版）的默认构建；脱壳后反编译 `config` 类可直接读出硬编码的 C2 IP/端口，配合 `JobScheduler` 的 15 分钟周期持久化任务与服务端控制台（"Made By karma9874"）的 `deviceInfo/camList/takepic` 输出，可把样本、C2 与受害者失窃数据（如前置摄像头照片）完整关联。

## 原理

- **默认包名/配置类暴露身份**：AndroRAT（karma9874 的 AndroidRAT）源码默认包名 `com.example.reverseshell2`，配置写在 `config` 类中：`public static String IP`、`public static String port`、`public static boolean icon`。攻击者打包时往往不改包名与类结构，因此脱壳后的 dex 中一搜即得 C2 地址。
- **作业调度持久化**：样本在主活动中用 `JobScheduler` 注册周期任务（`JobInfo.Builder(123, ComponentName).setPersisted(true).setPeriodic(900000L)`，即 15 分钟一次），比老式 `BOOT_COMPLETED` 广播更隐蔽且系统重启后仍保留，用于保持远控进程存活。
- **服务端控制台留痕**：AndroRAT 服务端启动后打印 "Made By karma9874"，收到连接时显示 "Got connection from (<ip>, <port>)"；内置命令 `deviceInfo` 返回厂商/型号/系统版本，`camList` 列出前后摄像头，`takepic 1` 调用前置摄像头拍照并把图片存到服务端 `/root/AndroRAT/Dumps/` 目录，这些日志与文件即失窃证据。
- **伪装与加固**：应用名/图标仿冒系统组件（Google Service Framework）降低受害者警觉；梆梆加固使直接反编译只看到壳，需要先脱壳才能拿到 config 与 dex 逻辑。
- **安装来源线索**：手机浏览器历史中出现 `http://<内网IP>:<端口>/` 的 "Directory listing for /" 页面，说明 APK 通过攻击者临时开放的文件服务器分发，可据此固定入侵入口。

## 触发条件

- 取得手机检材/备份（含已安装应用与浏览器记录）或 APK 样本。
- 样本带壳（如梆梆），需要脱壳工具或动态 dump 才能读取真实 dex。
- 服务端日志、内存转储或网络流量可与样本中的 C2 配置对应。

## 利用步骤

1. 在检材应用列表中按应用名/图标筛选伪装应用，记录包名（`com.example.reverseshell2`）、版本、安装时间、MD5。
2. 用梆梆脱壳工具/一键脱壳得到真实 dex，jadx 搜索 `config` 类或字符串常量 `IP`/`port`，提取 C2（如 `92.67.33.56:8000`）；同时检查 `AndroidManifest.xml` 的 CAMERA、短信、定位、开机等权限与 JobService 声明。
3. 在代码中确认持久化方式：`JobScheduler.schedule` + `setPersisted(true)` + `setPeriodic(...)`，记录任务 ID 与周期。
4. 用 C2 IP:端口关联服务端日志/流量：`Got connection from (...)`、`deviceInfo`、`camList`、`takepic <id>` 与 `/root/AndroRAT/Dumps/Image_*.jpg`；对照照片时间与受害者检材内时间线。
5. 补充设备身份证据：`mi_stat`/`mistat.xml` 等系统备份文件中的 IMEI、剪贴板与输入法记录中的敏感信息（如身份证号），用于确认受害者与设备。
6. 回溯安装入口：浏览器历史中检索目录列举页/APK 下载 URL，固定投递地址与时间。

## PoC

无 PoC（样本分析与取证步骤，未执行样本）。关键特征片段：

```java
// 脱壳后 dex 中的配置类
public class config {
    public static String IP = "<C2-IP>";
    public static String port = "<port>";
    public static boolean icon = true;
}

// 持久化：15 分钟周期、重启后保留
JobInfo info = new JobInfo.Builder(123, new ComponentName(ctx, jobScheduler.class))
        .setPersisted(true).setPeriodic(900000L).build();
```

## 变体与关联

- 与 DroidJack/SandroRAT（`net.droidjack.server`，Kryonet UDP/TCP、Controller 模块化）为不同家族：AndroRAT 的配置类与 JobScheduler 持久化是区分点。
- 与 AhMyth RAT 的区别在网络协议与配置存储方式；AhMyth 流量解析已有独立卡。
- 老版本 AndroRAT 使用 `BOOT_COMPLETED`/Service 持久化；karma9874 版改为 JobScheduler。
- 同类样本常改包名/换壳，但 config 类结构与服务端 banner、命令集基本不变，可作为家族指纹。

## 检测与防御

- 移动端：仅从官方商店安装应用，禁止未知来源；企业 MDM 建立应用白名单，监控 `JobScheduler` 异常周期任务与隐藏应用。
- 网络侧：封禁已知 C2，对移动网段出现的固定端口明文长连接做告警。
- 取证侧：检查浏览器目录列举页面与 APK 下载记录、应用安装时间、`mi_stat`/`mistat.xml` 等备份元数据，形成完整证据链。
