---
id: iot-vehicle-ota-log-package-url-firmware-download
title: 车联网 OTA 服务日志越权暴露固件包地址：signed 但 encrypted=false，直接下载全车固件
type: scenario
domain: iot
path: iot/vehicle
technique: ota-service-log-package-url-firmware-download
tags:
- iot
- vehicle
- ota
- firmware
- authorization
- information-disclosure
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:39:20+08:00'
  notes: 已对照原文与全部15张幻灯片核对：img09审计OTA服务日志越权获取全车固件包一节与JSON字段signed=true/packageSize=727456/url/encrypted=false/packageName/signKeyId=OTA2048一致，卡内URL与包名已脱敏；原文未展示请求与越权细节，保留confidence low合理，场景成立可保留
url: /docs/iot/vehicle/iot-vehicle-ota-log-package-url-firmware-download/
draft: false
kb_aliases:
- OTA 日志泄露固件包
- 越权获取全车固件
- OTA package URL
- signed 不加密固件
- cdnshamdown
---

## 一句话结论

车联网 OTA 服务的日志/查询接口若缺少鉴权或权限校验，会向低权限用户返回固件包元数据——包括 CDN 下载 URL、包名、大小以及 `signed`/`encrypted` 标志；当包只签名不加密（`encrypted: false`）时，攻击者可直接下载全车固件，用于提取密钥、证书、调试入口与后续漏洞。

## 原理

- **OTA 日志记录包元数据**：OTA 服务在升级过程中会把固件包信息写入日志/审计记录，典型字段包括 `url`（CDN 下载地址）、`packageName`、`packageSize`、`signed`、`encrypted`、`versionNote`、`signKeyId`。
- **鉴权缺失/越权**：若日志查询接口只做了身份认证而未校验数据归属（如任意登录用户可按 VIN/任务 ID 查他人日志），或日志接口本身未授权即可访问，攻击者就能拿到固件包地址。
- **签名不等于保密**：`signed: true` 只保证包完整性/来源，防止篡改；`encrypted: false` 表示包本身是明文 zip，任何拿到 URL 的人都能下载并解包。若下载 URL 是公开 CDN 且无过期签名，泄露后长期可用。
- **危害路径**：全车固件 → 解包得到系统镜像/应用/脚本 → 提取车云证书、TBOX/ADB/SSH 凭据、调试服务、密钥与硬编码接口 → 进一步控制或横向。

## 触发条件

- 目标 OTA 服务提供日志/任务查询接口，且存在未授权访问或按 VIN/任务 ID 的越权。
- 日志/响应中包含固件包 `url` 等元数据；`encrypted` 为 false 或可获取解密密钥。
- CDN 下载地址可达且未限制来源（或限制可绕过）。
- 仅在授权范围内测试，不下载与业务无关的他人固件。

## 利用步骤

1. 枚举 OTA 服务相关接口（升级任务、日志、审计、版本查询），观察是否需要认证与权限校验。
2. 用低权限账号（或未授权）按 VIN/任务 ID 查询日志，检索 `url`、`packageName`、`signed`、`encrypted`、`signKeyId` 等字段。
3. 提取固件包 URL，先用 `HEAD` 获取大小与类型，确认与日志中的 `packageSize` 一致。
4. 下载 zip 并校验哈希/签名；若 `encrypted: false` 直接解压，得到系统镜像、APK、脚本与配置。
5. 对固件做只读静态分析（解包 sparse 镜像、反编译 APK、搜索凭据/证书/接口），形成攻击面清单。
6. 记录越权证据并停止扩散；不修改 OTA 服务与固件包。

## PoC

```text
# OTA 日志/任务响应中的典型包元数据（示意，敏感值已脱敏）
{
  "signed": true,
  "packageSize": 727456,
  "url": "http://<ota-cdn>/static/<path>/prod/<package>.zip",
  "encrypted": false,
  "versionNote": "",
  "packageName": "<platform>.zip",
  "signKeyId": "OTA2048"
}
```

```bash
# 提取 URL 后先看头部，确认是 zip 且大小与日志一致
curl -sI "<package_url>" | grep -iE 'HTTP/|content-length|content-type'
curl -s -o package.zip "<package_url>"
file package.zip
unzip -l package.zip | head
```

## 变体与关联

- 变体：日志接口正常鉴权，但普通车主/低权限账号可越权查看其他 VIN 的升级记录（IDOR）。
- 变体：包已加密时，先找车端 OTA 解密密钥（固件/证书/握手流程）或客户端下载器中的密钥。
- 变体：CDN URL 带过期签名但可预测/重放，或对象存储桶可列举。
- 关联：车机固件 sparse 镜像解包与挂载、OTA 握手加密流量分析、TBOX 凭据与网络横向。
- 边界：日志接口严格按用户/车辆隔离且返回脱敏字段、固件包加密且密钥受控、CDN 使用短时效签名时，本场景不成立。

## 检测与防御

- OTA 服务：日志/任务接口按用户与车辆做对象级鉴权，返回脱敏元数据；禁止在日志中记录可直接下载的长期 URL。
- 固件分发：包加密（signed + encrypted），下载 URL 使用短时效签名并绑定设备/任务；CDN 限制 Referer/来源。
- 监测：同一账号/来源批量查询不同 VIN 的 OTA 日志、异常下载固件包的行为；对固件包下载量突增告警。
