---
id: web-java-component-scdf-skipper-upload-name-traversal-arbitrary-file-write
title: Spring Cloud Data Flow Skipper 包上传 name 未过滤 ../：包目录与 zip 写路径双重穿越，解压实现任意文件写入
type: scenario
domain: web
path: web/java/component
technique: scdf-skipper-upload-name-path-traversal-zip-extract-file-write
tags:
- web
- java
- spring
- scdf
- skipper
- file-upload
- path-traversal
- zip
- arbitrary-file-write
- cve-2024-22263
cve:
- CVE-2024-22263
affected_versions: 2.10.0 - 2.11.2
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:29:55+08:00'
  notes: 已对照原文与6张图片核对：name未过滤../、包目录与zip写路径双重穿越、解压落地复现一致；affected_versions按原文影响范围2.10.0-2.11.2填写
url: /docs/web/java/component/web-java-component-scdf-skipper-upload-name-traversal-arbitrary-file-write/
draft: false
kb_aliases:
- Spring Cloud Data Flow 任意文件写入
- Skipper Server upload name 目录穿越
- /api/package/upload 路径穿越
- CVE-2024-22263
- ZipUtil.unpack 解压穿越
- package upload name traversal
---

## 一句话结论

Spring Cloud Data Flow 的 Skipper Server 在 `/api/package/upload` 中把请求字段 `name` 直接拼进包目录和 zip 文件路径：`packageDir = new File(tmp + "/" + name)` 先 `mkdir`、`packageFile = packageDir.getPath() + "/" + name + "-" + version + ".zip"` 再写入并 `ZipUtil.unpack` 解压；`name` 传 `../../lll` 未做任何 `../` 过滤，包目录与 zip 文件路径同时穿越，解压内容落到文件系统任意位置，实现任意文件写入（可进一步按目标环境写配置/计划任务等转为代码执行）。

## 原理

- **入口与校验**：`PackageController.upload` → `packageService.upload(uploadRequest)`。`validateUploadRequest` 只检查 `repoName/name/version/extension` 非空、`version` 能通过 `Version.valueOf` 语义化版本解析、`extension` 必须为 `zip`、字节数组非空，且与已有包不重名——**没有对 `name` 的字符/路径校验**。
- **仓库约束**：`getRepositoryToUpload(repoName)` 要求 `repoName` 对应一个已存在的本地仓库，默认环境里只有 `local`，因此 `repoName` 固定为 `local` 即可。
- **第一处穿越（目录）**：`File packageDir = new File(packageDirPath + File.separator + uploadRequest.getName()); packageDir.mkdir();`——`packageDirPath` 是 `TempFileUtils.createTempDirectory("skipperUpload")` 的临时目录，`name=../../lll` 时 `File` 拼接不做规范化，`mkdir` 在临时目录之上两级创建 `lll`。
- **第二处穿越（zip 写路径）**：`Path packageFile = Paths.get(packageDir.getPath() + File.separator + uploadRequest.getName() + "-" + version + "." + extension)`；`Files.write(packageFile, packageFileAsBytes)` 把上传字节写到穿越后的目录（本例 zip 名仍含 `../`，`Paths.get` 同样不规范化）。
- **解压落地**：`ZipUtil.unpack(packageFile.toFile(), packageDir)` 把 zip 解压到穿越后的 `packageDir`；攻击者控制 zip 内容，写入点、文件名全部可控。
- **为什么成立**：Java 的 `File`/`Paths.get` 字符串拼接不会消解 `..`，只有显式 `normalize()` 或逐段校验才能阻止；Skipper 进程权限即可写任意可写路径；API 只要可访问（有 Skipper Server API 权限）就能触发。
- **危害延伸**：任意文件写入可写应用配置、启动脚本、计划任务、SSH 授权文件等，具体落点取决于目标环境；原文仅验证"解压到任意目录"即止，未给出具体 getshell 落点。
- **修复线索**（原文截图）：修复提交先构造 `fullName = name.trim() + "-" + version.trim() + "." + extension.trim()` 再拼 `packageFile`（属修复的一部分，截图未展示完整校验）；正确修法应对 `name` 做路径字符白名单并在拼接后 `normalize()` + `startsWith(packageDir)` 校验。

## 触发条件

- 目标为 Spring Cloud Data Flow Skipper Server 2.10.0 - 2.11.2，且 `/api/package/upload` 可达（具有 Skipper Server API 访问权限）。
- `repoName` 指向已存在的本地仓库（默认 `local`）；`version` 为合法语义化版本；`extension=zip`；`packageFileAsBytes` 为完整 zip 字节数组。
- `name` 可与 `../../` 组合穿过临时目录直达目标路径（目标路径对 Skipper 进程可写）。
- 不存在同名包记录（首次上传即可）。

## 利用步骤

1. 准备一个 zip（内容任意，用来证明解压落点；后续可换成要写入的恶意文件）。
2. 将 zip 读为字节数组（`[b for b in open('1.zip','rb').read()]`）。
3. 向 `/api/package/upload` 发送 JSON：`repoName=local`、`name=../../lll`、`version=1.1.1`、`extension=zip`、`packageFileAsBytes=[...]`。
4. 到穿越后的目录（如临时目录上两级的 `lll`）确认 zip 内容被解压写入（原文验证写入 `1.txt`）。
5. 将 zip 内容换为对目标环境有执行效果的落地文件（计划任务、启动脚本、配置覆盖等），完成从任意文件写入到代码执行的转化。

## PoC

```python
import requests

zip_bytes = open('1.zip', 'rb').read()
body = {
    "repoName": "local",
    "name": "../../lll",          # 未过滤的路径穿越
    "version": "1.1.1",
    "extension": "zip",
    "packageFileAsBytes": list(zip_bytes),
}
requests.post("http://skipper-server:7577/api/package/upload", json=body)
# 之后检查 <skipperUpload 临时目录>/../../lll 下是否出现 zip 内文件
```

```text
zip 内容任意即可验证；实际利用把 zip 内文件换成目标环境可执行/可加载的落地物。
```

## 变体与关联

- 同入口的第二条链（YAML 反序列化 RCE）：上传包内的 `package.yaml` 被 SnakeYAML 解析，见 [[web-java-component-scdf-skipper-package-yaml-snakeyaml-deserialization-rce]]；两条漏洞共用 `/api/package/upload` 入口，只是 sink 不同。
- 同类"压缩包条目名/解压目标未校验"模式：[[code-analysis-vuln-discovery-default-insecure-archive-extract-api]]（按 API 清单排查 ZipUtil/untar 等默认不安全解压）。
- 变体：若只有 zip 条目名可控而解压目标目录固定，则退化为 zip slip（条目含 `../`）；若 `name` 被过滤，可检查 `version` 等其它拼路径字段是否同样未校验。
- 边界：`name` 白名单化、拼接后 `normalize()`+前缀校验、解压逐条目校验落点、以只读/受限用户运行 Skipper 时，本手法被阻断。

## 检测与防御

- 代码层：`name`/`repoName` 等拼路径字段做白名单（如 `^[A-Za-z0-9._-]+$`、拒绝 `..` 与路径分隔符）；拼接后 `Paths.get(...).normalize()` 并校验 `startsWith(目标根目录)`；解压时对每个条目 `normalize()` 后同样校验。
- 部署层：Skipper Server API 只对可信网络/身份开放，避免默认凭据；服务以最小权限用户运行，目标目录只读挂载；监控上传接口出现 `../` 的 `name` 字段。
- 修复：升级到包含 CVE-2024-22263 修复的版本，并验证 `name=../../x` 被拒绝。
