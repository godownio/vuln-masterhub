---
id: cloud-paas-readonly-sandbox-tmp-exec-uploaded-binary
title: 只读 PaaS 沙箱里运行自带二进制：静态链接后随应用上传，运行时复制到 /tmp 并 chmod +x 再执行（如 nmap、自写 gRPC 客户端）
type: scenario
domain: cloud
path: cloud
technique: readonly-paas-sandbox-tmp-exec-uploaded-binary
tags:
- cloud
- paas
- sandbox
- linux
- binary-execution
- bugbounty
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T06:06:46+08:00'
  notes: 已对照原文核对：只读文件系统下随应用上传静态链接二进制、运行时复制到 /tmp 并 chmod +x 执行（nmap 扫 169.254.169.253 发现 4 端口 gRPC、自写 C++ gRPC 客户端），与原文一致；未含原厂商/平台名。
url: /docs/cloud/cloud-paas-readonly-sandbox-tmp-exec-uploaded-binary/
draft: false
kb_aliases:
- 沙箱 /tmp 执行二进制
- 只读文件系统 运行 二进制
- PaaS 上传静态链接 nmap
- 应用目录只读 复制到 /tmp
- 托管运行时 执行外部程序
---

## 一句话结论

托管 PaaS 运行时的应用目录通常是只读的，上传的可执行文件没有执行位也不能 chmod；但 `/tmp` 可写——把静态链接的二进制（nmap、自写 gRPC 客户端等）随应用一起上传，运行时先复制到 `/tmp`，`chmod +x`（如 0777）后再用 `Runtime.exec`/`ProcessBuilder` 执行，就得到"在沙箱里跑任意本地工具"的能力（原文用它扫 link-local 内部服务，发现了 gRPC 内部端口）。

## 原理

- 托管运行时应用代码位于只读文件系统，上传的二进制缺执行位且不能就地 chmod；`/tmp` 是唯一可写、可执行的位置。
- 静态链接（如 `gcc -static` 或官方 static 构建的 nmap）避免目标运行时缺 glibc 版本或依赖库。
- 执行时用 Java 文件 API 把资源复制到 `/tmp`，再 `setExecutable(true)` / `chmod`，最后用 `ProcessBuilder` 启动。

## 触发条件

- 能向托管运行时部署自定义应用代码（Java 等）。
- `/tmp` 可写且允许执行（未挂 noexec）。
- 平台允许应用启动子进程（原文环境允许）。

## 利用步骤

1. 把静态链接二进制放进应用的资源/文件（随版本上传）。
2. 运行时把它复制到 `/tmp/<name>`。
3. 加执行位：`setExecutable(true, false)` 或 `chmod 0777 /tmp/<name>`。
4. `ProcessBuilder("/tmp/<name>", ...)` 执行。
5. 原文示例：跑 nmap 扫 `169.254.169.253`，发现 4 端口 gRPC 内部服务；也用 /tmp 跑自写 C++ gRPC 客户端（内置 Java gRPC 库不完整时更省事）。

## PoC

```java
// 伪代码：应用自带资源 res/nmap（静态链接）
InputStream in = App.class.getResourceAsStream("/res/nmap");
java.nio.file.Path p = java.nio.file.Paths.get("/tmp/nmap");
java.nio.file.Files.copy(in, p, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
p.toFile().setExecutable(true, false);              // chmod +x
new ProcessBuilder("/tmp/nmap", "-Pn", "-n", "-p-", "169.254.169.253").start();
```

或直接 shell：`cp res/nmap /tmp/nmap && chmod 777 /tmp/nmap && /tmp/nmap ...`

## 变体与关联

- 关联：[[cloud-paas-remote-api-rpc-http-security-ticket-internal-call]]、[[cloud-paas-rpc-apihost-grpc-stubby-generic-call-hidden-method-oracle]]。
- 同思路适用于任何"只读根文件系统 + 可写 /tmp"的容器/沙箱（CI runner、Jenkins agent 等）。
- 边界：`/tmp` 挂 noexec、平台禁止子进程、或不允许加载 native 客户端时需换纯 Java 方案（原文遇到内置 gRPC 库不完整的问题）。

## 检测与防御

- 防御：`/tmp` 挂 noexec；限制运行子进程（seccomp/沙箱策略）；监控应用目录出现可执行二进制。
- 检测：沙箱内进程 execve /tmp 下刚写入的二进制；/tmp 出现 chmod 0777 的新文件；nmap 特征流量。
- 审计：托管运行时对 link-local 端口的扫描/连接告警。
