---
id: ai-security-supply-chain-ollama-zip-slip-ld-preload-rce
title: Ollama ZIP Slip（CVE-2024-45436）：恶意模型 ZIP 路径穿越写 /etc/ld.so.preload，embeddings 触发预加载 RCE
type: scenario
domain: ai-security
path: ai-security/supply-chain
technique: ollama-zip-slip-ld-preload-rce
tags:
- ai-security
- ollama
- zip-slip
- path-traversal
- ld-preload
- rce
- supply-chain
- linux
cve:
- CVE-2024-45436
affected_versions: 0.1.46 及更早版本（0.1.47 修复；仅 Linux）
severity: critical
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1017
  verified_at: '2026-12-10T00:57:57+08:00'
  notes: 已对照原文核对：parseFromZipFile 未校验条目路径的成因、0.1.47 改用 filepath.Join+strings.HasPrefix 前缀校验的修复、恶意 .so constructor 载荷、blob 上传→create→embeddings 触发链、CVE-2024-45436 与 affected_versions 均与原文一致；2 张图已读（diff 与复现截图吻合，截图显示反弹 root）。PoC 未在真实环境执行。
url: /docs/ai-security/supply-chain/ai-security-supply-chain-ollama-zip-slip-ld-preload-rce/
draft: false
kb_aliases:
- CVE-2024-45436
- Ollama Zip Slip
- parseFromZipFile 路径穿越
- ld.so.preload 劫持
- Ollama blob 上传 RCE
---

## 一句话结论

Ollama 0.1.46 及更早版本在 `model.go` 的 `parseFromZipFile` 中解压上传的模型 ZIP 时不校验条目路径（Zip Slip）：恶意 ZIP 中带 `../../../../...` 的条目可把编译好的 `hook.so` 写到 `/tmp/hook.so`，并把 `/etc/ld.so.preload` 覆盖为指向该 .so 的路径；此后 Ollama 进程侧任意一次新的动态链接程序启动（如调用 `/api/embeddings`）都会预加载恶意共享库，在其构造函数中执行任意命令（以 Ollama 服务权限，常见为 root）。仅 Linux 受影响。

## 原理

- **Zip Slip**：ZIP 中每个条目的文件名写在文件头里，攻击者可以构造 `../../../../../../tmp/hook.so` 这类名字。旧版 `parseFromZipFile` 先用 `os.MkdirTemp(filepath.Dir(file.Name()), "")` 建临时目录，随后按 `r.File` 逐个把条目按 `f.Name` 直接拼路径落盘，没有校验解压结果是否仍在临时目录内，于是条目路径中的 `../` 使写入越界到任意目录。
- **修复方式**：0.1.47 把解压逻辑拆到 `extractFromZipFile`，对每个条目计算 `n := filepath.Join(p, f.Name)` 后校验 `strings.HasPrefix(n, p)`，不在前缀内则跳过（日志 "skipped extracting file outside of context"）。
- **ld.so.preload 劫持**：Linux 动态链接器在程序启动时会读取 `/etc/ld.so.preload`，逐行把其中列出的共享库预加载进新进程。把该文件写成一行 `/tmp/hook.so`，即可让之后启动的程序加载攻击者的库。
- **载荷执行时机**：恶意 .so 用 `__attribute__((constructor))` 在加载时执行：先 `unlink("/etc/ld.so.preload")` 与 `unlink("/tmp/hook.so")` 清理痕迹，再 `system(...)` 执行反弹 shell 命令。
- **触发面**：Ollama 的 blob 上传接口允许写入任意 digest 对应的 blob 文件；创建引用该 blob 的模型后，调用 `/api/embeddings` 会触发模型处理流程启动新的动态链接程序/进程，从而加载被劫持的 `ld.so.preload`。文章指出该命令执行无回显，常规做法是反弹 shell。

## 触发条件

- 目标运行 Ollama 0.1.46 或更早版本（`GET /api/version` 可直接确认），且默认 11434 端口对攻击者可达。
- 目标为 Linux（漏洞依赖 Zip Slip + `/etc/ld.so.preload` 机制）。
- Ollama 服务进程对 `/etc/ld.so.preload` 与 `/tmp` 有写权限（root 或容器内 root 常见）。
- 攻击者能调用 blob 上传/模型创建/embeddings 接口（Ollama 默认无认证）。

## 利用步骤

1. `GET /api/version` 确认版本 ≤ 0.1.46。
2. 编写 `hook.c`（构造函数中 unlink 清理后 `system()` 执行反弹 shell 命令），`gcc -shared -fPIC -o hook.so hook.c` 本地编译。
3. 构造恶意 ZIP：包含条目 `../../../../../../../../../../tmp/hook.so`（载荷）与 `../../../../../../../../../../etc/ld.so.preload`（内容指向 `/tmp/hook.so`）。
4. 将 ZIP 作为 blob 上传（blob API `/api/blobs/{digest}`；原文复现脚本也使用 `api/upload/` 入口），计算 sha256 作为 digest。
5. 通过 `/api/create` 创建一个引用该 blob 的模型。
6. 请求 `/api/embeddings` 触发；在攻击端监听反弹 shell，命令以 Ollama 服务权限执行。

## PoC

恶意共享对象（原文示例，命令处替换为反弹 shell）：

```c
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void __attribute__((constructor)) myInitFunction() {
    const char *f1 = "/etc/ld.so.preload";
    const char *f2 = "/tmp/hook.so";
    unlink(f1);
    unlink(f2);
    system("bash -c '<command>'");
}
```

ZIP 条目（示意）：

```text
../../../../../../../../../../tmp/hook.so
../../../../../../../../../../etc/ld.so.preload   # 内容: /tmp/hook.so
```

文章给出的复现脚本：`python exp.py <target_url> <command>`（自动生成 C 代码、编译 so、打包恶意 ZIP、上传并触发）。也可从 `/api/version` 直接判断版本是否低于 0.1.47。

## 变体与关联

- 关联：[[ai-security-supply-chain-ollama-digest-path-traversal-file-read-write]]（同产品 CVE-2024-37032：registry manifest digest 路径穿越实现任意文件读/写，影响 < 0.1.34；本卡是 0.1.46 及更早的 ZIP Slip，不同入口与不同漏洞）。
- 变体：任何"上传归档后服务端解压"的 AI 模型/插件导入入口都应视为 Zip Slip 候选；有任意文件写后可复用 `ld.so.preload`（Linux）或计划任务/启动项（其他系统）完成提权/持久化。
- 边界：仅 Linux；写入 `/etc` 依赖进程权限；0.1.47 已通过前缀校验修复；命令执行无回显，需反弹或带外确认。

## 检测与防御

- 防御：升级 Ollama ≥ 0.1.47；限制 11434 API 的网络暴露并加认证/反代；容器以非 root 运行并使用只读根文件系统。
- 防御：归档解压前规范化条目路径并校验解压结果位于目标目录内（拒绝 `..`、绝对路径、符号链接条目）。
- 检测：监控 `/etc/ld.so.preload`、`/tmp/*.so` 的创建/修改；Ollama 日志中的 blob 上传与模型创建异常；对暴露的 Ollama 版本接口做资产扫描（`/api/version` < 0.1.47 告警）。
- 检测：反序列化/解压类接口审计；进程启动加载非系统路径共享库的审计（auditd 监控 openat of `/etc/ld.so.preload`）。
