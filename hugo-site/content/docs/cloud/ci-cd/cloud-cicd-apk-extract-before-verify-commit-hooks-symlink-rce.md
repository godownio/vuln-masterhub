---
id: cloud-cicd-apk-extract-before-verify-commit-hooks-symlink-rce
title: Alpine apk 恶意包镜像 RCE：签名校验前先解压 .apk → /etc/apk/commit_hooks.d 符号链接绕过清理（ENOTEMPTY）→ commit hook 执行
type: scenario
domain: cloud
path: cloud/ci-cd
technique: apk-extract-before-verify-commit-hooks-symlink-rce
tags:
- supply-chain
- package-manager
- apk
- alpine
- linux
- mitm
- commit-hooks
- code-execution
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:58:47+08:00'
  notes: 已对照原文核对：校验前解压、.apk-new 后缀、commit_hooks.d 目录+符号链接+经链接写入文件、ENOTEMPTY 清理失败机制与原文一致；原文未给完整 PoC，卡内 tar 构造已注明示意未验证
url: /docs/cloud/ci-cd/cloud-cicd-apk-extract-before-verify-commit-hooks-symlink-rce/
draft: false
kb_aliases:
- apk commit hooks RCE
- Alpine apk 任意文件写 RCE
- apk 校验前解压
- commit_hooks.d 符号链接绕过
- 恶意包镜像 apk
---

## 一句话结论

Alpine 的 apk 包管理器在把下载的 .apk（gzip 压缩 tar）解压到根文件系统之后才校验哈希/签名；攻击者控制包源（中间人，或默认仓库不支持 TLS 时的恶意镜像）时，可在包内构造“目录 + 指向该目录的符号链接 + 经链接写入的文件”，让校验失败后的清理在删除目录时遭遇 `ENOTEMPTY` 而中止，把 payload 留在 `/etc/apk/commit_hooks.d/` 下；apk 退出前会执行其中的 commit hook，于是安装期即在用户机器上执行任意代码（包括 Dockerfile 里 `apk add` 的构建机）。

## 原理

- **先解压后校验**：apk 取回 .apk（gzip 压缩的 tar）后，在检查哈希是否与已签名 index 一致之前就先把内容提取到根目录 `\`。解压时每个文件名与硬链接目标都被追加 `.apk-new` 后缀。
- **解压目录不加后缀**：原文指出，提取出来的文件夹不追加 `.apk-new`，因此包内可以创建出真实存在的目录（如 `/etc/apk/commit_hooks.d/x/`）。
- **commit hooks 特性**：apk 退出前会执行 `/etc/apk/commit_hooks.d/` 下的可执行文件；只要能把文件留在这个目录，就等价于 RCE。
- **绕过失败的清理**（原文三步）：
  1. 在 `/etc/apk/commit_hooks.d/` 下创建一个目录（如 `x`）——目录无 `.apk-new` 后缀，解压后保留；
  2. 创建一个符号链接（如 `link`，解压后名字变为 `link.apk-new`），指向 `/etc/apk/commit_hooks.d/x`；
  3. 再创建一个名为 `link` 的文件经该符号链接写入，使 payload 文件落到 `/etc/apk/commit_hooks.d/x/` 内。
- **为什么清理失败**：哈希不匹配时 apk 首先取消 `link.apk-new`（符号链接）的链接，但 `/etc/apk/commit_hooks.d/x` 仍然存在；随后删除 `/etc/apk/commit_hooks.d/` 时因目录非空返回 `ENOTEMPTY`，清理中途失败，payload 存活到 apk 退出，commit hook 被执行。
- **MITM 条件**：默认仓库不支持 TLS（明文 HTTP）时，网络中间人可直接替换下载的 .apk，这会加重问题；容器镜像/Dockerfile 构建中 `apk add` 以 root 运行，hook 也就以 root 执行。
- **现状**：原文称该 bug 已修复、Alpine 镜像已更新（未给出具体版本号）。

## 触发条件

- 攻击者能控制 apk 下载到的 .apk 内容：网络中间人（默认仓库使用非 TLS 源时）或恶意/被劫持的镜像源；
- 目标使用存在该缺陷的 apk 版本（原文仅称已修复，未给版本区间），且 `/etc/apk/commit_hooks.d/` 特性启用；
- 目标以 root 运行 apk（Dockerfile 构建、容器或普通系统安装包时均如此）。

## 利用步骤

1. 构造恶意 .apk（gzip 压缩 tar），包含三类条目（具体条目路径需按 apk 的 `.apk-new` 后缀规则调校）：
   - 目录：`/etc/apk/commit_hooks.d/x/`；
   - 符号链接：指向 `/etc/apk/commit_hooks.d/x`（解压后带 `.apk-new` 后缀）；
   - 经该符号链接写入的文件：内容为 commit hook 脚本（payload）。
2. 让目标 apk 从攻击者控制的源/中间人处下载该 .apk（源为 HTTP 时可直接替换响应）。
3. apk 先解压：生成 `x/` 目录、符号链接与经链接落入 `x/` 的 payload。
4. apk 校验哈希/签名失败并清理：删除 `link.apk-new` 后，删除 `/etc/apk/commit_hooks.d/` 因非空（`x/` 及 payload 还在）返回 `ENOTEMPTY`，清理中止。
5. apk 退出前执行 commit hook，payload 以 apk 权限执行任意代码。

## PoC

无完整 PoC（原文未给出可直接运行的 tar/PoC，仅有演示视频；翻译文本只给出上述三步构造要点）。
按原文描述整理的最小 tar 构造示意（未验证，条目路径需结合 apk 提取时的 `.apk-new` 后缀逻辑调整）：

```python
import tarfile, io

def add_dir(tf, name):
    ti = tarfile.TarInfo(name); ti.type = tarfile.DIRTYPE; ti.mode = 0o755; tf.addfile(ti)

def add_symlink(tf, name, target):
    ti = tarfile.TarInfo(name); ti.type = tarfile.SYMTYPE; ti.linkname = target; tf.addfile(ti)

def add_file(tf, name, data):
    ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o755; tf.addfile(ti, io.BytesIO(data))

payload = b"#!/bin/sh\nid > /tmp/pwned\n"        # commit hook 脚本
with tarfile.open("evil.apk", "w:gz") as tf:
    add_dir(tf, "etc/apk/commit_hooks.d/x")
    add_symlink(tf, "etc/apk/commit_hooks.d/x/link", "/etc/apk/commit_hooks.d/x")
    add_file(tf, "etc/apk/commit_hooks.d/x/link/<payload>", payload)   # 经符号链接写入 x/ 内
```

## 变体与关联

- 同类“安装期/校验前执行”的供应链投毒：[[cloud-cicd-npm-postinstall-supply-chain-poisoning]]（npm postinstall）、[[cloud-cicd-pypi-egg-info-multistage-fileless-shellcode]]（egg_info）、[[cloud-cicd-dependency-confusion-public-package-name-collision]]。
- 若进入容器后需要让失败的 apk 进程以退出码 0 结束（避免 Dockerfile 构建失败），见 [[pentest-c2-linux-proc-mem-text-overwrite-exit-zero]]。
- 边界：源启用 TLS 且签名校验完整时 MITM 不可行；修复后的 apk 会先校验再解压或修正清理逻辑；此链依赖 commit_hooks.d 特性的启用。

## 检测与防御

- 防御：apk 源强制使用 TLS；保持镜像与 apk-tools 为修复后版本；Dockerfile 构建时不要把不可信/明文源暴露给 apk；限制构建机的出网源与镜像源。
- 检测：监控 `/etc/apk/commit_hooks.d/` 新增/变更文件；审计 apk 校验失败（哈希不匹配）却仍有 hook 执行、或 `.apk-new` 残留与 `ENOTEMPTY` 清理失败日志；对镜像源响应做签名验证与一致性校验。
