---
id: cloud-cloud-iam-host-config-key-object-storage-backup-keypair-escalation
title: 被控主机配置泄露云 AK/SK 后沿对象存储横向：可读桶内旧版备份 tar.gz 的开发环境配置泄露高权限实例密钥对（key-pair），再读取全部桶的源码、证书私钥与业务数据
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: host-config-cloud-key-object-storage-old-backup-keypair-escalation
tags:
- cloud
- access-key
- credential-leak
- backup
- object-storage
- keypair
- privilege-escalation
- lateral-movement
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1472
  verified_at: '2026-12-21T13:37:00+08:00'
  notes: 已对照原文与全部3图核对：config.json 取云 key→约82个桶仅1个可读→旧版 tar.gz 中 Vagrant 配置泄露高权限 key-pair→全桶读取源码/证书/数据的链条与原文一致；按审核要求卡内云厂商/云产品名（CLI 命令、密钥前缀、凭据路径与相关卡链接）已匿名化为占位并同步 staging 草稿；dedup=new（top related 0.8938/0.8848/0.8901 均非同链，dedup_review 成立）；未实机复现。
url: /docs/cloud/cloud-iam/cloud-cloud-iam-host-config-key-object-storage-backup-keypair-escalation/
draft: false
kb_aliases:
- 云凭据链式放大
- 对象存储备份泄露实例密钥对
- 开发环境配置泄露云密钥
- config.json 中云密钥
- 对象存储旧备份找更高权限凭据
- host config cloud key to object storage backup escalation
---

## 一句话结论

拿到一台云主机的 shell 后，其服务配置文件（如 `/etc/<service>/config.json`）里常有明文云访问密钥。用这组 AK/SK 枚举对象存储桶，若只有少数桶可读，就翻该桶里的历史发布包/备份（如 `*-latest.tar.gz` 及旧迭代版本）：旧版本中的开发环境配置文件（Vagrant 配置）可能硬编码了另一组更高权限的云密钥（云服务器实例 key-pair），换成它即可访问该账号下的全部桶——源码、SSL 证书与私钥、用户数据等。原文即沿这条链从一台管理后台主机一路拿到全部对象存储数据。

## 原理

- **主机配置文件里的云凭据**：云主机上部署的服务（原文为某监控管理系统的配置 `/etc/<service>/config.json`）常把第三方服务凭据明文写在配置里，包括云访问 key-pair（access_key_id/secret_access_key）、邮件账号、告警平台 key 等；拿到主机文件读权限就能直接使用云 API。
- **第一组 key 权限有限**：云账号的访问控制策略通常只授予该服务所需的最小权限；原文这组 key 在约 82 个对象存储桶/区域中，只有 1 个（部署工具桶）可列举与读取，其余桶只返回名字或被拒（AccessDenied）。
- **可读桶中的备份包**：部署流程会把发布包（原文 `<service>-latest.tar.gz` 及其历次迭代版本）上传到桶里以便自动伸缩/部署。最新版无敏感信息，但旧版本中保留了开发/运维用的 `Vagrant` 配置文件，内部硬编码了一组云服务器实例 key-pair（开发机/运维用的高权限云密钥）。
- **权限放大**：用旧版本的实例 key-pair 调云 API 后可列出并下载所有桶对象——因为该账号内存储桶并未按服务隔离（原文指出敏感数据间没有做隔离，一个 key 即可访问所有桶）。由此得到后台源码、统计、SSL 证书/私钥、用户上传内容等。
- **根因**：主机配置文件明文存长期密钥 + 备份/旧版本未清理敏感配置 + 云账号内对象存储权限边界缺失。

## 触发条件

- 已取得主机/容器命令执行，可读服务配置文件（`/etc/<service>/config.json`、环境变量、`~/.<cloud>/credentials` 等）并提取云 AK/SK。
- 该密钥能列举/读取至少一个存有应用发布包或备份的对象存储桶（通常是部署/自动伸缩桶）。
- 桶内旧版本备份中存在更高权限的云凭据（key-pair、开发配置等），且未加密/可读。
- 云账号的桶权限未按服务隔离，高权限 key 可跨桶读取全部对象。

## 利用步骤

1. 在已控主机上翻服务配置与凭据文件：`/etc/*/config.json`、环境变量、`~/.<cloud>/credentials`、部署脚本等；原文在监控服务配置中取得一组云访问 key-pair。
2. 用这组 key 调对象存储 API 列桶并逐桶尝试列举对象：记录可读桶（原文仅 1 个可读）与返回 AccessDenied 的桶名。
3. 在可读桶中枚举对象，找发布/备份压缩包（`*-latest.tar.gz` 及其历史版本）并下载。
4. 解包最新版本与若干旧版本，grep 云密钥特征（`access_key`、`secret`、`keypair`、`<AK 前缀>` 等）与配置文件；原文在一个旧版本的 Vagrant 配置中找到另一组云实例 key-pair。
5. 换成新取得的 key-pair 再次枚举全部桶，并下载敏感对象：源代码、统计、SSL 证书与私钥（原文可读取平台域名与私有 API 的证书）、用户数据等。
6. 汇总并报告影响（原文遵守授权范围未继续滥用用户数据）。

## PoC

```bash
# 1) 主机侧：从服务配置读取云密钥（字段名示意）
cat /etc/<service>/config.json
#   { "cloud": {"access_key_id": "<云 AK>", "secret_access_key": "..."}, ... }

# 2) 用第一组 key 列桶 / 列举可读桶对象（对象存储 API，命令以云厂商 CLI 示意）
export CLOUD_ACCESS_KEY_ID=<从 config.json 读取>
export CLOUD_SECRET_ACCESS_KEY=<从 config.json 读取>
cloud-cli obj ls
cloud-cli obj ls obj://<deploy-bucket>/            # 部署/自动伸缩桶
cloud-cli obj cp obj://<deploy-bucket>/<name>-latest.tar.gz .
cloud-cli obj cp obj://<deploy-bucket>/<name>-latest.tar.gz.<旧版本> .

# 3) 在旧备份/旧版本中翻高权限凭据
tar xzf <name>-latest.tar.gz
tar xzf <name>-latest.tar.gz.<旧版本>
grep -rniE 'access_key|secret|keypair|<AK 前缀>' . | head
# 旧版本 Vagrant 配置片段（字段示意）
#   config.vm.provider :cloud do |provider, override|
#     provider.access_key_id     = "<云 AK>"
#     provider.secret_access_key = "..."
#   end

# 4) 用旧版本中取得的高权限 key-pair 读取所有桶
export CLOUD_ACCESS_KEY_ID=<旧版 Vagrant 配置中的 key>
export CLOUD_SECRET_ACCESS_KEY=<旧版 Vagrant 配置中的 secret>
cloud-cli obj ls
cloud-cli obj sync obj://<any-bucket> ./loot
```

## 变体与关联

- 同族“云凭据泄露 → 对象存储”卡：任意文件读取云凭据文件的路径穿越卡（`~/.<cloud>/credentials`）、对象存储备份泄露 SSH 私钥 + 云实例口令数据解密卡、对象存储版本控制下旧版对象恢复凭据卡、对象存储备份凭据扫托管数据库并喷洒控制台口令卡、对象存储桶匿名枚举导出 XML 提权卡、桶名爆破找源码与配置卡等。
- 变体：备份不必是 tar.gz——桶里的 `.git`、`.env`、CI 配置、部署脚本、source map、旧版本静态资源都可能带云凭据；检索关键词可覆盖 `access_key_id`、`secret_access_key`、`keypair`、`<AK 前缀>`。
- 变体：主机上第一组凭据可在 `/etc/*/config.json`、`/var/lib/...` 配置、环境变量、`~/.<cloud>/credentials`、`.bash_history` 等处；使用实例角色/STS 临时凭证时改为读云元数据服务。
- 关联：[[pentest-privilege-escalation-credential-file-harvesting]]（Linux 主机凭据文件搜集）。

## 检测与防御

- **防御**：禁止在主机配置/备份中明文存放长期云 AK/SK，改用实例角色或 STS 临时凭证；为每个服务单独建桶策略、最小权限，禁止跨服务通读；备份与旧版本不含凭据并设置生命周期自动清理；开启云存储访问日志/对象锁/密钥轮换与敏感信息扫描。
- **检测**：单个 AK 短时间枚举全部桶或大量 GetObject/下载备份包；对 AccessDenied 对象的批量列举尝试；读取旧备份后出现新 AK 的下载/列举行为；配置文件或对象存储中出现 `<AK 前缀>` 等密钥特征。
