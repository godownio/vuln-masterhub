---
id: defense-hardening-cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-isolation
title: CI/CD 防依赖投毒加固：锁文件 + SHA-256 强制锁定、新版本冷却期与发布来源/构建证明核验、对实际安装 wheel 与镜像层的离线静态门禁、id-token 最小化与构建/部署环境隔离、限制 Runner 出网与元数据访问
type: scenario
domain: defense
path: defense/hardening
technique: cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-network-isolation
tags:
- defense
- hardening
- ci-cd
- supply-chain
- pypi
- lockfile
- oidc
- network-isolation
- static-gate
cve: []
severity: medium
confidence: high
status: draft
affected_versions: 某 LLM 网关库 1.107.0；某 Agent 编排框架 1.26.1、1.26.2（恶意发布版本）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/hardening/defense-hardening-cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-isolation/
draft: false
kb_aliases:
- CI/CD 供应链加固
- 锁文件 SHA-256 强制锁定
- 新版本冷却期
- 构建证明 核验
- 离线静态门禁
- id-token 最小化
- Runner 网络隔离
- 制品内容审查
---

## 一句话结论

针对 Python 依赖启动钩子投毒，CI/CD 侧要同时做五件事：依赖解析用经审核的锁文件与 SHA-256 强制锁定；制品代理对新版本设合理冷却期并核验发布来源及构建证明；静态门禁对实际安装的 wheel 和镜像层做离线扫描、新增启动钩子进入人工复核；仅为需要联邦身份的 Job 授予 `id-token: write` 并隔离构建与部署环境；按业务限制 Runner 出网和实例元数据访问。注意：锁文件与签名只解决版本、完整性和来源，若锁定的制品本身被投毒或受信任的发布流程已失陷，这些措施不能单独判断制品是否安全，制品进入可信基线前仍需内容审查。

## 原理

- **威胁模型**：恶意版本可能以「主包代码零差异 + wheel 根目录 `.pth`/游离顶层 `.py`」的形式出现（见 [[ai-security-supply-chain-pypi-wheel-root-pth-startup-hook-zero-diff-audit-bypass]]），只审仓库源码或主包 diff 发现不了；需要审「实际安装的制品与镜像层」。
- **五层防护**：

| 防护层面 | 落地措施 | 防护价值 |
| --- | --- | --- |
| 依赖解析 | 使用经过审核的锁文件及 SHA-256 校验，CI 强制锁定依赖 | 避免自动引入未经审核的制品 |
| 制品代理 | 对新版本设置合理冷却期，核验发布来源及构建证明 | 为异常版本识别争取时间 |
| 静态门禁 | 对实际安装的 wheel 和镜像层进行离线扫描；新增启动钩子进入人工复核 | 发现仅靠源码 Diff 无法识别的制品差异 |
| 身份隔离 | 仅为需要联邦身份的 Job 授予 `id-token: write`，隔离构建环境与部署环境 | 减少高权限凭据暴露范围 |
| 网络隔离 | 按业务需求限制 Runner 出网和实例元数据访问 | 降低异常外部请求及身份滥用风险 |

- **边界**：锁文件和签名验证解决的是制品版本、完整性及来源问题；如果锁定的制品本身已经被投毒，或者被信任的发布流程已经失陷，这些措施并不能单独判断制品是否安全——制品进入可信基线之前仍需进行内容审查（离线静态扫描 + 人工复核 + 独立可信基线 SHA-256）。
- **与应急的关系**：本卡是事前加固；一旦发现投毒，按 [[defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild]] 处置。

## 触发条件

- 组织使用 CI/CD 拉取或构建 Python 依赖（尤其是 AI 网关、Agent 编排等持有模型 API Key / 云身份的组件）；
- 存在私有包代理或制品仓库，Runner 具备 OIDC 联邦权限或可访问云元数据；
- 需要建立或评估依赖供应链门禁。

## 加固步骤

1. **依赖解析**：经审核的锁文件 + SHA-256 校验，CI 强制锁定依赖，不自动引入未经审核的新版本。
2. **制品代理**：对新版本设置合理冷却期；核验发布来源及构建证明（provenance）。
3. **静态门禁**：在制品入库和 CI 构建结束后，对实际安装的 wheel 和镜像层做离线扫描（见 detection 卡），新增启动钩子进入人工复核。
4. **身份隔离**：仅为需要联邦身份的 Job 授予 `id-token: write`；隔离构建环境与部署环境。
5. **网络隔离**：按业务需求限制 Runner 出网和实例元数据访问。
6. **可信基线**：对进入基线的制品做内容审查，保存独立可信的 SHA-256 清单。

## PoC

```yaml
# 示意：仅对需要 OIDC 联邦身份的 Job 授予 id-token 写权限，其余默认只读
permissions:
  contents: read
  id-token: write    # 仅联邦身份 Job 需要
```

```text
# 示意：带哈希的锁文件（CI 强制 --require-hashes）
some-ai-gateway==1.106.0 --hash=sha256:<hash>
agent-orchestrator==1.26.0 --hash=sha256:<hash>
```

```text
# 示意：静态门禁只读扫描（独立扫描容器内，不启动目标解释器）
bash audit_pth_hooks.sh /mnt/image-layer
```

## 变体与关联

- [[ai-security-supply-chain-pypi-wheel-root-pth-startup-hook-zero-diff-audit-bypass]]：被加固的投毒手法
- [[defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit]]：静态门禁的具体实现
- [[defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild]]：事中处置
- [[cloud-cicd-ci-oidc-id-token-federation-imds-managed-identity-theft]]：`id-token: write` 与元数据访问被滥用后的风险
- [[cloud-cicd-gitlab-oidc-wildcard-sub-aws-role-assumption]]：OIDC 信任配置宽松的对照案例

## 检测与防御

- 将锁文件、冷却期、静态门禁与 `id-token` 权限分配纳入变更审计；
- 定期复核 Runner 出网策略、元数据访问控制与联邦角色的信任条件（签发方/主体/受众）；
- 门禁扫描器要区分「扫描失败」与「未命中」；命中后转人工复核与应急处置。
