---
id: cloud-cloud-iam-default-service-role-sts-without-passrole
title: 免 iam:PassRole 的默认服务角色提权：仅 Create/Read 权限即从云服务实例取默认角色 STS（CodeStar / Azure Functions）
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: default-service-role-sts-privesc-without-passrole
tags:
- cloud
- iam
- service-role
- sts
- privilege-escalation
- codestar
- azure-functions
- cloud-build
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:24:14+08:00'
  notes: 已对照原文4.1节与26-30号图核对，CodeStar默认角色/Azure Functions读环境变量/ConfusedFunction构建期STS三案例与判定口径一致；confidence low保留
url: /docs/cloud/cloud-iam/cloud-cloud-iam-default-service-role-sts-without-passrole/
draft: false
kb_aliases:
- 默认服务角色提权
- 云服务角色 STS
- CodeStar CreateProjectFromTemplate
- Azure Function Reader 读环境变量
- ConfusedFunction
- 无 PassRole 提权
---

## 一句话结论

许多云服务在创建资源实例时会自动绑定一个“默认服务角色”，攻击者只要具备该服务的创建权限（甚至只有读权限），就能从实例内部（元数据、环境变量、容器文件系统）拿到该默认角色的临时 STS——不需要 `iam:PassRole`、也不需要自己传入角色；当默认角色权限过大（原文 CodeStar 案例默认拥有 50+ 服务完全访问及部分 IAM 权限）或服务允许实例访问其他服务时，即可在租户内提权直至管理员。

## 原理

- **服务角色与默认绑定**：云服务要代表租户访问其他资源（存储、构建、事件等），必须持有一个被租户授权的服务角色。为降低使用门槛，很多服务在创建实例时自动创建/绑定一个默认服务角色，用户无需显式传角色。
- **PassRole 的边界**：`iam:PassRole` 约束的是“用户把任意角色传给服务”的能力；使用服务自动分配的默认角色不需要 PassRole，因此只受该服务 Create 权限的限制。
- **凭据暴露面**：实例运行时会把服务角色凭据暴露给实例内的进程，例如虚拟机通过 IMDS（169.254.169.254）、FaaS 通过环境变量/运行时文件、构建容器通过构建服务账号的临时凭据。控制实例或能读取实例文件系统的人即可取出 STS。
- **原文案例**：
  - **CodeStar**：仅 `codestar:CreateProjectFromTemplate` 权限即可创建项目，项目以 `CodeStarWorker-<project>-Owner` 默认服务角色运行，可在实例中取到其 STS；该默认角色当时拥有 50+ 服务的完全访问及 `iam:AttachRolePolicy` 等权限，可直接提权到账号管理员。厂商后续降权并改为 `codestar:CreateProject` + `iam:PassRole` 模式。
  - **Azure Functions**：只有 Reader 权限的用户可通过 VFS API 访问函数底层容器文件系统，读取 `/proc` 中的进程环境变量拿到临时凭据，再用凭据更新/修改函数实例，从只读提升到完全控制。修复后 Reader 不再允许调用 VFS API。
  - **ConfusedFunction（GCP）**：创建 Cloud Function 会触发 Cloud Build 部署，构建实例默认附加云服务角色；攻击者通过依赖下载在构建环境执行代码，再取该角色的 STS。修复方案允许用户自定义角色并降低默认角色权限。
- **判定口径（原文）**：仅 Read/List 权限就能从实例拿角色凭据，或仅 Create 权限 + 默认角色权限过大，通常被认定为漏洞；而 `iam:PassRole` + 用户自定义角色属于设计内行为。

## 触发条件

- 目标云服务的资源实例创建/读取接口会自动绑定默认服务角色；
- 攻击者拥有该服务的 Create 权限，或在函数类服务中仅拥有 Read 权限但可访问实例文件系统（如 VFS/文件 API 映射到容器）；
- 实例内可获取服务角色 STS（IMDS、环境变量、/proc、构建容器凭据等），且攻击者能读取或执行代码；
- 默认服务角色权限过大（管理员、跨服务全访问、可改 IAM），或服务实例可被用来进一步访问其他资源。

## 利用步骤

1. 枚举当前身份可用的云服务创建/读取权限，锁定会自动分配服务角色的服务（项目模板、函数、构建、自动化等）。
2. 用最低权限创建实例（如 `codestar:CreateProjectFromTemplate`），或读取已有实例的文件系统（如 Functions VFS）。
3. 在实例内读取服务角色凭据：VM 查 IMDS、函数读 `/proc/self/environ` 或运行时环境、构建容器读构建账号环境。
4. 用 STS 调 `GetCallerIdentity` 确认身份与权限，再按角色权限提权（改 IAM、创建后门角色、访问数据）。
5. 按需持久化/横向，评估默认角色可触达的服务范围。

## PoC

原文未给出可直接执行的命令，仅提供流程图与影响描述；以下为按机制构造的示意（未执行）：

```bash
# 以 CodeStar 为例：仅需 CreateProjectFromTemplate
aws codestar create-project-from-template --name demo --template-id <template> ...
# 进入生成的项目/构建环境后读取默认服务角色凭据（IMDS 或环境变量）
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
# 用取到的 STS 检查身份
aws sts get-caller-identity
```

具体 API 参数与实例内读取方式以目标服务版本为准。PoC 未在本机执行。

## 变体与关联

- **仅读权限**：Azure Functions 路径说明“能读实例文件系统”就足以拿到凭据；文件 API、日志导出、调试接口都可能成为读入口。
- **构建期凭据**：GCP ConfusedFunction 说明凭据不只在运行时存在，构建/部署阶段也会暴露服务角色；供应链入口（依赖下载、构建脚本）可作为代码执行点。
- **与 [[cloud-cloud-iam-lambda-passrole-createfunction-env-credential]] 的差异**：该卡需要 `iam:PassRole` 把任意高权角色传给函数；本卡利用服务**自动分配的默认角色**，攻击者不需要 PassRole，权限门槛更低，但角色权限取决于服务默认配置与厂商修复状态。
- **与 [[cloud-metadata-ssrf-imdsv2-token-credential]] 的差异**：该卡是 SSRF 读 IMDS；本卡是从“创建/读取实例”的角度获取服务角色凭据，可作为前者在云服务内部账号场景下的变体。
- **关联**：[[cloud-cloud-iam-aws-dangerous-permission-privesc]]（拿到凭据后的权限利用清单）。

## 检测与防御

- **服务侧**：默认服务角色最小权限化；高风险服务要求显式 `iam:PassRole` + 租户自定义最小权限角色；限制 Reader 类权限访问实例文件系统/环境变量；构建与运行使用独立、低权的服务账号。
- **租户侧**：定期审计账号中云服务自动创建的默认角色及其权限；对拥有 Create/Read 权限的低权身份做权限边界评估；敏感操作要求显式角色与审批。
- **监控**：CloudTrail/审计日志监控对默认服务角色 STS 的获取，以及随后对 IAM、其他服务的异常调用；关注低权身份突然出现的新资源创建记录。
