---
id: cloud-shadow-resource-s3-bucket-squatting-template-injection
title: 云服务影子资源抢注：预注册跨 region 可预测 S3 桶名，篡改 CloudFormation 模板注入可扮演的管理员角色
type: scenario
domain: cloud
path: cloud
technique: shadow-resource-s3-bucket-squatting-template-injection
tags:
- cloud
- aws
- s3
- bucket-squatting
- cloudformation
- supply-chain
- iam
- template-injection
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:24:09+08:00'
  notes: 已对照原文5.1节与39号图核对，跨region可预测影子S3桶抢注、Get/Put Modified Template注入BackdooredIAMRole管理员角色链一致
url: /docs/cloud/cloud-shadow-resource-s3-bucket-squatting-template-injection/
draft: false
kb_aliases:
- shadow resources
- 影子资源抢注
- 云服务桶名抢注
- CloudFormation 模板篡改
- 跨 region S3 桶名接管
- Breaching AWS Accounts Through Shadow Resources
---

## 一句话结论

云服务为租户内部创建的资源（如 S3 桶）名称往往可以预测，且同一账户/服务在不同 region 使用固定命名规则；S3 桶名全局唯一，攻击者在租户尚未使用的 region 抢先注册同名桶后，租户首次在该 region 使用服务时服务会把数据（如 CloudFormation 待处理模板）写进攻击者的桶且不校验属主，攻击者可读取、篡改后回写，例如向模板注入一个信任攻击者账号的管理员 IAM 角色，最终接管租户账号。

## 原理

- **影子资源**：云服务在后台为租户创建、但租户看不到的资源（桶、队列、角色等），其名称常由账号 ID、region、服务名等可推导信息拼接而成。
- **可预测 + 全局唯一**：S3 桶名在所有 region 全局唯一；服务在 region A 已创建的桶名可以推导出 region B 的同名桶。若租户从未在 region B 使用该服务，该桶尚不存在。
- **先到先得且不校验属主**：攻击者用自己账号在 region B 注册同名桶后，服务首次初始化时直接使用该名称的桶写入/读取数据，没有校验 bucket owner，数据即落入攻击者控制。
- **CloudFormation 攻击链**（原文图示路径）：
  1. 受害者在 region B 执行 CreateStack/SubmitStack；
  2. CloudFormation 把待处理模板上传到影子 S3 桶（已被攻击者注册）；
  3. 攻击者通过 S3 通知/轮询读取模板（GetTemplate）；
  4. 攻击者修改模板，加入 `BackdooredIAMRole`：其 `AssumeRolePolicyDocument` 信任攻击者账号 root，权限为 `*`；
  5. 攻击者把修改后的模板放回桶（PutModifiedTemplate）；
  6. CloudFormation 继续处理该模板并创建注入的资源，攻击者随后 AssumeRole 获得管理员权限。
- **其他危害**：拒绝服务（篡改/删除服务依赖的数据）、信息泄露（读取服务写入的敏感内容）、供应链/RCE（取决于服务如何消费桶中的数据）。公开研究称有 6 个云服务存在同类风险。

## 触发条件

- 目标服务使用可预测命名规则创建跨 region 的内部桶，且租户尚未在目标 region 使用该服务；
- 服务在首次使用该 region 时不校验桶的属主/所有权；
- 攻击者能推导出桶名命名规则（通过自己账号或公开文档/观察已知 region 的桶名）；
- 攻击者可使用自己的账号在目标 region 创建同名桶（S3 桶名全局唯一，先到先得）。

## 利用步骤

1. 选定目标服务与目标 region；在另一个 region 观察/推导该服务的影子桶命名规则（常见为账号 ID/服务前缀/region 拼接）。
2. 在攻击者账号创建目标 region 下的同名桶，设置为攻击者可读写；可开启事件通知以便及时感知服务写入。
3. 等待受害者首次在目标 region 使用该服务；服务把模板/数据写入攻击者桶。
4. 读取并修改对象（如给 CloudFormation 模板注入 `BackdooredIAMRole`，信任攻击者账号）。
5. 将修改后的对象写回原键，诱使服务继续处理；随后用注入角色的信任策略 AssumeRole，取得管理员权限并接管账号。

## PoC

原文未给出完整 PoC（引用 Black Hat 2024 议题《Breaching AWS Accounts Through Shadow Resources》）。注入模板示意（按原文图示整理）：

```yaml
BackdooredIAMRole:
  Type: AWS::IAM::Role
  Properties:
    AssumeRolePolicyDocument:
      Version: '2012-10-17'
      Statement:
        - Effect: Allow
          Principal:
            AWS: arn:aws:iam::<attacker-account-id>:root
          Action: sts:AssumeRole
    Policies:
      - PolicyName: default
        PolicyDocument:
          Version: '2012-10-17'
          Statement:
            - Effect: Allow
              Action: '*'
              Resource: '*'
```

PoC 未在本机执行。

## 变体与关联

- **资源类型**：除 S3 桶外，云服务自动创建的队列、域名、角色等也可能出现可预测名称 + 全局唯一 + 不校验属主的组合。
- **与 [[cloud-s3-released-bucket-name-update-channel-hijack]] 的差异**：该卡是桶被删除/释放后同名桶被抢注，劫持软件更新源；本卡是服务在尚未使用的 region 的“预测性”影子桶被提前抢注，并在数据流经时篡改模板注入 IAM 角色，触发条件（从未创建 vs 已释放）与利用链（更新源投毒 vs 模板注入提权）不同。
- **与 [[cloud-object-storage-dangling-cname-bucket-takeover]] 的差异**：该卡依赖悬空 CNAME 接管自定义域名；本卡不涉及 DNS，而是服务内部按名引用桶。
- **相关**：云服务内部账号/角色滥用与跨租户信任问题见 cloud/cloud-iam 目录。

## 检测与防御

- **服务侧**：为影子资源使用不可预测的随机名称；创建后与使用前校验 bucket owner/账户归属；敏感数据写入前确认目标桶属于本账号。
- **租户侧**：关注云服务在“新 region 首次使用”时的初始化行为；对服务依赖的桶启用访问日志与对象变更告警；定期审计账号下服务创建的隐蔽资源。
- **监控**：CloudTrail/S3 访问日志中出现非本账号对服务内部桶的 Get/Put；服务侧对象内容哈希变化导致模板被重新解析。
- **缓解**：使用服务提供的“租户自有桶/自定义角色”选项，避免使用默认影子资源。
