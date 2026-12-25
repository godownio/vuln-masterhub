---
id: cloud-cloud-iam-aliyun-ak-rds-public-connection-whitelist-takeover
title: 泄露阿里云 AccessKey 接管内网 RDS：RDS OpenAPI 开通外网连接串并把白名单改成 0.0.0.0/0，再用泄露库口令直连数据库
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: aliyun-ak-rds-openapi-public-connection-whitelist-takeover
tags:
- cloud
- alibaba-cloud
- aliyun
- accesskey
- rds
- mysql
- whitelist
- openapi
- data-loot
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V975
  verified_at: '2026-11-20T21:14:00+08:00'
  notes: 已对照原文及3张图核对：.git/配置泄露 AK+DB 配置、DescribeDBInstances(rds cli)与实例详情、AllocateInstancePublicConnection 申请外网、DescribeDBInstanceNetInfo 查 Public 地址、白名单默认 127.0.0.1、ModifySecurityIps 0.0.0.0/0 均与原文一致（图02 RDS 内外网连接串、图03 白名单 127.0.0.1）。修正两处：①标题“直连拖库”改为“直连数据库”（原文只到获得外网地址与访问权限，未截图 mysql 连接/拖库，卡内正文为条件表述）；②Rdscli 等价操作块删除原文 help 列表不存在的 AllocateInstancePublicConnection/DescribeDBInstanceNetInfo，改为原文实际用过的 DescribeDBInstances/ExportDBInstance/ModifySecurityIps，并注明前两者需 Python SDK。confidence medium 与原文未展示最终连接相符。未实机复现
url: /docs/cloud/cloud-iam/cloud-cloud-iam-aliyun-ak-rds-public-connection-whitelist-takeover/
draft: false
kb_aliases:
- RDS OpenAPI 滥用
- AllocateInstancePublicConnection
- ModifySecurityIps 0.0.0.0/0
- Rdscli 接管 RDS
- 内网 RDS 外网暴露
- 云数据库接管
---

## 一句话结论

当源码/.git 或配置文件中泄露阿里云长期 AccessKeyId/Secret，而目标 RDS 只开 VPC 内网、3306 从外部不通时，不必拿到主机 shell：用该 AK 调 RDS OpenAPI 先 `AllocateInstancePublicConnection` 给实例申请外网连接串，再 `ModifySecurityIps` 把白名单改成 `0.0.0.0/0`（RDS 默认白名单是 `127.0.0.1`，拒绝所有），即可从互联网直连内网数据库；若配置文件同时泄露库账号口令，直接完成拖库，没有口令时还可用 `ResetAccountPassword` 重置。

## 原理

- **控制面与数据面分离**：RDS 的“内网/VPC”限制的是数据面（MySQL 端口与白名单），而实例的创建、网络地址、白名单、账号口令都由控制面 OpenAPI 管理。OpenAPI 只校验 AK/SK 对应的 RAM 权限，不要求请求来自 VPC 内；因此拿到有 RDS 管理权限的 AK，就等于拿到了改写“网络可达性”的能力。
- **默认拒绝的白名单**：RDS 实例的安全白名单默认只含 `127.0.0.1`，未加入来源 IP 时公网/其它主机连接会被拒绝；这是端口“不通”的常见原因，而不是实例没有公网能力。`ModifySecurityIps` 设为 `0.0.0.0/0` 后所有来源放行，也可只加攻击者出口 IP 以降低暴露。
- **申请公网地址**：内网实例默认只有内网连接串；`AllocateInstancePublicConnection` 传入 `DBInstanceId`、`ConnectionStringPrefix`、`Port` 即可分配公网连接串，随后 `DescribeDBInstanceNetInfo` 可查到 Public 类型的 IP 与域名。
- **AK 权限来源**：长期 AK 常硬编码在 Web 配置文件、`.git` 历史、前端 bundle 或 CI 配置中；主账号 AK 或授予了 `AliyunRDSFullAccess` 等宽策略的子账号 AK 都具备上述能力。配置文件里往往同时有 `DB_HOST=rm-xxx.mysql.rds.aliyuncs.com`、`DB_USER`、`DB_PASSWORD`，使“开网络”与“有口令”两个条件同时满足。
- **写操作空间**：除开通公网与改白名单外，`ResetAccountPassword` 可重置库口令、`CreateAccount`/`GrantAccountPrivilege` 可新建高权账号、`CreateBackup`/`DescribeBackups` 可导出备份、`RestartDBInstance` 可重启实例；只读实例（Readonly）只能查，写操作需指向主实例。
- **为什么比拿 shell 更直接**：RDS 不经过应用层 WAF/鉴权，数据面一旦可达就是完整的数据库权限；且整个过程不触碰 ECS，不会触发主机侧告警。

## 触发条件

- 泄露长期阿里云 AK/SK，且对应用户/子账号具备 RDS 管理权限（至少 `DescribeDBInstances`、`AllocateInstancePublicConnection`、`ModifySecurityIps`）。
- 目标 RDS 为内网/VPC 实例，当前 3306 从外部不可达；RDS 允许申请公网地址（经典网络/部分规格或账号权限允许）。
- 同时获得数据库账号口令（同配置文件泄露），或 AK 具备 `ResetAccountPassword` 权限。
- 攻击者出口 IP 可访问阿里云 RDS 公网端点；测试须在授权范围内并控制白名单范围。

## 利用步骤

1. 从 `.git` 历史或配置文件中提取 `ACCESSKEYID`/`ACCESSKEYSECRET`、`DB_HOST`、`DB_USER`、`DB_PASSWORD`；确认 AK 是长期凭证而非 STS。
2. 验证 AK 与枚举实例：`rds DescribeDBInstances --PageSize 50`，或用 Python SDK 调 `DescribeDBInstances`，记录 `DBInstanceId`、引擎、`DBInstanceType`（Primary/Readonly）、网络类型。
3. 查看实例详情与连接地址：`DescribeDBInstanceAttribute`、`DescribeDBInstanceNetInfo`，确认当前只有 Private/Intranet 地址。
4. 申请公网连接串：`AllocateInstancePublicConnection`，设置 `ConnectionStringPrefix` 与 `Port=3306`；再次 `DescribeDBInstanceNetInfo` 取得 Public 地址与 IP。
5. 修改白名单：先 `DescribeDBInstanceIPArrayList` 查看当前分组，再 `ModifySecurityIps` 把 `SecurityIps` 设为攻击者出口 IP（或按需设为 `0.0.0.0/0`）。
6. 用泄露的库口令连接：`mysql -h <public连接串> -P 3306 -u <DB_USER> -p`；若口令不可用且 AK 有权限，`ResetAccountPassword` 重置后再连。
7. 按授权范围取证（库表清单、样例数据），记录 API 调用与连接过程；完成后把白名单与公网地址恢复原状或通知蓝队。

## PoC

```python
from aliyunsdkcore.client import AcsClient
from aliyunsdkrds.request.v20140815.AllocateInstancePublicConnectionRequest import AllocateInstancePublicConnectionRequest
from aliyunsdkrds.request.v20140815.ModifySecurityIpsRequest import ModifySecurityIpsRequest

client = AcsClient('<accessKeyId>', '<accessSecret>', 'cn-beijing')

req = AllocateInstancePublicConnectionRequest()
req.set_accept_format('json')
req.set_DBInstanceId('rm-xxxxxxxx')
req.set_ConnectionStringPrefix('public-demo')
req.set_Port('3306')
print(client.do_action_with_exception(req))

req = ModifySecurityIpsRequest()
req.set_accept_format('json')
req.set_DBInstanceId('rm-xxxxxxxx')
req.set_SecurityIps('0.0.0.0/0')   # 实际测试建议只填攻击者出口 IP
print(client.do_action_with_exception(req))
```

```text
# 原文旧版 Rdscli 操作示例；其 help 列表中不含 AllocateInstancePublicConnection 与
# DescribeDBInstanceNetInfo（这两个用上面的 Python SDK 调用）
rds DescribeDBInstances --PageSize 50
rds ExportDBInstance --DBInstanceId rm-xxxxxxxx --filename test   # 原文用它读取实例详细信息
rds ModifySecurityIps --DBInstanceId rm-xxxxxxxx --SecurityIps 0.0.0.0/0
```

## 变体与关联

- **同一泄露源、不同资源**：前端 JS 泄露阿里云 AK 后接管 OSS/ECS 的卡见 [[cloud-cloud-iam-frontend-js-alibaba-ak-sk-cloud-takeover]]；本卡是同一把 AK 转向 RDS 控制面。
- **无需 AK 的 RDS 暴露**：公网可访问 RDS + 弱口令直连见 [[cloud-public-rds-open-weak-password-flag]]；公共快照还原改主密码见 [[cloud-public-rds-snapshot-restore-master-password-data-loot]]。
- **AWS 等价链**：拿到 AK 后 `modify-db-instance --publicly-accessible` 并调整 VPC 安全组/安全组入站规则，再用泄露口令连接；思路相同。
- **AK 权限不足时**：仅有只读 Describe 权限可用来做资产测绘（实例、连接串、备份列表）；可结合其它泄露凭据（控制台口令、RAM 用户）继续提权。
- **数据外带替代**：若无法开公网，`CreateBackup`/`DescribeBackups` 生成备份后再寻找可下载/共享路径；或用 `CreateAccount` 建立可用账号等待其它通道。

## 检测与防御

- **凭据治理**：禁止主账号 AK 落盘，改用 RAM 子账号最小权限或 STS/实例角色；定期轮换并扫描代码库/配置中的 `LTAI` 特征；`.git` 不暴露在 Web 根目录。
- **权限收窄**：RDS 网络类 API（`AllocateInstancePublicConnection`、`ModifySecurityIps`、`SwitchDBInstanceNetType`）与口令类 API（`ResetAccountPassword`）不应授予业务子账号，仅限受控运维角色。
- **网络层**：RDS 保持内网访问，不申请公网地址；白名单最小化到具体 IP，禁止 `0.0.0.0/0`；VPC 安全组限制出站。
- **审计与告警**：对 ActionTrail/云审计中的 RDS 网络与口令变更 API 建告警（尤其 `0.0.0.0/0` 与新建 Public 连接串）；监控 RDS 公网连接数突增与陌生来源 IP 登录。
- **数据库侧**：库口令不与代码同仓存放，使用 KMS/密钥管理；开启数据库审计，发现异常拖库查询。
