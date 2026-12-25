---
title: 云元数据
weight: 1
---

# 云元数据

## 这层是什么

元数据服务、SSRF 与临时凭证。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AK/SK 具备 CVM 命令执行权限时经实例元数据读取腾讯云 CAM 角色临时凭据](cloud-metadata-cvm-command-exec-cam-credential/) | verified | medium | 2026-11-14 |
| [ECS/Fargate 容器内窃取任务角色临时凭证：读 AWS_CONTAINER_CREDENTIALS_RELATIVE_URI 请求 169.254.170.2 凭证端点（EC2 IMDS 不可用）](cloud-metadata-ecs-fargate-container-credential-env-endpoint/) | verified | high | 2026-12-14 |
| [GCP 元数据 SSRF：读 v1beta1 service-accounts token 拿服务账号 access_token，凭 compute scope 调 setCommonInstanceMetadata 注入 SSH 公钥接管 GCE 实例](cloud-metadata-gcp-service-account-token-setcommoninstancemetadata-ssh-key/) | verified | high | 2026-12-17 |
| [PHP readfile(path) 的 URL wrapper SSRF → /etc/motd 认出 Elastic Beanstalk → EC2 IMDSv1 取 aws-elasticbeanstalk-ec2-role 临时凭证 → aws s3 cp 桶内 database.js/payment.config 泄露 MongoDB 凭据](cloud-metadata-ssrf-readfile-elasticbeanstalk-role-s3-config-mongodb/) | verified | high | 2026-12-17 |
| [SSRF 代理可自定义方法与请求头时绕过 IMDSv2 读取 EC2 IAM 临时凭证](cloud-metadata-ssrf-imdsv2-token-credential/) | verified | high | 2026-11-05 |
| [SSRF 经 UEditor catchimage 抓取阿里云 ECS/ECI 元数据 RAM 临时凭证并以图片落盘回读](cloud-metadata-ueditor-catchimage-aliyun-ram-credential/) | verified | high | 2026-11-09 |
| [上传接口响应泄露云存储临时凭证实现任意文件上传与桶内覆盖](cos-oss-temp-credential-leak-overwrite/) | verified | high | 2026-11-08 |
| [回显型 SSRF 经 EC2 IMDSv1 读取 IAM 临时凭证并调用 AWS API 接管资源](cloud-metadata-ssrf-imdsv1-iam-credential/) | verified | high | 2026-12-14 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
