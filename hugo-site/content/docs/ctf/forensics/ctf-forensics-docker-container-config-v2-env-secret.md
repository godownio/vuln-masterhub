---
id: ctf-forensics-docker-container-config-v2-env-secret
title: Docker 容器配置 config.v2.json 的 Env 数组取证：镜像/磁盘中直接读容器环境变量里的密码与秘密
type: scenario
domain: ctf
path: ctf/forensics
technique: docker-config-v2-json-env-secret-recovery
tags:
- ctf
- forensics
- docker
- container
- environment
- secret
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1053
  verified_at: '2026-12-10T21:49:29+08:00'
  notes: 已对照原文及18张图片核对：/var/lib/docker/containers/<id>/config.v2.json经JSON Beautify后Env数组含IMPORTANT_INFO=Y0U_FouNd_mE!，与原文和图片10一致；离线磁盘取证路径与既有docker inspect在线路径卡不同链
url: /docs/ctf/forensics/ctf-forensics-docker-container-config-v2-env-secret/
draft: false
kb_aliases:
- Docker 容器环境变量取证
- config.v2.json Env
- 容器秘密恢复
- /var/lib/docker/containers
---

## 一句话结论

Linux 磁盘镜像中，Docker 会把每个容器的完整配置保存在 `/var/lib/docker/containers/<容器ID>/config.v2.json`，其中的 `Env` 数组原样记录启动时的环境变量；直接读取（可 JSON Beautify）即可拿到容器里存放的密码、API key、flag 等秘密。

## 原理

- **Docker 本地状态目录**：Docker daemon 把容器元数据落在 `/var/lib/docker/containers/<id>/`，`config.v2.json` 描述容器配置（镜像、命令、挂载、网络、`Env` 等），`hostconfig.json` 记录主机侧配置。
- **Env 持久化**：`docker run -e KEY=VALUE` 或 compose 的 `environment` 会写入容器配置并长期保存在磁盘上；即使容器已停止，配置文件仍在，环境变量对拥有主机文件访问权限的人完全可见。
- **为什么是秘密泄露**：很多应用把数据库密码、令牌、加密密钥直接放进环境变量；取证方拿到镜像/磁盘后无需启动容器即可读取。
- **取证价值**：与进程、网络、日志证据互补，可还原容器用途与横向移动所需的凭据。

## 触发条件

- 已获得 Linux 主机磁盘镜像或 `/var/lib/docker` 目录的访问权限（root/离线挂载）。
- Docker 使用默认数据根目录（未改 `data-root`）；若改过则到对应目录查找。
- 容器配置未被额外加密（Docker 本身不加密该文件）。

## 利用步骤

1. 挂载镜像，进入 `/var/lib/docker/containers/`，列出各容器 ID 目录。
2. 打开目标目录的 `config.v2.json`，用 `jq`/CyberChef JSON Beautify 美化。
3. 查看 `Config.Env`（或顶层 `Env`）数组，逐项读取 `KEY=VALUE`；关注 `*PASSWORD*`、`*SECRET*`、`*KEY*`、`*TOKEN*`、`FLAG` 等。
4. 结合 `hostconfig.json` 的 `Binds`/`Mounts` 与容器日志，定位秘密对应的服务与数据卷。
5. 保留原始文件与哈希作为证据；必要时用 `docker inspect` 在副本环境复核。

## PoC

```text
# 容器配置片段（JSON Beautify 后）
{
  "Config": {
    "Env": [
      "PATH=/usr/local/bin:/usr/local/sbin:...",
      "LANG=C.UTF-8",
      "PYTHON_VERSION=3.12.8",
      "IMPORTANT_INFO=Y0U_FouNd_mE!"
    ],
    ...
  }
}
```

```bash
# 快速检索所有容器的环境变量
grep -rhoE '"[A-Za-z0-9_]+=[^"]*"' /var/lib/docker/containers/*/config.v2.json | sort -u
```

## 变体与关联

- **数据卷与镜像层**：秘密也可能在 `/var/lib/docker/volumes/`、镜像层 `overlay2` 的应用配置文件里；config.v2.json 只是入口。
- **容器内进程环境**：运行中的容器可用 `/proc/<pid>/environ` 或 `docker exec env` 读取；离线镜像则看 config.v2.json。
- **K8s**：Pod 的 env/secret 挂载在 etcd 与 kubelet 配置中，思路类似但路径不同。
- **关联**：[[ctf-forensics-linux-firefox-logins-key4-firepwd]]（同一用户目录取证链）、[[ctf-forensics-wsl-ext4-vhdx-offline-inspect]]（离线镜像检查）。
- 边界：`data-root` 被修改、使用 rootless Docker 或容器配置被清理时，路径与可用性会变化。

## 检测与防御

- **检测（防守方）**：监控对 `/var/lib/docker/containers/*/config.v2.json` 的异常读取；镜像/磁盘中该文件含明文口令时按凭据泄露处置。
- **防御**：不要把秘密放进环境变量，改用 Docker secrets、外部密钥管理（Vault/KMS）；限制主机 root 与 `/var/lib/docker` 访问；对磁盘与备份加密。
- **取证要点**：只读挂载；记录容器 ID、镜像名与配置时间线，避免污染原始文件。
