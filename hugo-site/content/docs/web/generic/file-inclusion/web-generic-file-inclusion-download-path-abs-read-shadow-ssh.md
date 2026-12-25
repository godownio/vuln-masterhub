---
id: web-generic-file-inclusion-download-path-abs-read-shadow-ssh
title: 下载接口 path 参数绝对路径任意文件读取：读 /etc/shadow 与网卡配置，破解口令 SSH 登录
type: scenario
domain: web
path: web/generic/file-inclusion
technique: download-path-parameter-absolute-file-read-credential-ssh
tags:
- file-download
- arbitrary-file-read
- path-traversal
- shadow
- credential
- ssh
- tomcat
- java
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V958
  verified_at: '2026-11-18T06:28:22+08:00'
  notes: 已对照原文与 11 张截图核对：下载链接 downLoadPlugin.do?path=/usr/local/tomcat6.0.29/...&fileName=、改 path=/etc/passwd、/etc/shadow、tomcat-users.xml(webapps/conf)、/etc/redhat-release、ifcfg-eth0(IPADDR=10.0.100.17/GATEWAY=10.0.100.254)、oracle 口令 SSH 登录、root 提权截图均一致；/manager 400/御剑无果与截图一致。修正'../ 同样不受约束'为标注未实测的同类推断。CVE-2010-3847 跳过判断合理：截图实为 printf "install uprobes /bin/sh" > exploit.conf 的 modprobe install 注入痕迹，与 glibc  机制的 CVE-2010-3847 不符且无原理/PoC，不宜成卡。原文未给受影响版本(Tomcat 6.0.29/RHEL5.4 为环境)，未设 affected_versions；未复跑环境
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-download-path-abs-read-shadow-ssh/
draft: false
kb_aliases:
- downLoadPlugin.do 任意文件下载
- 下载接口读 shadow
- path 参数任意文件读取
- Tomcat root 读 shadow
- 读 ifcfg-eth0 拿内网 IP
- 文件下载到 SSH 登录
---

## 一句话结论

OA 的软件下载接口 `downLoadPlugin.do` 把 `path` 参数当作服务器绝对路径直接打开并回传文件，未做基准目录约束或白名单校验；攻击者可直接下载 `/etc/passwd`、`/etc/shadow`（Tomcat 以 root 启动时）、`tomcat-users.xml` 以及 `/etc/sysconfig/network-scripts/ifcfg-eth0`，从 shadow 中破解出弱口令并利用 ifcfg 泄露的内网 IP 完成 SSH 登录。

## 原理

- 下载接口把用户输入的 `path` 原样交给文件读取逻辑（`new File(path)`/`FileInputStream` 一类），既未 `realpath` 归一化，也没有限制必须位于 Web 目录之下。本文案例直接传入绝对路径（`/etc/passwd`、`/etc/shadow`）即命中系统文件；作为同类缺陷，若绝对路径被拦截，`../` 穿越通常同样可行（本篇未实测）。
- 下载链接本身暴露了绝对路径（案例中为 `/usr/local/tomcat6.0.29/webapps/art/page/resource/utils/...`），等于同时泄露 Web 物理路径，便于进一步猜测 `tomcat-users.xml`、日志、配置等位置。
- `/etc/shadow` 默认权限为 `root:root 600`，普通 Web 用户不可读；本案 Tomcat 以 root 启动，Web 进程继承 root 权限，因此下载接口能直接读出 shadow 哈希。
- 外网只映射了防火墙的 8888 端口，SSH 不可从公网直达；但 `ifcfg-eth0` 给出内网地址（案例 `10.0.100.17`）与网关，攻击者处于内网时即可用收集到的凭据直连 22 端口。
- `$1$` 等可识别格式的哈希可交给公开哈希查询/破解平台还原明文；弱口令一旦被还原，SSH 口令认证即可成功。

## 触发条件

- 存在文件下载/导出接口且文件名或路径参数可控。
- 服务进程对目标系统文件有读权限（Web 容器以 root/高权运行，或目标文件属服务账户）。
- shadow 中存在可被破解的弱口令，且 SSH 允许该账户密码登录。
- 攻击位置可访问目标内网地址（VPN、内网跳板或目标双网卡环境）。

## 利用步骤

1. 在页面上复制下载链接，观察 `path` 参数与泄露的 Web 物理路径。
2. 改 `path=/etc/passwd` 验证任意文件读取；再改 `path=/etc/shadow` 读取哈希（root 运行容器时成功）。
3. 顺带读取 `tomcat-users.xml` 等配置；若 `/manager/` 可用，可登录 manager 部署 WAR 进一步 RCE（本案 manager 返回 400，未走通）。
4. 读 `/etc/redhat-release` 判断发行版，读 `/etc/sysconfig/network-scripts/ifcfg-eth0` 获取内网 IP 与网关。
5. 将 shadow 中可识别格式的哈希提交公开平台查询，还原弱口令；用该账户与内网 IP `ssh` 登录，验证命令执行。

## PoC

```text
GET /art/download/downLoadPlugin.do?path=/etc/passwd&fileName=passwd HTTP/1.1
GET /art/download/downLoadPlugin.do?path=/etc/shadow&fileName=shadow HTTP/1.1
GET /art/download/downLoadPlugin.do?path=/usr/local/tomcat6.0.29/webapps/conf/tomcat-users.xml&fileName=tomcat-users.xml HTTP/1.1
GET /art/download/downLoadPlugin.do?path=/etc/sysconfig/network-scripts/ifcfg-eth0&fileName=ifcfg-eth0 HTTP/1.1
```

```text
ssh oracle@<ifcfg-eth0 中的 IPADDR>
```

## 变体与关联

- 绝对路径被拦截时退回 `../` 目录穿越、URL 编码/双重编码、`file://` 伪协议等。
- 若读不到 shadow，可改读应用配置、数据库连接串、SSH 私钥、`/root/.bash_history`、Tomcat `manager` 凭据等敏感文件。
- 与通用下载穿越、.NET 下载接口任意读、日志/配置泄露类卡片同族；拿到 SSH 后可继续本地提权（本案为 RHEL 5.4 老系统）。
- 若容器以低权用户运行，可先找服务账户可读的凭据文件（如应用配置中的数据库/SSH 口令）替代 shadow。

## 检测与防御

- 检测：下载接口的 `path`/`fileName` 参数出现 `/etc/`、`../`、`%2e%2e`、绝对路径等特征；Web 进程读取 shadow、SSH 配置、网卡配置等非业务文件（auditd 文件访问审计）；短时间内大量下载请求与随后的 SMB/SSH 登录尝试。
- 防御：下载接口使用文件 ID 映射而非路径，确需路径时 `realpath` 归一化并校验前缀白名单、后缀白名单；Web 服务以专用低权账户运行，不授予 `/etc/shadow` 读权限；SSH 禁用密码登录或强口令策略；最小化映射端口，内网服务不暴露给非可信来源。
