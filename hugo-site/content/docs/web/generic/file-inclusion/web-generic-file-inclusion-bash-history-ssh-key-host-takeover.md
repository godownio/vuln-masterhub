---
id: web-generic-file-inclusion-bash-history-ssh-key-host-takeover
title: 任意文件读取读 .bash_history 定位 SSH 私钥与明文口令：读 id_rsa 直接登录主机
type: scenario
domain: web
path: web/generic/file-inclusion
technique: file-read-bash-history-credential-pivot-ssh-key
tags:
- arbitrary-file-read
- bash-history
- ssh-key
- credential-harvest
- linux
- post-exploitation
- cve-2025-30208
- vite
cve:
- CVE-2025-30208
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:19:31+08:00'
  notes: 已对照原文核对：Vite CVE-2025-30208 ?raw?? 入口、/root/.bash_history 返回 EACCES、/home/<user> 历史中 authorized_keys 痕迹、读取 .ssh/id_rsa 后 ssh -i 登录链路均与原文及全部 11 张图一致；与 CVE-2025-30208 入口旁路卡为不同环节（机制 vs 后利用纵深），同链判定成立。未复现外网目标登录，无其他问题。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-bash-history-ssh-key-host-takeover/
draft: false
kb_aliases:
- .bash_history 挖 SSH 私钥
- 任意文件读取接管宿主机
- Vite CVE-2025-30208 利用纵深
- 读取 /home/<user>/.ssh/id_rsa
---

## 一句话结论

拿到任意文件读取后不要只读 `/etc/passwd` 就收手：按 passwd 中的 `/home/<user>` 逐个读用户 `.bash_history`，运维在命令行留下的 `cd .ssh`、`touch/vim authorized_keys`、`mysql -p...`、`sshpass -p...`、部署绝对路径等记录会直接指出私钥位置与复用凭据；再读 `<user>/.ssh/id_rsa`（或 `id_ed25519`）拿到私钥，即可用 `ssh -i` 免密登录宿主机，把 Web 层文件读取升级为主机接管。文中以暴露公网的 Vite dev server（CVE-2025-30208 `?raw??` 绕过）为入口完整走通该链。

## 原理

- 任意文件读取的权限边界就是 Web 进程的文件系统权限。Linux 家目录常见 `755`，`.bash_history` 虽为 `600`，但只要文件读取发生在属主用户上下文（例如 Vite dev server 由开发/部署账号启动），该用户的 `.bash_history` 与 `.ssh/id_rsa` 就都可读；root 的历史文件因权限拦截读不到时（文中实测返回 `EACCES: permission denied, open '/root/.bash_history'`），应转向 passwd 中枚举出的普通用户。
- `.bash_history` 是交互式 shell 退出时批量写入的明文命令清单。它天然包含两类高价值信息：一是"密钥与信任关系"——`cd .ssh`、`mkdir .ssh`、`touch authorized_keys`、`vim authorized_keys` 说明该用户配置过公钥登录，私钥 `id_rsa`/`id_ed25519` 大概率就在同一目录；二是"凭据与基础设施路径"——`mysql -u<user> -p<pass>`、`sshpass -p<pass> ssh ...`、`ps -ef|grep tomcat`、`cd /usr/local/apache-tomcat-*/bin` 等命令泄露明文口令、服务账号与部署绝对路径。
- 私钥本身是静态认证材料：读回本地后 `chmod 600` 即可直接用于 SSH 公钥认证，不依赖目标侧任何进一步漏洞；若私钥带 passphrase 还能用 `ssh2john` + John 离线爆破。
- 该链成立的关键不是某个组件漏洞，而是"文件读取原语 + 家目录/密钥文件对读取者可见 + SSH 服务可达"三者叠加；Vite 开发服务器只是文中恰好暴露在公网、无需鉴权即可读任意文件的入口（`GET /@fs/<abs-path>?import&raw??`）。

## 触发条件

- 存在任意文件读取原语（任意路径、非白名单），且进程权限能读到目标用户家目录下的 `.bash_history` / `.ssh/id_rsa`（同用户运行、root 运行或目录权限宽松）。
- 目标用户有交互式 shell 使用痕迹，历史文件中留有密钥配置或明文凭据线索。
- 攻击者可达目标 SSH 服务（公网 22 或内网跳板可达）。
- 私钥未加 passphrase，或加了口令但可离线爆破。

## 利用步骤

1. 读 `/etc/passwd`（Vite 场景：`GET /@fs/etc/passwd?import&raw??`），`grep /home/` 枚举真实用户与家目录。
2. 先尝试 `/root/.bash_history`；被 `permission denied` 拒绝后转向 `/home/<user>/.bash_history`，逐个用户读取。
3. 历史内容常被挤压成一行（换行被转义），用编辑器把 `\n` 替换为真实换行后检索 `ssh`、`authorized_keys`、`id_rsa`、`mysql`、`passwd`、`sshpass`、`tomcat`、`-p` 等关键词。
4. 按历史中暴露的路径读 `/home/<user>/.ssh/id_rsa`、`id_ed25519`（两种都试），同时收集顺带泄露的数据库账号口令、认证 key、SSH 密码。
5. 私钥保存到本地，`chmod 600` 后用 `ssh -i <key> <user>@<host>` 登录；若带 passphrase 用 `ssh2john` 提取哈希离线破解。登录后即完成从 Web 文件读取到主机控制的升级。

## PoC

```text
# Vite dev server 入口（CVE-2025-30208，响应为 export default "<文件内容>"，去掉 JS 包装）
GET /@fs/etc/passwd?import&raw?? HTTP/1.1
GET /@fs/home/demo/.bash_history?raw?? HTTP/1.1
GET /@fs/home/demo/.ssh/id_rsa?import&raw?? HTTP/1.1
```

```bash
# 历史中的线索（示意）：cd .ssh / touch authorized_keys / vim authorized_keys / mysql -uapp -p*** 
# 用读回的私钥登录
chmod 600 id_rsa
ssh -i id_rsa demo@target
```

任意文件读取入口都适用同一链，例如 `GET /system/common/getPic?path=/../../../../home/demo/.ssh/id_rsa`。

## 变体与关联

- 入口变体：Vite `?raw??`/`?import&raw??`（CVE-2025-30208）、图片/头像接口 `path` 穿越、下载接口绝对路径或 Base64 路径、SSRF `file://`。
- 目标文件变体：`.bash_history` 读不到时换 `.zsh_history`、`.mysql_history`、`.viminfo`、`.ssh/config`、`authorized_keys`（只暴露允许的公钥，不能反推私钥）、应用配置中的连接串；`/etc/shadow` 可读时转离线破解口令。
- 横向变体：用同一私钥/口令尝试其他主机（历史与 `known_hosts` 给出内网目标），或写入 `authorized_keys` 做持久化。
- 关联：[[web-nodejs-vite-fs-allow-trailing-query-separator-bypass-cve-2025-30208]]（入口旁路机制）、[[pentest-privilege-escalation-credential-file-harvesting]]（本地视角的 bash_history/私钥搜索）、[[web-nodejs-calibre-outputtype-path-traversal-symlink-ssh-key]]（另一条读私钥的路径穿越）。

## 检测与防御

- 检测：`@fs` 请求带 `?raw??`/`?import&raw??` 等畸形查询串；文件读取接口短时间连续请求 `/etc/passwd`、`.bash_history`、`.ssh/id_rsa`；auditd 观察到 Web 进程用户打开他人 `.ssh`/历史文件；随后出现来自新 IP 的 SSH 公钥登录。
- 防御：修复/收敛文件读取（路径规范化 + 白名单根目录，dev server 不对外）；Web 服务用专用低权用户运行，家目录 `700`、私钥 `600` 且属主隔离；私钥加 passphrase；SSH 限制来源并对新密钥登录告警；清理历史中的明文命令（`HISTCONTROL=ignorespace`、敏感命令前加空格或改用凭据管理器）。
