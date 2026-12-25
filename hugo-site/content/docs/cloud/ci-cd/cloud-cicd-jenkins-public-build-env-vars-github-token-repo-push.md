---
id: cloud-cicd-jenkins-public-build-env-vars-github-token-repo-push
title: 公开 Jenkins 构建页「Environment Variables」泄露 CI 用 GitHub API Token：token 带核心包仓库 push 权限，可直接向未保护分支提交 formula 形成供应链投毒
type: scenario
domain: cloud
path: cloud/ci-cd
technique: jenkins-public-build-env-vars-github-token-repo-push-supply-chain
tags:
- cicd
- jenkins
- github
- token-leak
- credential-leak
- env-vars
- unauthenticated
- supply-chain
- information-disclosure
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:33+08:00'
  notes: 已对照原文全文与图 01/02 核对：图01 Jenkins 构建控制台（拉取 PR 补丁、bottle 构建与 curl 上传、git push --force git@github.com:<bot>/<pkg>-core.git master:master refs/tags/pr-<n>、Jenkins ver. 2.121.2）；图02 构建 Environment variables 表（<PKG>_GITHUB_API_TOKEN 值高亮、<PKG>_BINTRAY_KEY 掩码、某次构建页）。机制核对：匿名可读公开 Jenkins 构建页 injectedEnvVars → token 泄露 → GET api.github.com/user/repos -u TOKEN:x-oauth-basic 查权限（bot fork 仓库 admin，核心仓库 push）→ POST git/blobs 证写权限 → 未保护默认分支可直推 formula 的供应链风险，均与原文一致。已按要求匿名化：卡内及 staging md 中真实受影响开源项目名与相关环境变量/仓库/构建号已全部替换为 <pkg>/<org>/<bot>/<PKG> 等占位（grep 确认无残留）；原文作者名未入卡；token 明文值未入卡。原文未给受影响版本（Jenkins 内置功能配置暴露，非版本 CVE），未设 affected_versions。未验证点：未访问真实 Jenkins；截图内令牌已失效。
url: /docs/cloud/ci-cd/cloud-cicd-jenkins-public-build-env-vars-github-token-repo-push/
draft: false
kb_aliases:
- Jenkins 环境变量页泄露 token
- injectedEnvVars 泄露
- Jenkins 构建环境变量泄露 GitHub token
- 公开 Jenkins 未授权读构建环境变量
- CI token 泄露 供应链投毒
- GitHub API token x-oauth-basic
- 包管理器配方仓库 push 权限
---

## 一句话结论

当 Jenkins 实例对公网开放且未要求登录即可浏览 Job/构建页面时，构建详情左侧的 "Environment Variables"（injectedEnvVars）页面会把该次构建进程注入的全部环境变量明文列出；若 CI 把用于向代码仓库认证推送的 GitHub API Token 作为环境变量注入，攻击者即可匿名读取该 token，并以 CI 机器人身份调用 GitHub API 枚举出对核心包仓库的 push（甚至 admin）权限，直接向未开分支保护的配方仓库提交恶意 formula，形成包管理器级的供应链投毒风险。

## 原理

- **暴露面：公开 Jenkins 的构建页**：原文目标是一个对互联网开放运行的 Jenkins 实例（从公开漏洞披露平台上的历史报告发现该组织的实例地址）。未登录即可进入 Job 列表和单次构建页面；构建页左侧导航有 "Environment Variables" 链接，对应 URL 形如 `/job/<job>/<build>/injectedEnvVars/`，页面以 Name/Value 表格列出该次构建的环境变量（截图里可见 `BUILD_*`、`JENKINS_*` 等一长串变量）。
- **凭据为什么会出现在环境变量里**：该 Jenkins 的 "<包管理器> Bottles" 项目负责构建瓶装包（bottle）并向配方仓库认证推送——构建控制台可见 `git push --force git@github.com:<bot-org>/<pkg>-core.git master:master refs/tags/pr-<n>`。为完成推送，CI 把 GitHub API token 注入为构建环境变量 `<PKG>_GITHUB_API_TOKEN`，在 Environment Variables 页面上明文显示（原文为某次构建页面，值被高亮）。
- **token 的权限验证**：GitHub 支持用 token 作为 HTTP Basic 的口令（用户名任意，原文用 `-u $GITHUB_API_TOKEN:x-oauth-basic`）调用 REST API。`GET https://api.github.com/user/repos` 返回该 token 能访问的仓库及 `permissions` 字段：对机器人自己的 fork 仓库 `admin/push/pull` 全真，对核心包仓库（`<org>/<pkg>`、`<org>/<pkg>-core`、`<org>/formulae`）`push` 为真。
- **写权限的实证**：原文调用 `POST /repos/<org>/<repo>/git/blobs` 创建了一个内容为 `test` 的 blob 并成功返回 sha，证明 token 具备仓库写入权限（Git 数据对象层）。
- **为什么能升级为供应链投毒**：核心配方仓库的 `master` 分支没有分支保护，token 可对其 `refs/heads/master` 做快进/强推；任何新安装该包管理器或执行更新的用户都会拉取到被修改的 formula（原文举例：对使用量最大的 formula 做微小改动植入后门即可影响大量主机）。攻击者持有的是 CI 机器人账号的长期 token，属于组织内受信身份，写提交以“机器人推送”的合法形态出现。
- **一般化**：这条链的本质是「可匿名访问的 CI 系统 → 构建元数据页/日志里的长期凭据 → 对上游代码仓库或制品库的写权限 → 供应链投毒」。除 injectedEnvVars 外，构建控制台输出（带 token 的 git remote URL）、`env-vars.html` 静态页、其他 CI 的变量页面同样是同类泄露面。

## 触发条件

- Jenkins（或其反向代理入口）对攻击者网络可达，且无需登录即可浏览 Job 与构建详情（匿名读权限开放，或实例本身未启用安全）。
- 构建详情页开放 "Environment Variables"（injectedEnvVars）页面，且构建环境变量里注入了明文长期凭据（如 GitHub PAT）。
- 泄露凭据对目标组织的代码/制品仓库有写权限（push/admin），且目标分支缺少保护（允许直接 push/force push）。
- 原文场景中 CI 还会把带认证的 git push 命令打印到控制台，是辅助确认凭据存在与用途的线索。

## 利用步骤

1. 发现公开 Jenkins：子域枚举、搜索引擎特征（Jenkins 页面标题/Dashboard）、以及组织在公开漏洞披露平台上晒过的资产记录（原文即由此发现实例）。
2. 匿名进入 Job 列表，打开任一成功构建，点击左侧 "Environment Variables"，进入 `/job/<job>/<build>/injectedEnvVars/`。
3. 在表格里定位凭据类变量（`*_TOKEN`、`*_KEY`、`*_PASSWORD` 等），记录变量名与明文值；结合构建控制台输出（如 `git push git@github.com:<bot>/<repo>`、curl 命令中的凭据）判断其用途。
4. 本地只读验证 token 权限：`curl -s https://api.github.com/user/repos -u "$TOKEN:x-oauth-basic"`，查看返回的仓库列表与 `permissions.push/admin`；可再查 `/repos/<org>/<repo>` 的 `permissions` 字段确认。
5. 评估利用价值：若对核心仓库有 push 且默认分支无保护，则具备直接投毒条件；在授权评估中仅做最小无害验证（如创建 blob 返回 sha），不要向真实仓库提交恶意内容。
6. 报告并推动轮换凭据；检查审计日志确认 token 是否已被他人使用。

## PoC

```text
# 1) 匿名访问构建环境变量页（无需任何 Cookie）
https://jenkins.example.com/job/<job-name>/<build#>/injectedEnvVars/

# 页面中可见（示例，值已占位）：
#   <PKG>_GITHUB_API_TOKEN = <github_pat>
```

```bash
# 2) 用泄露 token 枚举可访问仓库与权限
curl -s https://api.github.com/user/repos \
  -u "$GITHUB_API_TOKEN:x-oauth-basic" \
  | jq '.[] | {repo: .full_name, permissions: .permissions}'

# 原文返回示例（节选，仓库名占位）：
# {"repo":"<bot>/<pkg>-core","permissions":{"admin":true,"push":true,"pull":true}}
# {"repo":"<org>/<pkg>","permissions":{"admin":false,"push":true,"pull":true}}
# {"repo":"<org>/<pkg>-core","permissions":{"admin":false,"push":true,"pull":true}}

# 3) 验证仓库写权限（原文以创建 blob 证明；授权评估中应视为最小无害验证）
curl -s https://api.github.com/repos/<org>/<pkg>-core/git/blobs \
  -u "$GITHUB_API_TOKEN:x-oauth-basic" \
  -d '{"content":"test"}' -H "Content-Type: application/json"
# → {"sha":"<blob-sha>","url":"https://api.github.com/repos/.../git/blobs/<sha>"}
```

原文另可见构建控制台里的推送命令（示意身份为 CI 机器人）：

```text
git push --force git@github.com:<bot>/<pkg>-core.git master:master refs/tags/pr-<n>
```

## 变体与关联

- 相关：[[web-java-component-jenkins-anonymous-read-access-authz-misconfig]]（Jenkins 匿名读权限的页面特征与扩展面：构建历史、控制台、凭据条目、Script Console）；本卡聚焦“构建环境变量页 injectedEnvVars → GitHub token → 包仓库 push”这条完整供应链链。
- 同类 CI 凭据泄露面：构建 console output 中的带 token URL；Jenkins 的 `env-vars.html` 静态页；GitLab CI/CD Variables 页面；Travis/Drone 等公开构建日志。
- 同族 CI 供应链卡：[[cloud-cicd-jenkins-public-ppe-fork-pr-token-repo-takeover]]、[[cloud-cicd-github-app-private-key-runner-registration-token]]、[[cloud-cicd-git-dependency-tag-republish-poisoning]]。
- 升级效果取决于仓库保护：若默认分支受保护或要求 review，则写权限只能间接利用（改 CI 配置、发 PR 等）。

## 检测与防御

- **Jenkins 最小暴露**：不要对公网开放 Jenkins；必须开放时前置 SSO/反向代理认证并限制来源 IP；关闭匿名读权限（Authorization 不给 anonymous 任何权限）。
- **凭据管理**：不要把长期 token 作为普通环境变量注入；用 Jenkins Credentials 插件 + `withCredentials` 绑定，避免出现在 injectedEnvVars/env-vars.html 中；GitHub 侧使用细粒度、短时效的安装令牌（GitHub App）替代长期 PAT，并定期轮换。
- **仓库侧保护**：配方/发布仓库开启分支保护、强制 PR 审查与状态检查、禁止 force push；给 CI 机器人账号最小权限。
- **检测**：Web 日志中无会话访问 `/injectedEnvVars/`、`/env-vars.html` 的请求；GitHub audit log 中机器人 token 的异常写操作或创建 blob/ref 的 API 调用；泄露后立即轮换 token 并审计近期推送。
