---
id: cloud-ide-theia-command-palette-task-run-selected-text-terminal-escape
title: 'Theia/VS Code 系云 IDE 沙箱隐藏终端后的逃逸：命令面板 Task: Run Selected Text 打开任务终端执行任意命令'
type: scenario
domain: cloud
path: cloud
technique: theia-command-palette-task-run-selected-text-terminal-escape
tags:
- cloud
- ide
- theia
- vscode
- sandbox-escape
- terminal
- command-palette
- task-runner
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1218
  verified_at: '2026-12-14T05:31:35+08:00'
  notes: 已对照原文全文与图片核对：命令面板 Task Run Selected Text 打开集成终端、node 用户 shell、nginx 证书私钥读取、ide_data_fetcher 进程参数均一致；操作序列即 PoC 属实；未复跑
url: /docs/cloud/cloud-ide-theia-command-palette-task-run-selected-text-terminal-escape/
draft: false
kb_aliases:
- Theia 沙箱逃逸
- 云 IDE 终端逃逸
- Task Run Selected Text
- 命令面板打开终端
- 在线 IDE RCE
---

## 一句话结论

当云 IDE（Theia/VS Code 系）在界面上删除了终端入口并限制"运行"功能时，仍可在编辑器中打开命令面板（Ctrl/Cmd+Shift+P）执行 `Task: Run Selected Text`，由任务运行器在集成终端中执行选中文本，从而在沙箱容器内获得 shell 与任意命令执行，读取系统文件、进程信息与云凭证。

## 原理

- **UI 限制不等于能力移除**：Theia/VS Code 的终端由后端服务提供，菜单项与快捷键只是入口。运营方删除"终端视图"命令、移除 Run 按钮，只改变了前端可见性，任务运行器（task runner）与终端服务仍然存在。
- **命令面板仍暴露任务命令**：命令面板注册了 `Task: Run Selected Text`、`Task: Run Task...`、`Task: Show Running Tasks` 等命令；`Run Selected Text` 会把编辑器中选中的文本作为任务输入交给 shell 执行，并弹出集成终端显示输出——效果等价于打开一个可交互终端。
- **为何是沙箱逃逸**：沙箱只做了"界面级"限制，没有在服务端禁用任务执行 API 与终端创建；命令面板是未收口的旁路入口。终端进程以 IDE 容器运行用户（原文为 `node@ip-...`）身份执行，与 IDE 后端同权限。
- **危害扩大**：拿到 shell 后可读取 `/etc/nginx/ssl/*.crt|*.key` 等证书私钥、git 历史、`ide_data_fetcher.py`、`/proc/1/cmdline` 与全部环境变量，并进一步窃取云凭证（原文随后读取 AWS ECS 凭证）。

## 触发条件

- 目标为 Theia/Code OSS/VS Code Server 类在线 IDE，攻击者可访问工作区页面。
- 命令面板未被禁用（快捷键可用、任务类命令未从服务端移除）。
- IDE 容器内有敏感文件或云凭证（如挂载的证书、AWS 任务角色）。

## 利用步骤

1. 打开在线 IDE 工作区，确认终端入口是否被移除（菜单、快捷键、面板）。
2. `Ctrl/Cmd+Shift+P` 打开命令面板，输入 `Task: Run Selected Text`（或 `Task: Run Task`）。
3. 在编辑器中选中要执行的命令文本并触发该命令；集成终端打开并执行选中文本。
4. 在终端中执行任意命令（`id`、`cat /etc/passwd`、`cat /etc/nginx/ssl/*.key`、`env`、`cat /proc/1/cmdline` 等），完成信息收集与云凭证窃取。

## PoC

无 exploit 代码，操作序列即 PoC（原文截图证实终端打开并回显命令结果）：

```text
Ctrl/Cmd + Shift + P
> Task: Run Selected Text
（在编辑器中选中并执行任意 shell 命令，如 id / env / cat /etc/passwd）
```

## 变体与关联

- 若 `Run Selected Text` 被移除，可尝试 `Task: Run Task...`/`Run Build Task`；也可先写入自定义 `tasks.json` 再触发任务。
- VS Code 系任务运行器的另一面：恶意 `tasks.json` 配合 `runOn: folderOpen` 可在打开项目时自动执行任务（[[ai-security-agent-security-cursor-tasks-json-folderopen-autorun-rce]]）；本卡则是"限制 UI 后借任务命令恢复终端"，两者互补。
- 同属"云 IDE 功能面导致容器内代码执行"的另一入口：恶意仓库 + `open_in_editor` 触发语言服务器导入执行 `__init__.py`，见 [[cloud-cloudshell-git-repo-open-in-editor-language-server-init-rce]]。
- 拿到 shell 后的云凭证窃取链见 [[cloud-metadata-ecs-fargate-container-credential-env-endpoint]]（同一原文的后续步骤）。

## 检测与防御

- 防御：在服务端/IDE 配置中禁用任务运行器与命令面板中的任务命令，而不是仅隐藏终端 UI；对 IDE 容器最小权限（不挂载证书私钥、使用最小权限任务角色）；隔离元数据端点与敏感目录；把"隐藏功能"当作安全边界不可靠。
- 检测：云 IDE 会话中出现任务执行/终端进程（IDE 后端 spawn shell）；访问 `/etc/nginx/ssl`、`/proc/1/cmdline`、`env` 等敏感路径；随后出现异常的云凭证 API 调用。
