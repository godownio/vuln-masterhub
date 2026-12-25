---
id: web-generic-file-inclusion-codiad-filemanager-symlink-open-arbitrary-read
title: Codiad 文件管理器打开文件不检查 is_link：借 GitHub 导入仓库带入符号链接读取任意文件，目录符号链接可把 /etc 或 / 挂进项目浏览
type: scenario
domain: web
path: web/generic/file-inclusion
technique: codiad-filemanager-symlink-open-arbitrary-read
tags:
- web
- php
- codiad
- symlink
- arbitrary-file-read
- file-manager
- github-import
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:50:30+08:00'
  notes: 已对照原文核对：Codiad components/filemanager/class.filemanager.php 打开文件不检查 is_link 直接读取显示；借 GitHub 导入仓库带入指向 /etc/passwd 的符号链接读取任意文件，目录符号链接可挂 /etc 或 / 浏览；修复为打开前 is_link 判断；原文只演示读，已注明与标题「任意文件读写」的关系。未验证点：未实际复现，原文截图未随文提供。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-codiad-filemanager-symlink-open-arbitrary-read/
draft: false
kb_aliases:
- Codiad 任意文件读取
- Codiad 符号链接漏洞
- Codiad symlink
- class.filemanager.php 符号链接
- Codiad GitHub 导入 软链接
- is_link 缺失
- 符号链接任意文件读
---

## 一句话结论

Codiad（开源 Web IDE）的文件管理/编辑器在打开文件时（`components/filemanager/class.filemanager.php`）没有检查目标是否为符号链接（`is_link`），直接读取并显示内容；攻击者把指向 `/etc/passwd` 等敏感文件的符号链接放进一个 GitHub 仓库，再用 Codiad 的“从 GitHub 导入仓库”功能导入，随后在 Codiad 中打开该符号链接文件，即可读取目标服务器上的任意文件。若把指向目录的符号链接（如 `/etc`，甚至 `/`）导入项目，还能在 Codiad 项目树里直接浏览整个目录。

## 原理

- **打开文件缺少 is_link 检查**：漏洞点在 `components/filemanager/class.filemanager.php` 的打开文件逻辑——打开时没有判断目标文件类型/是否为符号链接，直接把文件内容取出并显示。操作系统对符号链接的打开/读取会跟随到其目标，因此工作区里只要出现一个指向敏感文件的 symlink，“打开文件”就等价于读那个目标文件。
- **如何把 symlink 放进工作区（GitHub 导入）**：作者不熟悉手动构造符号链接文件，于是利用 Codiad “从 GitHub 导入 git 仓库”的功能：先在 GitHub 建一个仓库，仓库里放一个指向 `/etc/passwd` 的符号链接文件并推送（GitHub 对符号链接的保护较好、不会跟随链接内容），再在 Codiad 用导入功能把该仓库导入项目——项目目录里就出现了那个 symlink 文件；在 Codiad 文件树里打开它，页面显示目标文件内容（作者在 Codiad 官方 demo 站验证成功）。
- **目录型符号链接**：同样可以把指向目录的符号链接（如 `/etc`）导入项目，从而在 Codiad 里把整个 `/etc` 挂进项目浏览；本地测试时作者甚至把系统根目录 `/` 作为符号链接挂到 Codiad 项目下。
- **为什么成立**：Web IDE 的文件管理/编辑功能把用户点击的路径当作“工作区内的文件”处理，却没有用 realpath 校验结果是否仍在项目根目录内，也没有直接 `is_link` 拒绝符号链接；一旦 symlink 进入工作区，其目标可以是任意绝对路径，工作区边界就失效了。
- **与标题“任意文件读写”的关系**：文章标题写的是任意文件读写；正文只演示了读（打开符号链接文件显示内容）与目录符号链接挂载浏览，写入方向未在正文展开。
- **简介中的同类思路**：作者提到以前一道题是上传 tar 包、程序把其中 txt 文件内容显示出来，正确解是先在本地创建指向敏感文件的符号链接再打包上传，程序跟随符号链接把敏感文件内容显示出来——同属“处理/显示文件时跟随符号链接”的问题。

## 触发条件

- 运行 Codiad（示例为官方 demo 站与本地部署），有权限使用文件管理器打开文件与“从 GitHub 导入仓库”功能（原文未讨论权限细节，测试在 demo 上完成）。
- 工作区里存在指向敏感文件的符号链接（经导入含 symlink 的 git 仓库带入，或其它能把 symlink 写入工作区的途径）。
- 打开文件的逻辑不检查 `is_link` / realpath 是否仍位于项目目录内。
- 目标文件对 Web 进程可读（如 `/etc/passwd`）。

## 利用步骤

1. 在 GitHub 建一个仓库，在其中创建指向目标敏感文件的符号链接（例如 `ln -s /etc/passwd leak.txt`），提交并推送（GitHub 会保留 symlink 条目、不跟随到目标内容）。
2. 在 Codiad 中使用“从 GitHub 导入仓库”功能把该仓库导入到项目里。
3. 在 Codiad 文件树中打开这个符号链接文件，页面显示目标文件内容（作者在 Codiad 官方 demo 上验证）。
4. 浏览整个目录：在仓库里放指向目录的符号链接（如 `/etc`），导入后在 Codiad 中打开该链接即可浏览目录内容；本地测试还可指向 `/`。
5. 读取其他敏感文件：把 symlink 目标换成目标文件，重新导入或新建仓库重复利用。

## PoC

```bash
# 本地创建带符号链接的仓库并推送到 GitHub（GitHub 保留 symlink，不跟随）
mkdir codiad-repo && cd codiad-repo && git init
ln -s /etc/passwd leak.txt        # 指向要读取的敏感文件
ln -s /etc etclink               # （可选）目录符号链接，可浏览整个 /etc
git add -A && git commit -m x && git push

# 之后在 Codiad 中 Import from GitHub 导入该仓库 -> 在文件树里打开 leak.txt
# 打开操作由 components/filemanager/class.filemanager.php 读取并显示内容
```

无代码级 PoC：原文未给出打开文件函数的源码，只给出文件路径与利用步骤/成功截图（截图未随文提供）。

## 变体与关联

- 同类“处理/响应文件时跟随符号链接”的手法：压缩包内放符号链接解压/读取见 [[web-generic-file-upload-archive-symlink-extract-read-write]]；GitLab 模板 API 路径穿越 + 项目导入软链接读文件见 [[web-generic-file-inclusion-gitlab-gitignore-template-api-traversal-symlink-read]]。
- 同产品的另一漏洞（Codiad 文件管理器搜索参数命令注入）见 [[web-php-rce-escapeshellarg-wrapped-in-double-quotes-backtick-command-injection]]。
- 修复思路：打开文件前用 `is_link` 判断并拒绝符号链接；或解析 realpath 后确认仍在项目根目录内（同时防目录符号链接挂载）。

## 检测与防御

- 修复：打开文件前调用 `is_link($path)` 检查，拒绝符号链接；解析 `realpath` 后验证仍在工作区根目录之内；必要时按文件类型限制可打开的文件。
- 检测：项目工作区中出现指向工作区外的符号链接；读取/编辑符号链接文件的操作日志；GitHub 导入的仓库含绝对路径 symlink 或非常规文件（导入时扫描 symlink）。
- 加固：Web IDE 不以 Web 进程高权限运行；敏感文件权限最小化；不需要时禁用从外部仓库导入功能。
