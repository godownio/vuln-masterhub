---
id: web-python-tempfile-prefix-suffix-path-traversal
title: tempfile.NamedTemporaryFile 的 prefix/suffix 不做路径过滤：用户可控前缀用 /../ 把临时文件写到任意目录
type: scenario
domain: web
path: web/python
technique: python-tempfile-prefix-suffix-path-traversal
tags:
- web
- python
- tempfile
- path-traversal
- arbitrary-file-write
- stdlib
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:31:53+08:00'
  notes: 已对照原文与图片04核对：prefix=/../tmp/test在/tmp生成test随机后缀文件；跨目录逃逸按os.path.join与内核解析机制成立，原文仅演示同目录用例
url: /docs/web/python/web-python-tempfile-prefix-suffix-path-traversal/
draft: false
kb_aliases:
- NamedTemporaryFile 路径穿越
- 临时文件前缀穿越
- tempfile prefix 目录逃逸
- prefix /../var/www
- 临时文件写入任意目录
---

## 一句话结论

`tempfile.NamedTemporaryFile(prefix=..., suffix=...)` 把 prefix/suffix 直接拼进临时文件名，**不检查其中是否含路径分隔符或 `..`**：应用若把用户输入当 prefix（本意是加个业务前缀），攻击者传 `/../tmp/test` 或 `/../var/www/test` 就能让临时文件创建在目标目录下（如 `/var/www/test_<随机后缀>`），形成可控目录的任意文件写入；配合自动加载/包含目录（web 根、插件目录）可升级为代码执行。

## 原理

- **filename 的构造方式**：tempfile 内部按 `os.path.join(dir, prefix + next(candidate_names) + suffix)` 拼出文件名再 `os.open` 创建；`os.path.join` 遇到绝对路径会丢弃 `dir`，相对路径中的 `..` 也原样保留，最终由内核解析——prefix 里的 `/../var/www/test` 使其落到 `/var/www/test_xxxx`。
- **没有过滤**：`NamedTemporaryFile` 只保证"名字随机、不冲突"，不校验 prefix/suffix 的字符集；[文档] 也把 prefix/suffix 作为"文件名前缀/后缀"直接使用，安全性完全由调用方负责。
- **演示**：`id = "/../tmp/test"; tempfile.NamedTemporaryFile(prefix=id, delete=False)` 实际在 `/tmp` 下生成 `testpna8fzp9` 这类文件（随机后缀）；把 prefix 换成 `/../var/www/test` 即落到 web 目录，文章指出"可能存在风险较高的组合漏洞"。
- **为什么有杀伤力**：临时文件内容通常也由应用写入（上传中转、日志、序列化缓存等），攻击者可同时控制内容与目录；落到可被解释/加载的目录即可升级（web 根写脚本、插件目录写模块、cron 目录写任务等）。
- **随机后缀不是障碍**：攻击者不需要预先知道文件名——后缀由固定字典生成（`get_candidate_names()`），可枚举/glob 探测，或在后续请求中通过目录遍历/包含去引用。

## 触发条件

- 应用把用户可控字符串传给 `tempfile.NamedTemporaryFile`（或 `mkstemp`、`mkdtemp`）的 `prefix` 或 `suffix` 参数，且未做字符白名单。
- 目标目录对运行进程可写；prefix 中可携带 `/`、`..`（Windows 下 `\` 与盘符同理）。
- 临时文件内容部分可控，或该文件会被后续流程读取/执行/包含（决定最终危害等级）。

## 利用步骤

1. 审计调用点：搜索 `NamedTemporaryFile(`、`mkstemp(`、`mkdtemp(`，确认 prefix/suffix 是否来自请求参数（如文件名/用户名/任务 ID）。
2. 构造穿越前缀：`id = "/../var/www/html/shell"`（或相对 `../../../var/www/html/shell`），使生成路径落在目标目录。
3. 触发接口让应用创建临时文件并写入可控内容（如上传文件先落临时文件）。
4. 用随机后缀爆破/通配探测定位实际文件名（后缀来自固定字典，可离线枚举），或利用应用的目录遍历/包含点引用它。
5. 若落地目录可执行/可加载，写入对应载荷（脚本、模块、配置）并触发，升级为代码执行。

## PoC

```python
import tempfile, os

# 应用侧：prefix 来自用户输入
user_id = "/../var/www/test"      # 攻击者传入
tmp = tempfile.NamedTemporaryFile(prefix=user_id, delete=False)
tmp.write(b"<payload>")
tmp.close()
print(tmp.name)                    # /var/www/test_xxxxxxxx（随机后缀）
# 实际落到 /var/www 而非 tempfile.gettempdir()
```

```text
要点：
1) prefix 以 / 开头会丢弃临时目录；相对 ../../ 同样可穿越；
2) 随机后缀由 tempfile 固定字典生成，可枚举/通配；
3) 内容可控 + 落地目录可加载 => 从任意写升级到 RCE。
```

## 变体与关联

- 变体：`suffix` 同理；`mkstemp`/`mkdtemp` 接受同样参数，`mkdtemp` 还能批量创建目录用于布局伪造。
- 变体：Windows 下传 `..\..\`、盘符或 UNC 路径，效果对应。
- 关联：其他"程序把用户输入当路径片段直接拼接"的场景见 [[web-python-comfyui-impact-pack-upload-filename-traversal-startup-rce]]（上传文件名穿越启动目录 RCE）、[[web-generic-file-upload-spring-temppath-original-filename-traversal-jsp]]（tempPath 拼原始文件名）；本条是 Python 标准库临时文件 API 的同类问题。
- 边界：调用方对 prefix/suffix 做白名单（仅字母数字）、或先 `os.path.basename` 处理、或改用 `dir=` 参数固定目录时，本手法失效。

## 检测与防御

- 代码层：prefix/suffix 只允许 `[A-Za-z0-9_-]`；需要固定目录时用 `dir=` 参数并把用户输入限制为纯名字；创建后用 `os.path.realpath` 校验结果仍在预期目录内。
- 部署层：临时文件目录单独挂载、最小权限、noexec；web 根/插件目录对应用账号不可写。
- 检测：监控进程在临时目录之外创建"随机后缀"文件、以及请求参数中含 `../` 后紧跟临时文件创建的行为。
