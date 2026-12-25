---
id: web-python-framework-flask-file-sandbox-ospathjoin-absolute-pyc-read
title: Flask file:// 沙箱：os.path.join 遇绝对路径丢弃沙箱前缀，startswith(base_dir) 校验反而通过，读 __pycache__/*.pyc 绕过 .py 过滤泄露源码
type: scenario
domain: web
path: web/python/framework
technique: flask-file-sandbox-ospathjoin-absolute-base-prefix-bypass-pyc-read
tags:
- python
- flask
- path-traversal
- os-path-join
- sandbox
- pyc
- source-disclosure
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:14:45+08:00'
  notes: 已对照原文核对：parser.py 的 os.path.join(sandbox_dir, path)、'./'/'..' 检查、startswith(base_dir)、endswith('py') or 'flag' in filename 各校验与 url_parser 正则（file://sandbox//… 使 path 以 / 开头为绝对路径）均与原文一致；base_dir 为应用目录、读 __pycache__/main.cpython-37.pyc（endswith('py') 为 False）链成立；原文未给版本，affected_versions 为空。
url: /docs/web/python/framework/web-python-framework-flask-file-sandbox-ospathjoin-absolute-pyc-read/
draft: false
kb_aliases:
- file://sandbox 路径穿越
- os.path.join 绝对路径丢弃 base_dir
- startswith base_dir 绕过
- __pycache__ pyc 绕过 py 过滤
- 沙箱 parse_file 绕过
---

## 一句话结论

一个带 `file://sandbox/` 解析的 Flask 应用用 `os.path.join(sandbox_dir, path)` 拼目标文件，再检查 `'./'/'..' not in filename`、`filename.startswith(base_dir)`、`not filename.endswith('py') and 'flag' not in filename` 才读文件；但 Python `os.path.join` 遇到**绝对路径**参数会整体丢弃前面的 `sandbox_dir`，而 `base_dir` 是应用所在父目录，攻击者传 `file://sandbox//var/www/project/playground/__pycache__` 就得到以 `base_dir` 开头的绝对路径通过全部检查，再读 `*.cpython-37.pyc`（`.pyc` 不满足 `endswith('py')`）拿到全站代码的字节码，反编译即得认证/哈希/路由逻辑。

## 原理

- **URL 解析**：`url_parser` 把 `file://<host>/<path>` 拆成 schema/host/path 并要求 host 为 `sandbox`；`file://sandbox//var/www/project/playground/` 里 host 后第一个 `/` 被可选分隔符吃掉，path 捕获到 `/var/www/project/playground/`（以 `/` 开头）。
- **os.path.join 语义**：官方文档明确「If a component is an absolute path, all previous components are thrown away」——`os.path.join('/var/www/project/sandbox', '/var/www/project/playground/__pycache__')` 直接得到 `/var/www/project/playground/__pycache__`，沙箱目录形同虚设。
- **校验为何全部通过**：`'./' in filename or '..' in filename` 为假（路径里没有 `./`、`..`）；`base_dir = os.path.dirname(os.path.abspath(__file__))` 是应用目录（如 `/var/www/project`）而非 `sandbox`，绝对路径 `/var/www/project/playground/...` 恰好以它开头 → `not filename.startswith(base_dir)` 也为假；`filename.endswith('py') or 'flag' in filename` 只拦 `.py` 结尾和含 `flag` 的路径，`__pycache__/main.cpython-37.pyc` 以 `pyc` 结尾不被拦。
- **读目录与文件**：`os.path.isdir(filename)` 为真时 `os.listdir` 返回目录项，`os.path.isfile` 为真时 `open(filename,'rb').read()` 返回内容——于是可先列 `__pycache__`，再逐个读 `.pyc`。
- **为什么读 pyc 就够**：`.pyc` 是可直接反编译的 Python 字节码（`uncompyle6`/`decompyle3`），能还原 `utils.py`、`session.py`、`hash.py`、`parser.py` 等全部源码；`endswith('py')` 的过滤思路是「禁止读源码」，但漏了编译产物。
- **为什么 `//` 有效**：源码给 host 后留了可选 `/` 且 path 正则允许以 `/` 开头，所以一个额外的 `/` 就能让 path 变成绝对路径；若 path 只能以普通字符开头，绝对路径进不了 join。
- **边界**：若校验在 join 后先 `os.path.abspath/realpath` 再与 `base_dir + os.sep` 比较（且 base_dir 就是 sandbox）、或直接用 `werkzeug.utils.safe_join`、或禁止参数含 `://`/绝对路径/无 `..` 但仍做 `os.path.commonpath`，绕过失败。原文未给版本信息，省略 affected_versions。

## 触发条件

- Python 应用用 `os.path.join(基准目录, 用户可控 path)` 后只做 `startswith(base_dir)` 之类前缀检查，且 `base_dir` 是被允许目录的上级目录（或就是其本身）。
- 用户可控路径可为绝对路径（直接参数、URL 路径段 `//...`、JSON 字段等）。
- 过滤只针对 `./`、`..` 或 `.py` 后缀，未做 realpath 归并 + commonpath 校验。
- 应用目录下存在 `__pycache__`/`.pyc` 等编译产物，或存在可读的配置文件、密钥文件。

## 利用步骤

1. 发 `file://sandbox//<应用目录>/<子目录>`（如 `file://sandbox//var/www/project/playground/`），确认返回目录列表；对 `__pycache__` 同样列目录拿到 `main.cpython-37.pyc`、`hash.cpython-37.pyc` 等名字。
2. 逐个读 pyc：`file://sandbox//var/www/project/playground/__pycache__/hash.cpython-37.pyc`，响应体即字节码。
3. 保存为 `.pyc` 用 `uncompyle6`/`decompyle3`（按 Python 版本）反编译还原源码，或 `strings` 先捞常量。
4. 从源码得到认证格式（如 `base32(username).hash(username)`）与哈希实现，再结合其它漏洞伪造会话或直接读 flag 相关配置。
5. 若想读非 pyc 敏感文件（如 session 存储、配置），同样用该绝对路径读，只要文件名不以 `.py` 结尾且不含 `flag`。

## PoC

```text
# 1) 列目录（path 以 / 开头 → os.path.join 丢弃 sandbox_dir）
GET /sandbox?token=<合法token>&url=file://sandbox//var/www/project/playground/
GET /sandbox?token=<合法token>&url=file://sandbox//var/www/project/playground/__pycache__

# 2) 读字节码（.pyc 不被 endswith('py') 拦截）
GET /sandbox?token=<合法token>&url=file://sandbox//var/www/project/playground/__pycache__/main.cpython-37.pyc
```

```python
# 本地复核 os.path.join 语义
import os
os.path.join('/var/www/project/sandbox', '/var/www/project/playground/__pycache__')
# -> '/var/www/project/playground/__pycache__'   （前缀被绝对路径丢弃）
'/var/www/project/playground/__pycache__/main.cpython-37.pyc'.endswith('py')  # False
```

```bash
# 反编译还原源码
uncompyle6 main.cpython-37.pyc > main.py
```

## 变体与关联

- 同类「join/pathlib 绝对路径丢弃基准」上传写文件链：[[web-generic-file-upload-joinpath-absolute-path-debug-reload-site-packages-rce]]（pathlib joinpath 语义相同）。
- 常见 os.path.join 路径遍历产品案例：[[web-python-framework-astrbot-cve-2025-48957-get-file-auth-bypass-path-traversal]]、[[web-python-framework-mindsdb-cve-2025-68472-file-api-json-path-traversal]]。
- 双重编码 `..` 穿越的其它形态见 [[web-generic-file-inclusion-double-encoded-alternating-dotdot-traversal]]。
- 绕过后可接的认证伪造：[[web-generic-auth-cookie-per-byte-hash-splice-admin-forge]]（本例中正是靠读 pyc 得知哈希分块可拼接）。
- 边界：`base_dir` 若等于沙箱目录本身，则 `startswith(base_dir)` 只能允许沙箱内相对路径，绝对路径靠 `..` 绕不了（且 `..` 被过滤）；URL 解析若不接受 `/` 开头的 path 也走不通。

## 检测与防御

- **正确校验**：`p = os.path.realpath(os.path.join(base, path)); os.path.commonpath([base_real, p]) == base_real` 且 `base` 就是允许目录；或使用 `werkzeug.utils.safe_join(base, path)`；直接拒绝绝对路径与含 `://` 的参数。
- **过滤**：不要用 `startswith(base_dir)` 做目录边界（应带 `os.sep` 且先 realpath）；`.py` 过滤无意义，敏感目录不要放可读 pyc/配置。
- **部署**：应用目录与沙箱目录权限分离、沙箱放独立不可读目录；生产不发布 `__pycache__`（`PYTHONDONTWRITEBYTECODE=1`）。
- **检测**：`url`/path 参数含 `file://...//` 双斜杠、绝对路径、`__pycache__`、`.pyc`；响应体出现 Python 字节码 magic（`\x42\x0d\x0d\x0a` 等）或目录列表。
