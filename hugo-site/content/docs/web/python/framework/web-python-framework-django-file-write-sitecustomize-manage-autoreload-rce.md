---
id: web-python-framework-django-file-write-sitecustomize-manage-autoreload-rce
title: Django runserver 任意文件写转 RCE：把 sitecustomize.py 写入 PYTHONPATH 目录后覆盖 manage.py 触发自动重载，下一次 Python 解释器启动即执行（或写 .pth）
type: scenario
domain: web
path: web/python/framework
technique: django-file-write-sitecustomize-manage-autoreload-rce
tags:
- web
- python
- django
- file-write
- sitecustomize
- pth
- manage.py
- runserver
- autoreload
- rce
- cve-2026-124827
cve:
- CVE-2026-124827
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
affected_versions: 6.1.0 <= Django < 6.1.4、6.0.0 <= Django < 6.0.11、5.2.0 <= Django < 5.2.20（前置写原语 CVE-2026-124827 的原文受影响区间；更早 5.1.x/5.0.x/4.2.x 未正式评估；RCE 转化本身取决于 runserver/重载等条件）
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:30:19+08:00'
  notes: 已对照原文与图核对；sitecustomize.py+覆盖 manage.py 触发 runserver 重载的 PoC 日志与 cat /tmp/test_rce 结果一致；已为卡补设 affected_versions（前置写原语 CVE 的原文区间）；实验口令以占位符呈现。
url: /docs/web/python/framework/web-python-framework-django-file-write-sitecustomize-manage-autoreload-rce/
draft: false
kb_aliases:
- sitecustomize.py 写入 RCE
- 覆盖 manage.py 触发 server reload
- Django runserver autoreload RCE
- PYTHONPATH sitecustomize 启动执行
- Django 任意文件写 转 RCE
- .pth 启动钩子 RCE
- worker recycle 触发 payload
---

## 一句话结论

已有一处任意文件写入（本文由 Django GeoDjango `RasterField` 的 CVE-2026-124827 提供，且 `ENVI` 驱动可写精确字节）且目标以 Django `runserver` 开发服务器运行时：把 payload 写到会被 `import` 的 `sitecustomize.py`（原文写到 `/usr/local/lib/python3.14/sitecustomize.py`，通过 `PYTHONPATH=/usr/local/lib/python3.14` 让该目录进入 sys.path），再覆盖项目 `manage.py` 触发 `runserver` 的自动重载（StatReloader 监视 `__main__` 的 manage.py）——重启后的新 Python 解释器在启动阶段 `import sitecustomize` 执行 payload。原文 PoC 的命令为 `id > /tmp/test_rce`，重载后 `cat /tmp/test_rce` 得到 `uid=0(root) gid=0(root) groups=0(root)`。等价替代是写 site-packages 下以 `import ` 开头的 `.pth`，在下次 Python 启动时由 `site.py` 执行。

## 原理

- **Python 启动钩子**：解释器启动时 `site` 模块初始化会尝试 `import sitecustomize`（若在 sys.path 可见）；将其放入 sys.path 中的可写目录即可“下次解释器启动即执行”。原文特别指出：系统 Python 3.14 的标准库目录是 `/usr/lib/python3.14`，默认 `/usr/local/lib/python3.14` 不在 sys.path，因此实验在 `/opt/django-lab/lab.env` 设置 `PYTHONPATH=/usr/local/lib/python3.14`，让 PoC 写入 `/usr/local/lib/python3.14/sitecustomize.py` 后能被加载（换 Python 布局需相应调整路径）。
- **Django runserver 自动重载**：`runserver` 默认开启 autoreload，监视项目文件与已加载模块；`manage.py` 作为 `__main__` 被监视，覆盖它会让 runserver 子进程重启，从而“下一次解释器启动”立即发生。原文 PoC 日志顺序：`[+] RCE method: [sitecustomize.py]` → `[+] Writing to: /usr/local/lib/python3.14/sitecustomize.py` → `[+] Written (200)` → `[+] Overwriting /opt/django-lab/app/manage.py to trigger server reload...` → `[+] manage.py overwritten (200), server reloading...` → `[+] Waiting for server reload...` → `[+] Payload deployed and reload triggered` → `[+] Code executes on next Python interpreter start (server reload / worker recycle)`。
- **为什么需要第二次写（覆盖 manage.py）**：仅写 `sitecustomize.py` 要等目标自然启动新解释器；覆盖 `manage.py` 用同一任意文件写原语主动制造重载，不等业务重启。原文把 `--manage-path` 作为 PoC 参数，指向 `/opt/django-lab/app/manage.py`。
- **`.pth` 替代**：在 `site-packages` 写 `.pth`，以 `import ` 开头的行会在解释器启动时被 `site.py` `exec()`，同样无需代码注入；与 `sitecustomize.py` 的区别是目录与导入时机（site-packages vs 任意 sys.path 目录）。
- **为何能写精确内容**：`sitecustomize.py` 与 `manage.py` 是普通 Python 源文件；原文 `ENVI` GDAL 驱动“可以写入精确的字节内容，为后续写 sitecustomize.py 或覆盖 manage.py 提供条件”。`EHdr` 等其它非 MEM 驱动写基础栅格与辅助文件，字节可控性不同。
- **执行身份**：原文实验的 `runserver` 以 root 运行（“只为复现 root 权限下的 RCE，实验环境的简化，生产环境不应这样部署”），所以 `id` 输出 `uid=0(root)`；实际身份取决于 Web 进程用户。

## 触发条件

- 已有可指定目标绝对路径与内容（或至少精确字节）的任意文件写能力；本文入口为 Django `RasterField` 的 CVE-2026-124827（模型经 Admin/ModelForm 暴露）。
- 目标为 Django 项目，且以 `runserver`（autoreload 开启）运行，或存在会重启/回收 Python 解释器的机制（原文日志提到 server reload / worker recycle）。
- 目标 Python 启动会加载 `sitecustomize`：可写目录在 `sys.path`/`PYTHONPATH` 中（原文用 `/usr/local/lib/python3.14` + `PYTHONPATH`），或可写 `site-packages` 放 `.pth`。
- 对 `manage.py` 有写权限且可触发 runserver 重载；覆盖后的 manage.py 仍需能启动服务（否则进程起不来）。
- 原文环境：Ubuntu 26.04.1、Python 3.14.4、Django 6.1.3、GDAL 3.12.2、PostGIS 3.6.2、psycopg 3.3.10，systemd 以 root 运行 `python manage.py runserver 0.0.0.0:8000 --insecure`。

## 利用步骤

1. **获得任意文件写**：按 CVE-2026-124827（RasterField 非 MEM GDAL driver + `name`）写入任意可写路径；`ENVI` 驱动可写精确字节。
2. **确认启动钩子路径**：确定目标 Python 的 lib/site-packages 与 sys.path；原文为 `/usr/local/lib/python3.14/sitecustomize.py` 且 `lab.env` 设 `PYTHONPATH=/usr/local/lib/python3.14`（因 `/usr/lib/python3.14` 默认不在 sys.path）。
3. **写 sitecustomize.py**：内容为待执行 payload（原文 PoC 参数 `--command "id > /tmp/test_rce"`；日志 `Writing to: /usr/local/lib/python3.14/sitecustomize.py`、`Written (200)`）。也可改为写 `.pth` 到 site-packages。
4. **覆盖 manage.py 触发重载**：PoC 使用 `--manage-path /opt/django-lab/app/manage.py`；写成功后日志 `manage.py overwritten (200), server reloading...`、`Waiting for server reload...`。
5. **验证**：等重载完成后 `cat /tmp/test_rce` 应出现 `uid=0(root) gid=0(root) groups=0(root)`（原文 PoC 前该文件不存在，PoC 后出现）。
6. **不使用重载时**：等待目标下一次自然启动新解释器（worker recycle、服务重启、定时任务启动 python 等），sitecustomize/.pth 同样生效。

## PoC

```bash
# 原文给出的公开 PoC 调用（实验机，Django 6.1.3 + RasterField 靶机）
python CVE-2026-124827.py \
  --url 121.xx.xx.xx:8000 \
  --username staff --password '<staff 口令>' \
  --manage-path /opt/django-lab/app/manage.py \
  --command "id > /tmp/test_rce"

# PoC 输出关键行：
# [+] Detected Python: 3.14
# [+] RCE method: [sitecustomize.py]
# [+] Drop sitecustomize.py in Python lib dir (runs on next interpreter start)
# [+] Writing to: /usr/local/lib/python3.14/sitecustomize.py
# [+] Written (200)
# [+] Overwriting /opt/django-lab/app/manage.py to trigger server reload...
# [+] manage.py overwritten (200), server reloading...
# [+] Waiting for server reload...
# [+] Payload deployed and reload triggered
# [+] Code executes on next Python interpreter start (server reload / worker recycle)

# 验证（靶机）
cat /tmp/test_rce
# uid=0(root) gid=0(root) groups=0(root)
```

原文未展开 `CVE-2026-124827.py` 的源码与 `sitecustomize.py` 的具体内容，只给出 `--command "id > /tmp/test_rce"` 及上述日志；等价 `.pth` 写法为向 site-packages 写以 `import ` 开头的行（示例 `import os; os.system("id > /tmp/test_rce")`），需目标后续启动解释器。

## 变体与关联

- **关联（前置写原语）**：[[web-python-framework-django-rasterfield-gdal-driver-arbitrary-file-write]]（CVE-2026-124827，RasterField data definition 经 GDAL 非 MEM 驱动写任意文件）。
- **关联（同类“文件写→启动执行/重载”手法）**：[[web-python-upload-traversal-pth-sitepackages-rce]]（目录穿越写 `.pth` 到 site-packages）、[[web-generic-file-upload-joinpath-absolute-path-debug-reload-site-packages-rce]]（Flask debug reloader + 覆盖已导入依赖）、[[web-python-sandbox-site-packages-pth-sitecustomize-escape]]（沙箱内写 pth/sitecustomize 逃逸）、[[pentest-persistence-python-pth-sitepackages-autoload]]（pth 持久化原理）。
- **变体：无需 manage.py**。覆盖任何会被 autoreload 重新导入的模块/被 worker 重新加载的文件，或等待 `gunicorn/uwsgi` worker recycle、服务重启；原文日志括注 “server reload / worker recycle”。
- **变体：覆盖 manage.py 的其他用法**。把 manage.py 内容改为执行 payload 后继续起服务；若直接覆盖失败/写坏会阻塞启动，原文 PoC 只依赖重载触发解释器启动。
- **变体：`.pth` vs `sitecustomize.py`**。`.pth` 需要写进 site-packages；`sitecustomize.py` 需要所在目录在 sys.path（本文借 `PYTHONPATH` 注入 `/usr/local/lib/python3.14`）。
- **边界**：依赖 runserver/autoreload（或其它重启机制）；生产 WSGI 常不开 autoreload；原文 root 执行是实验 runserver 以 root 运行的简化，不代表生产权限；覆盖 `manage.py` 后要能继续启动服务；`ENVI` 驱动的精确字节能力是原文结论。

## 检测与防御

- **修复前置漏洞**：升级 Django 到 6.1.4/6.0.11/5.2.20，或将 RasterField 设为 `editable=False`/从表单排除、校验输入、限制 GDAL 驱动与 Web 可写目录（细则见前置漏洞卡）。
- **最小权限**：Web 进程绝不以 root 运行；site-packages、Python lib 目录、项目源码目录只读挂载/不可写；`PYTHONPATH` 不指向可写目录。
- **运行方式**：生产禁用 `runserver`/autoreload（或 `--noreload`），用受控的 WSGI/ASGI 服务器并限制 worker 重启策略。
- **检测信号**：`sitecustomize.py`、`usercustomize.py` 新增或内容变化；`site-packages/*.pth` 出现以 `import ` 开头的行；`manage.py` 内容与原始哈希不一致；`runserver` 频繁重载/服务异常重启；Web 进程以 root 运行并出现子进程命令执行（如写 `/tmp/test_rce`）。
- **文件完整性**：对部署目录、venv/site-packages、`PYTHONPATH` 目录做哈希基线监控；对 Django Admin 中 RasterDemo 类含 RasterField 的模型变更做审计与告警（尤其提交 JSON 含 `driver`/`name`）。
