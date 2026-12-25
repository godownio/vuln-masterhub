---
id: web-python-framework-django-rasterfield-gdal-driver-arbitrary-file-write
title: Django GeoDjango RasterField 任意文件写入（CVE-2026-124827）：data definition 的 driver/name 未校验，Admin/ModelForm 的 full_clean 读取字段即让 GDAL 非 MEM 驱动落盘，无需 save()
type: scenario
domain: web
path: web/python/framework
technique: django-rasterfield-gdal-driver-arbitrary-file-write
tags:
- web
- python
- django
- geodjango
- gis
- rasterfield
- gdal
- file-write
- arbitrary-file-write
- rce
- cve-2026-124827
cve:
- CVE-2026-124827
severity: high
confidence: high
affected_versions: 6.1.0 <= Django < 6.1.4、6.0.0 <= Django < 6.0.11、5.2.0 <= Django < 5.2.20（原文；更早的 5.1.x/5.0.x/4.2.x 未正式评估，但原文称缺陷行为长期存在，满足其余条件时同样受影响）
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:30:15+08:00'
  notes: 已对照原文与13张图核对；RasterField editable/CharField、SpatialProxy/clean_fields/GDALRaster driver-name/6.1.4 修复 diff 均与原文和源码截图一致；cve 与 affected_versions 与原文一致；报告者姓名与实验凭据未入卡。
url: /docs/web/python/framework/web-python-framework-django-rasterfield-gdal-driver-arbitrary-file-write/
draft: false
kb_aliases:
- CVE-2026-124827
- Django RasterField 任意文件写入
- GeoDjango RasterField 文件写
- GDALRaster driver name 写文件
- EHdr ENVI GDAL 写文件
- SpatialProxy load_func 触发写盘
- full_clean 字段读取触发写入
- RasterField data definition RCE
---

## 一句话结论

Django 的 GeoDjango `RasterField` 在受影响版本中默认 `editable=True` 且表单字段回退为 `CharField`，用户可控的 raster data definition（dict 或 JSON 字符串）在字段被**读取**时（Admin/ModelForm 提交后 `ModelForm._post_clean` → `instance.full_clean()` → `clean_fields()` 的 `getattr(self, f.attname)`）由 `SpatialProxy.__get__` 交给 `GDALRaster`；`GDALRaster.__init__` 直接读取 data definition 里的 `driver`（默认 `MEM`）与 `name` 并调用 `capi.create_ds`，换成 `EHdr`/`ENVI` 等非 MEM 驱动即可把文件写到 `name` 指定的任意可写位置——无需 `model.save()`、无需数据库交互；由此可继续写 `sitecustomize.py`/`.pth` 或覆盖 `manage.py` 触发重载实现 RCE（见关联卡）。

## 原理

- **表单暴露**：受影响版本（原文 6.1.3）的 `RasterField` 没有重写字段初始化，沿用父类默认行为：`editable=True`，也没有定义自己的表单字段，回退为 `CharField`。运行时检查输出 `RasterField().editable == True`、`RasterField().formfield().__class__.__name__ == 'CharField'`。Admin 或 ModelForm 因此把 `raster` 渲染成文本输入框，攻击者提交的 JSON 字符串可直接进入模型实例。
- **延迟实例化**：`RasterField.contribute_to_class` 把模型属性替换成 `SpatialProxy(gdal.GDALRaster, self)`；`SpatialProxy.__set__` 对 raster 字段只接受 `None`、`str`、`dict` 或 `GDALRaster`，类型检查后把原值存进 `instance.__dict__`（不调用 `GDALRaster`）；`SpatialProxy.__get__` 在读取属性时才执行 `geo_obj = self._load_func(geo_value)`（默认 `_load_func` 即 `GDALRaster`）并 `setattr` 回实例。
- **真正触发点在字段读取，而非赋值或 save**：Admin 表单提交后 `ModelForm._post_clean` 调用 `instance.full_clean()`，`full_clean()` → `clean_fields()` 中执行 `raw_value = getattr(self, f.attname)`（`django/db/models/base.py` 约 1761 行），正好触发 `SpatialProxy.__get__` → `GDALRaster(...)`；此时还没有 `save()`，但文件已在字段读取过程中创建。
- **GDALRaster 按 driver/name 写文件**：`GDALRaster.__init__` 先 `_preprocess_input` 把 JSON 字符串转 dict，再进 dict 分支：`driver = Driver(ds_input.get("driver", "MEM"))`；仅当 `driver.name != "MEM"` 时要求必须提供 `name`（否则抛 `GDALException`），随后用 `capi.create_ds(driver._ptr, force_bytes(ds_input.get("name", "")), width, height, nr_of_bands, datatype, byref(papsz_options))` 创建数据集，`name` 就是最终文件路径（dict 还要求 `width`、`height`、`srid`）。
- **为什么能任意路径**：默认 `MEM` driver 只在内存中创建数据集，不落盘；`EHdr`、`ENVI` 等非 MEM driver 会把数据文件和辅助文件写到 `name` 位置。原文说明：换 `EHdr` 可做任意文件写入，换 `ENVI` 可写入精确的字节内容，从而为写 `sitecustomize.py` 或覆盖 `manage.py` 提供条件——这就是 CVE 描述中“depending on the raster driver, this could enable remote code execution”的含义。
- **lookup 防护没覆盖**：同版本的 lookup 路径 `get_raster_prep_value` 会先调 `check_raster_lookup_value` 阻止 dict/str/bytes 进入写盘路径，但模型字段的读取路径不经过该函数，故防护无效。
- **修复（6.1.4）只改 `django/contrib/gis/db/models/fields.py`**（`gdal/raster/source.py` 与 `models/proxy.py` 未变）：① `RasterField.__init__` 里 `kwargs.setdefault("editable", False)`，默认不再出现在 Admin/ModelForm；② `contribute_to_class` 改用 `SpatialProxy(gdal.GDALRaster, self, self.init_raster)`，`init_raster` 先 `_preprocess_input`，若结果是 dict 且 `Driver(value.get("driver", "MEM")).name != "MEM"` 就直接抛 `GDALException`（提示只有 MEM 内存 data definition 可赋给 RasterField，要用其它 driver 需显式包成 `GDALRaster()`）。两处分别收窄表单暴露面与阻断非 MEM driver 进入字段路径，说明问题在 RasterField 字段处理路径而非 GDAL 的文件写实现。

## 触发条件

- Django 版本在受影响区间：`6.1.0 <= Django < 6.1.4`、`6.0.0 <= Django < 6.0.11`、`5.2.0 <= Django < 5.2.20`（更早不受支持的 5.1.x/5.0.x/4.2.x 未正式评估，缺陷行为长期存在）。
- 应用启用 `django.contrib.gis`，模型含 `RasterField`（仅 PostGIS 后端支持 raster）；`RasterField` 通过 Django Admin、ModelForm 或可写序列化器暴露（默认 `editable=True` 时自动生成表单字段）。
- 服务器安装带 `EHdr` 等非 MEM 驱动的标准 GDAL（原文称几乎所有默认构建都包含）。
- 目标路径对 Web 进程可写（项目根目录、CWD、`/tmp`、site-packages、Python lib 目录等）。
- 攻击者拥有低权限认证（staff 级别或可提交表单的身份）。

## 利用步骤

1. **确认版本与暴露面**：目标 Django 版本受影响；存在含 `RasterField` 的模型并在 Admin/ModelForm 中暴露。可先确认字段行为：`RasterField().editable` 为 `True`、`formfield()` 为 `CharField`。
2. **确认驱动**：目标标准 GDAL 含 `EHdr`/`ENVI` 等非 MEM 驱动（大多数默认构建包含）。
3. **构造 data definition**：在 Admin 表单的 raster 文本框提交 JSON 字符串（或由可写序列化器/模型接口提交 dict），包含 `driver`（如 `EHdr`/`ENVI`）、`name`（目标绝对路径）、`width`、`height`、`srid` 等字段。按原文源码分支，dict 分支必需 `width`/`height`/`srid`，非 MEM driver 必需 `name`。
4. **提交触发**：Admin/ModelForm 校验时 `full_clean()` → `clean_fields()` → `getattr(self, f.attname)` → `SpatialProxy.__get__` → `GDALRaster(ds_input)` → `capi.create_ds`，在 `save()` 之前文件已落盘。PoC 无需保存模型或等数据库写入。
5. **原文 PoC（公开脚本，实验环境）**：在攻击机执行
   `python CVE-2026-124827.py --url 121.xx.xx.xx:8000 --username staff --password <staff 口令> --manage-path /opt/django-lab/app/manage.py --command "id > /tmp/test_rce"`
   脚本自动以 staff 登录 Admin、把 `sitecustomize.py` 写到 `/usr/local/lib/python3.14/sitecustomize.py`，再覆盖 `manage.py` 触发 runserver 重载，下一次解释器启动执行 `id > /tmp/test_rce`；随后 `cat /tmp/test_rce` 得到 `uid=0(root) gid=0(root) groups=0(root)`（原文实验 runserver 以 root 运行，仅为复现简化）。
6. **验证**：写入前后对比 `cat /tmp/test_rce`（PoC 前不存在，PoC 后为 uid=0 输出）；PoC 日志出现 `[+] RCE method: [sitecustomize.py]`、`Written (200)`、`manage.py overwritten (200), server reloading...`、`[+] Code executes on next Python interpreter start`。

## PoC

```bash
# 原文给出的公开 PoC 调用（实验环境，目标为以 root 运行 runserver 的 Django 6.1.3 靶机）
python CVE-2026-124827.py \
  --url 121.xx.xx.xx:8000 \
  --username staff --password '<staff 口令>' \
  --manage-path /opt/django-lab/app/manage.py \
  --command "id > /tmp/test_rce"

# 触发前
cat /tmp/test_rce        # No such file or directory
# 触发后
cat /tmp/test_rce        # uid=0(root) gid=0(root) groups=0(root)
```

按源码 dict 分支推导的最小 data definition 形态（原文未给出 JSON 字面量，字段要求来自 `GDALRaster` dict 分支：`width`/`height`/`srid` 必需，非 MEM driver 需 `name`）：

```json
{"driver": "EHdr", "name": "/usr/local/lib/python3.14/sitecustomize.py", "width": 1, "height": 1, "srid": 4326}
```

（`EHdr`/`ENVI` 会把数据与辅助文件写到 `name`；原文指出 `ENVI` 可控制写入的精确字节。PoC 脚本源码与具体 payload 未在原文展开，以上命令与日志来自原文实测截图。）

## 变体与关联

- **关联（RCE 后半链）**：[[web-python-framework-django-file-write-sitecustomize-manage-autoreload-rce]]（本漏洞写出 `sitecustomize.py`/`.pth` 并覆盖 `manage.py` 触发 runserver 重载 → 下一次解释器启动执行命令）；[[web-generic-file-upload-joinpath-absolute-path-debug-reload-site-packages-rce]]（另一入口的任意文件写 + debug 热重载覆盖已导入依赖）、[[web-python-upload-traversal-pth-sitepackages-rce]]（任意文件写 → `.pth` 启动执行）。
- **关联（同组件不同漏洞）**：[[web-generic-sqli-django-postgis-raster-band-index]]（CVE-2026-1207，Django PostGIS raster band index 堆叠 SQL 注入，同为 GeoDjango/PostGIS 但根因在 SQL 模板拼接，与本卡的文件写无关）。
- **变体：driver 选择**。`EHdr` 写入基础栅格与辅助文件；`ENVI` 可写入精确字节内容（原文用于覆盖 `sitecustomize.py`/`manage.py`）；其它非 MEM GDAL 驱动按 GDAL 能力可能写不同文件与格式。
- **变体：入口**。Admin/ModelForm 是默认路径；若业务/序列化器把外部输入直接赋给 RasterField 并在 `full_clean()`、`clean()`、模板渲染等任何位置读取该属性，均会触发 `SpatialProxy.__get__` 的 `load_func`。若 `editable=False` 仅为默认修复，业务代码显式把用户输入 dict 赋给字段后读取仍会走到 GDALRaster（6.1.4 由 `init_raster` 拦截非 MEM driver）。
- **变体：6.1.4 之后**。修复要求非 MEM 数据定义必须显式包成 `GDALRaster()` 才可使用；若应用代码自行把不可信 dict/JSON 包成 `GDALRaster(...)`，风险回到业务层。
- **边界**：仅 PostGIS 后端支持 RasterField；需要 RasterField 暴露；写文件路径必须对 Web 进程可写；RCE 成败取决于目标是否有 Python 启动钩子/重载等条件（见关联卡）；原文实验的 root 身份是 runserver 以 root 运行的简化，生产身份取决于进程用户。

## 检测与防御

- **修复**：升级至 Django 6.1.4 / 6.0.11 / 5.2.20 或应用官方补丁（6.1.4 仅改 `django/contrib/gis/db/models/fields.py` 两处：`editable=False` 默认、`init_raster` 拒绝非 MEM driver 的 dict/JSON data definition，并抛 `GDALException`）。
- **临时缓解**：把 `RasterField` 显式设为 `editable=False` 或从 Admin/ModelForm 中排除；对分配给 RasterField 的输入做严格校验（仅允许可信数据；需要非 MEM driver 时显式包装为 `GDALRaster`）；限制 GDAL 可用驱动，Web 进程按最小权限运行、限制可写目录；监控 `sitecustomize.py`/`.pth` 等文件创建。
- **检测信号**：Admin/ModelForm 提交的 raster 字段出现 JSON/dict，含 `driver`、`name`、`width`、`height`、`srid` 等键（尤其 `driver` 非 `MEM`）；GDAL `create_ds` 以 `EHdr`/`ENVI` 等非 MEM 驱动在项目目录、`/tmp`、Python lib/site-packages 下创建文件；请求在未调用 save 前产生文件；`sitecustomize.py`/`.pth` 新增或 `manage.py` 内容被改写、runserver 重载异常。
- **日志/WAF 思路**：对表单 rasters 字段的 JSON 解析出 `driver`/`name` 键即告警；拒绝 `driver` 非白名单或 `name` 含绝对路径的提交；对 `/admin/` 低权限 staff 的 RasterDemo 类模型变更做审计。
