---
id: web-generic-file-upload-php-array-name-strstr-bypass-incremental-bruteforce
title: 上传参数用 file[] 数组让 strstr 名称检查失效：ThinkPHP 递增命名落地 PHP 后爆破文件名
type: scenario
domain: web
path: web/generic/file-upload
technique: php-array-files-name-strstr-bypass-incremental-filename-bruteforce
tags:
- php
- file-upload
- thinkphp
- array-parameter
- type-juggling
- filename-bruteforce
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T15:14:17+08:00'
  notes: 已对照原文 simple_upload 源码与爆破脚本核对：strstr(strtolower($_FILES['file']['name']),'.php') 在 file[] 数组入参下失效、ThinkPHP 后缀过滤未生效、先正常上传夹出前后递增文件名再按 16 进制字符集爆破 4 位、命中 .php 读取 flag，均与原文一致；原文未标注 ThinkPHP 版本，未设置 affected_versions。
url: /docs/web/generic/file-upload/web-generic-file-upload-php-array-name-strstr-bypass-incremental-bruteforce/
draft: false
kb_aliases:
- file[] 数组绕过上传检查
- $_FILES 数组 strstr 失效
- ThinkPHP 上传后缀过滤无效
- 递增文件名爆破
- 上传 ma.php 爆破落地路径
---

## 一句话结论

上传控制器用 `strstr(strtolower($_FILES['file']['name']), '.php')` 拦截 PHP 文件名时，把表单字段名改成 `file[]` 会让 `name` 变成数组，`strtolower()` 对数组不返回字符串，`strstr` 检查落空；上传类随后按原始后缀把 `ma.php` 以递增文件名保存到 Web 目录，先用两次正常上传夹出前后文件名，再爆破中间递增段即可定位并访问 WebShell。

## 原理

- **数组参数改变类型**：`file[]` 提交后 `$_FILES['file']['name']` 是数组而不是字符串。PHP 的 `strtolower()`/`strstr()` 期望字符串，对数组调用会产生 warning 并返回 `null`/`false`，`if (strstr(...))` 判为假，检查被跳过。
- **上传类继续处理数组**：ThinkPHP 的 `Upload` 类按 `$_FILES` 结构遍历上传项，数组形式仍会被逐个保存；该场景下 `allowExts` 等后缀过滤未生效（与具体版本/配置有关，原文实测 `.php` 原样落地）。
- **递增命名**：ThinkPHP 默认保存名带时间戳/递增序列（如 `5da1b52bb3645.txt` → `5da1b52bd6f0a.txt`），同一秒/同一天内前缀相同、尾部递增，因此恶意文件的名字落在两次正常上传的名字之间。
- **为什么先夹后爆**：数组上传的响应可能不回显保存路径或返回结构异常；先传一个正常文件拿到起始名，再传恶意数组文件，再传一个正常文件拿到结束名，把搜索空间压缩到两名字之间的递增段，再按字符集爆破。
- **边界**：若上传类对数组做严格类型校验、或保存名使用不可预测随机串、或上传目录禁止脚本解析，则本链不成立；`strtolower` 在不同 PHP 版本对数组的行为可能不同（warning + null 为主）。

## 触发条件

- 上传控制器直接对 `$_FILES[...]['name']` 做字符串检查（`strstr`/`strpos`/`preg_match` 等），未校验参数是否为数组。
- 表单字段名可控为 `file[]`/`file[0]` 等数组形式。
- 上传类按原始文件名后缀保存，或后缀白名单在该路径下未生效。
- 保存名可预测（时间戳 + 递增序列），且上传目录 Web 可访问、允许脚本执行。

## 利用步骤

1. 阅读上传源码，确认检查语句（如 `strstr(strtolower($uploadFile['name']), ".php")`）与上传类配置（`rootPath`、`savePath`、`allowExts`）。
2. 先上传一个正常文件（如 `ma.txt`），记录响应中的保存 URL/文件名 `name1`。
3. 把表单字段名改为 `file[]`，上传 `ma.php`（内容为 WebShell），观察响应是否回显路径；通常不回显或结构异常。
4. 再上传一个正常文件，得到 `name2`；确认 `name1` 与 `name2` 之间只有递增段差异（同日期/同前缀）。
5. 按字符集（十六进制/数字字母）爆破 `name1` 与 `name2` 之间的文件名，请求 `/Public/Uploads/<date>/<candidate>.php`，用状态码/响应内容筛出 WebShell。
6. 访问 WebShell 执行命令/读取 flag；必要时换用 `.phtml`/`.php5` 等可解析后缀。

## PoC

```python
import requests

url = "http://target/index.php/Home/Index/upload"
files1 = {'file': open('ma.txt', 'rb')}
files2 = {'file[]': ('ma.php', open('ma.php', 'rb'), 'application/octet-stream')}

# 1) 正常上传，记录 name1
r = requests.post(url, files=files1)
print(r.text)
# 2) 数组上传 PHP（检查被绕过）
r = requests.post(url, files=files2)
print(r.text)
# 3) 再次正常上传，记录 name2
r = requests.post(url, files=files1)
print(r.text)

# 4) 在 name1 与 name2 之间按字符集爆破
charset = "1234567890abcdef"
for i in charset:
    for j in charset:
        for k in charset:
            for l in charset:
                cand = f"http://target/Public/Uploads/2019-10-12/5da1b52bc{i}{j}{k}{l}.php"
                if requests.get(cand).status_code != 404:
                    print("[+] webshell:", cand)
```

## 变体与关联

- 变体：字段名用 `file[0]`、`file[a]` 或嵌套数组；检查函数换成 `strpos`/`preg_match` 同样可能因数组入参失效。
- 变体：保存名为纯时间戳/时间戳+序号时，按 [[web-generic-file-upload-blind-timestamp-filename-bruteforce]] 的方法爆破。
- 变体：上传类对数组仍做后缀白名单时，尝试双后缀、`.phtml`、大小写、末尾点/空格等黑名单绕过（见 file-upload 目录其它卡）。
- 关联：[[web-generic-file-upload-allow-ext-request-parameter-overrides-check-rule]]（校验规则被请求参数覆盖的另一种上传绕过）。
- 边界：严格类型校验、随机保存名、上传目录禁止解析时失效。

## 检测与防御

- **代码侧**：先校验 `$_FILES` 结构（`is_array` 时拒绝或按数组逐项严格校验），不要把 `name` 直接传给字符串函数；用 `pathinfo($name, PATHINFO_EXTENSION)` 取后缀并做服务端白名单。
- **保存侧**：保存名使用密码学随机串，不暴露递增规律；上传目录移出 Web 根或禁止脚本执行；返回路径时做权限校验。
- **检测**：上传请求字段名出现 `file[]`/`file[0]` 等数组形式；同一来源在上传后对上传目录大量枚举相似文件名；上传目录出现 `.php`/`.phtml` 等脚本。
