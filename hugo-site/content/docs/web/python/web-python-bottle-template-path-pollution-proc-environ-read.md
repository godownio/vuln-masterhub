---
id: web-python-bottle-template-path-pollution-proc-environ-read
title: Bottle TEMPLATE_PATH 污染：把模板查找路径改为 /proc/self/ 后 template('environ') 读取进程环境变量
type: scenario
domain: web
path: web/python
technique: bottle-template-path-pollution-file-read
tags:
- web
- python
- bottle
- pollution
- template-path
- file-read
- proc-environ
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T03:58:01+08:00'
  notes: 已对照原文核对：bottle.template() 源码判定（含 \n/{/%/$ 按模板源码，否则按文件名走 adapter(name=tpl,lookup=lookup)）、TEMPLATE_PATH 默认 ["./","./views/"] 为模块级可变 list、POST /setValue 以 {"path":"__globals__.bottle.TEMPLATE_PATH","value":["./","./views/","/proc/self/"]} 污染后 template("environ") 命中 /proc/self/environ 均与原文一致。未验证点：原文未给出渲染请求的实际 HTTP 响应与回显截图，卡内 GET /render?name=environ 为按业务语义补的示意触发（正文已标注为业务路由内部）；confidence medium 合理。dedup 与 os.path.pardir/Jinja、Sinatra public_folder 等为 related 非同链。原文未标注受影响版本，未设置 affected_versions 正确。
url: /docs/web/python/web-python-bottle-template-path-pollution-proc-environ-read/
draft: false
kb_aliases:
- Bottle TEMPLATE_PATH 污染
- 模板路径污染任意文件读取
- bottle template environ
- __globals__.bottle.TEMPLATE_PATH
- /proc/self/environ 读取
- Bottle 模板查找路径
---

## 一句话结论

Bottle 的 `template()` 在模板字符串不含 `\n`/`{`/`%`/`$` 时会把参数当作**文件名**，并沿可变的模块全局 `TEMPLATE_PATH` 列表逐个查找；若存在属性/全局污染原语能改写 `bottle.TEMPLATE_PATH`（如把 `/proc/self/` 加进列表），再调用 `template('environ')`，就会打开 `/proc/self/environ`，泄露进程环境变量中的密钥/flag 等敏感信息。

## 原理

- **template() 的双重语义**：`bottle.template(tpl)` 中 `lookup = kwargs.pop('template_lookup', TEMPLATE_PATH)`；随后判断 `isinstance(tpl, adapter)`、`"\n" in tpl or "{" in tpl or "%" in tpl or "$" in tpl`——命中模板语法就按**模板源码**编译，否则按**文件名**用 `adapter(name=tpl, lookup=lookup)` 从 `lookup` 路径列表加载。
- **TEMPLATE_PATH 是可变全局**：默认 `TEMPLATE_PATH = ['./', './views/']`，是模块级 list。模板加载在 `lookup` 各路径下拼接 `tpl` 并 `open()`，路径内容没有白名单或前缀校验。
- **污染链**：文章示例的污染接口 `POST /setValue` 接收 `{"path":"__globals__.bottle.TEMPLATE_PATH","value":['./','./views/','/proc/self/']}`，把 Bottle 模块全局的模板搜索路径改写为包含 `/proc/self/`；之后任何 `template('environ')` 渲染都会尝试 `./environ`、`./views/environ`、`/proc/self/environ`，命中后者并返回其内容。
- **为什么选 environ**：`/proc/self/environ` 以 NUL 分隔保存进程启动时的环境变量，常含 SECRET_KEY、数据库口令、API key、FLAG 等；在无法直接读文件、但能污染模板路径的场景下，一条 `template('environ')` 即可完成任意文件读取（把目标目录加进 `TEMPLATE_PATH` 即可读该目录下任意文件名）。
- **成立条件**：存在能写模块全局的属性污染/赋值原语（如 `setValue(path, value)` 按点号路径写对象）；应用使用 `bottle.template()` 且模板名可由攻击者控制（或存在 SSTI 可直接调用）；目标文件对进程可读。
- **为什么危险**：模板查找路径属于「配置」而非「用户输入」，开发者通常不会校验；污染后读取发生在 Bottle 内部 `open()`，绕开业务层的路径过滤器。

## 触发条件

- 目标为 Bottle 应用，业务使用 `bottle.template(name)`（或可被 SSTI 调用）渲染模板；
- 存在属性/全局污染原语：能把 `bottle.TEMPLATE_PATH` 覆盖为攻击者控制的 list（文章为 `setValue` 接口按 `__globals__.bottle.TEMPLATE_PATH` 路径赋值）；
- 攻击者可指定模板名（不含 `{`/`%`/`$`/换行，或以文件形式加载）；
- 目标文件（如 `/proc/self/environ`）对进程可读，且响应会回显模板内容。

## 利用步骤

1. 确认污染原语：提交能写模块全局的路径/值（如 `__globals__.bottle.TEMPLATE_PATH`）。
2. 写入含目标目录的路径列表：`['./','./views/','/proc/self/']`。
3. 触发模板加载：调用 `bottle.template('environ')`（或让业务以 `environ` 为模板名渲染）。
4. Bottle 在 `/proc/self/environ` 命中并返回文件内容，取环境变量中的 `SECRET_KEY`/flag。
5. 扩展：把 `/etc/`、应用目录等加入列表，用 `template('<filename>')` 读取任意可读文件；若模板内容含 `{{` 等字符会被当模板解析，可用 `template_lookup` 或后缀技巧规避。

## PoC

```http
POST /setValue HTTP/1.1
Host: target:16613
Content-Type: application/json

{"path":"__globals__.bottle.TEMPLATE_PATH","value":["./","./views/","/proc/self/"]}
```

```http
GET /render?name=environ HTTP/1.1
Host: target:16613
# 业务路由内部：return bottle.template(name)  -> 返回 /proc/self/environ 内容
```

```text
# 等价的最简触发（若能执行 Python）：
import bottle
bottle.TEMPLATE_PATH = ['./', './views/', '/proc/self/']
print(bottle.template('environ'))
```

## 变体与关联

- [[web-python-attribute-pollution-ospath-pardir-jinja-traversal-bypass]] 通过污染 `os.path.pardir` 绕过 Jinja 模板路径的 `..` 检查；本卡是污染 Bottle `TEMPLATE_PATH` 列表直接引入任意目录，sink 与污染对象不同。
- [[web-python-flask-config-object-pollution-filename-file-read]] 污染 Flask config 的 filename；[[web-generic-ssti-sinatra-class-pollution-public-folder-templates]] 污染 Sinatra public_folder 读目录；同属「框架全局配置污染 → 模板/静态文件加载读任意文件」家族。
- 变体：直接 SSTI 里修改 `TEMPLATE_PATH` 再调 `template('environ')`；污染 `bottle.TEMPLATES` 缓存键实现模板注入；把应用模板目录加入 lookup 读取源码/配置。
- 边界：污染原语必须能写模块全局（许多 SSTI 只能调用方法）；`template()` 缓存（`TEMPLATES`）可能使旧模板命中，必要时改变 lookup 对象 id 或触发 DEBUG 重载；`environ` 内容可能被截断/含 NUL，需按 NUL 分隔解析。

## 检测与防御

- 代码侧：不要用用户可控字符串作为模板名；把 `bottle.template` 的 `template_lookup` 固定为白名单目录；渲染用户内容时使用 `template(source, ...)` 前先做语法标记或使用安全的模板上下文。
- 污染防护：审计所有按点号路径写对象/全局的接口（`setValue`、merge、配置导入），禁止写入模块/框架全局；对 `TEMPLATE_PATH`、`TEMPLATES` 等敏感属性做写保护。
- 检测：监控 `bottle.TEMPLATE_PATH`/`TEMPLATES` 运行时被修改；响应中出现 `SECRET_KEY`、`environ` 格式（NUL 分隔键值）或异常模板名；排查 `template('environ')` 类调用。
- 运营：环境变量不存放高敏长期密钥（改用密钥管理服务）；Web 进程最小权限与只读文件系统。
