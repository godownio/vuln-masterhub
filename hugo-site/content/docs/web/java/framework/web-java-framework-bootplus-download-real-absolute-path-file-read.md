---
id: web-java-framework-bootplus-download-real-absolute-path-file-read
title: BootPlus /file/download 未授权任意文件读取：/file/** 不在 Shiro 过滤链中匿名可达，real=true 跳过 getRealPath 直接按绝对路径读文件
type: scenario
domain: web
path: web/java/framework
technique: bootplus-download-real-param-absolute-path-file-read
tags:
- java
- springboot
- shiro
- arbitrary-file-read
- code-audit
- access-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1061
  verified_at: '2026-12-11T04:31:18+08:00'
  notes: 已对照原文与全部14张图核对：Shiro过滤链仅admin/**authc且/file/**未覆盖、download方法real=true跳过getRealPath、getRealPath对/../1.txt返回null、real=1读C:/Windows/win.ini返回200与文件内容(Content-Length 92)、匿名上传返回upload/other/202503/...xml，均与图文一致；上传侧error.ftl RCE交叉引用为同一BootPlus应用既有卡。原文未标受影响版本，affected_versions未设置正确。dedup仅命中本卡自身，dup-scan未涉及
url: /docs/web/java/framework/web-java-framework-bootplus-download-real-absolute-path-file-read/
draft: false
kb_aliases:
- BootPlus 任意文件读取
- /file/download real=true
- real 参数绕过 getRealPath
- bootplus 下载任意文件
- Shiro 过滤链遗漏路由未授权
---

## 一句话结论

BootPlus 的 `/file/download` 路由没有写进 `ShiroConfiguration` 的 `filterChainDefinitionMap`，Shiro 对未匹配任何链的 URL 不施加过滤器，导致该下载接口可匿名访问；接口的 `real` 参数文档本意是“是否为绝对路径（True 就不转换）”，传入 `real=true` 会跳过 `getRealPath()` 的 Web 根路径校验，用户路径原样进入 `new File(fileName)`，从而可读取服务器上任意进程可读文件（如 `C:/Windows/win.ini`、`/etc/passwd`）。

## 原理

- **鉴权缺口**：Shiro 的 `ShiroFilterFactoryBean` 按 `filterChainDefinitionMap` 中的 pattern 从上到下匹配过滤链，只对匹配到的 URL 应用过滤器；BootPlus 只配置了 `/admin/**` 为 `authc`、少数几个 `anon` 白名单，`/file/**` 完全没有出现在 map 里。未匹配 pattern 的请求不经过任何 Shiro 过滤器，等于匿名放行——这是审计时“看路由清单对照过滤链定义、找漏网 controller”的典型入口。
- **下载逻辑**：
  ```java
  fileName = URLDecoder.decode(fileName, DEFAULT_CHARSET.name());
  if (null == real || !real) {
      fileName = request.getServletContext().getRealPath(fileName);
  }
  File file = new File(fileName);
  if (null != file && file.exists() && file.isFile()) { /* 以 octet-stream 流式写回 */ }
  ```
  `@param real 是否是绝对路径(如果为True就不转换)`：非真时走 `getRealPath`，Spring Boot 的 `ServletContext#getRealPath` 会先给路径补前导 `/`（`validateResourcePath`），再经资源系统取 canonical path；`../` 逃出 Web 根时返回 null，接口报“未找到资源”，因此单纯的 `name=../1.txt` 穿越读不到文件。
- **绕过点**：`real=true` 时整个 `getRealPath` 分支被跳过，`fileName` 保持 URL 解码后的原值直接传给 `new File(...)`。Java `File` 接受绝对路径（Windows 盘符路径与 Unix `/` 开头均可），`exists()`/`isFile()` 通过后即以附件形式输出文件内容，全程没有 canonical path 校验、没有目录白名单、没有扩展名限制。
- **为什么是未授权**：管理端 `/admin/**` 需要登录，而 `/file/download` 绕过 Shiro 后不需要任何会话；接口又自带“绝对路径模式”，两者叠加即前台任意文件读取。

## 触发条件

- 目标为 BootPlus 部署实例（默认 Shiro 配置），`/file/download` 由外部可达。
- `filterChainDefinitionMap` 未覆盖 `/file/**`（默认配置即如此；若二次开发加上了 `authc` 则不成立）。
- 应用进程对目标文件有读权限；目标存在且为普通文件。
- 已知或可猜目标绝对路径（Windows 常用 `C:/Windows/win.ini`，Linux 常用 `/etc/passwd`、`/etc/shadow` 视权限）。

## 利用步骤

1. 对照路由与鉴权：访问 `/admin/` 确认跳登录，再直接请求 `/file/download?name=1.txt`，若不返回登录跳转而是文件/业务错误，说明该路由匿名可达。
2. 直接使用绝对路径参数读取文件，显式带 `real=true`（`1` 亦可）跳过 `getRealPath` 转换：
   - Windows：`GET /file/download?name=C:/Windows/win.ini&real=1`
   - Linux：`GET /file/download?name=/etc/passwd&real=1`
3. 观察响应：`Content-Type: application/octet-stream`、`Content-Disposition: attachment; filename=...`，正文即目标文件内容。
4. 进一步读取 `application.yml`/`application-dev.yml`（数据库口令、第三方密钥）、日志、SSH 私钥等，为横向/进一步攻击提供信息。
5. 读不到时核对路径分隔符与 URL 编码（`URLDecoder.decode` 会先解码一次，可对 `%2e%2e` 等做编码），以及目标文件是否存在（`isFile()` 只允许普通文件，目录会被拒绝）。

## PoC

```http
GET /file/download?name=C:/Windows/win.ini&real=1 HTTP/1.1
Host: 127.0.0.1:7878
```

```http
HTTP/1.1 200
Content-Disposition: attachment; filename=win.ini
Content-Type: application/octet-stream;charset=UTF-8

; for 16-bit app support
[fonts]
[extensions]
[mci extensions]
[files]
[Mail]
MAPI=1
```

对照：不带 `real` 时 `name=../1.txt` 会被 `getRealPath` 规范化判空而失败；带 `real=1` 并给绝对路径即可读取。

## 变体与关联

- 同一应用的上传侧问题：`getTrueFileName` 直接把 multipart 原始文件名拼进保存路径，可穿越覆盖 `templates/error.ftl` 触发 FreeMarker 模板 RCE，见 [[web-generic-file-upload-springboot-freemarker-error-template-overwrite-rce]]；本卡是下载侧鉴权缺失 + 绝对路径参数，两处 sink 相互独立。
- 同类 Java 框架下载任意读：[[web-java-framework-ruoyi-download-resource-path-traversal]]（`/profile` 后拼 `..` 穿越）、[[web-java-framework-ruoyi-setprofile-download-resource-arbitrary-read]]（改写下载根目录绕过过滤）、[[web-java-framework-solon-staticfiles-path-traversal-arbitrary-file-read]]（静态文件路径穿越）。
- 审计视角：Shiro/Spring Security 等只看“匹配到的 pattern 才过滤”，迁移或新增 controller 时若忘记补过滤链即成为未授权入口；布尔参数控制“是否绝对路径/是否真实路径”往往意味着后端直接 `File` 访问，应重点检查。
- 边界：若部署时给 `/file/**` 补了 `authc`，或代码在 `real` 分支上也加了 canonical 校验，则本链失效；`getRealPath` 分支本身能挡住 `..` 穿越。

## 检测与防御

- 检测：`/file/download` 的 `name` 含盘符（`C:/`）、`/etc/`、`..` 或 URL 编码的同类内容；响应为 attachment 且文件名/内容与业务无关；该路径无会话却返回 200 文件流。
- 防御：把 `/file/**` 纳入 Shiro `authc`（或按文件所属业务做细粒度鉴权）；下载接口改为文件 ID → 服务端映射真实路径，禁止客户端传路径；必须传路径时用 `getCanonicalPath()` 校验结果必须位于允许根目录内；移除或收紧 `real` 这类“绝对路径开关”；应用以最小权限用户运行并对敏感文件做权限隔离。
