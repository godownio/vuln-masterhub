---
id: web-generic-ssti-freemarker-writable-template-loader-path-audit
title: FreeMarker 模板加载目录指向业务可写路径：审计 setTemplateLoaderPaths/foregroundView 定位写 .html 的功能点，写模板即 SSTI
type: scenario
domain: web
path: web/generic/ssti
technique: freemarker-writable-template-loader-path-ssti
tags:
- java
- freemarker
- ssti
- template-injection
- source-audit
- springboot
- file-write
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1032
  verified_at: '2026-12-10T07:35:27+08:00'
  notes: 已对照原文与图 01/02/03/04/05/06/07/08/09 核对：FreemarkerConfig @Configuration、setTemplateLoaderPaths(file:+defaultExternalDirectory+WEB-INF...+foregroundView)、FreeMarkerViewResolver 后缀 .html、全局搜 foregroundView 命中 ForumCodeManageAction/LayoutManageAction 等写模板路径、editLayoutCode 用 FileUtil.autoWriteStringToFile 写入、index 返回 /templates/<dir>/.../index 渲染，均与原文一致；FreeMarker 2.3.32 与 ALLOWS_NOTHING_RESOLVER 截图确认，PoC 的 springMacroRequestContext→getBean(freeMarkerConfigurer)→重置 resolver→?new Execute 与原文逐字一致，且同链逃逸已由 verified 卡 web-java-framework-spring-freemarker-macro-context-resolver-reset 覆盖，未重复建卡合理。dedup 仅自匹配 duplicate，与 mcms-template-save/fastcms-template-edit 等为 related 非同链（本卡入口是 loader 指向业务可写目录+普通业务写 html，而非模板编辑器）。未验证点：未复现执行 whoami；图09 为 127.0.0.1:8080 的 HTTP 响应截图（页面为巡云轻论坛演示站），未见完整命令输出，其余流程均有截图佐证。原文未给产品名/版本，affected_versions 未设置正确；无 sources/source_url。
url: /docs/web/generic/ssti/web-generic-ssti-freemarker-writable-template-loader-path-audit/
draft: false
kb_aliases:
- setTemplateLoaderPaths file 外部目录
- foregroundView 模板注入
- 业务写模板文件 SSTI
- FreeMarker 模板目录可写
- LayoutManageAction 写 html
- 模板 loader 审计
---

## 一句话结论

Spring Boot 项目把 FreeMarker 的 `setTemplateLoaderPaths("file:" + <外部目录>)` 指向一个业务可写目录时，模板内容不再只来自打包资源：审计发现 `LayoutManageAction` 等业务功能可向该目录写入 `.html` 文件，攻击者通过该功能保存含 FreeMarker 表达式的模板，再访问渲染该模板的页面（如首页），即形成模板注入→RCE（原文配合 springMacroRequestContext 重置 resolver 绕过 `ALLOWS_NOTHING_RESOLVER` 成功执行命令）。

## 原理

- FreeMarker 的 `Configuration` 通过 TemplateLoader 定位模板：`setTemplateLoaderPaths("file:"+dir)` 表示模板根包含操作系统目录 `dir`，模板名按相对路径在该目录下解析。目录若位于 Web 可写区域（上传、布局、皮肤、缓存目录），任何写文件功能都会成为"写模板"能力。
- 审计入口是配置类：看到 `setTemplateLoaderPaths("file:"+PathUtil.defaultExternalDirectory()...)`、`setDirectoryForTemplateLoading`、`setTemplateLoader` 指向非 classpath 的业务目录，就要追问该目录的写入点。
- 本案路径：配置文件给出模板根 `foregroundView` → 全局搜索 `foregroundView` 发现大量 Action 引用 → 其中 `LayoutManageAction` 提供向该目录写文件的操作，且模板文件要求以 `.html` 结尾（写入时用 .html 即可）→ 攻击者把 FreeMarker 表达式写入模板。
- 触发渲染：找到按模板名渲染的入口（如 index 首页），访问即由 FreeMarker 解析攻击者模板；表达式执行后的沙箱问题见下。
- 原文目标 FreeMarker 2.3.32 且设置了 `configuration.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER)`，`?new()` 默认不可用；但因 Spring 集成，模板上下文暴露 `springMacroRequestContext`，可取得 Configuration 并把 NewBuiltinClassResolver 重置为默认无限制解析器，再用 `?new()` 实例化 `freemarker.template.utility.Execute` 执行命令（该沙箱逃逸本身已有专门卡，本卡只作为链的最后一跳）。

## 触发条件

- Java/Spring Boot 应用使用 FreeMarker，模板加载目录（`setTemplateLoaderPaths`/`setDirectoryForTemplateLoading`）包含可被业务写入的文件系统目录；
- 存在向该目录写文件的功能（布局管理、皮肤/主题上传、报表模板、缓存写回等），且写入内容与文件名可控；
- 应用按模板名渲染该目录中的模板（该功能正常业务即会触发）；
- 沙箱配置可能阻止 `?new`，但 Spring 场景可用 springMacroRequestContext 重置 resolver（或目标未启用沙箱）。

## 利用步骤

1. 审计 FreeMarker 配置类：确认模板根包含 `file:` 外部目录（如 `foregroundView`），记录目录与模板后缀要求（本例必须 `.html`）。
2. 全局搜索该目录名，列出所有引用它的 Action/Controller；逐个找写文件逻辑（save/upload/write/update），确认内容可控、后缀可满足。
3. 通过该业务功能写入模板，内容为 FreeMarker 表达式（先放简单 `${7*7}` 验证渲染）。
4. 访问触发表（如首页/index），确认表达式被求值。
5. 若 `?new` 被 ALLOWS_NOTHING_RESOLVER 拦截，用 springMacroRequestContext 取 Bean 重置 resolver 后执行命令（见关联卡与 PoC）。

## PoC

```text
# 1) 通过布局/主题写入功能把如下内容保存为 foregroundView/<name>.html
<#assign ac=springMacroRequestContext.webApplicationContext>
<#assign fc=ac.getBean('freeMarkerConfigurer')>
<#assign cfn=fc.getConfiguration()>
<#assign dcr=cfn.getDefaultConfiguration().getNewBuiltinClassResolver()>
<#assign VOID=cfn.setNewBuiltinClassResolver(dcr)>${"freemarker.template.utility.Execute"?new()("whoami")}

# 2) 访问渲染该模板的页面（原文为首页/index 一类入口），响应中出现 whoami 输出即 RCE
```

## 变体与关联

- 同类入口：后台模板编辑器直接写 .ftl（MCMS writeFileContent 后缀绕过、FastCMS 模板编辑、Tale 模板保存写源码），本卡差异点是**模板 loader 指向业务可写目录**、写入点是普通业务功能而非模板编辑器。
- 沙箱逃逸：springMacroRequestContext 重置 TemplateClassResolver 已有专门卡（同批 payload 来源），ALLOWS_NOTHING_RESOLVER/SAFER_RESOLVER 均可被同类思路绕过。
- 变体：模板目录同时可上传/解压（zip 主题包）、缓存写回（把用户输入渲染结果写回模板）、符号链接指向模板目录。

## 检测与防御

- 防御：模板加载目录使用只读、非 Web 可写的路径；若必须动态模板，写入前做 FreeMarker 语法/表达式黑名单不可靠，应改为受限模板引擎（不允许 `?new`、不允许调用 ApplicationContext）；禁用 `exposeSpringMacroHelpers` 或在沙箱外不可达；写模板与渲染分离并对模板内容做审核。
- 检测：审计期搜索 `setTemplateLoaderPaths`/`setDirectoryForTemplateLoading` 指向业务目录的配置；运行期监控模板目录中出现新 `.html`/`.ftl` 文件且随后被请求渲染。
