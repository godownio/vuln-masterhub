---
id: web-generic-ssti-rails-render-template-param-traversal-erb-rce
title: 'Rails render template: 拼接 params 可遍历 app/views 任意模板：把 .erb 写进 views 后按动态模板名渲染即 ERB RCE'
type: scenario
domain: web
path: web/generic/ssti
technique: rails-render-template-param-traversal-erb-rce
tags:
- web
- rails
- ruby
- erb
- ssti
- template-injection
- path-traversal
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:57:10+08:00'
  notes: '已对照原文与图12(views 目录树)及 hint 代码核对：render template: "home/"+params[:page] 拼接、page=../layouts/mailer 可越出 home 但限 app/views 内、上传 ../../app/views/home/test.erb（内容为反引号 cat /flag 的 ERB 一行）后以去 .erb 的模板名渲染得命令输出，均与原文一致；CVE-2016-0752 仅作同族背景；未复跑。'
url: /docs/web/generic/ssti/web-generic-ssti-rails-render-template-param-traversal-erb-rce/
draft: false
kb_aliases:
- Rails render template 任意模板遍历
- render template 拼接 params
- Rails 动态模板名渲染 RCE
- app/views 模板写入 RCE
- ERB 模板包含 RCE
- render template 目录穿越
---

## 一句话结论

Rails 里把用户参数直接拼进 `render template:`（如 `render template: "home/"+params[:page]`）时，模板名成了可控的视图相对路径：用 `../` 能跳出拼接前缀，在 `app/views` 下任选模板（原文实测 `page=../layouts/mailer` 渲染了 layouts 模板）；而所选模板默认用 ERB 渲染——只要攻击者能把一个含 ERB 代码的 `.erb` 文件写进 `app/views/` 任意子目录（如上传接口把 `../../app/views/home/test.erb` 写进 views），再请求 `?page=<模板名>` 就会执行模板里的 Ruby 代码（如 `` <%=`cat /flag`%> ``）→ 命令执行。

## 原理

- **`render template:` 的含义**：Rails 的 `render template: "products/show"` 按视图名在当前项目 `app/views` 下查找模板（与 `render "path"`、`render file: "path"` 可渲染任意路径文件不同）；它本身不出 `app/views`，但 `app/views` 内的任意模板都能被选中。
- **拼接点让模板名可控**：`render template: "home/" + params[:page]` 把用户输入当模板路径的一部分。`params[:page]` 带 `/`、`../` 时模板查找会解析成别的视图路径——原文给 `page=../layouts/mailer` 时渲染出了 `app/views/layouts/mailer` 模板（`home/` 前缀被 `../` 抵消）；作者结论是「控制器限定没限制住，但必须在 app/views 视图文件夹内」。
- **从选模板到执行代码**：Rails 模板默认走 ERB 渲染，`<% %>`/`<%= %>` 内是 Ruby 代码，无反沙箱。ERB 里反引号（或 `%x{}`、`system`）执行系统命令并把 stdout 输出到响应（`` <%=`cat /flag`%> ``）。
- **为什么需要写模板**：`render template:` 只能选 app/views 里现有的文件，攻击者不能凭空造模板内容，所以链的另一半是「把 `.erb` 文件写进 app/views」——原文经上传接口的文件名目录穿越落地到 `app/views/home/`，文件名带时间戳随机后缀（`test20181110-328-zexae3.erb` 形态），渲染时用其去掉 `.erb` 的模板名。
- **同源背景**：这属于「Rails 动态 render 用户可控输入」这一类 sink（历史上有 CVE-2016-0752：`render params[:x]` 直接渲染请求参数指向的模板）；本场景不是框架 CVE，而是应用自己写出的 `render template:` 拼接。
- **与普通 SSTI 的差别**：用户输入不是当模板源码，而是当模板「文件名」；省掉了「把 <%= %> 注入模板内容」那一步，但换来了必须先在 app/views 写文件的前提。

## 触发条件

- 应用存在 `render template: <前缀> + params[...]`（或 `render "#{params[...]}/show"` 等字符串式动态模板名）的写法，且攻击者能控模板名片段。
- Rails/模板查找实现允许 `render template:` 的模板名相对 `app/views` 解析 `../`（原文目标 Rails 上成立；行为随版本略有差异，以实际响应为准）。
- 能往 `app/views` 下写入一个可控内容的模板文件（上传文件名穿越、任意文件写、zip 解压穿越、日志/缓存落盘等）。
- 模板引擎为 ERB（Rails 默认）；若是其它引擎，payload 语法相应变化。

## 利用步骤

1. **找到拼接点**：后端代码或提示里有 `render template: "home/"+params[:page]` 之类的写法；请求 `GET /home?page=index` 观察响应/500 反馈，确认参数进入模板名。
2. **验证可越出前缀**：请求 `GET /home?page=../layouts/mailer`，若返回 `app/views/layouts/mailer.*` 的渲染结果（而不是 MissingTemplate/500），说明 app/views 内任意模板可选，渲染引擎为 ERB。
3. **把 .erb 写进 app/views**：通过可控写文件点落地模板文件，如用上传接口的 Tempfile 前缀目录穿越写 `../../app/views/home/test.erb`（文件名、内容均 base64 编码）；内容为 `` <%=`cat /flag`%> ``。
4. **拿到实际模板名**：写文件时通常带随机/时间戳后缀（如 `test20181110-328-zexae3.erb`），从接口返回、页面展示或保存记录里读出。
5. **触发渲染**：请求 `GET /home?page=test20181110-328-zexae3`，`render template: "home/"+params[:page]` 找到并渲染该 ERB，反引号命令执行，响应里读出 flag 或命令输出。

## PoC

```http
# 1) 探测模板名可控 + 可 ../ 越出 home/
GET /home?page=../layouts/mailer HTTP/1.1
Host: target

# 2) 写进 app/views/home/test.erb 的模板内容
<%=`cat /flag`%>

# 3) 让动态模板名选中刚写进去的模板（名字去掉 .erb，具体随机后缀以返回为准）
GET /home?page=test20181110-328-zexae3 HTTP/1.1
Host: target
```

```erb
<%=`cat /flag`%>
```

```erb
<%# 等价写法：%x{} 或 system() %>
<%= %x{cat /flag} %>
<%= system('cat /flag') %>
```

## 变体与关联

- **写文件原语变体**：上传文件名目录穿越（Ruby CVE-2018-6914 Tempfile.new 前缀，见 [[web-generic-file-upload-ruby-cve-2018-6914-tempfile-prefix-traversal-rce]]）、zip 解压路径穿越、任意文件写、日志/模板缓存落盘、`render file:` 直读任意文件时配合文件上传。
- **同型框架链**：[[web-nodejs-ssti-express-put-upload-res-render-template-name-rce]]（Express 把 EJS 写进 views 后模板名可控渲染）、[[web-nodejs-ejs-upload-rename-traversal-view-overwrite-rce]]（上传改名穿越覆盖 views 模板）。
- **ERB 命令执行语法**：[[web-generic-ssti-ruby-erb-percent-x-command-exec]]（`%x{}` / 反引号、`<%= %>` 回显）。
- **其它 render 形态**：`render params[:x]`、`render file: params[:x]`（可出 app/views，任意文件渲染/读，CVE-2016-0752 同族）、`render "#{params[:c]}/#{params[:a]}"`。
- **边界**：`render template:` 出不了 app/views；模板名来自白名单映射（`{ "a" => "home/a" }[params[:page]]`）或强校验时失效；写不进 app/views 时最多只能渲染现有模板（信息泄露/逻辑绕过），不能执行任意代码。

## 检测与防御

- **检测**：代码审计搜 `render template:` / `render .*params`；访问日志里 `page=../`、`%2e%2e`、`.erb` 模板名与 500 响应；`app/views` 目录出现非发布产物（带时间戳/随机后缀的文件）；上传字段 base64 解码后含 `../` 与 `.erb`。
- **防御**：`render template:` 的模板名用常量白名单映射，不拼接用户输入；需要动态视图时只允许预定义 key；`app/views` 只读且部署外不可写；上传目录与视图目录分离、上传文件名只取 basename；升级 Rails 并禁止 `render params[:x]`、`render file: params[:x]` 类写法。
