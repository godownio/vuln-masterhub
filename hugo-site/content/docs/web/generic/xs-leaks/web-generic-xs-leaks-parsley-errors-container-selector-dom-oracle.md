---
id: web-generic-xs-leaks-parsley-errors-container-selector-dom-oracle
title: Parsley.js data-parsley-errors-container 选择器条件注入：把 CSS 属性选择器匹配变成 DOM 插入，劫持 bot 点击做逐字符侧信道
type: scenario
domain: web
path: web/generic/xs-leaks
technique: parsley-errors-container-selector-dom-oracle
tags:
- web
- xs-leaks
- bot
- css-selector
- dom-injection
- parsley
- csp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1226
  verified_at: '2026-12-14T06:58:27+08:00'
  notes: 已对照原文核对：admin Selenium 点击第一个 input#like、CSP nonce 只放行 jquery/parsley、data-parsley-trigger/error-message/errors-container 三 API、a[href^] 前缀匹配决定假按钮插入、以点赞是否记录为 oracle 的脚本逻辑均与原文一致；变体 a:contains/equalto 亦覆盖；无来源/URL 泄漏字段；图片为外链未落盘按正文核对
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-parsley-errors-container-selector-dom-oracle/
draft: false
kb_aliases:
- parsley.js 侧信道
- data-parsley-errors-container
- data-parsley-error-message
- CSS 选择器条件渲染
- bot 点赞 oracle
- 前端校验库 DOM 注入
---

## 一句话结论

当 bot 会打开攻击者可控内容所在的页面并点击页面中第一个 `id=like` 的按钮，而页面引入了 Parsley.js 时，攻击者可用 `data-parsley-errors-container="a[href^='<猜测>']"` 让 Parsley 把 `data-parsley-error-message` 里的 HTML（含一个假的 `id=like` 按钮）**仅在选择器匹配时**插入到目标元素之后——猜中前缀时 bot 点到假按钮、点赞不生效；猜不中时点赞正常记录。以"是否出现点赞"为 oracle 即可逐字符还原 bot 页面里链接的 href（如受保护 writeup 的 id）。

## 原理

- **bot 行为**：bot 用 Selenium 打开页面后执行 `find_element_by_xpath('//input[@id="like"]')` 并点击——XPath 只取文档顺序第一个 `id=like` 的 input；因此只要在真正的点赞按钮之前插入一个假按钮，bot 的点击就会落在假按钮上。
- **CSP 挡不住 DOM 注入**：页面 CSP 为 `script-src 'nonce-...' https://cdnjs...jquery.js https://cdnjs...parsley.js`，内联脚本被禁，但 Parsley.js 本身允许加载，且攻击者内容里的 HTML/`data-*` 属性不受 CSP 限制。
- **Parsley 的三个可利用 API**：
  - `data-parsley-validate`：声明表单需要校验；
  - `data-parsley-trigger="blur"`：指定触发事件（配合 `autofocus` 在 bot 操作时自动失焦触发校验）；
  - `data-parsley-error-message="<html>"`：自定义错误信息，**按 HTML 渲染**；
  - `data-parsley-errors-container="<CSS 选择器>"`：指定错误信息插入的位置，**参数是 CSS 选择器**。
- **条件插入**：把容器选择器写成 `a[href^='/show.php?id=<GUESS>']`。只有当页面中存在 href 以该前缀开头的 `<a>` 时，选择器才匹配，Parsley 才把错误信息（假 `id=like` 按钮）插入到该 `<a>` 之后；不匹配则什么都不插入，bot 正常点真实按钮。
- **oracle 判读**：攻击者提交 writeup 后请求 bot 点赞；回到自己的 show 页看是否出现 admin 的点赞。出现=猜测不匹配（正常点赞）；不出现=猜测匹配（bot 点了假按钮）。注意匹配分支需要区分"页面无点赞"与请求失败，可重试确认。
- **为什么是侧信道而不是 XSS**：插入的 HTML 无法执行脚本（CSP），但 DOM 结构变化足以改变 bot 的点击目标，从而把"秘密值前缀匹配"转换成可观察的行为差异。

## 触发条件

- 存在 bot：会访问攻击者内容所在页面并点击页面上第一个特定 id 的按钮；
- 页面引入了 Parsley.js（或类似"错误信息 HTML 渲染 + 选择器指定容器"的前端库），且攻击者内容可作为 HTML 注入页面；
- 秘密值（如受保护记录的 id/href）出现在 bot 页面中，可被 CSS 属性选择器逐字符匹配；
- 攻击者能观察 bot 操作的结果（如点赞记录、访问日志）。

## 利用步骤

1. 分析 bot 页面结构：确认点击目标的选择器（如第一个 `input#like`）、CSP、引入的前端库。
2. 构造注入内容：一个带 `data-parsley-validate` 的表单，input 设置 `data-parsley-required`、`data-parsley-trigger="blur"`、`autofocus`，`data-parsley-error-message` 放入 `<input id=like type=button value=x>`，`data-parsley-errors-container` 放入待猜选择器 `a[href^='<前缀+候选字符>']`。
3. 提交内容给 bot 并触发浏览/点击。
4. 观察结果：无点赞说明候选字符命中，固定该字符继续下一位；有点赞则换下一个候选字符。
5. 逐字符循环（id 字符集通常为 0-9a-f），最终得到完整 href/id，直接访问读取秘密。

## PoC

注入内容模板：

```html
<form data-parsley-validate>
  <input data-parsley-required data-parsley-trigger="blur" autofocus
         data-parsley-error-message='<input type="input" id=like value="x">'
         data-parsley-errors-container="a[href^='/show.php?id=GUESS']">
</form>
```

爆破脚本骨架（逐字符、提交内容后请求 bot、再检查点赞是否出现）：

```python
ss = "0123456789abcdef"
flag = ""
for i in range(16):
    for j in ss:
        payload = f"""<form data-parsley-validate><input data-parsley-required data-parsley-trigger="blur" data-parsley-error-message='<input type="input" id=like value="x">' data-parsley-errors-container="a[href^='/show.php?id={flag + j}']" autofocus></form>"""
        # 提交 payload -> 请求 bot 点赞 -> 打开自己的记录页检查是否出现 "Liked by admin"
        if like_not_recorded():
            flag += j
            break
```

## 变体与关联

- 变体：容器选择器换成 `a:contains('Writeup - 5'):eq(0)`（jQuery 扩展选择器）判断文本内容；或 `data-parsley-equalto='a[href^="..."]'` 配合 `data-parsley-errors-container="form[action='/like.php']"` 把假 input 插进点赞表单。
- 关联：[[web-generic-xs-leaks-css-attribute-selector-exfil]]（同用属性选择器做前缀 oracle，但外带通道是 CSS 背景请求，本卡是把匹配转成 DOM 插入并劫持 bot 点击）；[[ctf-web-bot-report-javascript-scheme-xss-exfil]] 等 bot 利用卡。
- 边界：bot 点击选择器改为限定容器/随机 id、禁用前端校验库、CSP 同时禁掉 Parsley.js、或对用户内容做严格 HTML 白名单时链失效。

## 检测与防御

- 检测：用户内容中出现 `data-parsley-`、`data-parsley-errors-container`、CSS 属性选择器语法；bot 页面被大量提交/点赞请求；同一来源短时间对同一接口的逐字符模式请求。
- 防御：bot 点击时把选择器限定在可信容器内并使用随机 id；禁止用户内容注入 HTML（富文本白名单）；不要加载会把用户可控字符串当选择器/HTML 的前端库，或对其输入做转义；对 bot 操作加速率限制与审计。
