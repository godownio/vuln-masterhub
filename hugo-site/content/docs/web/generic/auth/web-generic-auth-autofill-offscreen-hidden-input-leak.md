---
id: web-generic-auth-autofill-offscreen-hidden-input-leak
title: Chrome 自动填充信息泄露：off-screen（margin-left 负值 / height:0）隐藏 input + 语义化 autocomplete 标记，诱导自动填充后 JS 读取姓名/地址/信用卡等已保存数据
type: scenario
domain: web
path: web/generic/auth
technique: browser-autofill-offscreen-hidden-input-info-leak
tags:
- web
- autofill
- autocomplete
- chrome
- browser
- client-side
- info-leak
- credential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1530
  verified_at: '2026-12-22T12:30:40+08:00'
  notes: 已对照原文全文核对：autocomplete 语义令牌列表、按整张表单自动填充、type=hidden 与 display:none 不填充而 margin-left:-1000px;height:0 容器可填充、最终 PoC 的令牌数组与 off-screen div 均与原文一致；读取外带与可见性判断表述已标注为推断；原文未给出浏览器版本，未设 affected_versions；外链图片未本地化未查看；dedup_review 与既有自动填充/密码管理器类卡对照成立；未实际复现
url: /docs/web/generic/auth/web-generic-auth-autofill-offscreen-hidden-input-leak/
draft: false
kb_aliases:
- Chrome 自动填充泄露
- autofill 信息泄露
- autocomplete 隐藏字段窃取
- off-screen input 自动填充
- margin-left -1000px 自动填充
- 浏览器自动填充 隐藏 input
- 自动填充窃取信用卡信息
---

## 一句话结论

Chrome 的自动填充会按 HTML `autocomplete` 语义标记把用户保存的姓名、地址、信用卡、账号等数据填进表单；攻击者在页面表单里追加一批用户看不见、但浏览器仍会填充的 input（外层容器用 `margin-left:-1000px; height:0` 移出视口，而不是 `display:none` 或 `type=hidden`），并给每个 input 设置 `autocomplete="<token>"`，用户触发自动填充后 JS 直接读取这些 input 的 value，即可把用户并未打算提交给该站点的已保存信息外带。

## 原理

- **autocomplete 语义令牌**：HTML5 给 `autocomplete` 增加了大量令牌（`name`、`street-address`、`postal-code`、`address-level2`、`cc-name`、`cc-number`、`cc-csc`、`cc-exp`、`username`、`current-password`、`tel`、`email` 等）。浏览器据此把用户保存的对应字段自动填入匹配的 input。
- **自动填充按整张表单进行**：用户在一个字段上触发自动填充时，Chrome 会把同一表单中其它带 autocomplete 标记的字段也一并填入，而不只填用户点击的那一个——这是信息泄露的根因：攻击者不必让用户填写这些字段。
- **「用户看不见」不等于「浏览器不填」**：原文作者实测，`type=hidden` 的 input 不会被填充；`display:none` 容器里的 input 也不会被填充（浏览器已做防护）。但把容器用 `margin-left:-1000px; height:0` 移出视口（元素仍在渲染/布局中）时，Chrome 仍会把保存的数据填进去——作者据此复现成功（"bingo"）。
- **读取与外带**：填充完成后，页面 JS 读取隐藏 input 的 value（或把整个表单 POST 到攻击者服务器）即可得到用户保存的姓名、地址、邮编、信用卡号/CVV/有效期、账号等（读取与外带环节为按攻击意图的推理，原文只演示了自动填充确实发生）。由原文实测（display:none 不填、off-screen 填）可推断：Chrome 对自动填充的可见性判断基于元素是否参与渲染，而非是否位于视口内。
- **为什么防不住**：`autocomplete` 是站点告诉浏览器「这个字段是什么」的机制，浏览器按语义匹配后自动填值；从原文实测看，只要字段参与渲染且语义匹配，即使位于视口外也会被填充。

## 触发条件

- 受害者使用 Chrome（原文仅以 Chrome 实测，其它浏览器/版本行为需另行验证）并保存过自动填充数据（地址、信用卡、账号等）。
- 攻击者能控制页面 HTML/JS（恶意站点、被挂马站点、可注入 HTML 的位置），且受害者在页面上触发自动填充（聚焦/点击带 autocomplete 的字段或让浏览器提示填充）。
- 填充后的值能被页面 JS 读取（同源表单内 input 的 value 可读；无跨域隔离）。
- 隐藏字段不能是 `type=hidden` 或 `display:none`（Chrome 不填充），需「渲染但不可见」。

## 利用步骤

1. 在页面放一个正常的、带 `autocomplete` 的可见字段（如姓名 input）供用户聚焦并触发自动填充。
2. 在表单内追加一个用户看不见的容器：`margin-left:-1000px; height:0; width:0`（或脱离文档流、文字与背景同色、`z-index` 压到下层等），其中为每个要窃取的字段各创建一个 `input`，设置 `autocomplete="<token>"`（name 可同时设为 token）。
3. 用户聚焦正常字段触发 Chrome 自动填充；Chrome 把已保存数据一并填入隐藏 input。
4. JS 读取隐藏 input 的 value（或遍历表单元素）并外带（fetch/img 请求、或随正常表单一起 POST 到攻击者服务器）。
5. 验证：若改用 `type=hidden` 或 `display:none` 容器则收不到数据（原文实测失败），说明用的是「渲染但移出视口」路线。

## PoC

```html
<form action="" method="post">
  <fieldset>
    <legend>My Shop</legend>
    <p><label>姓名: <input name="rc" autocomplete="section-red shipping name"></label></p>
    <!-- 关键：渲染但移出视口；不能用 type=hidden 或 display:none -->
    <div style="margin-left:-1000px;height:0px;">
      <p><label><textarea name="ra" autocomplete="section-red shipping street-address"></textarea></label></p>
      <p><label><input name="rc" autocomplete="section-red shipping address-level2"></label></p>
      <p><label><input name="rp" autocomplete="section-red shipping postal-code"></label></p>
    </div>
    <p><label><input type="submit" value="submit"></label></p>
  </fieldset>
</form>
```

```js
// 最终 PoC：在页面第一个 form 末尾追加 off-screen 容器，为全部 autocomplete 令牌各建一个 input
var autocompletes = ['name','honorific-prefix','given-name','additional-name','family-name','honorific-suffix',
  'nickname','username','new-password','current-password','organization-title','organization',
  'street-address','address-line1','address-line2','address-line3','address-level4','address-level3',
  'address-level2','address-level1','country','country-name','postal-code','cc-name','cc-given-name',
  'cc-additional-name','cc-family-name','cc-exp','cc-exp-month','cc-exp-year','cc-csc','cc-type',
  'transaction-currency','transaction-amount','language','bday','bday-day','bday-month','bday-year',
  'sex','url','photo','tel','tel-country-code','tel-national','tel-area-code','tel-local',
  'tel-local-prefix','tel-local-suffix','tel-extension','impp'];
var myform = document.getElementsByTagName('form')[0];
var mydiv = document.createElement('div');
mydiv.style.marginLeft = "-1000px";
mydiv.style.height = "0";
mydiv.style.width = "0";
for (x in autocompletes){
  var tmpInput = document.createElement('input');
  tmpInput.name = autocompletes[x];
  tmpInput.autocomplete = autocompletes[x];
  mydiv.appendChild(tmpInput);
}
myform.appendChild(mydiv);
```

说明：原文附有作者个人站点上的在线测试地址与演示截图，本卡不引用。原文未给出具体 Chrome 版本号；作者称最初引用的旧版 PoC（用 `hidden` 类容器隐藏）在其测试时已无法复现，改用 `margin-left:-1000px` 后成功。

## 变体与关联

- 变体（让用户看不见、浏览器仍填充）：`margin-left:-1000px` + `height:0`；脱离文档流（position 移出视口）；文字/背景同色；`z-index` 压到下层；透明度等（原文列举，未逐一验证）。
- 变体：隐藏字段在 focus/blur/change 事件或定时器中轮询读取后外带；也可在用户提交正常表单时一并 POST 到攻击者服务器。
- 关联：[[web-generic-auth-password-manager-subdomain-autofill-credential-theft]]——密码管理器按子域自动填充登录凭据的窃取；本卡是浏览器自带 autofill 按 autocomplete 令牌泄漏已保存表单数据。
- 关联：[[web-generic-xss-password-manager-autofill-cip-ui-menu-item-click-steal]]——XSS 下诱使密码管理器扩展填入密码；本卡不依赖扩展，靠浏览器自带自动填充。
- 边界：Chrome 已对 `type=hidden` 与 `display:none` 做了防护；不同浏览器/版本行为不同（原文仅测 Chrome）；需用户保存过对应数据并触发自动填充；若页面有严格 CSP，外带通道可能受限（可改用表单提交/跳转）。

## 检测与防御

- 防御：浏览器侧对 autofill 的填充应限制到「用户可见且用户主动选择」的字段，不要把数据填入移出视口/不可见的元素；站点侧如无需自动填充，可在表单/字段设置 `autocomplete="off"`（注意浏览器对 off 的支持有限）。
- 检测：页面 DOM 中出现大量位于 off-screen 容器内的 input 且带 autocomplete 语义令牌；表单在无用户操作时被 JS 遍历取值；向第三方发起的含表单数据的外带请求。
- 缓解：CSP 限制外带；支付等敏感页面使用 `autocomplete="off"` 或不让浏览器保存；提醒用户不要在不可信页面触发自动填充。
