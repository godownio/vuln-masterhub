---
id: web-python-framework-flask-wtforms-model-form-populate-obj-register-mass-assignment
title: Flask 注册接口 model_form(User) + populate_obj：表单自动生成全部模型列，注册时提交 is_admin=true 直接成为管理员并访问管理 API 取隐藏 flag
type: scenario
domain: web
path: web/python/framework
technique: flask-wtforms-model-form-populate-obj-mass-assignment-admin
tags:
- web
- python
- flask
- wtforms
- mass-assignment
- auth-bypass
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:46:15+08:00'
  notes: 已对照原文与图片核对；register_submit model_form(User)+populate_obj(图21)、注册后is_admin=true(图22 api/users id3)、api/admin/challenges泄露含flag题目(图23)、init.py 365天后发布占位题(图19)均一致；WHY推导正确；无比赛名/source/版本声明；dedup无同链卡
url: /docs/web/python/framework/web-python-framework-flask-wtforms-model-form-populate-obj-register-mass-assignment/
draft: false
kb_aliases:
- model_form 批量赋值
- populate_obj 越权
- 注册接口 is_admin
- WTForms 表单自动生成敏感字段
- Flask 注册提权
---

## 一句话结论

注册接口用 `model_form(User)` 从模型自动生成表单、再用 `form.populate_obj(user)` 把提交值写回对象时，表单会覆盖模型的**所有列**（包括 `is_admin` 这类权限布尔列）；攻击者注册时直接在表单里加 `is_admin=true`，创建出的账号即为管理员，随后调用仅管理员可用的 API（如列出全部题目的接口）读取隐藏题目/flag。

## 原理

- **model_form 的来源**：Flask-WTF/WTForms 的 `model_form(User)` 反射模型列，为每个列生成对应字段与校验器（布尔列 → `BooleanField`），除非显式 `exclude`。
- **populate_obj 的行为**：`UserForm(request.form, obj=user)` 绑定提交数据，`form.populate_obj(user)` 会把表单中的**每个字段**按名字 `setattr` 到 `user` 上。开发者通常只想着 username/password，但 `is_admin` 字段同样在表单里，且默认值可以让攻击者显式提交。
- **信任边界**：服务端没有在注册流程里强制 `user.is_admin = False`，也没有字段白名单；"表单里有哪些字段"等价于"攻击者能写哪些模型属性"。创建后 `login_user(user)` 直接把新管理员登录，攻击链闭环。
- **利用后果**：管理 API（如 `/api/admin/challenges`）只按 `is_admin` 判断鉴权，返回全部题目（含未发布/占位题及描述中的 flag）。用户列表接口 `/api/users` 也能看到新注册用户的 `is_admin` 为 true，可先自我确认提权成功。
- **同类变体**：`User(**request.form)`、`user.__dict__.update(form)`、DRF serializer `fields = '__all__'`、Spring `@ModelAttribute` 自动绑定等，本质都是"用户输入按名字批量映射到模型属性"。

## 触发条件

- 注册或资料更新接口由模型自动生成表单/序列化器，且未排除敏感列（is_admin、role、balance、verified 等）。
- 回写对象时使用 `populate_obj`/`**data`/自动绑定等批量赋值。
- 服务端未在业务逻辑里强制覆盖敏感字段的默认值。
- 存在凭 `is_admin`/角色判断的管理接口，返回敏感数据或高权限操作。

## 利用步骤

1. 获取注册接口（如 `POST /register/`），观察正常字段（username/password）。
2. 在请求体附加 `is_admin=true`（BooleanField 常见真值还有 `y/yes/1/on`），必要时补齐模型必填列（如 email、confirm）。
3. 提交注册；若直接返回登录态，或随后用新账号登录成功，访问 `/api/users` 确认 `"is_admin": true`。
4. 调用管理接口（如 `GET /api/admin/challenges`）枚举全部题目，从隐藏题描述/字段中取 flag（例中为 365 天后才发布、仅管理员可见的题）。

## PoC

```http
POST /register/ HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=a&password=p&confirm=p&is_admin=true
```

```python
import requests
s = requests.Session()
s.post(base + "/register/", data={
    "username": "a", "password": "p", "confirm": "p",
    "is_admin": "true",           # 模型列被 model_form 自动暴露
})
r = s.get(base + "/api/admin/challenges")
print(r.text)                      # 返回包含隐藏题目/flag 的 JSON
```

## 变体与关联

- 资料更新/编辑接口同样常见：只更新表单里的 is_admin 即完成提权，无需重新注册。
- 序列化器视角的批量赋值与客户端传参信任边界问题见 [[web-generic-auth-faka-index-info-unauth-user-add-authorize-admin]]。
- 若服务端用 `is_admin` 做会话内缓存，提权后需重新登录以刷新权限字段。
- 关联：用客户端可控参数决定权限的其它形式见 [[web-generic-auth-admin-flag-client-parameter-cookie-session]]。

## 检测与防御

- 代码侧：注册/资料接口使用显式字段白名单（username/password 等），敏感列永远不从请求取值；`model_form` 加 `exclude=["is_admin", ...]`，并在保存前强制 `user.is_admin = False`。
- 模型侧：对权限字段加只读约束（如 ORM 事件/序列化器 `read_only`），或在服务层用专用 DTO 接收输入。
- 检测：注册/更新请求体出现 `is_admin`、`role`、`balance` 等非表单字段名；新注册用户立即访问管理 API；布尔字段值从 `true/1/on` 提交。
