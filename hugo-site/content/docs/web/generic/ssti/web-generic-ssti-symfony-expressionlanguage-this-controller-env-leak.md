---
id: web-generic-ssti-symfony-expressionlanguage-this-controller-env-leak
title: Symfony ExpressionLanguage 公式求值注入：values[v1]=this 取得当前控制器对象，对象转储泄漏容器与 env（FLAG）
type: scenario
domain: web
path: web/generic/ssti
technique: symfony-expressionlanguage-this-controller-env-leak
tags:
- php
- symfony
- expressionlanguage
- ssti
- expression-injection
- this
- env-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:25:58+08:00'
  notes: 已对照原文与图片核对：formula 为 base64 表达式、values[v1..v4] 为变量，jgkh 报错为 Symfony ExpressionLanguage 语法错误（截图19），formula=djE= 且 values[v1]=this 返回 DefaultController 对象转储并含 FLAG 环境变量（截图20/21）；原文无后端源码，this 绑定按截图推断，confidence medium 合理；dedup 复核非同链；原文无受影响版本。
url: /docs/web/generic/ssti/web-generic-ssti-symfony-expressionlanguage-this-controller-env-leak/
draft: false
kb_aliases:
- ExpressionLanguage this
- Symfony 表达式注入
- formula 表达式求值
- this 变量泄漏 env
- ExpressionLanguage 对象泄漏
---

## 一句话结论

应用把 base64 解码后的 `formula` 参数交给 Symfony ExpressionLanguage 求值（变量由 `values[v1..v4]` 控制）并把结果输出：把 `formula` 设为变量名 `v1`（base64 `djE=`）、`values[v1]` 设为 `this`，求值结果变成当前控制器对象，其转储泄漏服务容器、`$_ENV`/`getenv` 环境变量（含 FLAG）。

## 原理

- 前端把公式（如 `(v1.mpk+v1.drf*(v1.mpk/0.5)-v1.drf)/(v1.avg*0.1)+...`）base64 后放 `formula` 参数、四个标的名放 `values[v1..v4]`；服务端解码公式后用 Symfony ExpressionLanguage `evaluate()` 计算，返回结果。
- 传入不存在的标识符 `jgkh`（base64 `amdraA==`）时返回 `Variable "jgkh" is not valid around position 1 for expression 'jgkh'.` —— 这是 Symfony ExpressionLanguage 的语法错误信息，可据此确认引擎（而非 Twig / 自研 eval）。
- 表达式可引用上下文对象：`this` 是特殊变量，指当前求值所在对象（本例为 `App\Controller\DefaultController` 实例）。把公式改为变量引用 `v1` 并把 `values[v1]` 的值设为 `this`，结果从「数值/字符串」变成控制器对象。
- 接口把求值结果直接 var_dump/打印，对象属性被展开：`container`（ServiceLocator/容器参数数组）连同 `APP_ENV`、`APP_SECRET`、`FLAG` 等环境变量一起输出，flag 直接从响应里读出。

## 触发条件

- 应用用 Symfony ExpressionLanguage（或同类表达式引擎）对用户可控表达式求值，且表达式/变量名/变量值未做白名单限制。
- 求值结果被输出（dump/var_dump/序列化），对象属性可被展开。
- 敏感值（env、密钥、flag）存放在进程环境变量或容器参数里。
- 说明：原文未给出后端源码，`this` 绑定到控制器的具体实现（特殊变量或变量值解析）是按截图结果推断的，confidence 记为 medium。

## 利用步骤

1. 观察公式接口的请求结构（`formula` 为 base64 表达式，`values[vN]` 为该表达式的变量）。
2. 探测引擎：base64 一个随机标识符发给 formula，看报错是否为 Symfony ExpressionLanguage 的 `Variable ... is not valid around position 1 for expression ...`。
3. 设 `formula=base64("v1")`、`values[v1]=this`，其余 values 保持合法。
4. 在响应中查找对象转储，搜索 `FLAG`/`APP_SECRET`/`DATABASE_URL` 等环境变量。

## PoC

```text
GET /default?formula=djE%3D&values%5Bv1%5D=this&values%5Bv2%5D=PLA&values%5Bv3%5D=SDF&values%5Bv4%5D=OCK HTTP/1.1
```

- `djE=` 为 base64 的 `v1`
- 响应为 `object(App\Controller\DefaultController)#… { ["container":protected]=> … }`，其中环境数组含 `["FLAG"]=> string(...) "…"`。

```text
# 引擎探测（报错回显）
formula=amdraA==  =>  Variable "jgkh" is not valid around position 1 for expression `jgkh`.
```

## 变体与关联

- 同类：Symfony Twig SSTI 见 `web-generic-ssti-twig-symfony-file-excerpt-arbitrary-file-read`、`web-generic-ssti-twig-symfony-app-request-filter-callback-rce`。
- 变体：ExpressionLanguage 里还可通过对象属性/方法访问链（如 `v1.xxx`）取更多信息；若 results 不直接打印，可用报错信息带出对象字段。
- 若后端限制只允许 v1..v4 且值必须是已知股票代码，可尝试把 `this` 塞进值的解析逻辑或利用 `constant()` 等已注册函数。

## 检测与防御

- 不要对用户可控表达式使用 ExpressionLanguage / eval；必须使用时对表达式做白名单，变量值严格类型化。
- 不要把结果对象直接 dump；关闭 debug；敏感值不要放 env 暴露给模板/表达式上下文。
- 生产部署升级依赖、关闭调试页，环境变量最小化。
