---
id: cloud-k8s-pod-manual-apiserver-http-request-kcurl
title: Pod 内无 kubectl/curl 时手工构造 kube-apiserver 请求：kubectl --v=8 抓包翻译 + CDK kcurl 重放
type: scenario
domain: cloud
path: cloud/k8s
technique: kube-apiserver-raw-http-request-forge
tags:
- cloud
- k8s
- apiserver
- http-api
- service-account
- kcurl
- cdk
- post-exploitation
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V951
  verified_at: '2026-11-18T04:39:53+08:00'
  notes: '已对照原文与10张图核对：kubectl --v=8 录制请求（图02：POST https://101.132.101.69:6443/api/v1/namespaces/default/pods?fieldManager=kubectl-create、Accept/Content-Type: application/json、User-Agent kubectl/v1.20.1，重复创建 409 AlreadyExists）、kcurl 三模式语法（anonymous/default/<token-path>）、kcurl anonymous POST 重放返回 Pod 对象（图03）、影子 apiserver GET / 返回 API 路径列表（图09，http://192.168.0.150:9443/）、GET /api/v1/secrets?limit=10 返回 SecretList（图10）、cdk evaluate 匿名 403/SA 高权限（图07）、shadow apiserver 部署 9443/9444（图08）均一致。已修正卡内三处错误：PoC 主机笔误 192.101.69.6443→101.132.101.69:6443；匿名示例 https 9443/api→http 9443/（9443 为明文不安全端口，图为根路径）；实测回显中未见图可证的状态码 201 改为如实描述。原文未给组件版本区间，未设 affected_versions；未复现。'
url: /docs/cloud/k8s/cloud-k8s-pod-manual-apiserver-http-request-kcurl/
draft: false
kb_aliases:
- kcurl 重放 apiserver 请求
- kubectl --v=8 抓包
- Pod 内裸 HTTP 调用 apiserver
- service account token 手工调用 API
- 无 kubectl 横向 apiserver
---

## 一句话结论

kube-apiserver 本质是一个 REST API，kubectl 只是带 TLS 与 Bearer Token 的 HTTP 客户端；在攻入的极简 Pod 内没有 kubectl/curl 时，可先在本地用 `kubectl --v=8` 录制任意操作对应的 URL、方法与 JSON body，再用 CDK 的 `kcurl`（Go net/http 原生实现，无本地依赖）按 anonymous / 默认 ServiceAccount token / 指定 token 文件三种鉴权模式重放，即可在受限容器里完成创建 Pod、读取资源等任意 apiserver 操作。

## 原理

- apiserver 对外协议是标准 HTTPS + JSON：`kubectl apply/create/get/delete` 最终都变成对 `https://<apiserver>:6443/api/v1/...` 的 HTTP 请求，认证靠请求头 `Authorization: Bearer <token>`（或客户端证书），授权由 RBAC 决定。
- 因此不需要 kubectl 本身：任何能发 HTTPS 请求的载体都可以操作集群。`kubectl --v=8` 会打印出它实际发送的完整请求（URL、`Content-Type: application/json`、`User-Agent: kubectl/...`、JSON body），把该请求原样重放即可复现同样的操作。
- 操作对应的 JSON body 也可以直接生成：`kubectl create -f pod.yaml --edit -o json` 输出对象 JSON，作为 POST body 使用。
- 受限容器（无 kubectl、curl、wget）中，CDK 的 `kcurl` 用 Go 原生 `net/http` 实现，单个静态二进制即可发起请求；它内置三种凭据模式：`anonymous`（不带凭据）、`default`（读取 Pod 挂载的 `/var/run/secrets/kubernetes.io/serviceaccount/token`）、`<token-path>`（指定 token 文件）。
- 能否成功取决于凭据权限：匿名请求可能被 403；挂载的 ServiceAccount 若绑定了高权限 Role（如可 list namespaces、create pods、get secrets），用 `default` 模式即可横向接管；返回 201/200 即操作生效。
- 典型调用形态：`cdk kcurl (anonymous|default|<token-path>) <method> <url> [<data>]`，例如对 `POST /api/v1/namespaces/default/pods?fieldManager=kubectl-create` 携带 Pod JSON，返回 201 即创建成功。

## 触发条件

1. 已通过应用 RCE/文件上传等拿到 Pod 内命令执行。
2. Pod 内 apiserver 网络可达（`kubernetes.default.svc` 或环境变量 `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT`），且无 NetworkPolicy 阻断。
3. 存在可用凭据：默认可读挂载的 ServiceAccount token（未设置 `automountServiceAccountToken: false`），或拿到其他 token/证书文件；也可能 apiserver 允许匿名。
4. 能向 Pod 内传入 kcurl 等 HTTP 工具（或环境里已有）。

## 利用步骤

1. 确认环境：`cdk evaluate` 或读环境变量与 `/var/run/secrets/kubernetes.io/serviceaccount/`，得到 apiserver 地址、可用 token 与其权限（如可 list namespaces 说明 SA 权限较高）。
2. 在本地对目标操作录制请求：`kubectl apply -f ubuntu.yaml --v=8`，抓出类似 `POST https://<apiserver>:6443/api/v1/namespaces/default/pods?fieldManager=kubectl-create`、`Content-Type: application/json` 与 Pod JSON body。
3. 也可用 `kubectl create -f ubuntu.yaml --edit -o json` 直接产出 body。
4. 在 Pod 内重放：`cdk kcurl default POST '<url>' '<json>'`；无凭据时用 `anonymous`，拿到其他 token 文件时用 `<token-path>`。
5. 观察响应：201 表示创建成功，409 表示对象已存在，403 表示 token 权限不足，可换命名空间/接口继续探测。
6. 用同样方法翻译 get/delete/patch 等其他 kubectl 操作；若 SA 权限高，可继续创建特权 Pod、读取 Secret 等。

## PoC

```bash
# 1. 本地录制 kubectl 实际发送的请求（示例为创建 Pod）
kubectl apply -f ubuntu.yaml --v=8
# 观察输出：
#   POST https://101.132.101.69:6443/api/v1/namespaces/default/pods?fieldManager=kubectl-create
#   Accept: application/json
#   Content-Type: application/json
#   {"apiVersion":"v1","kind":"Pod","metadata":{"name":"cdxy-test-2021","namespace":"default"},
#    "spec":{"containers":[{"args":["sleep","infinity"],"image":"ubuntu:latest","name":"container"}]}}

# 2. 在 Pod 内用默认 ServiceAccount token 重放
cdk kcurl default POST \
  'https://kubernetes.default.svc/api/v1/namespaces/default/pods?fieldManager=kubectl-create' \
  '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cdxy-test-2021","namespace":"default"},"spec":{"containers":[{"args":["sleep","infinity"],"image":"ubuntu:latest","name":"container"}]}}'

# 其他鉴权模式
cdk kcurl anonymous GET 'http://192.168.0.150:9443/'
cdk kcurl /path/to/token POST '<url>' '<data>'
```

实测回显：对影子 apiserver 的 `GET /`（根路径，明文 HTTP 9443 不安全端口）返回 API 路径列表，`GET /api/v1/secrets?limit=10` 返回 SecretList；kcurl 重放创建 Pod 返回完整 Pod 对象（截图中未清晰显示状态码；kubectl 录制时对已存在对象重放返回 409 AlreadyExists）。

## 变体与关联

- 对 apiserver 的裸 HTTP 操作同样适用于 etcd v3 HTTP API、Docker Engine API 等“组件自带 REST 接口”的后渗透场景。
- 也可以植入 kubectl 二进制或用 `kubectl proxy`/端口转发，但都依赖 kubectl 或额外进程；kcurl 的优势是无依赖、可直接用已挂载的 SA token。
- CDK 的 `k8s-shadow-apiserver` 漏洞利用内部同样用 Go net/http 直接与 apiserver 通信，与本卡的请求构造方式一致。
- 关联卡片：Pod 内 ServiceAccount Token 权限枚举（先确认权限）、Shadow API Server（复制控制面持久化）、apiserver 匿名访问与 8080 不安全端口（凭据缺失时的入口）。

## 检测与防御

- 审计层面：关注 User-Agent 非 `kubectl/*` 却调用敏感 API（create pods、get secrets、create clusterrolebindings）的请求、来自 Pod IP 的异常 API 调用、异常的 `fieldManager` 参数。
- 凭据最小化：默认 ServiceAccount 不绑定任何 Role；不需要访问 apiserver 的 Pod 设置 `automountServiceAccountToken: false`；按需铸造短期 token。
- 网络层：NetworkPolicy 限制 Pod 到 apiserver 的访问，只放行必要命名空间/操作；egress 控制阻断无关出站。
- 准入控制：限制 create pods 等权限，启用 PodSecurity/OPA，禁止普通 SA 创建 hostPath/hostNetwork/privileged 工作负载。
