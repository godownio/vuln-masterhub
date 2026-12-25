---
id: web-generic-http-smuggling-custom-h111-uint16-length-truncation-pipeline
title: 自定义二进制协议 uint16 长度截断走私：超 65535 字节 body 使长度字段溢出，残余字节被后端当作新请求帧
type: scenario
domain: web
path: web/generic/http-smuggling
technique: custom-binary-protocol-uint16-length-truncation-smuggling
tags:
- web
- http-smuggling
- custom-protocol
- integer-truncation
- go
- proxy
- pipeline
- ctf
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1072
  verified_at: '2026-12-11T17:48:53+08:00'
  notes: 已对照原文全文与图片核对：H111帧格式与uint16大端截断语义准确，图片实际PoC含whatever前缀总长65544截断为8，与卡内变体一致；两次运行第二次取到flag与连接池复用错配描述一致；未实际复跑PoC
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-custom-h111-uint16-length-truncation-pipeline/
draft: false
kb_aliases:
- H111 协议走私
- 自定义协议请求走私
- uint16 长度溢出走私
- go proxy 协议失步走私
- 二进制协议整数截断走私
---

## 一句话结论

当前端 Go 代理把 HTTP 请求序列化为自定义二进制帧（方法/URI/头部/body 长度均为 uint16 大端）并经连接池复用的后端 TCP 长连接转发时，构造长度 ≥ 65536 字节的 GET body（body 开头放一条完整编码的内部请求帧），序列化端 `uint16(len(body))` 截断为 0（或小值）但 body 字节仍被全量写入；后端按截断后的长度读完外层请求后，把剩余字节当作连接上的下一条合法请求帧执行，实现前端只允许 GET 下的内部请求走私与越权访问。

## 原理

- 该架构中前端代理只接受 GET，把请求逐字段写成二进制帧：2 字节方法长度+方法、2 字节 URI 长度+URI、2 字节头部数量+逐个键值对、2 字节 body 长度+body，所有长度字段为大端 uint16，随后由后端进程按相同格式顺序解析，同一 TCP 连接上可连续承载多帧（pipeline），连接来自 `sync.Pool` 复用。
- 无上限校验的 uint16 截断是根因：写帧时 `binary.Write(writer, binary.BigEndian, uint16(len(body)))` 把 body 长度按模 65536 截断（65536→0，65544→8），但紧接着 `writer.Write(body)` 仍把全部 body 字节写入；长度字段与真实写入字节数不再一致，帧边界语义被破坏。
- 后端解析器只信长度字段：读完外层 GET 帧（body 长度为截断值）后，连接缓冲区里剩余的就是攻击者 body 的尾巴；若攻击者在 body 起始处放置一条完整合法的 H111 编码帧（如 `POST /flag`，0 头部 0 body），后端会把它当作连接上的下一条独立请求解析并处理。
- 连接池复用放大效果：代理把连接放回池中给后续请求复用，帧交错导致响应错配——走私请求的响应留在池中连接上，被下一次借用该连接的请求读走（原文现象为同一脚本运行两次，第二次拿到走私 POST 的响应）。
- 与 HTTP CL.TE 同构：前端按截断长度断定 body 边界，后端按后续字节的帧结构重新切分，双方对"下一条请求从哪开始"产生分歧；区别仅在于边界字段是自定义二进制帧的 uint16 长度而非 Content-Length 头。

## 触发条件

- 前端代理与后端之间为长度前缀的自定义二进制协议，长度字段位宽小于可写入的 body 大小（本例 uint16 上限 65535），序列化时静默截断、不做上限校验。
- 后端在同一 TCP 连接上顺序解析多帧（支持 pipeline），且代理使用连接池复用后端连接。
- 入口方法虽然被限定（如只允许 GET），但 GET 允许携带 body，且 body 与 Content-Length 由攻击者直接控制、不被中间层重算。
- 后端存在可被走私帧触达的内部方法/路径（本例 `POST /flag`）。

## 利用步骤

1. 逆向前端与后端的二进制帧格式，确认各长度字段的宽度、字节序与解析顺序（外层 HTTP 入口→内部自定义协议）。
2. 构造超长 body：在 body 起始处放一条完整编码的内部请求帧（`POST /flag`，无头部无 body），余下用填充字节补齐到 65536 字节（65536−帧长），使 body 长度字段溢出为 0。
3. 向代理发送 `GET /`，附带上述 body 与匹配的 Content-Length；代理把它序列化为外层帧，body 长度字段写成 0，但 65536 字节 body 全部写入后端连接。
4. 后端读完外层 GET 帧后，把剩余字节按帧格式解析，body 开头即合法的内部请求帧，被当作独立请求执行。
5. 因连接池复用，走私帧的响应会被后续借用同一连接的请求读取；多发一次请求或检查响应错配即可拿到走私请求的结果。

## PoC

```python
import socket, struct

def h111(method, uri=b"/", headers=(), body=b""):
    """按 uint16 大端长度前缀编码一帧"""
    out = struct.pack(">H", len(method)) + method
    out += struct.pack(">H", len(uri)) + uri
    out += struct.pack(">H", len(headers))
    for k, v in headers:
        out += struct.pack(">H", len(k)) + k + struct.pack(">H", len(v)) + v
    out += struct.pack(">H", len(body)) + body
    return out

smuggle = h111(b"POST", b"/flag")                 # 内部请求帧
body = smuggle + b"A" * (65536 - len(smuggle))   # body 总长 65536，uint16 截断为 0
req = (b"GET / HTTP/1.1\r\nHost: target\r\n"
       b"Content-Length: %d\r\n\r\n" % len(body)) + body
s = socket.create_connection(("target", 8081))
s.sendall(req)
print(s.recv(65535))
```

变体：把 body 长度做成 65536+8=65544，并在走私帧前加 8 字节前缀（如 `whatever`），长度字段截断为 8，前 8 字节被外层 GET 当 body 消费，其后正好对齐走私帧起始，同样完成失步。

## 变体与关联

- 截断值可为任意 `len(body) mod 65536`，不限于 0；只要长度字段小于实际写入的剩余字节，就会把"多出来"的字节留给后端当新帧。
- 任何长度前缀的自定义帧协议（内部 RPC、网关转发、消息中间件）若长度字段位宽不足且无上限校验，都可能出现同类"协议失步走私"，不限于 Go 或本例协议名。
- 与 HAProxy CVE-2021-40346（Content-Length 头名整数溢出走私）同属"长度计算与实际数据不一致导致前后端请求边界分歧"，但载体是自定义二进制帧而非 HTTP 头部；与 HTTP CL.TE 走私在原理上同构。

## 检测与防御

- 序列化长度字段时做上下界校验：`len > max` 直接报错拒绝，绝不静默截断；长度字段类型与支持的最大帧尺寸一致。
- 入口层限制 body 大小（小于长度字段上限），并拒绝 GET 携带 body 或对带 body 的 GET 直接报错。
- 后端解析失败（如方法为空、帧非法）时立即关闭连接，绝不把残余字节继续当新帧解析。
- 代理不复用后端连接，或每连接仅处理一帧（禁用 pipeline）；连接池借出时校验连接上无残留响应。
- 监控单连接上的帧序列异常（如 GET 帧后紧跟 POST 帧）、响应与请求方法/路径错配等特征。
