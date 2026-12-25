---
id: web-generic-websocket-whatsapp-web-e2ee-decrypt-reencrypt-message-spoofing
title: 某即时通讯 Web 端 E2EE 加密流量解密重加密与消息伪造：用 Web 端 Curve25519 私钥 + WebSocket 握手 secret 导出 HKDF/HMAC/AES-CBC 会话密钥，重编码 protobuf2 节点帧篡改 participant/fromMe/remote_resource 冒充发送者或制造群内私聊
type: scenario
domain: web
path: web/generic/websocket
technique: im-web-e2ee-decrypt-reencrypt-message-field-spoofing
tags:
- web
- websocket
- im
- e2ee
- curve25519
- hkdf
- hmac
- aes-cbc
- protobuf
- protocol-reverse
- message-spoofing
- impersonation
- burp
- mitm
- social-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:16:31+08:00'
  notes: 已对照原文及全部 54 张截图片逐项核对：Curve25519 keyPair(32B)/clamping、WebSocket Conn secret 切分 n(32)+HMAC(32)+a(80)、extractAndExpand 80 字节→i/r/o、HmacSha256 校验、AES-CBC 得 aes_key/mac_key、base64(tag,HMAC+密文) 帧与 protobuf2(WebMessageInfo)、readNode/writeNode 节点协议、三种伪造变体（participant 群引用冒充、fromMe 反转、remote_resource 群内私聊+msgstore.db key_from_me）均与原文一致。匿名化：标题/别名/正文/technique/tag 中被分析产品名已替换为『某即时通讯 Web 端』等通用表述（原文研究厂商与作者名未入卡）；卡 id 保留原样（仍含产品名，未重建）。未独立复现攻击。
url: /docs/web/generic/websocket/web-generic-websocket-whatsapp-web-e2ee-decrypt-reencrypt-message-spoofing/
draft: false
kb_aliases:
- 某即时通讯 Web 端消息伪造
- 即时通讯端到端加密流量解密
- 即时通讯 Web 端 Decoder Burp 扩展
- Curve25519 握手 secret 提取
- HKDF 80 字节 shared secret
- protobuf2 节点帧 readNode writeNode
- participant 冒充群外成员
- fromMe 篡改冒充对方发言
- remote_resource 群内私聊
- msgstore.db key_from_me 修改
---

## 一句话结论

某即时通讯的 Web 端在扫码时生成 Curve25519 密钥对，并从手机经 WebSocket 下发 `secret`（144 字节：临时公钥 n、HMAC、密文段 a）；持有 Web 端 32 字节私钥并抓到该 secret 的攻击者可在本地复刻握手（ECDH → HKDF 80 字节 → HMAC 校验 → AES-CBC 解密）导出会话的 aes_key/mac_key，从而解密 Web 端所有 `base64("tag," + HMAC-SHA256 + AES-CBC 密文)` 消息，并解析其 protobuf2（WebMessageInfo）与该服务 token 字典的二进制节点帧；改掉 `participant`、`conversation`、`id`、`fromMe`、`remote_resource` 等字段再重编码、重加密发回，就能冒充他人发言、伪造引用署名、或制造"只对某个群成员可见的群内私聊、其回复全群可见"的社会工程攻击。

## 原理

- **握手与会话密钥（Web 端 E2EE 初始化）**：
  - QR 码生成前，Web 端用 `curve25519_donna` 生成 32 字节私钥（clamping：`t[0] &= 248; t[31] &= 127; t[31] |= 64;`）及对应公钥 `keyPair`（DevTools 中可见 `pubKey`/`privKey` 两个 ArrayBuffer(32)）。
  - 手机扫码后，服务端在 WebSocket（`w7.web.<服务域名>/ws`）的 `Conn` 响应 JSON 中带回 base64 字段 `secret`，解码为 144 字节：`n = secret[:32]`（手机侧公钥）、`secret[32:64]`（HMAC）、`a = secret[64:]`（80 字节密文段）。
  - 计算 `shared = curve25519_donna(privKey, n)`（即 `sharedSecret(n, privKey)`），再 `extractAndExpand(shared, "", 80)`（HKDF，`setSharedSecret` 中调用）得 80 字节：`i = [0:32]`、`r = [32:64]`、`o = [64:80]`（16 字节）。
  - 校验 `HmacSha256(r, n || a) == secret[32:64]`；通过后用 key=`i`、密文=`o || a` 做 AES-CBC 解密，得 64 字节 → `aes_key = [:32]`、`mac_key = [32:64]`（原文扩展里 `setSecretKeys("0.1", t, n)`）。
- **消息帧格式**：WebSocket 业务载荷 base64 解码后按第一个 `,` 切成 tag 与 content；`content[:32]` 是 `HMAC-SHA256(mac_key, content[32:])`，`content[32:]` 是 AES-CBC 密文（前 16 字节为 IV）。解密后是 protobuf 序列化的 `WebMessageInfo`，外面包着该服务的二进制"节点"（token 字典协议）。
- **节点二进制协议（readNode / writeNode）**：先读 1 字节得 list size（`LIST_EMPTY`/`LIST_8`/`LIST_16`），再读 token：`2 < token < 236` 直接查 token 数组（如 `"action"`、`"message"`、`"conversation"`、`"participant"`），`DICTIONARY_0..3` 加下一字节为扩展 token；属性数 `= (list_size - 1) >> 1`，`readAttributes` 按"键、值"成对读；children 支持嵌套 list、`BINARY_8/20/32`、`JID_PAIR`（`user@server`）。`writeNode/writeString/writeAttributes/writeChildren` 是对称编码器，靠同一 token 字典把节点写回字节流。
- **为什么能伪造**：端到端加密保证密文只有会话双方能解，但消息的**展示与路由归属字段**（引用消息里的 `participant`、`key.fromMe`、`remote_resource`）是持有会话密钥者都可改写的明文元数据，接收端按这些字段展示"谁说的/发给谁"；原文展示的攻击全是修改这些字段后重加密发出：引用块的署名取自引文自报的 participant（可写任意文本或不在群内的手机号），fromMe 决定消息显示在己方还是对方一侧，remote_resource 决定群消息只对哪个成员可见（原文未展开服务端校验细节，机理以原文所述报文流与客户端展示截图为准）。
- **攻击面**：三种手法都需要社工诱骗收件人相信伪造内容（原文明确"都是用社会工程技巧来欺骗终端用户"）；核心能力是把解密/重加密能力变成"以他人身份发言"。

## 触发条件

- 能拿到目标即时通讯 Web 端会话的两样东西：Web 端生成并持有的 32 字节 Curve25519 私钥，以及手机扫码后 WebSocket `Conn` 响应里的 `secret`（原文演示即在浏览器与服务器之间挂 Burp 代理并读 WebSocket 历史；等价地需要控制/劫持该 Web 会话，或 malicious 浏览器扩展）。
- Web 端处于已扫码连接状态，业务消息经 WebSocket 收发（`w6/w7/w8.web.<服务域名>/ws`）。
- 有能对消息做 AES-CBC + HMAC 重加密并重编码节点帧的脚本/扩展（原文自写 Burp 扩展 `Decoder`）。
- 受害者客户端按 participant / fromMe / remote_resource 字段展示与路由消息；攻击者能诱导受害者查看回复（社工）。

## 利用步骤

1. **拿私钥**：扫码前在 Web 端 DevTools 的 Curve25519 生成函数（`keyPair`：`curve25519_donna(pubKey, privKey, basepoint)`）下断点，或从同一上下文直接读 `keyPair.privKey`（32 字节）。
2. **拿 secret**：手机扫码后在 Burp 的 WebSocket 历史里找 `Conn` 响应，取 JSON 中 base64 的 `secret`；按"原理"流程用私钥 + secret 推出 `aes_key`、`mac_key`（并验证 HMAC）。
3. **解密消息**：抓 WebSocket 帧，base64 解码 → 按 `,` 分 tag/content → 校验 content[:32] 的 HMAC → 用 aes_key 做 AES-CBC 解密 → 读节点（readNode）→ 取节点第三部分的 protobuf 按 `WebMessageInfo` 转 JSON。
4. **改字段重加密**：改 JSON 后反向走 `NodeWriter.writeNode` → protobuf 序列化 → AES-CBC 加密 → `content[:32] = HMAC(mac_key, 密文)` → `base64(tag + "," + hmac + 密文)`，经 WebSocket 发出或回填到 Web 端发送路径。
5. **攻击 1（群聊引用冒充发送者）**：解密一条群消息后改 `conversation`（内容）、`participant`（真实发送者，可写成不在群里的名字或手机号）、换新 `id`（原 id 已写进手机数据库，复用会冲突），再以回复/引用形式发到群（`remoteJid` 为群 JID）；群成员看到的引用署名即伪造的 participant，即便"此人"不是群成员。
6. **攻击 2（改 fromMe 以对方口吻发言）**：在 Web 端 `aesCbcEncrypt` 函数下断点，从参数 `a` 取待加密明文（ArrayBuffer）；在扩展里按 Outgoing 方向解密出 JSON（`key.fromMe: true`），把 `fromMe` 改为 `false` 后 Encrypt，把密文数组回填到浏览器的 `a` 参数；浏览器照常发送，会话里该消息显示为对方发来（含推送通知），可用来伪造对方的"承认/表态"。
7. **攻击 3（群内私聊 + 回复扩散）**：对群消息设 `remote_resource` 指向某一目标成员，使只有该成员能看到；在 Android 端把 `msgstore.db` 中该消息的 `key_from_me` 由 0 改为 1 并重启客户端让引用按己方消息呈现。受害者以为在群里被私聊并"写消息回应"时，全群都能看到其回复与引用；若受害者用"直接回复（reply to）"，则回复只有他自己看到、其他人只看到攻击者的原始消息。

## PoC

原文给出的解密后节点结构（占位符替换了真实号码/名字）：

```json
["action", {"add": "relay"}, [["message", {
  "conversation": "Great!",
  "participant": "<spoofed>@s.<service>.net",
  "messageTimestamp": "1533026816",
  "key": {"fromMe": false, "remoteJid": "<group>@g.us", "id": "4F5BD656D07EC7F896C6598A6DA363BC"},
  "status": "ERROR"
}]]]
```

密钥导出（原文 Python 片段整理）：

```python
import base64
from curve25519 import Private, Public

priv = Private(priv_key_bytes)                 # Web 端 32 字节 Curve25519 私钥
secret = base64.b64decode(ref_dict["secret"])  # WebSocket Conn 帧的 secret（144 字节）
shared = priv.get_shared_key(Public(secret[:32]), lambda k: k)
shared_expended = HKDF(shared, 80)             # extractAndExpand(shared, "", 80)
check_hmac = HmacSha256(shared_expended[32:64], secret[:32] + secret[64:])
assert check_hmac == secret[32:64], "error hmac mismatch"
keys = AESDecrypt(shared_expended[:32], shared_expended[64:] + secret[64:])
aes_key, mac_key = keys[:32], keys[32:64]
```

消息解密 / 重加密（原文扩展逻辑，节选）：

```python
def decrypt_incoming_message(self, message):
    message = base64.b64decode(message)
    tag, content = message.split(",", 1)
    if hmac_sha256(self.conn_data["mac_key"], content[32:]) != content[:32]:
        raise ValueError("error hmac mismatch")
    self.decrypted_content = AESDecrypt(self.conn_data["aes_key"], content[32:])
    # 之后 node_read：readNode → WebMessageInfo(protobuf) → JSON

def encrypt_incoming_message(self, message, data):
    stream = NodeWriter(self.decrypted_content, char_diff)
    stream.write_node(message)
    enc = aes_encrypt(self.conn_data["aes_key"], stream.get_data())
    data = hmac_sha256(self.conn_data["mac_key"], enc) + enc
    return base64.b64encode("{0},{1}".format(self.message_tag, data))
```

攻击 3 的 Android 数据库改写（原文 SQL）：

```sql
update messages set key_from_me=1, data="We, all know what have you done!" where _id=2493;
```

## 变体与关联

- **三种伪造变体**见"利用步骤"5–7：① 群聊引用把 `participant` 改成他人/群外人员（配新 `id`）冒充发言；② 改 `key.fromMe` 把己方发出改成"对方发来"；③ `remote_resource` 群内定向私聊 + Android `msgstore.db` 的 `key_from_me` 改 1，诱导受害者公屏回应。
- **概念关联**：[[crypto-protocol-identity-field-spoofing-missing-sender-auth]]（协议自报身份字段未被密码学绑定即可伪造的通用模式）；[[web-generic-websocket-message-tamper-xss-sqli]]（Burp 拦截、改 WebSocket 帧的通用操作）；[[web-generic-auth-im-desktop-session-token-copy-shadow-session-hijack]]（IM 客户端会话凭据可被复制冒用的相邻面）。
- **边界**：攻击依赖拿到 Web 端的会话私钥与握手 secret（不是纯远程无凭据利用）；引用的署名/可见性字段在原文场景中被接收端直接按字段展示；原文未说明厂商是否认定或修复这些行为，也未给出服务端字段校验分析。

## 检测与防御

- **协议/服务端**：对 `action/relay` 节点做一致性校验——引用消息的 `participant` 必须等于原始消息的真实发送者（由服务端从会话身份推出而非信任引文字段）；`fromMe` 不应由发送方声明而应接收端按会话判定；群消息的 `remote_resource` 定向可见应受控并有提示；拒绝复用 `id`、拒绝非群成员 participant。
- **客户端**：引用块展示时以服务端签名的原始消息为准，不采信引文自报来源；对"只在群内对我可见"的消息显式标注；对 fromMe 异常（自己会话里出现对方发来的消息）告警。
- **检测**：Web 端会话被代理/抓包（Burp 类 CA、自签证书）、`w*.web.<服务域名>/ws` 流量被解密改包；群聊中出现非成员的 participant 引用、同一 id 多次出现、只对单人可见的群消息；终端上存在 Decoder 类 Burp 扩展或等效脚本。
- **用户侧**：E2EE 不保护已泄露的 Web 会话密钥——不要在不可信代理/浏览器环境扫码登录 Web 端；对"群内私聊"或声称某人说过的话用电话等带外方式核实。
