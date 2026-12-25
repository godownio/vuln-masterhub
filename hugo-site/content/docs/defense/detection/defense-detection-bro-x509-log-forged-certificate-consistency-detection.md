---
id: defense-detection-bro-x509-log-forged-certificate-consistency-detection
title: 基于 Bro/Zeek SSL 与 X.509 日志的伪造证书检测：subject==issuer 判自签名、同 subject 的 issuer/有效期一致性比对，可疑证书用 curl 回源确证
type: scenario
domain: defense
path: defense/detection
technique: bro-x509-log-forged-certificate-consistency-detection
tags:
- defense
- detection
- ssl
- tls
- x509
- certificate
- mitm
- bro
- zeek
- log-analysis
- self-signed
- pki
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:56:46+08:00'
  notes: 已对照原文及图片05/06/12/13核对：subject==issuer 自签判伪造、同 subject 的 issuer/有效期一致性比对判非伪造或可疑、可疑证书取 CN 用 curl 回源再判、certinfo_a..p 分表与 subjectrecord/issuerrecord、40万条测试饼图(非伪造76.33%/伪造23.67%，根证书17.74%/叶证书5.93%)及 TOP15 颁发者计数与原文一致；未运行代码
url: /docs/defense/detection/defense-detection-bro-x509-log-forged-certificate-consistency-detection/
draft: false
kb_aliases:
- Bro 日志伪造证书检测
- x509.log 证书伪造检测
- SSL 证书真伪检测
- 基于日志分析的伪造 SSL 证书检测
- self-signed certificate detection
- subject equals issuer 伪造证书
- 同 subject 证书不一致 可疑证书
- curl 回源验证证书
---

## 一句话结论

用 Bro（Zeek）把流量解析成 ssl/x509 日志后，按三条规则判伪造证书：(1) `certificate.subject == certificate.issuer` 的自签名证书直接判伪造（SSL 中间人常用自签证书）；(2) 非自签证书按 subject 在证书信息表里比对：同 subject 的 issuer 与有效期（not_valid_before/not_valid_after）与已有记录完全一致 → 非伪造并计数，同 subject 但信息不一致 → 判可疑；(3) 对可疑证书从 subject 中取公用名（CN），用 curl 访问该域名拿真实证书比对——验证成功且信息匹配才判非伪造，否则判伪造。

## 原理

- **Bro 的 SSL 日志面**：TLS 握手时 Bro 解析 Certificate 等握手消息，产生 `ssl_*`/`x509_*` 事件及 ssl.log、x509.log；日志里有 `certificate.subject`、`certificate.issuer`、`certificate.not_valid_before`、`certificate.not_valid_after` 等字段。只靠流量日志、不解密即可拿到证书元数据。
- **证书信息分析器（第一层判定，图 05）**：
  - 自签名：subject == issuer → 判伪造证书（不是受信任根 CA 颁发，MITM 常用）；库里已有该证书记录则 `occur_time`+1，否则存库。
  - 非自签：按 subject 查“同一证书”的其他记录——
    - 不存在该证书的日志记录 → 判非伪造，存库；
    - 存在且证书信息（颁发者、有效时间等）完全匹配 → 非伪造，更新出现次数；
    - 存在某条记录与其他记录证书信息不一致 → 判可疑证书，存库并把该证书的所有记录更新为可疑。
- **可疑证书检测器（第二层，图 06）**：查可疑证书 → 提取 subject 中的公用名（CN）→ 用 curl 访问该域名 → 提取验证结果与真实证书信息：
  - 证书验证成功 且 可疑证书信息与真实信息匹配 → 非伪造（更新检测结果）；
  - 验证失败 或 信息不匹配 → 伪造（更新检测结果）。
- **为什么成立**：MITM 伪造证书与其冒充站点的真实证书在 issuer、有效期上必然不同，同一 subject 在日志里出现两套不一致的 issuer/有效期就是冲突信号；curl 回源走正常信任链拿到的是真实证书，可做终判。
- **数据库**：certinfo_a..p 共 16 张结构相同的分表（cert_id、cert_subject、cert_issuer、startdate、expiredate、occur_time 出现次数、forged 检测结果），另有 subjectrecord / issuerrecord 统计表。
- **规模与误报**：原文对约 40 万条流量日志测试，判伪造证书 23.67%（根证书 17.74%、叶证书 5.93%）、非伪造 76.33%；TOP15 伪造证书颁发者公用名依次含 WIN-FSBQJMM2JDF(22369)、*.c.docs.google.com(19114)、Sangfor(9707)、web-server(6844)、Server-NS2(4903)、Lenovo-Q66EFF4R(4012)...——大量命中来自自签名根证书，说明“自签即伪造”容易误报，需白名单/复核。

## 触发条件

- 有流量可见性（pcap/镜像），可运行 Bro(Zeek)（原文：wireShark 或 Bro 获取流量包）产出 ssl/x509 日志。
- 日志可提取 certificate.subject / issuer / not_valid_before / not_valid_after 字段。
- 有数据库（MySQL）存证书信息与检测结果；对可疑证书能 curl 访问对应域名。

## 利用步骤

1. 用 Wireshark/Bro 抓流量并生成 x509/ssl 日志。
2. Python 日志解析：解析 Bro 日志头（`#fields`/`#types`，tdelimited），逐行读取并按类型转换字段（datetime/int/float/str），写入 MySQL 的 certinfo_a..p 分表与 subjectrecord/issuerrecord。
3. 证书信息分析器：取 certificate.subject、certificate.issuer、certificate.not_valid_before、certificate.not_valid_after：
   - subject == issuer → 判伪造证书（计数或存库）；
   - 否则按 subject 查库：首次出现→非伪造存库；信息完全一致→非伪造且 occur_time+1；信息不一致→判可疑并回写该证书所有记录为可疑。
4. 可疑证书检测器：从 subject 取公用名 → curl 访问域名 → 比对验证结果与真实证书：验证成功且信息匹配→非伪造；否则→伪造。
5. 输出统计（伪造/非伪造饼图、TOP15 伪造证书颁发者公用名柱状图）与结论。

## PoC

原文给出的核心代码是 Python 的 Bro 日志读取器（助记）：

```python
class BroLogReader():
    def read_log(self, logfile, max_rows=None):
        # 跳过头部直到 #fields，读取字段名/类型（tab 分隔）
        reader = csv.DictReader(fptr, fieldnames=field_names,
                                delimiter='\t', restval='BRO_STOP')
        for _row in itertools.islice(reader, 0, max_rows):
            values = self._cast_dict(_row)   # 类型转换：datetime/int/float/str
            if values: yield values

# 主循环：遍历 logfiledir 下每个日志文件 → for row in RECORDS: test_mysql.mysql_con(row)
```

证书信息表结构（原文 SQL，节选）：

```sql
CREATE TABLE certinfo_a(
  cert_id int(11) not null auto_increment,
  cert_subject varchar(500) not null,
  cert_issuer varchar(500) not null,
  startdate varchar(40) not null,
  expiredate varchar(40) not null,
  occur_time int(11) not null default '1',
  forged int(11),
  primary key(cert_id)
);
-- certinfo_b .. certinfo_p 同结构
CREATE TABLE subjectrecord(cert_subject varchar(500) not null, occur_time int(11) not null, primary key(cert_subject));
CREATE TABLE issuerrecord(cert_issuer varchar(500) not null, occur_time int(11) not null, primary key(cert_issuer));
```

判定流程伪代码（依据图 05/06）：

```text
for row in ssl_x509_records:
    if row.subject == row.issuer:            # 自签名
        mark_forged(row); upsert_by_subject(row)
    else:
        rec = query(subject=row.subject)
        if rec is None:                      # 首次出现
            mark_nonforged(row); store(row)
        elif same(rec, row):                 # issuer、有效期完全匹配
            occur_time += 1
        else:                                # 同 subject 信息不一致
            mark_suspicious(row); mark_all_records(subject, suspicious)
for c in suspicious:
    cn = extract_common_name(c.subject)
    real = curl_fetch_cert(cn)               # 提取验证结果与真实证书信息
    if verify_ok(real) and match(c, real): nonforged(c)
    else: forged(c)
```

## 变体与关联

- X.509 证书生成指纹检测：[[defense-detection-ja4x-x509-cert-generation-fingerprint]]
- TLS 指纹：[[defense-detection-ja3-tls-fingerprint-suricata]]、[[defense-detection-ja3-ja3s-paired-tls-fingerprint]]、[[defense-detection-jarm-active-tls-fingerprint-algorithm]]
- 中间人/TLS 检测：[[defense-detection-tls-mitm-offload-cobaltstrike-beacon-suricata]]
- 证书公钥替换类协议问题：[[crypto-protocol-public-key-substitution-unbound-cert]]
- 变体：也可不做 curl 回源，改用 CT 日志、OCSP/CRL、certificate pinning 结果或与证书透明度/历史证书库比对；按 subject 归类做频次异常统计（原文 subjectrecord/issuerrecord）。

## 检测与防御

- 不要“自签即伪造”一刀切：内网自签 CA/自签名根证书会造成大量误报（原文 23.67% 伪造中根证书占 17.74%），应先建立组织信任证书白名单。
- 对可疑证书除 curl 回源外，结合证书透明度（CT）、OCSP/CRL、指纹固定（HPKP/pinning）与历史证书比对多信号判断。
- 用户侧：HTTPS 证书告警/“连接不是私密连接”时不要继续填敏感信息；网站重复要求装证书要警惕 MITM。
- 部署侧：HSTS、证书 pinning、安全的 CA 信任存储；监控同 subject 的证书变更。

## 边界

- 原文的检测逻辑是基于日志的启发式判定（自签 + 同 subject 一致性 + curl 回源），对“自签证书”与“首次出现的非自签证书”都直接判非伪造/伪造，存在漏报/误报；原文测试集标注了 40 万条流量、23.67% 伪造，但未给精确率/召回率。
- 可疑证书检测依赖 curl 能访问域名并拿到真实证书（网络可达、目标站点在线）。
