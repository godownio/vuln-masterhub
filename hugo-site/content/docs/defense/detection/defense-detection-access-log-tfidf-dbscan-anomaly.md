---
id: defense-detection-access-log-tfidf-dbscan-anomaly
title: 访问日志无监督聚类异常请求检测：URL 泛化 + TF-IDF + DBSCAN 噪声点识别扫描/后门请求，随机参数与低访问量页面造成误报
type: scenario
domain: defense
path: defense/detection
technique: access-log-url-generalization-tfidf-dbscan-noise-anomaly-detection
tags:
- detection
- access-log
- machine-learning
- dbscan
- tfidf
- clustering
- anomaly-detection
- scanner-detection
- url-normalization
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1278
  verified_at: '2026-12-14T23:29:51+08:00'
  notes: 已对照原文与19张图核对：URL 泛化(中文→cn/数字→5/特殊字符→_)、/→index.php、静态资源→static、TF-IDF 向量化、kann 扫描 K 求 eps/minpts（K=331 时 eps≈0.47, minpts≈4.93）、DBSCAN 噪声 -1 检出目录扫描/nikto/后门探测及随机参数( hid、img_<hash> )与低频页面误报均与原文一致；已修正原文“若报50条异常…剩约5条”的假设性表述。检测实践类文章无版本，未设置 affected_versions。
url: /docs/defense/detection/defense-detection-access-log-tfidf-dbscan-anomaly/
draft: false
kb_aliases:
- 访问日志聚类异常检测
- URL 泛化 TF-IDF DBSCAN
- DBSCAN 噪声点发现扫描器
- 无监督日志异常请求检测
- 基于业务模型的异常访问检测
---

## 一句话结论

把访问日志中的 URL 路径与参数做泛化（中文→`cn`、连续数字→`5`、特殊字符→`_`，静态资源归为 `static`），用 TF-IDF 向量化后跑 DBSCAN，以噪声标签 `-1` 作为异常候选；在约 480 万条博客日志上可检出目录爆破、nikto 扫描与后门/漏洞探测请求，但服务端随机化参数与低访问量的正常页面会大量落入 `-1`，必须配合白名单/人工复核，否则误报很高。

## 原理

- **正常请求相似、异常各自成噪声**：业务访问按功能形成密集簇；扫描器/攻击请求的 URL 与任何簇的密度都不足，DBSCAN 会把它们标记为噪声 `-1`。
- **只保留 URL 特征**：忽略 GET/POST 与状态码，因为 SQL 注入/XSS 等攻击无论方法/状态码如何，异常本质不变；核心是 path 与 params。
- **URL 泛化合并同类**：`/`→`index.php`；图片/js/css 等静态后缀统一为 `static` 并清空参数；中文字符统一为 `cn`（避免不同汉字在词袋里差异过大）；连续数字统一为 `5`（`id=1` 与 `id=123` 同类）；非字母数字下划线统一为 `_` 便于分词；合并多余 `/`。
- **TF-IDF 词袋**：根据词频与文档频率给泛化后的字符串加权，比单纯按词典位置编码更能压低全站高频词的影响；每个请求变成固定维度向量。
- **DBSCAN 而非 k-means**：k-means 需预先指定簇数，真实业务无法确定功能数量；DBSCAN 按密度聚类，可发现任意形状簇并天然输出噪声点。
- **参数自动搜索**：用 K-平均最近邻（kann）随 K 计算 `eps/minpts`，并以密度阈值 `Density = MinPts / (π·Eps²)` 判断；原论文结论是簇数正确前提下密度阈值越小聚类效果越好，因此扫描 K 找到 Density 的临界点作为参数（原文 K=331 时 `eps≈0.47`、`minpts≈4.92`）。
- **为什么误报**：`token`、`hid`、`img_<hash>` 等随机化参数每次值不同，样本稀疏，独成噪声；后台等只有管理员访问的低频正常页面密度不够，也被标为 `-1`；原文称若报了 50 条异常，用白名单过滤随机化参数后可能只剩约 5 条。
- **只能离线批处理**：DBSCAN 没有对新增样本的归类能力，文章定位为每日定时对某时间段日志跑一遍，而非实时 WAF。

## 触发条件

- 能导出目标站点访问日志，且日志包含可解析的 URL 字段（原文 800MB、约 480 万条，来自 CDN 日志）。
- 业务访问存在稳定的功能分布，攻击/扫描流量与正常簇在向量空间上密度差异明显。
- 接受离线批处理并有人工复核 `-1` 标签的流程；否则误报会淹没结果。

## 利用步骤

1. 导出访问日志，按列定位 URL；`urlparse` 后 `unquote` 查询串，再用 `parse_qs` 取参数键值。
2. 特殊处理：`url == '/'` → `index.php`；以 `png/jpg/js/css/...` 结尾 → `static` 且参数置空；去掉首尾 `/`。
3. 泛化：中文字符（`一-龥`）→ `cn`；连续数字 `\d+` → `5`；非 `[A-Za-z0-9_]` 字符→ `_`；合并 `//`→`/`。
4. 用 TF-IDF 把 `path + ' ' + params` 转成向量矩阵。
5. 用 K-平均最近邻对 K 扫描计算 `eps/minpts` 与 `Density`，取 Density 临界点的参数；再用 DBSCAN 聚类。
6. 导出簇数与日志标签；`-1` 为异常候选，按 IP、UA、路径、时间复核：
   - 目录爆破：大量不存在路径/404 的短时间访问；
   - nikto：`/environment.cgi`、`/ezmlm-browse`、`/formmail.cgi` 等扫描特征路径与特征 UA；
   - 后门/漏洞探测：`plus/90sec.php`、`utility/convert/data/config.inc.php`、`admin.php?module=action&param=...eval($_POST...)` 等。
7. 对随机化参数建立白名单（或按参数名剔除高熵值）后再复核；可用 t-SNE 降维查看噪声分布，验证误报来源。

## PoC

原文代码为截图，无完整可运行脚本；核心逻辑（据图 05-09、11）：

```python
import re, string, urllib.parse

legal = string.digits + string.ascii_uppercase + string.ascii_lowercase + '_'
def solve(data):
    data = urllib.parse.unquote(str(data))
    data = re.sub(u'[一-龥]+', 'cn', data)   # 中文 -> cn
    data = re.sub(r'\d+', '5', data)                  # 数字 -> 5
    out = ''.join(c if c in legal else '_' for c in data)  # 特殊字符 -> _
    return out.replace('//', '/')

def url_test(url, params):
    if url == '/':
        return 'index.php', ''
    if url.endswith(('png', 'jpg', 'js', 'css', 'gif')):
        return 'static', ''
    return solve(url.strip('/')), solve(' '.join(' '.join(kv) for kv in params.items()))

# 之后：TfidfVectorizer 向量化 -> DBSCAN(eps, minpts).fit_predict(X)
# 参数：kann(K) 得 eps/minpts，Density = minpts / (pi * eps**2)，取临界点
```

`cluster.labels_ == -1` 即噪声/异常候选。

## 变体与关联

- 与规则检测互补：正则规则（如 [[defense-detection-logstash-nginx-sqli-tagging]]）只能命中已知 payload，聚类用于发现未知/变种与扫描行为，但误报更高。
- 与 [[pentest-recon-response-similarity-bag-of-words-cosine-sqli-idor-soft404]] 的 BoW 相似度思路同属“请求文本向量化 + 相似度/密度”方法，目标相反（该卡用于攻击者判断软 404/差异响应）。
- 变体：随机参数白名单、按参数名剔除高熵值、按业务分区分别聚类、把 `-1` 交给人工/告警平台复核；若要在线检测，可用已训练簇的最近距离或分类器对新增请求打分。

## 检测与防御

- 该方法自身用于检测：每日离线运行，输出异常候选与簇统计；对 `-1` 做白名单（随机 token、后台低频页面）与人工复核后再告警，避免直接替代 WAF。
- 检测结果可与 IP/UA 信誉、请求频率、状态码、referer 等联合加权；扫描器通常表现为同一来源短时间大量不同路径。
- 防守侧加固：静态资源与动态路径分离、避免在 URL 中放高熵随机参数（或将其统一到固定参数名），能显著降低聚类误报；对已知扫描特征路径直接规则命中。
