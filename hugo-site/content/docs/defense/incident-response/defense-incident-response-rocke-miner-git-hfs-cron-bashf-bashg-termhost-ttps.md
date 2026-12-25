---
id: defense-incident-response-rocke-miner-git-hfs-cron-bashf-bashg-termhost-ttps
title: Rocke 挖矿团伙 TTP 速查：Struts2/WebLogic CVE-2017-10271/ColdFusion CVE-2017-3066 入侵 → cron 下载 logo.jpg（实为 shell 脚本）→ Git 仓库与开放 HFS 托管 bashf/bashg（XMR-stak/XMRig 变种，按架构存为 java、h32/h64 调用）→ a7 竞品查杀 → TermsHost.exe 注入 notepad.exe + 开始菜单 .ur → 假 Flash/Chrome 更新页与隐藏 iframe 挖矿
type: scenario
domain: defense
path: defense/incident-response
technique: rocke-miner-git-hfs-cron-logo-jpg-bashf-bashg-termhost-ttps
tags:
- defense
- incident-response
- linux
- windows
- mining
- monero
- cron
- git
- hfs
- ttps
- persistence
- social-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:12:49+08:00'
  notes: 已对照原文与配图 01-09 核对：入口漏洞（Struts2/WebLogic CVE-2017-10271/ColdFusion CVE-2017-3066）、cron logo.jpg 驻留→java/h32/h64、HFS 文件清单、bashf/bashg 与 lowerv2/rootv2/r88/bashg 关系、XMRig/XMR-stak 配置与 MinerGate 池、a7 片段（图 03）、0720/3307.bin 硬编码密码（图 02）、TermsHost.exe 注入 notepad 与开始菜单 UPX 文件、假 Flash/Chrome 更新页与 commands.js 隐藏 iframe 均与原文一致；IOC 域名已用 [.] 去活（本次补修触发条件中 3389.space 与 PoC 中 xmr.pool.minergate.com 两处未去活写法），IP/钱包/个人身份信息未入卡；未运行样本
url: /docs/defense/incident-response/defense-incident-response-rocke-miner-git-hfs-cron-bashf-bashg-termhost-ttps/
draft: false
kb_aliases:
- Rocke 挖矿团伙
- bashf bashg
- logo.jpg 定时任务
- TermsHost.exe
- a7 脚本
- XMR-stak 变种 bashf
- XMRig 变种 bashg
- 隐藏 iframe CryptoNote 挖矿
- 挖矿 TTP 速查
---

## 一句话结论

Rocke 是一个以门罗币挖矿为主要活动的攻击团伙：用 Struts2、WebLogic CVE-2017-10271、ColdFusion CVE-2017-3066 等 Java 反序列化/OGNL 漏洞打入 Linux 服务器与蜜罐后，先用 cron 定时任务从 3389[.]space 下载“logo.jpg”（实为 shell 脚本）实现驻留，再经公开 Git 仓库（Gitee/GitLab/GitHub Pages）与开放 HFS 文件服务器取回按架构选择的 XMR-stak/XMRig 变种 `bashf`/`bashg`（落盘命名 `java`，由 `h32`/`h64` 调用）接入 MinerGate 矿池；配套 a7 脚本杀竞品矿工/卸国产杀软/LD_PRELOAD 隐藏自身，Windows 侧用商业静默挖矿机 TermsHost.exe（注入 notepad.exe、开始菜单 UPX 文件），传播还借 GitHub Pages 托管的假 Flash/Chrome 更新页与 `commands.js` 隐藏 iframe。

## 原理

- **入口**：早期用 Struts2 漏洞打蜜罐（受害蜜罐从 Gitee/GitLab 仓库拉文件）；后续扩展到 Oracle WebLogic CVE-2017-10271 与 Adobe ColdFusion CVE-2017-3066 等 Java 反序列化漏洞；该团伙还扫描 TCP 7001（WebLogic 默认端口）寻找目标。
- **基础设施**：
  - **Git 仓库分发**：Gitee/GitLab 用户页（c-999 后改 c-888、c-18）下相同仓库，含名为 `ss` 的文件夹（16 个文件：ELF、shell 脚本、执行驻留/挖矿的文本动作文件）；后来还有 GitHub Pages 仓库 `sample/`（Xshell、bashd、bashe、config.json、index.html、lowerv2.sh、pools.txt、r88.sh、root.sh、rootv2.sh）。
  - **开放 HFS（HttpFileServer 2.3k）**：端口 10555 列有 0720.bin、3307.bin、a7、bashf、bashg、config.json、lowerv2.sh、pools.txt、r88.sh、rootv2.sh、TermsHost.exe；Struts2 蜜罐被 wget 拉取 0720.bin。
  - **其它域**：3389[.]space 托管 logo.jpg；blog[.]sydwzl[.]cn（与 HFS 同 IP）托管 tar.gz；g2upl4pq6kufc4m[.]tk 作为挖矿机下载的备用域。
  - **矿池**：config.json 是 XMRig 配置、pools.txt 是 XMR-stak 配置，池为 xmr[.]pool[.]MinerGate[.]com:45700，钱包为邮箱形式（“Rocke”名字来源，具体值不入卡）。
- **Linux 驻留与下载链**：
  1. 入侵后安装 cron 定时任务：从 3389[.]space 下载并执行 logo.jpg（实为 shell 脚本）→ 从 Git 仓库下载挖矿可执行文件并保存为 `java`；受害机架构决定下载哪个文件、以及用 `h32` 还是 `h64` 调用 → 对应 XMR-stak 变种 `bashf`、XMRig 变种 `bashg`。
  2. `lowerv2.sh` 与 `rootv2.sh` 内容相同：从 HFS 下载并执行 bashf/bashg，失败则从备用域下载 `XbashY`；`r88.sh` 安装 cron 并尝试下载 lowerv2.sh/rootv2.sh。
  3. `a7`：竞品查杀与自保脚本（详见关联卡）。
- **竞品查杀 a7（要点）**：`/tmp/.a7` 锁防重入；清空含 redis 的 cron 文件；`mv /etc/ld.so.preload /etc/ld.so.pre` 移走竞品 preload rootkit；`chmod -x` 竞品样本；`killall -9`/`pkill -f` 杀 xmr-stak、geth、minerd、stratum、nativesvc、cryptonight 等进程；检测卸载国产杀软；从 GitHub 下载 libprocesshider 用 LD_PRELOAD 隐藏自身（x7）；按 known_hosts 尝试 SSH 横向。
- **ELF 样本 0720.bin/3307.bin**：同大小（84.19KB）相同 ELF，杀软扫描为非恶意；反汇编中逐字节写入硬编码密码 `replacewithyourpassword` 后 memset 清栈，与另一实验室发现的同 IP 样本密码与偏移一致；原文称若 C2 有密码验证指令即可在受害者设备上打开 shell。
- **Windows 侧 TermsHost.exe**：PE32 门罗币挖矿机，商业“Monero Silent Miner”（售价 14 美元，宣称写入开始菜单注册表、空闲才挖矿、注册成 Windows 进程绕防火墙）；配置文件 xmr.txt 同池同钱包，C2 为 sydwzl[.]cn；把代码注入 notepad.exe 后与 MinerGate 池通信；在开始菜单目录创建 UPX 打包的 `dDNLQrsBUE.ur`，与 Cobalt Strike 风格相似、可用来控制受感染系统。
- **社会工程与浏览器挖矿**：GitHub Pages 上的 flash.png 是假 Adobe Flash Player 更新框（REMIND ME LATER / INSTALL 按钮），另有假 Google Chrome 安全更新弹窗与假 APP；`commands.js` 用隐藏 iframe 传播 CloudFront 上的 payload；仓库显示团伙对 CryptoNote 浏览器 JS 挖矿有兴趣，UPX payload 行为与 TermsHost 释放的 .url 相似。
- **归因与关联**：矿池钱包（邮箱形式）与安全社区账号、GitHub 主页归属信息相互印证（本卡不写个人身份信息）；payload 与 Iron 犯罪团伙共享代码基础。

## 触发条件

- 目标为暴露 Java 中间件的 Linux/Windows 服务器（Struts2、WebLogic 7001、ColdFusion），或用户被假更新页面诱导下载。
- 主机可访问外网（Git 托管、HFS、3389[.]space、MinerGate 矿池）。
- 攻击者取得初始命令执行后即可落 cron 与挖矿机。

## 利用步骤

1. 排查 Java 中间件的漏洞入口（Struts2 OGNL、WebLogic 7001、ColdFusion 反序列化）。
2. 检查 `crontab`/`/etc/cron.*` 中下载并执行 `logo.jpg` 一类伪装脚本的条目。
3. 查找名为 `java`/`h32`/`h64`/`bashf`/`bashg`/`XbashY` 的新可执行文件与 config.json/pools.txt。
4. 检查进程与文件：`a7`、`/tmp/.a7`、`/etc/ld.so.preload`、libprocesshider、x7。
5. Windows 主机看 notepad.exe 注入、开始菜单下 UPX 的 `*.ur(l)` 文件、TermsHost.exe、xmr.txt。
6. 封禁 IOC 与矿池域名，清理 cron/样本并加固中间件。

## PoC

无 PoC（威胁情报 TTP 卡）。关键样本配置与 a7 片段（原文截图）：

```text
# config.json (XMRig) / pools.txt (XMR-stak) 共同指向
pool: xmr[.]pool[.]minergate[.]com:45700
wallet: <邮箱形式钱包，即团伙名来源，具体值不入卡>

# 0720.bin/3307.bin 硬编码密码（反汇编逐字节写入后 memset）
"replacewithyourpassword"
```

```bash
# a7 片段（原文图 03）
if [ -f /tmp/.a7 ]; then exit 101; fi
touch /tmp/.a7
for f in /var/spool/cron/* /var/spool/cron/crontabs/* /etc/*crontab /etc/cron.d/*; do
  if grep -i -q redis "$f"; then echo > "$f"; fi
done
if [ -f /etc/ld.so.preload ]; then mv -f /etc/ld.so.preload /etc/ld.so.pre; fi
killall -9 xmr-stak; killall -9 geth; pkill -f stratum; pkill -f cryptonight; pkill -f minerd
```

## 变体与关联

- 竞品查杀脚本单独成卡：[[defense-incident-response-linux-miner-competitor-kill-a7-script-ld-preload-known-hosts]]。
- 同类 Linux 挖矿 TTP 卡：[[defense-incident-response-linux-httpdns-miner-readdir-rootkit-ttps]]、[[defense-incident-response-linux-miner-kswapd0-configrc-perl-authorized-keys]]、[[defense-incident-response-teamtnt-cloud-miner-docker-2375-ttps]]、[[defense-incident-response-rdpminer-rdp-bruteforce-mining-worm-ttps]]。
- 入口漏洞：[[web-java-component-weblogic-cve-2017-10271-xmldecoder-printwriter-jsp-webshell]]、[[web-java-component-weblogic-cve-2017-10271-antsword-filter-memshell]]（ColdFusion CVE-2017-3066 库内暂无卡）。
- 投递方式：[[pentest-c2-github-raw-payload-hosting-commit-attribution]]、[[pentest-initial-access-legit-saas-cdn-malicious-pdf-payload-distribution]]、[[pentest-initial-access-fake-chrome-update-watering-hole]]（假 Chrome 更新水坑页）。
- 进程隐藏：[[pentest-persistence-ld-preload-readdir-file-hiding]]、[[pentest-persistence-linux-ld-so-preload-global]]。
- 变体：同团伙更换 Git 用户名（c-999→c-888 等）/HFS IP/矿池配置；Windows 侧从静默挖矿机扩展到 Cobalt Strike 类控制端。

## 检测与防御

- **检测**：cron 中出现 wget/curl 下载 `.jpg` 并由 sh 执行；名为 `java` 的进程实际是矿工（看 `/proc/<pid>/exe`）；`/etc/ld.so.preload` 被改或被移；大量连接矿池 45700；Git/HFS 域名与 IP 进入黑名单；Windows 上 TermsHost.exe 注入 notepad.exe、开始菜单 `.ur(l)` 落地。
- **防御**：及时修补 Struts2/WebLogic/ColdFusion 反序列化漏洞；禁止 Web 进程访问外网；对 `.jpg` 可执行做检测；浏览器侧限制 JS 挖矿；用户侧对“更新 Flash/Chrome”类下载做培训与白名单。
- **处置**：删除 cron 项与下载的 java/h32/h64/bashf/bashg/XbashY；恢复或删除 ld.so.preload；杀进程；封禁矿池与分发域名。
