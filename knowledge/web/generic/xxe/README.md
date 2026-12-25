# XXE

## 这层是什么

XML 外部实体、盲 XXE、OOB 与绕过。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache Batik < 1.9 解析恶意 SVG XXE（CVE-2017-5662）：SAXSVGDocumentFactory→SAXDocumentFactory.createDocument 的 SAX XMLReader 未禁 DOCTYPE/外部实体，resolveEntity 只拦内置 PUBLIC DTD、publicId 为 null（纯 SYSTEM DOCTYPE）时返回 null 放行解析器抓取任意外部 URL](web-generic-xxe-apache-batik-cve-2017-5662-svg-saxdocumentfactory-xxe.md) | verified | high | 2026-12-21 |
| [Apache CloudStack CVE-2022-35741 SAML 登录接口 XXE：saml2.enabled 下 command=samlsso 的 SAMLResponse 在验签前解析外部实体](web-generic-xxe-cloudstack-cve-2022-35741-saml-samlsso.md) | verified | high | 2026-11-15 |
| [Apache FOP ≤2.1 XSLT 渲染 XXE（CVE-2017-5661）：FopServlet 的 xml/xslt 参数（renderXML）与嵌入 API 把输入 XML 交给 TransformerFactory（JDK XSLTC TransformerImpl）的 getDTM→XMLReader.parse，未禁 DOCTYPE/外部实体，外部实体可 OOB 外带](web-generic-xxe-apache-fop-cve-2017-5661-xml-fo-transformer-xxe.md) | verified | high | 2026-12-21 |
| [Apache NiFi CVE-2017-12623 模板上传 XXE：POST nifi-api/process-groups/{id}/templates/upload 的 multipart template 字段经 JAXB Unmarshaller（StreamSource→XMLReader.parse）解析，SAXConnector 未设 XXE 防护，外部实体可 OOB/读文件](web-generic-xxe-nifi-cve-2017-12623-template-upload-jaxb-unmarshaller.md) | verified | high | 2026-12-21 |
| [Apache Tika PDF XFA 解析 XXE：extractAcroFormContent 默认开启触发外部实体（CVE-2025-66516）](web-generic-xxe-apache-tika-pdf-xfa-extractacroform.md) | verified | high | 2026-11-05 |
| [Artery ERP richclient.openForm 未授权 XXE：FormService 用 SAXReader 解析外部 XML 实体](web-generic-xxe-artery-erp-richclient-openform.md) | verified | high | 2026-11-07 |
| [AxisServlet SOAP 入口 XXE：web.xml 的 AxisServlet 映射（/servlet/AxisServlet、*.jws、/services/*）即 XML 解析面，外部 DTD + FTP 外带文件](web-generic-xxe-axis-servlet-soap-endpoint-ftp-oob.md) | verified | medium | 2026-12-14 |
| [Axway SecureTransport 5.x /api/v1.0/myself/resetPassword 未授权盲 XXE：login.js 前端拼 XML、Referer: localhost 绕白名单，JAXB/SAX 错误信息确认实体解析后走盲 SSRF 与本地 DTD 复用](web-generic-xxe-axway-securetransport-resetpassword-blind-xxe.md) | verified | medium | 2026-12-15 |
| [crmeb_java 未认证微信回调 /api/public/wechat/message/webHook：XmlUtil 用 SAXReader 默认配置解析请求体触发 XXE](web-generic-xxe-crmeb-java-wechat-webhook-saxreader.md) | verified | medium | 2026-12-11 |
| [CVE-2018-1259 Spring Data Commons XmlBeamHttpMessageConverter XXE：XBProjector 用默认 DefaultXMLFactoriesConfig 未禁 DOCTYPE/外部实体，POST application/xml 投影绑定即读任意文件](web-generic-xxe-cve-2018-1259-spring-data-xmlbeam-http-message-converter.md) | verified | high | 2026-12-21 |
| [data:text/xml;base64 上传包装 XXE：外部 DTD 参数实体把文件拼进 HTTP 请求外带](web-generic-xxe-data-uri-upload-external-dtd-oob.md) | verified | medium | 2026-11-07 |
| [DOCX XXE 绕过 document.xml 关键字检测：在 docProps/app.xml 的 Pages 字段注入实体，经预览/转 PDF 页码回显读文件](web-generic-xxe-docx-appxml-pages-entity-page-number-echo.md) | verified | medium | 2026-11-15 |
| [dom4j DocumentHelper.parseText 解析请求 XML：XMLUtil.parseModXmlStr 有回显 XXE 文件读取](web-generic-xxe-dom4j-parsemodxmlstr-inband-read.md) | verified | medium | 2026-11-05 |
| [Flask + lxml XMLParser(load_dtd/resolve_entities) 解析用户 xml 参数：外部实体 file:// 有回显读取](web-generic-xxe-flask-lxml-loaddtd-resolve-entities-file-read.md) | verified | high | 2026-12-11 |
| [GeoServer WMS GetMap SLD 解析 XXE：SLDXmlRequestReader 传 null EntityResolver（CVE-2025-58360）](web-generic-xxe-geoserver-wms-getmap-sld.md) | verified | medium | 2026-11-05 |
| [Java JAXB/EclipseLink 盲 XXE 报错 oracle：JSON 接口改 Content-Type 为 application/xml 触发 XML 解析，按 UnmarshalException 内层异常文本做 http/https/ftp 端口扫描与文件存在性判定](web-generic-xxe-java-jaxb-eclipselink-error-oracle-portscan.md) | verified | high | 2026-12-22 |
| [Java XML 解析器默认允许外部实体导致有回显文件读取](web-generic-xxe-inband-file-read-default-insecure.md) | verified | high | 2026-11-05 |
| [Java XXE 代码审计：七类 XML 解析器 API 的未加固 sink 识别与 setFeature 三件套修复](web-generic-xxe-java-parser-api-audit-seven-sinks.md) | verified | high | 2026-11-16 |
| [Java XXE 无外网打本地 DTD：jar: 协议读取 JAR 内 DTD，重定义可注入实体并借 JBoss 报错回显读取本地文件](web-generic-xxe-java-jar-local-dtd-error-based-file-read.md) | verified | high | 2026-11-17 |
| [Java XXE 用 jar:http 协议把远程文件落成目标 jar_cache 临时文件：无上传点时的载荷投递与二次解析](web-generic-xxe-java-jar-protocol-remote-file-cache-staging.md) | verified | high | 2026-11-14 |
| [Java XXE 用 netdoc/file 协议读取文件并列举目录](web-generic-xxe-java-netdoc-file-directory-listing.md) | verified | high | 2026-11-09 |
| [Java XXE 盲外带选 FTP：HTTP handler 拒绝 URL 换行，FTP 受 JDK 版本限制且匿名登录泄露 Java 版本](web-generic-xxe-java-ftp-oob-jdk-version.md) | verified | medium | 2026-11-09 |
| [Java 参数注解 @XBRead 把请求参数当 XML 解析并回显：DOCTYPE 外部实体读 file:///flag、file:/// 列目录找 flag 文件名](web-generic-xxe-java-xbread-param-annotation-xml-body-xxe.md) | verified | medium | 2026-12-19 |
| [Jelly 危险标签黑名单用同一份 XML 做校验：check 阶段 DocumentBuilderFactory 未禁 DTD，XXE 在校验时先行触发并 OOB 外带文件](web-generic-xxe-jelly-blacklist-check-documentbuilderfactory-parse.md) | verified | medium | 2026-11-09 |
| [JHSoft OA AddressImportPub.aspx 未加固 XmlDocument.LoadXml：DNSLog 外带验证 XXE](web-generic-xxe-jhsoft-addressimportpub-loadxml-dnslog.md) | verified | high | 2026-11-07 |
| [JSON API 端点实际解析 XML 的 XXE 当 SSRF：外部实体 SYSTEM 指向 http://127.0.0.1:4/index.php?page=http://attacker/shell，借服务器本机请求触发 page 参数的远程文件包含拿到 shell](web-generic-xxe-entity-ssrf-trigger-internal-rfi-rce.md) | verified | medium | 2026-12-20 |
| [JSON 接口改 Content-Type 为 application/xml 触发 XML 解析：file:// 受限的盲 XXE 用本地 DTD（docbookx.dtd/ISOamso）报错回显读文件](web-generic-xxe-json-content-type-switch-local-dtd-docbookx-error-read.md) | verified | high | 2026-12-15 |
| [LangChain HTMLSectionSplitter 的 xslt_path 可控导致 XSLT document() XXE 任意文件读取（CVE-2025-6985）](web-generic-xxe-langchain-htmlsectionsplitter-xslt-document-file-read.md) | verified | high | 2026-11-06 |
| [libvips/thumbor 处理 SVG 时 XInclude href=".?../../" 的 URL 解析器分歧：绕过路径限制读任意本地文件（CVE-2023-38633）](web-generic-xxe-libvips-svg-xinclude-dot-query-parser-differential.md) | verified | high | 2026-12-10 |
| [lxml 解析可被属性污染写入的配置 XML：外部实体读文件（UTF-16BE 绕值级过滤）](web-generic-xxe-lxml-config-xml-pollution.md) | draft | medium | 2026-11-08 |
| [MetaCRM /services/ws CXF SOAP 服务 commonCheckServ 嵌套 XML XXE（盲外带）](web-generic-xxe-crm-cxf-soap-dom4j-nested-xml.md) | verified | high | 2026-11-07 |
| [MetInfo 6.0.0 支付异步通知 pay.class.php 对 HTTP_RAW_POST_DATA simplexml_load_string 未禁外部实体导致 XXE（6.1.0 删除）](web-generic-xxe-metinfo-600-pay-donotify-rawpost-oob.md) | verified | high | 2026-12-14 |
| [Nacos-spring-context DefaultXmlConfigParse 未加固 DocumentBuilderFactory 导致配置 XML XXE](web-java-xxe-nacos-spring-context-config-parse.md) | verified | medium | 2026-11-05 |
| [OFCMS 后台报表导出 expReport 的 j 参数拼 jrxml 路径：JasperReports 编译可控 .jrxml 触发 XXE（配合目录穿越写文件）](web-generic-xxe-ofcms-expreport-jasper-jrxml-xxe.md) | verified | high | 2026-12-12 |
| [OOXML/容器格式上传 XXE：docx/xlsx/pptx/odt/zip/PDF 内嵌 XML 部件被服务端解析时触发外部实体](web-generic-xxe-ooxml-container-upload.md) | verified | medium | 2026-11-08 |
| [PeopleSoft PSIGW XXE：HttpListeningConnector 与 PeopleSoftServiceListeningConnector 解析外部实体](web-generic-xxe-peoplesoft-psigw-listening-connectors.md) | verified | medium | 2026-11-18 |
| [PHP libxml XXE：显式 LIBXML_NOENT 开启外部实体后，用 SYSTEM 实体回显读取源码与系统文件（php://filter base64 / file://）](web-generic-xxe-php-libxml-noent-inband-file-read.md) | verified | high | 2026-11-14 |
| [PHP 原生类 SimpleXMLElement XXE：dataIsURL=true 时构造参数被当 URL 加载攻击者 DTD 并 OOB 外带](web-php-native-class-simplexml-xxe-datalisurl.md) | verified | high | 2026-11-11 |
| [Python lxml 默认 XMLParser 即 XXE：etree.parse/objectify.parse(filename) 与 objectify.fromstring 不传 resolve_entities=False 时，内部 DTD 的外部实体 SYSTEM file:// 被展开读文件；修复 XMLParser(resolve_entities=False)（objectify 属性访问会受影响）或换 expat](web-generic-xxe-python-lxml-default-xmlparser-objectify-etree-file-read.md) | verified | high | 2026-12-21 |
| [scms build20190722 微信公众号接口 simplexml_load_string 解析 php://input：signature 非空且 echostr 为空时盲 XXE，外部 DTD 经 php://filter Base64 外带源码](web-generic-xxe-scms-weixin-simplexml-oob.md) | verified | high | 2026-11-17 |
| [SOAP 参数内嵌 XML 二次解析：JDOM SAXBuilder 未禁 DTD 导致 OOB XXE](web-generic-xxe-soap-parameter-nested-xml-saxbuilder-oob.md) | draft | medium | 2026-11-08 |
| [sobey-mchEditor AITaskBack 未授权 XXE：请求体直接交给 DocumentBuilderFactory 解析](web-generic-xxe-sobey-mcheditor-aitaskback-documentbuilderfactory.md) | verified | high | 2026-11-07 |
| [SVG 图片上传 XXE：image/svg+xml 解析外部实体读取任意文件](web-generic-xxe-svg-upload-inband-file-read.md) | verified | high | 2026-11-05 |
| [Ucum-java 的 DTD 未禁用导致 XXE：UcumEssenceService 构造参数与 XmlUtils.parseDOM 直接把外部 XML 流交给未配置的 DocumentBuilderFactory，可带内回显或打内网 HTTP](web-java-component-ucum-xmlutils-documentbuilderfactory-xxe.md) | verified | high | 2026-11-08 |
| [WAF 阻断出站与 DNS 的盲 XXE：用同源存储型 GET 端点做回显外带，php://filter/data:// 内联外部 DTD 读文件](web-generic-xxe-waf-no-egress-internal-storage-endpoint-oob.md) | verified | medium | 2026-12-15 |
| [Windows 事件查看器「Import Custom View」的 XML 解析器未禁外部实体：外部 DTD 参数实体把本地文件（win.ini）拼进 HTTP GET 路径外带（CVE-2019-0948）](web-generic-xxe-msc-eventviewer-customview-import-oob-file-exfil.md) | verified | medium | 2026-12-15 |
| [Windows 远程协助邀请文件 XXE（CVE-2018-0878）：.msrcincident 外部实体指向 UNC 共享，触发 SMB 认证由 Responder 捕获 Net-NTLMv2 hash](web-generic-xxe-remote-assistance-invitation-unc-responder-netntlmv2.md) | verified | medium | 2026-12-20 |
| [WordPress 4.7–5.7 + PHP 8 媒体库 ID3 iXML 盲 XXE：上传构造 RIFF 音频触发 LIBXML_NOENT，外部 DTD 外带 wp-config.php](web-generic-xxe-wordpress-id3-ixml-media-upload-php8-oob.md) | verified | high | 2026-11-17 |
| [XInclude 注入读取本地文件：控制不了 DOCTYPE 时在数据值内引入 xi:include 命名空间](web-generic-xxe-xinclude-file-read-hidden-surface.md) | verified | high | 2026-11-12 |
| [XML 上传点 XXE 过滤绕过：UTF-16BE 编码隐藏 DOCTYPE 并读取 SSH 私钥](web-generic-xxe-utf16be-encoding-filter-bypass.md) | verified | high | 2026-11-05 |
| [XSLT document() 函数读本地 XML 文件与 SSRF 端口扫描：注入样式表用 copy-of(document('C:\...')) 回显文件，用 document('http://内网IP:端口') 探测服务](web-generic-xxe-xslt-document-function-file-read-ssrf-port-scan.md) | verified | high | 2026-12-22 |
| [XSLT 服务端注入中的 XXE：在注入的样式表里放 DOCTYPE 外部实体，file:// 有回显读文件、http:// 按解析错误差异探测内网端口](web-generic-xxe-xslt-stylesheet-external-entity-file-read-port-scan.md) | verified | high | 2026-12-22 |
| [XXE + expect:// 包装器：PHP expect 扩展把外部实体解析升级为命令执行](web-generic-xxe-expect-wrapper-command-execution.md) | verified | medium | 2026-11-09 |
| [XXE + php://filter 双 Base64 链：SSRF 内网 LFI 读取源码与 flag](web-generic-xxe-php-filter-ssrf-internal-lfi-chain.md) | verified | high | 2026-11-06 |
| [XXE WAF 绕过：同一文档混用两种编码，利用 Java 与 libxml2 切换字符集的时机差制造解析器分歧](web-generic-xxe-waf-mixed-encoding-parser-differential-bypass.md) | verified | medium | 2026-12-18 |
| [XXE WAF 绕过：在 <?xml 声明内插入大量空白，把 DOCTYPE/实体推出只解析文档开头的 WAF 检测窗口](web-generic-xxe-waf-prolog-whitespace-padding-bypass.md) | verified | medium | 2026-12-18 |
| [XXE WAF 绕过：实体声明藏进外部 DTD（XXE inside XXE），WAF 不取链接文件只看到未定义实体](web-generic-xxe-waf-external-dtd-unknown-entity-bypass.md) | verified | medium | 2026-12-18 |
| [XXE WAF 绕过：用 UTF-16／UTF-32 多种字节序／EBCDIC 等奇异编码打乱特征串，绕过单字符集正则与编码支持不全的 WAF 解析器](web-generic-xxe-waf-exotic-encoding-bypass.md) | verified | medium | 2026-12-18 |
| [XXE 关键字绕过：把 SYSTEM 的 file:// / http:// 目标塞进 data:// base64 外部参数实体](web-generic-xxe-data-uri-base64-hide-system-uri.md) | verified | medium | 2026-11-08 |
| [XXE 外部实体 + php://filter base64 编码内网 HTTP 响应：遍历网段探测存活主机并回显 HTTP 内容](web-generic-xxe-php-filter-base64-intranet-host-discovery.md) | verified | medium | 2026-12-19 |
| [XXE 外部实体探测内网端口：按 Connection refused 与响应内容差异判断端口开放](web-generic-xxe-external-entity-internal-port-scan.md) | verified | high | 2026-12-14 |
| [XXE 外部实体经 Java ftp:// URL 用户信息 CRLF 注入打进 SMTP 25 端口：伪造可信发件人投递任意邮件（钓鱼）](web-generic-xxe-java-ftp-url-crlf-smtp-injection.md) | verified | medium | 2026-12-19 |
| [XXE 的 SYSTEM URI 塞不下含空格/XML 的载荷（libxml 解析器报 invalid URL）时：攻击者服务器回 302 Location 把载荷拼进目标 URL，libxml HTTP 客户端自动跟随重定向且不校验 Location → 把 XML 载荷随请求送进内网服务](web-generic-xxe-system-uri-invalid-302-location-payload-redirect.md) | verified | high | 2026-12-20 |
| [XXE 读含特殊字符文件：CDATA 实体包裹 + 外部 DTD 拼接 %start;%goodies;%end;](web-generic-xxe-cdata-parameter-entity-wrap.md) | verified | high | 2026-11-09 |
| [Zimbra XMPP（zimbra-chat）流式 XML 握手前 XXE（CVE-2018-20160）：初始 stream 的 DOCTYPE 外部实体生效，FTP 带外外带或 S2S to 属性回显带内读文件](web-generic-xxe-zimbra-xmpp-stream-handshake-cve-2018-20160.md) | verified | high | 2026-12-16 |
| [万户OA WeiXin!callback.action XXE：XMLParse.extract 未禁用外部实体，签名校验前解析](web-generic-xxe-whir-ezoffice-weixin-callback-xmlparse.md) | verified | high | 2026-11-07 |
| [东胜物流 UpdateCustomMainfast 未加固 XmlDocument.LoadXml 导致 XXE 文件读取](web-generic-xxe-dongsheng-logistics-custommainfast-loadxml.md) | verified | low | 2026-11-06 |
| [出网被阻断的盲 XXE：借内网 Atlassian OAuth icon-uri（consumerUri）SSRF 端点代取外部 evil.xml，恢复外部 DTD 加载](web-generic-xxe-no-egress-internal-ssrf-dtd-proxy.md) | verified | medium | 2026-12-19 |
| [反射 XML 注释注入 XXE 驱动内网服务 SSRF 并二次读取文件](web-generic-xxe-reflected-xml-ssrf-internal-service.md) | verified | high | 2026-11-05 |
| [商业 Java 展现框架 RPC 处理链：查询串 __rpc=true 进入 doRPCFilter 后，请求参数 __xml 前置 XML 声明交 XmlBuilder.buildDocument 解析，未禁外部实体构成 XXE](web-generic-xxe-java-web-framework-rpc-xml-param-xxe.md) | verified | medium | 2026-12-21 |
| [微信支付 Java SDK WXPayUtil.xmlToMap 未禁外部实体解析回调 XML：DocumentBuilder.parse 直读 file:// 与 netdoc 本地文件](web-generic-xxe-wxpay-sdk-xmltomap-documentbuilder-parse.md) | verified | high | 2026-12-19 |
| [无外网盲 XXE：重定义目标本地 DTD 参数实体并借报错回显读取文件](web-generic-xxe-local-dtd-error-based.md) | verified | medium | 2026-11-09 |
| [普元 EOS .biz.ajax 的 __ajaxParam 参数 XmlUtil 解析 XXE](web-generic-xxe-eos-bizajax-ajaxparam-xmlparse.md) | verified | high | 2026-11-12 |
| [未授权 REST XML 聚合端点 + 旧版 libxml（<2.9）默认加载外部实体：DOMDocument::loadXML 未禁用 entity loader，外部参数实体 %dtd SYSTEM 触发回连/SSRF（Axentra HipServ NAS / NetGear Stora 等）](web-generic-xxe-rest-aggregator-loadxml-libxml-old-external-entity-ssrf.md) | verified | high | 2026-12-20 |
| [未授权 SAML ACS 在签名校验前解析 XML 触发 XXE OOB](web-generic-xxe-saml-acs-parse-before-signature.md) | verified | high | 2026-11-05 |
| [未知端点的盲 XXE 入口判定：按 Content-Type 差分提交（无类型/JSON 返回空、application/xml 返回 XML OK）确认 XML 解析器](web-generic-xxe-xml-endpoint-content-type-probe.md) | verified | medium | 2026-12-21 |
| [电商卖家门户 XLSX 批量上传 XXE 回显链：解压 xl/worksheets/sheet1.xml 注入 DOCTYPE/ENTITY file:// 实体并替换单元格为 &body;，上传后重新下载生成的 Excel 在该单元格内回显 /etc/passwd](web-generic-xxe-xlsx-bulk-upload-sheet-entity-cell-roundtrip.md) | verified | medium | 2026-12-15 |
| [盲 XXE FTP 外带：把文件实体塞进 ftp:// URL 的 userinfo，FTP 客户端发出 USER <文件内容>，自建 FTP（xxe-ftp-server.rb）打印即得数据](web-generic-xxe-ftp-userinfo-user-command-oob-exfil.md) | verified | medium | 2026-12-21 |
| [盲 XXE 外带绕出站端口限制：仅 443 放行时把 HTTP/FTP 外带服务改挂 443，HTTP 查询串只出第一行、FTP 协议处理器按行发命令一次带全文件](web-generic-xxe-oob-egress-port-443-ftp-multiline-exfil.md) | verified | medium | 2026-12-18 |
| [盲 XXE 外部实体 ftp:// 回连泄露目标内网 IP 与网段：Java FTP 客户端 EPSV 应答不匹配回退主动模式发 EPRT |1|<内网IP>|<端口>|，PASS 顺带泄露 JDK 版本](web-generic-xxe-ftp-oob-eprt-internal-ip-disclosure.md) | verified | medium | 2026-12-22 |
| [盲 XXE 报错回显整份文件：外部 DTD 把文件内容嵌入实体 SYSTEM 标识符，Java 解析器 no protocol/unknown protocol 错误带出（冒号前缀绕过）](web-generic-xxe-system-id-protocol-error-file-exfil.md) | verified | high | 2026-12-19 |
| [盲 XXE 的 OOB 外带](web-generic-xxe-oob-exfil.md) | verified | high | 2026-11-17 |
| [盲 XXE 错误消息 oracle：file:// 判文件存在、http:// 探内网端口与服务、错误文本回显协议名（Java SAX 解析器）](web-generic-xxe-java-sax-error-message-oracle.md) | verified | high | 2026-12-19 |
| [豆信 v4.04 微信支付异步通知 /Data/notify.php 用 file_get_contents('php://input') + simplexml_load_string：未禁用外部实体，未授权请求体 XXE](web-generic-xxe-douxin-v404-wechat-notify-simplexml-php-input.md) | verified | medium | 2026-12-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
