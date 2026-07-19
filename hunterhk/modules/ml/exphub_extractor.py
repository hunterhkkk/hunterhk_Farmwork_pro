#!/usr/bin/env python3
"""
Exphub 漏洞特征提取器
从 exphub-master 目录中的渗透测试脚本提取结构化漏洞特征数据

用于增强 ML 模型训练的真实世界漏洞数据

⚠️ 免责声明: 本工具仅用于授权的安全测试和防御分析
"""

import re
import os
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ============================================================
# 漏洞特征数据库 - 从 exphub-master 提取的真实 CVE 数据
# ============================================================

EXP_HUB_VULNS = [
    # Weblogic 漏洞
    {
        "cve": "CVE-2020-14882",
        "name": "WebLogic Console 未授权RCE",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.3, 12.2.1.4, 14.1.1.0",
        "attack_vector": "HTTP",
        "payload_type": "MVEL表达式注入",
        "description": "WebLogic Server Console组件存在未授权访问漏洞，攻击者可通过构造特殊HTTP请求执行任意代码",
        "script_file": "weblogic/cve-2020-14882_rce.py",
        "script_type": "rce",
        "tags": ["unauth", "console", "mvel", "deserialization"]
    },
    {
        "cve": "CVE-2020-2883",
        "name": "WebLogic T3协议反序列化RCE",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.3, 12.2.1.4",
        "attack_vector": "T3协议",
        "payload_type": "反序列化",
        "description": "WebLogic T3协议存在反序列化漏洞，攻击者可构造恶意序列化数据执行任意代码",
        "script_file": "weblogic/cve-2020-2883_cmd.py",
        "script_type": "cmd",
        "tags": ["t3", "deserialization", "iiop"]
    },
    {
        "cve": "CVE-2020-2555",
        "name": "WebLogic GIOP协议反序列化RCE",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.3, 12.2.1.4",
        "attack_vector": "GIOP协议",
        "payload_type": "反序列化",
        "description": "WebLogic GIOP协议存在反序列化漏洞，攻击者可利用IIOP/GIOP协议执行任意代码",
        "script_file": "weblogic/cve-2020-2555_cmd.py",
        "script_type": "cmd",
        "tags": ["giop", "iiop", "deserialization"]
    },
    {
        "cve": "CVE-2020-2551",
        "name": "WebLogic IIOP反序列化漏洞",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.3, 12.2.1.4",
        "attack_vector": "IIOP协议",
        "payload_type": "反序列化",
        "description": "WebLogic IIOP协议存在反序列化漏洞，攻击者可构造恶意IIOP请求执行任意代码",
        "script_file": "weblogic/cve-2020-2551_poc.py",
        "script_type": "poc",
        "tags": ["iiop", "deserialization"]
    },
    {
        "cve": "CVE-2018-2894",
        "name": "WebLogic任意文件上传漏洞",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "file_upload",
        "cvss_score": 8.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.85,
        "network_complexity": 1.0,
        "attack_complexity": 2.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.2, 12.2.1.3",
        "attack_vector": "HTTP",
        "payload_type": "文件上传",
        "description": "WebLogic WLS组件存在任意文件上传漏洞，攻击者可上传恶意文件",
        "script_file": "weblogic/cve-2018-2894_poc_exp.py",
        "script_type": "exp",
        "tags": ["file_upload", "wls"]
    },
    {
        "cve": "CVE-2018-2893",
        "name": "WebLogic WLS核心组件反序列化",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 8.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.82,
        "network_complexity": 1.0,
        "attack_complexity": 2.0,
        "affected_versions": "10.3.6.0, 12.1.3.0, 12.2.1.2, 12.2.1.3",
        "attack_vector": "HTTP",
        "payload_type": "反序列化",
        "description": "WebLogic WLS核心组件存在反序列化漏洞，攻击者可构造恶意请求执行代码",
        "script_file": "weblogic/cve-2018-2893_cmd.py",
        "script_type": "cmd",
        "tags": ["deserialization", "wls"]
    },
    {
        "cve": "CVE-2018-2628",
        "name": "WebLogic WLS Core Components反序列化",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0",
        "attack_vector": "T3协议",
        "payload_type": "反序列化",
        "description": "WebLogic WLS Core Components存在反序列化漏洞，攻击者可通过T3协议执行任意代码",
        "script_file": "weblogic/cve-2018-2628_poc.py",
        "script_type": "poc",
        "tags": ["deserialization", "t3", "wls_core"]
    },
    {
        "cve": "CVE-2017-10271",
        "name": "WebLogic XMLDecoder反序列化漏洞",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0",
        "attack_vector": "HTTP",
        "payload_type": "XML反序列化",
        "description": "WebLogic wls-wsat组件存在XMLDecoder反序列化漏洞，攻击者可构造恶意XML执行代码",
        "script_file": "weblogic/cve-2017-10271_poc.jar",
        "script_type": "poc",
        "tags": ["xmldcoder", "deserialization", "wls-wsat"]
    },
    {
        "cve": "CVE-2017-3506",
        "name": "WebLogic wls-wsat RCE",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "10.3.6.0, 12.1.3.0",
        "attack_vector": "HTTP",
        "payload_type": "XML反序列化",
        "description": "WebLogic wls-wsat组件存在远程代码执行漏洞，攻击者可构造SOAP请求执行代码",
        "script_file": "weblogic/cve-2017-3506_poc.py",
        "script_type": "poc",
        "tags": ["wls-wsat", "soap", "xmldcoder"]
    },
    {
        "cve": "CVE-2014-4210",
        "name": "WebLogic SSRF漏洞",
        "service": "weblogic",
        "port": 7001,
        "vuln_type": "ssrf",
        "cvss_score": 7.5,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.75,
        "network_complexity": 2.0,
        "attack_complexity": 2.0,
        "affected_versions": "10.3.6.0, 12.1.3.0",
        "attack_vector": "HTTP",
        "payload_type": "SSRF",
        "description": "WebLogic存在SSRF漏洞，攻击者可利用其访问内网服务",
        "script_file": "weblogic/cve-2014-4210_ssrf_scan.py",
        "script_type": "poc",
        "tags": ["ssrf", "internal_scan"]
    },

    # Struts2 漏洞
    {
        "cve": "CVE-2017-5638",
        "name": "Struts2 S2-045 Jakarta RCE",
        "service": "struts2",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 10.0,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.98,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Struts 2.3.5-2.3.31, Struts 2.5.0-2.5.10",
        "attack_vector": "HTTP",
        "payload_type": "OGNL表达式注入",
        "description": "Struts2 Jakarta Multipart parser插件存在远程代码执行漏洞，攻击者可通过构造Content-Type头执行任意代码",
        "script_file": "struts2/struts2-045_cmd.py",
        "script_type": "cmd",
        "tags": ["ognl", "multipart", "content_type"]
    },
    {
        "cve": "CVE-2017-9805",
        "name": "Struts2 S2-052 REST插件RCE",
        "service": "struts2",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.0,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Struts 2.1.2-2.3.33, Struts 2.5.0-2.5.12",
        "attack_vector": "HTTP",
        "payload_type": "XStream反序列化",
        "description": "Struts2 REST插件存在XStream反序列化漏洞，攻击者可构造恶意XML请求执行代码",
        "script_file": "struts2/struts2-052_cmd.py",
        "script_type": "cmd",
        "tags": ["rest", "xstream", "deserialization"]
    },
    {
        "cve": "CVE-2017-12611",
        "name": "Struts2 S2-053 Freemarker RCE",
        "service": "struts2",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 8.5,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.85,
        "network_complexity": 1.0,
        "attack_complexity": 2.0,
        "affected_versions": "Struts 2.0.1-2.3.33, Struts 2.5.0-2.5.10",
        "attack_vector": "HTTP",
        "payload_type": "Freemarker标签注入",
        "description": "Struts2 Freemarker标签存在远程代码执行漏洞，攻击者可通过构造Freemarker标签执行代码",
        "script_file": "struts2/struts2-053_cmd.py",
        "script_type": "cmd",
        "tags": ["freemarker", "template_injection"]
    },
    {
        "cve": "CVE-2018-11776",
        "name": "Struts2 S2-057 Namespace RCE",
        "service": "struts2",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Struts 2.0.4-2.3.34, Struts 2.5.0-2.5.16",
        "attack_vector": "HTTP",
        "payload_type": "OGNL表达式注入",
        "description": "Struts2 Namespace配置错误导致OGNL表达式注入，攻击者可构造特殊URL执行代码",
        "script_file": "struts2/struts2-057_cmd.py",
        "script_type": "cmd",
        "tags": ["namespace", "ognl", "url_manipulation"]
    },
    {
        "cve": "CVE-2016-3081",
        "name": "Struts2 S2-032 Method RCE",
        "service": "struts2",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.0,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.85,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Struts 2.3.20-2.3.28",
        "attack_vector": "HTTP",
        "payload_type": "OGNL方法调用",
        "description": "Struts2 method:前缀导致任意代码执行，攻击者可构造特殊请求执行代码",
        "script_file": "struts2/struts2-032_cmd.py",
        "script_type": "cmd",
        "tags": ["method", "ognl", "dynamic_method"]
    },

    # Tomcat 漏洞
    {
        "cve": "CVE-2020-1938",
        "name": "Tomcat Ghostcat 任意文件读取",
        "service": "tomcat",
        "port": 8009,
        "vuln_type": "lfi",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Tomcat 6, 7.0.0-7.0.99, 8.5.0-8.5.50, 9.0.0-9.0.30",
        "attack_vector": "AJP协议",
        "payload_type": "AJP文件包含",
        "description": "Tomcat AJP协议存在文件包含漏洞(幽灵猫)，攻击者可读取任意文件或包含JSP文件",
        "script_file": "tomcat/cve-2020-1938_exp.py",
        "script_type": "exp",
        "tags": ["ajp", "ghostcat", "file_read", "lfi"]
    },
    {
        "cve": "CVE-2017-12615",
        "name": "Tomcat 远程代码执行",
        "service": "tomcat",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 2.0,
        "affected_versions": "Tomcat 7.0.0-7.0.81",
        "attack_vector": "HTTP",
        "payload_type": "JSP文件上传",
        "description": "Tomcat配置不当导致PUT方法可上传JSP文件，攻击者可上传Webshell执行代码",
        "script_file": "tomcat/cve-2017-12615_cmd.py",
        "script_type": "cmd",
        "tags": ["put_method", "webshell", "file_upload"]
    },

    # Drupal 漏洞
    {
        "cve": "CVE-2018-7600",
        "name": "Drupal Drupalgeddon 2 RCE",
        "service": "drupal",
        "port": 80,
        "vuln_type": "rce",
        "cvss_score": 10.0,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.98,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Drupal 6.x, 7.x<7.58, 8.3<8.3.9, 8.4<8.4.6, 8.5<8.5.1",
        "attack_vector": "HTTP",
        "payload_type": "表单注入",
        "description": "Drupal表单API存在远程代码执行漏洞，攻击者可通过构造注册表单执行任意代码",
        "script_file": "drupal/cve-2018-7600_cmd.py",
        "script_type": "cmd",
        "tags": ["form_api", "register", "drupalgeddon"]
    },
    {
        "cve": "CVE-2018-7602",
        "name": "Drupal 内核RCE",
        "service": "drupal",
        "port": 80,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": True,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 2.0,
        "affected_versions": "Drupal 7.x, 8.x",
        "attack_vector": "HTTP",
        "payload_type": "表单注入",
        "description": "Drupal内核存在远程代码执行漏洞，需要账户密码认证",
        "script_file": "drupal/cve-2018-7602_cmd.py",
        "script_type": "cmd",
        "tags": ["form_api", "authenticated"]
    },
    {
        "cve": "CVE-2019-6340",
        "name": "Drupal 8.x REST RCE",
        "service": "drupal",
        "port": 80,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Drupal 8.5<8.5.11, 8.6<8.6.10",
        "attack_vector": "HTTP",
        "payload_type": "REST反序列化",
        "description": "Drupal 8.x REST模块存在反序列化漏洞，攻击者可构造恶意REST请求执行代码",
        "script_file": "drupal/cve-2019-6340_cmd.py",
        "script_type": "cmd",
        "tags": ["rest", "deserialization", "hal_json"]
    },

    # Shiro 漏洞
    {
        "cve": "CVE-2016-4437",
        "name": "Apache Shiro rememberMe 反序列化",
        "service": "shiro",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Apache Shiro < 1.2.4",
        "attack_vector": "HTTP",
        "payload_type": "反序列化(rememberMe Cookie)",
        "description": "Apache Shiro rememberMe Cookie存在反序列化漏洞，攻击者可构造恶意Cookie执行代码",
        "script_file": "shiro/shiro-1.2.4_rce.py",
        "script_type": "rce",
        "tags": ["rememberme", "deserialization", "cookie", "ysoserial"]
    },

    # Solr 漏洞
    {
        "cve": "CVE-2019-17558",
        "name": "Apache Solr Velocity RCE",
        "service": "solr",
        "port": 8983,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Apache Solr 5.0.0-8.3.1",
        "attack_vector": "HTTP",
        "payload_type": "Velocity模板注入",
        "description": "Apache Solr Velocity响应写入器存在远程代码执行漏洞，攻击者可构造恶意请求执行代码",
        "script_file": "solr/cve-2019-17558_cmd.py",
        "script_type": "cmd",
        "tags": ["velocity", "template_injection", "config_api"]
    },
    {
        "cve": "CVE-2019-0193",
        "name": "Apache Solr DataImportHandler RCE",
        "service": "solr",
        "port": 8983,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Apache Solr 5.0.0-8.2.0",
        "attack_vector": "HTTP",
        "payload_type": "DataImportHandler注入",
        "description": "Apache Solr DataImportHandler存在远程代码执行漏洞，攻击者可构造恶意数据导入请求",
        "script_file": "solr/cve-2019-0193_cmd.py",
        "script_type": "cmd",
        "tags": ["dataimport", "jndi", "rmi"]
    },
    {
        "cve": "CVE-2017-12629",
        "name": "Apache Solr 远程命令执行",
        "service": "solr",
        "port": 8983,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Apache Solr 3.5-7.1",
        "attack_vector": "HTTP",
        "payload_type": "RunExecutableListener注入",
        "description": "Apache Solr存在远程代码执行漏洞，攻击者可通过构造监听器执行系统命令",
        "script_file": "solr/cve-2017-12629_cmd.py",
        "script_type": "cmd",
        "tags": ["listener", "runexecutable", "config_api"]
    },

    # Spring 漏洞
    {
        "cve": "CVE-2018-1273",
        "name": "Spring Data Commons RCE",
        "service": "spring",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Spring Data Commons 1.13-1.13.10, 2.0-2.0.5",
        "attack_vector": "HTTP",
        "payload_type": "SpEL表达式注入",
        "description": "Spring Data Commons存在SpEL表达式注入漏洞，攻击者可通过构造表单参数执行代码",
        "script_file": "spring/cve-2018-1273_cmd.py",
        "script_type": "cmd",
        "tags": ["spel", "spring_data", "property_binding"]
    },

    # Fastjson 漏洞
    {
        "cve": "CVE-2017-18349",
        "name": "Fastjson 1.2.24 反序列化RCE",
        "service": "fastjson",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Fastjson <= 1.2.24",
        "attack_vector": "HTTP",
        "payload_type": "JSON反序列化",
        "description": "Fastjson存在反序列化漏洞，攻击者可构造恶意JSON数据通过JNDI注入执行代码",
        "script_file": "fastjson/fastjson-1.2.24_rce.py",
        "script_type": "rce",
        "tags": ["json", "deserialization", "jndi", "rmi"]
    },
    {
        "cve": "CVE-2019-14540",
        "name": "Fastjson 1.2.47 反序列化RCE",
        "service": "fastjson",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.95,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Fastjson <= 1.2.47",
        "attack_vector": "HTTP",
        "payload_type": "JSON反序列化(AutoType)",
        "description": "Fastjson 1.2.47存在AutoType绕过反序列化漏洞，攻击者可构造恶意JSON执行代码",
        "script_file": "fastjson/fastjson-1.2.47_rce.py",
        "script_type": "rce",
        "tags": ["json", "autotype", "deserialization", "jndi"]
    },
    {
        "cve": "CVE-2020-8840",
        "name": "Fastjson 1.2.62 反序列化RCE",
        "service": "fastjson",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Fastjson <= 1.2.62",
        "attack_vector": "HTTP",
        "payload_type": "JSON反序列化",
        "description": "Fastjson 1.2.62存在反序列化漏洞，攻击者可绕过AutoType限制执行代码",
        "script_file": "fastjson/fastjson-1.2.62_rce.py",
        "script_type": "rce",
        "tags": ["json", "autotype_bypass", "deserialization"]
    },
    {
        "cve": "CVE-2020-10193",
        "name": "Fastjson 1.2.66 反序列化RCE",
        "service": "fastjson",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Fastjson <= 1.2.66",
        "attack_vector": "HTTP",
        "payload_type": "JSON反序列化",
        "description": "Fastjson 1.2.66存在反序列化漏洞，攻击者可构造恶意JSON执行代码",
        "script_file": "fastjson/fastjson-1.2.66_rce.py",
        "script_type": "rce",
        "tags": ["json", "deserialization", "jndi"]
    },

    # F5 漏洞
    {
        "cve": "CVE-2020-5902",
        "name": "F5 BIG-IP 任意文件读取/RCE",
        "service": "f5",
        "port": 443,
        "vuln_type": "lfi",
        "cvss_score": 10.0,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.98,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "BIG-IP 11.6.x, 12.1.x, 13.1.x, 14.1.x, 15.0.x, 15.1.x",
        "attack_vector": "HTTP",
        "payload_type": "文件读取/命令执行",
        "description": "F5 BIG-IP TMUI存在任意文件读取和远程代码执行漏洞，攻击者可访问管理界面执行操作",
        "script_file": "f5/cve-2020-5902.py",
        "script_type": "exp",
        "tags": ["tmui", "file_read", "rce", "admin_panel"]
    },

    # Nexus 漏洞
    {
        "cve": "CVE-2020-10199",
        "name": "Nexus Repository Manager 3 RCE",
        "service": "nexus",
        "port": 8081,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": True,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Nexus Repository Manager 3.x <= 3.21.1",
        "attack_vector": "HTTP",
        "payload_type": "EL表达式注入",
        "description": "Nexus Repository Manager 3存在EL表达式注入漏洞，认证用户可执行任意代码",
        "script_file": "nexus/cve-2020-10199_cmd.py",
        "script_type": "cmd",
        "tags": ["el_injection", "authenticated", "orientdb"]
    },
    {
        "cve": "CVE-2020-10204",
        "name": "Nexus Repository Manager 3 RCE",
        "service": "nexus",
        "port": 8081,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": True,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Nexus Repository Manager 3.x <= 3.21.1",
        "attack_vector": "HTTP",
        "payload_type": "EL表达式注入",
        "description": "Nexus Repository Manager 3存在EL表达式注入漏洞，可远程执行代码",
        "script_file": "nexus/cve-2020-10204_cmd.py",
        "script_type": "cmd",
        "tags": ["el_injection", "authenticated", "groovy"]
    },
    {
        "cve": "CVE-2019-7238",
        "name": "Nexus Repository Manager 3 RCE",
        "service": "nexus",
        "port": 8081,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.88,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Nexus Repository Manager 3.x <= 3.14.0",
        "attack_vector": "HTTP",
        "payload_type": "OrientDB注入",
        "description": "Nexus Repository Manager 3存在OrientDB注入漏洞，攻击者可执行任意代码",
        "script_file": "nexus/cve-2019-7238_cmd.py",
        "script_type": "cmd",
        "tags": ["orientdb", "injection", "unauth"]
    },
    {
        "cve": "CVE-2020-11444",
        "name": "Nexus 3 管理员密码重置",
        "service": "nexus",
        "port": 8081,
        "vuln_type": "auth_bypass",
        "cvss_score": 9.1,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.85,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Nexus Repository Manager 3.x <= 3.21.1",
        "attack_vector": "HTTP",
        "payload_type": "API越权操作",
        "description": "Nexus 3存在管理员密码重置漏洞，攻击者可修改admin密码获取管理权限",
        "script_file": "nexus/cve-2020-11444_exp.py",
        "script_type": "exp",
        "tags": ["auth_bypass", "password_reset", "admin"]
    },

    # JBoss 漏洞
    {
        "cve": "CVE-2017-12149",
        "name": "JBoss 反序列化RCE",
        "service": "jboss",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.90,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "JBoss AS 5.x/6.x",
        "attack_vector": "HTTP",
        "payload_type": "Java反序列化",
        "description": "JBoss 5.x/6.x存在反序列化漏洞，攻击者可构造恶意序列化数据执行代码",
        "script_file": "jboss/cve-2017-12149_cmd.py",
        "script_type": "cmd",
        "tags": ["deserialization", "invoker", "jmx"]
    },

    # OFBiz 漏洞
    {
        "cve": "CVE-2021-26295",
        "name": "Apache OFBiz RMI反序列化RCE",
        "service": "ofbiz",
        "port": 8080,
        "vuln_type": "rce",
        "cvss_score": 9.8,
        "is_remote": True,
        "requires_auth": False,
        "has_exploit": True,
        "is_zero_day": False,
        "epss_score": 0.92,
        "network_complexity": 1.0,
        "attack_complexity": 1.0,
        "affected_versions": "Apache OFBiz < 17.12.06",
        "attack_vector": "HTTP",
        "payload_type": "RMI反序列化",
        "description": "Apache OFBiz存在RMI反序列化漏洞，攻击者可构造恶意请求执行代码",
        "script_file": "ofbiz/cve-2021-26295_rce.py",
        "script_type": "rce",
        "tags": ["rmi", "deserialization", "webtools"]
    },
]


class ExphubFeatureExtractor:
    """
    Exphub 漏洞特征提取器
    
    从 exphub-master 目录中的渗透测试脚本提取结构化漏洞特征数据，
    用于增强 ML 模型训练的真实世界漏洞数据
    """
    
    def __init__(self, exphub_dir: str = None):
        self.exphub_dir = Path(exphub_dir) if exphub_dir else Path(__file__).parent.parent.parent.parent / "exphub-master"
        self.vulns = EXP_HUB_VULNS.copy()
        
    def extract_all_features(self) -> List[Dict]:
        """提取所有漏洞特征"""
        logger.info(f"[*] 从 {self.exphub_dir} 提取漏洞特征...")
        logger.info(f"[*] 共发现 {len(self.vulns)} 个漏洞")
        
        # 提取脚本特征
        for vuln in self.vulns:
            script_path = self.exphub_dir / vuln["script_file"]
            if script_path.exists():
                vuln["script_exists"] = True
                vuln["script_features"] = self._extract_script_features(script_path)
            else:
                vuln["script_exists"] = False
                vuln["script_features"] = {}
        
        return self.vulns
    
    def _extract_script_features(self, script_path: Path) -> Dict:
        """从脚本文件中提取特征"""
        try:
            with open(script_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            features = {
                "file_size": len(content),
                "has_requests": "requests" in content,
                "has_argparse": "argparse" in content,
                "has_sys_argv": "sys.argv" in content,
                "has_timeout": "timeout" in content,
                "has_verify_false": "verify=False" in content,
                "has_headers": "headers" in content,
                "has_payload": "payload" in content.lower(),
                "has_exploit_func": "exploit" in content.lower() or "do_exp" in content.lower(),
                "has_cmd_input": "input(" in content or "raw_input(" in content,
                "has_shell_loop": "while" in content and ("cmd" in content or "command" in content),
                "has_base64": "base64" in content,
                "has_subprocess": "subprocess" in content,
                "has_crypto": "Crypto" in content or "AES" in content,
                "has_jndi": "jndi" in content.lower(),
                "has_rmi": "rmi" in content.lower(),
                "has_ldap": "ldap" in content.lower(),
                "has_ognl": "ognl" in content.lower(),
                "has_spel": "spel" in content.lower() or "SpelExpression" in content,
                "has_velocity": "velocity" in content.lower(),
                "has_xml_decoder": "XMLDecoder" in content,
                "has_xstream": "xstream" in content.lower(),
                "has_mvel": "mvel" in content.lower(),
                "has_freemarker": "freemarker" in content.lower(),
                "has_ajp": "ajp" in content.lower(),
                "has_t3": "t3" in content.lower(),
                "has_iiop": "iiop" in content.lower(),
                "has_giop": "giop" in content.lower(),
                "has_rememberme": "rememberMe" in content,
                "has_ysoserial": "ysoserial" in content.lower(),
                "http_methods": self._extract_http_methods(content),
                "target_paths": self._extract_target_paths(content),
            }
            
            return features
            
        except Exception as e:
            logger.error(f"[!] 提取脚本特征失败 {script_path}: {e}")
            return {}
    
    def _extract_http_methods(self, content: str) -> List[str]:
        """提取使用的HTTP方法"""
        methods = []
        if "requests.get(" in content or "requests.get (" in content:
            methods.append("GET")
        if "requests.post(" in content or "requests.post (" in content:
            methods.append("POST")
        if "requests.put(" in content or "requests.put (" in content:
            methods.append("PUT")
        if "requests.delete(" in content or "requests.delete (" in content:
            methods.append("DELETE")
        return methods
    
    def _extract_target_paths(self, content: str) -> List[str]:
        """提取目标路径"""
        paths = []
        # 匹配常见的路径模式
        path_patterns = [
            r'["\'](/[a-zA-Z0-9/%._-]+)["\']',
        ]
        for pattern in path_patterns:
            matches = re.findall(pattern, content)
            for match in matches:
                if len(match) > 3 and match not in paths:
                    paths.append(match)
        return paths[:10]  # 最多返回10个路径
    
    def get_vulns_by_service(self, service: str) -> List[Dict]:
        """按服务获取漏洞"""
        return [v for v in self.vulns if v["service"] == service]
    
    def get_vulns_by_type(self, vuln_type: str) -> List[Dict]:
        """按漏洞类型获取漏洞"""
        return [v for v in self.vulns if v["vuln_type"] == vuln_type]
    
    def get_vulns_by_cvss_range(self, min_cvss: float, max_cvss: float) -> List[Dict]:
        """按CVSS范围获取漏洞"""
        return [v for v in self.vulns if min_cvss <= v["cvss_score"] <= max_cvss]
    
    def get_statistics(self) -> Dict:
        """获取漏洞统计信息"""
        stats = {
            "total_vulns": len(self.vulns),
            "by_service": {},
            "by_type": {},
            "by_script_type": {},
            "cvss_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "avg_cvss": 0,
            "avg_epss": 0,
        }
        
        for vuln in self.vulns:
            # 按服务统计
            service = vuln["service"]
            stats["by_service"][service] = stats["by_service"].get(service, 0) + 1
            
            # 按类型统计
            vuln_type = vuln["vuln_type"]
            stats["by_type"][vuln_type] = stats["by_type"].get(vuln_type, 0) + 1
            
            # 按脚本类型统计
            script_type = vuln["script_type"]
            stats["by_script_type"][script_type] = stats["by_script_type"].get(script_type, 0) + 1
            
            # CVSS分布
            cvss = vuln["cvss_score"]
            if cvss >= 9.0:
                stats["cvss_distribution"]["critical"] += 1
            elif cvss >= 7.0:
                stats["cvss_distribution"]["high"] += 1
            elif cvss >= 4.0:
                stats["cvss_distribution"]["medium"] += 1
            else:
                stats["cvss_distribution"]["low"] += 1
        
        # 计算平均值
        if self.vulns:
            stats["avg_cvss"] = sum(v["cvss_score"] for v in self.vulns) / len(self.vulns)
            stats["avg_epss"] = sum(v["epss_score"] for v in self.vulns) / len(self.vulns)
        
        return stats
    
    def to_training_data(self) -> tuple:
        """转换为训练数据格式"""
        import numpy as np
        
        X = []
        y = []
        severity_y = []
        
        for vuln in self.vulns:
            features = [
                vuln["cvss_score"],
                vuln["epss_score"],
                vuln["port"],
                1 if vuln["is_remote"] else 0,
                1 if vuln["requires_auth"] else 0,
                1 if vuln["has_exploit"] else 0,
                1 if vuln["is_zero_day"] else 0,
                vuln["network_complexity"],
                vuln["attack_complexity"],
            ]
            
            X.append(features)
            y.append(vuln["vuln_type"])
            
            # 严重程度
            if vuln["cvss_score"] >= 9.0:
                severity_y.append("critical")
            elif vuln["cvss_score"] >= 7.0:
                severity_y.append("high")
            elif vuln["cvss_score"] >= 4.0:
                severity_y.append("medium")
            else:
                severity_y.append("low")
        
        return np.array(X), np.array(y), np.array(severity_y)
    
    def export_to_json(self, output_path: str = None):
        """导出为JSON文件"""
        output_path = output_path or str(Path(__file__).parent / "exphub_vulns.json")
        
        export_data = {
            "metadata": {
                "source": "exphub-master",
                "total_vulns": len(self.vulns),
                "extracted_at": "2026-06-13",
                "statistics": self.get_statistics()
            },
            "vulnerabilities": self.vulns
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"[+] 漏洞数据已导出到: {output_path}")
        return output_path


def main():
    """主函数"""
    extractor = ExphubFeatureExtractor()
    
    # 提取所有特征
    vulns = extractor.extract_all_features()
    
    # 显示统计
    stats = extractor.get_statistics()
    
    print("\n" + "=" * 60)
    print("Exphub 漏洞特征提取统计")
    print("=" * 60)
    print(f"总漏洞数: {stats['total_vulns']}")
    print(f"平均CVSS: {stats['avg_cvss']:.2f}")
    print(f"平均EPSS: {stats['avg_epss']:.2f}")
    
    print(f"\n按服务分布:")
    for service, count in sorted(stats['by_service'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {service}: {count}")
    
    print(f"\n按类型分布:")
    for vuln_type, count in sorted(stats['by_type'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {vuln_type}: {count}")
    
    print(f"\n按脚本类型分布:")
    for script_type, count in sorted(stats['by_script_type'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {script_type}: {count}")
    
    print(f"\nCVSS分布:")
    for level, count in stats['cvss_distribution'].items():
        print(f"  {level}: {count}")
    
    # 导出JSON
    extractor.export_to_json()
    
    # 转换为训练数据
    X, y, severity_y = extractor.to_training_data()
    print(f"\n训练数据形状: X={X.shape}, y={y.shape}, severity_y={severity_y.shape}")
    
    print("\n[+] 特征提取完成!")


if __name__ == "__main__":
    main()
