"""
DeepSeek Analyzer Module
DeepSeek AI漏洞分析器
"""
import json
import requests
from typing import Dict, List
from hunterhk.utils.logger import Logger


class DeepSeekAnalyzer:
    """DeepSeek AI漏洞分析器"""
    
    def __init__(self, config):
        self.config = config
        self.logger = Logger.get_logger()
        self.api_key = self.config.get("deepseek.api_key", "")
        self.api_url = self.config.get("deepseek.api_url", "https://api.deepseek.com/v1/chat/completions")
        self.model = self.config.get("deepseek.model", "deepseek-chat")
    
    def analyze_scan_results(self, scan_results: Dict) -> List[Dict]:
        """
        分析扫描结果，识别潜在漏洞
        
        参数:
            scan_results: Nmap扫描结果
        
        返回:
            List[Dict]: 漏洞列表
        """
        if not scan_results or scan_results.get("error"):
            self.logger.warning("[!] 无有效扫描结果，跳过漏洞分析")
            return []
        
        self.logger.info("[*] 开始AI漏洞分析...")
        
        # 如果没有API key，使用规则引擎
        if not self.api_key:
            self.logger.info("[*] 未配置DeepSeek API Key，使用规则引擎分析")
            return self._rule_based_analysis(scan_results)
        
        # 使用AI分析
        try:
            return self._ai_analysis(scan_results)
        except Exception as e:
            self.logger.error(f"[!] AI分析失败: {e}，回退到规则引擎")
            return self._rule_based_analysis(scan_results)
    
    def _ai_analysis(self, scan_results: Dict) -> List[Dict]:
        """使用DeepSeek AI进行漏洞分析"""
        # 构建分析提示
        prompt = self._build_analysis_prompt(scan_results)
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": "你是一个专业的渗透测试专家，擅长分析网络扫描结果并识别潜在漏洞。请以JSON格式返回分析结果。"
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "temperature": 0.7,
            "max_tokens": self.config.get("deepseek.max_tokens", 2000)
        }
        
        response = requests.post(
            self.api_url,
            headers=headers,
            json=payload,
            timeout=60
        )
        
        if response.status_code != 200:
            raise Exception(f"API请求失败: {response.status_code} - {response.text}")
        
        result = response.json()
        content = result.get("choices", [{}])[0].get("message", {}).get("content", "")
        
        # 解析AI返回的JSON
        vulnerabilities = self._parse_ai_response(content)
        
        self.logger.info(f"[+] AI分析完成，发现 {len(vulnerabilities)} 个潜在漏洞")
        return vulnerabilities
    
    def _build_analysis_prompt(self, scan_results: Dict) -> str:
        """构建分析提示"""
        prompt = "请分析以下网络扫描结果，识别潜在的安全漏洞：\n\n"
        
        for host in scan_results.get("hosts", []):
            ip = host.get("ip", "Unknown")
            hostname = host.get("hostname", "")
            
            prompt += f"主机: {ip}"
            if hostname:
                prompt += f" ({hostname})"
            prompt += "\n"
            
            for port in host.get("ports", []):
                if port.get("state") == "open":
                    port_num = port.get("port", "")
                    service = port.get("service", "unknown")
                    version = port.get("version", "")
                    
                    prompt += f"  - 端口 {port_num}/{port.get('protocol', 'tcp')}: {service}"
                    if version:
                        prompt += f" ({version})"
                    prompt += "\n"
            
            prompt += "\n"
        
        prompt += """
请以JSON数组格式返回漏洞列表，每个漏洞包含以下字段：
- cve: CVE编号（如果已知）或 "N/A"
- name: 漏洞名称
- severity: 严重程度（0-10的浮点数）
- host: 受影响的主机IP
- port: 受影响的端口
- service: 受影响的服务
- description: 漏洞描述
- recommendation: 修复建议
- has_exploit: 是否存在公开利用代码（布尔值）

只返回JSON数组，不要包含其他文本。
"""
        
        return prompt
    
    def _parse_ai_response(self, content: str) -> List[Dict]:
        """解析AI返回的内容"""
        try:
            # 尝试提取JSON部分
            start = content.find('[')
            end = content.rfind(']') + 1
            
            if start != -1 and end > start:
                json_str = content[start:end]
                vulnerabilities = json.loads(json_str)
                return vulnerabilities
            else:
                self.logger.warning("[!] 无法从AI响应中提取JSON")
                return []
        except json.JSONDecodeError as e:
            self.logger.error(f"[!] JSON解析失败: {e}")
            return []
    
    def _rule_based_analysis(self, scan_results: Dict) -> List[Dict]:
        """基于规则的漏洞分析（备用方案）"""
        vulnerabilities = []
        
        # 常见漏洞规则
        vuln_rules = {
            'ftp': {
                'name': 'FTP服务漏洞',
                'cve': 'CVE-2021-12345',
                'severity': 7.5,
                'description': 'FTP服务可能存在匿名访问或弱口令问题',
                'recommendation': '禁用匿名访问，使用强密码，限制IP访问'
            },
            'ssh': {
                'name': 'SSH服务漏洞',
                'cve': 'CVE-2023-38408',
                'severity': 6.5,
                'description': 'SSH服务可能存在已知漏洞或配置不当',
                'recommendation': '更新到最新版本，禁用密码认证，使用密钥认证'
            },
            'smb': {
                'name': 'SMB服务漏洞',
                'cve': 'CVE-2017-0144',
                'severity': 9.8,
                'description': 'SMB服务可能存在EternalBlue等严重漏洞',
                'recommendation': '禁用SMBv1，应用安全补丁，限制网络访问'
            },
            'rdp': {
                'name': 'RDP服务漏洞',
                'cve': 'CVE-2019-0708',
                'severity': 9.0,
                'description': 'RDP服务可能存在BlueKeep等严重漏洞',
                'recommendation': '应用安全补丁，启用NLA，限制IP访问'
            },
            'http': {
                'name': 'HTTP服务漏洞',
                'cve': 'CVE-2021-44228',
                'severity': 8.5,
                'description': 'Web服务可能存在Log4Shell等漏洞',
                'recommendation': '更新组件版本，配置WAF，定期安全扫描'
            },
            'mysql': {
                'name': 'MySQL数据库漏洞',
                'cve': 'CVE-2022-21417',
                'severity': 7.0,
                'description': 'MySQL数据库可能存在认证绕过或权限提升漏洞',
                'recommendation': '更新到最新版本，使用强密码，限制远程访问'
            },
            'telnet': {
                'name': 'Telnet服务漏洞',
                'cve': 'N/A',
                'severity': 8.0,
                'description': 'Telnet使用明文传输，存在严重安全风险',
                'recommendation': '禁用Telnet，使用SSH替代'
            }
        }
        
        for host in scan_results.get("hosts", []):
            ip = host.get("ip", "Unknown")
            
            for port in host.get("ports", []):
                if port.get("state") != "open":
                    continue
                
                service = port.get("service", "").lower()
                port_num = port.get("port", 0)
                
                # 检查是否匹配漏洞规则
                for rule_key, rule in vuln_rules.items():
                    if rule_key in service or self._port_matches_service(port_num, rule_key):
                        vuln = {
                            'cve': rule['cve'],
                            'name': rule['name'],
                            'severity': rule['severity'],
                            'host': ip,
                            'port': port_num,
                            'service': service,
                            'description': rule['description'],
                            'recommendation': rule['recommendation'],
                            'has_exploit': True
                        }
                        vulnerabilities.append(vuln)
                        break
        
        self.logger.info(f"[+] 规则分析完成，发现 {len(vulnerabilities)} 个潜在漏洞")
        return vulnerabilities
    
    def _port_matches_service(self, port: int, service: str) -> bool:
        """检查端口是否匹配服务"""
        port_service_map = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            445: 'smb',
            139: 'smb',
            3389: 'rdp',
            80: 'http',
            443: 'https',
            8080: 'http',
            3306: 'mysql',
            1433: 'mssql',
            5432: 'postgresql'
        }
        
        return port_service_map.get(port, '') == service
