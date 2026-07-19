"""
Nmap Scanner Module
Nmap扫描器封装
"""
import subprocess
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional
from hunterhk.utils.logger import Logger


class NmapScanner:
    """Nmap扫描器"""
    
    def __init__(self, config):
        self.config = config
        self.logger = Logger.get_logger()
        self.nmap_path = self._find_nmap()
    
    def _find_nmap(self) -> str:
        """查找nmap可执行文件"""
        # 优先使用项目内的nmap
        local_nmap = Path(__file__).parent.parent.parent / "modules" / "Nmap" / "nmap.exe"
        if local_nmap.exists():
            return str(local_nmap)
        
        # 尝试系统PATH
        return "nmap"
    
    def scan(self, target: str, ports: Optional[str] = None) -> Dict:
        """
        执行Nmap扫描
        
        参数:
            target: 目标IP或域名
            ports: 端口范围，如 "1-1000" 或 "80,443,8080"
        
        返回:
            Dict: 扫描结果
        """
        self.logger.info(f"[*] 开始扫描目标: {target}")
        
        try:
            # 构建nmap命令
            cmd = [self.nmap_path]
            
            # 扫描类型
            scan_type = self.config.get("nmap.scan_type", "SYN")
            if scan_type == "SYN":
                cmd.extend(["-sS", "-sV"])  # SYN扫描 + 服务版本检测
            
            # 端口范围
            if ports:
                cmd.extend(["-p", ports])
            else:
                default_ports = self.config.get("nmap.default_ports", "1-1000")
                cmd.extend(["-p", default_ports])
            
            # 时间模板
            timing = self.config.get("nmap.timing_template", "T4")
            cmd.append(f"-{timing}")
            
            # 服务检测
            if self.config.get("nmap.service_detection", True):
                cmd.append("-sV")
            
            # OS检测
            if self.config.get("nmap.os_detection", False):
                cmd.append("-O")
            
            # 脚本扫描
            scripts = self.config.get("nmap.scripts", ["default"])
            if scripts:
                cmd.extend(["-sC"])
            
            # 输出格式
            cmd.extend(["-oX", "-", target])  # XML输出到stdout
            
            self.logger.info(f"[*] 执行命令: {' '.join(cmd)}")
            
            # 执行扫描
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                self.logger.error(f"[!] Nmap扫描失败: {result.stderr}")
                return {"error": result.stderr, "hosts": []}
            
            # 解析XML输出
            scan_results = self._parse_nmap_xml(result.stdout)
            
            self.logger.info(f"[+] 扫描完成，发现 {len(scan_results.get('hosts', []))} 个主机")
            return scan_results
            
        except subprocess.TimeoutExpired:
            self.logger.error("[!] 扫描超时")
            return {"error": "扫描超时", "hosts": []}
        except Exception as e:
            self.logger.error(f"[!] 扫描异常: {e}")
            return {"error": str(e), "hosts": []}
    
    def _parse_nmap_xml(self, xml_output: str) -> Dict:
        """解析Nmap XML输出"""
        try:
            root = ET.fromstring(xml_output)
            
            hosts = []
            for host in root.findall('.//host'):
                host_data = {
                    'status': host.find('.//status').get('state', 'unknown'),
                    'ip': '',
                    'hostname': '',
                    'ports': []
                }
                
                # 获取IP地址
                addr = host.find('.//address[@addrtype="ipv4"]')
                if addr is not None:
                    host_data['ip'] = addr.get('addr', '')
                
                # 获取主机名
                hostname_elem = host.find('.//hostname')
                if hostname_elem is not None:
                    host_data['hostname'] = hostname_elem.get('name', '')
                
                # 获取端口信息
                for port in host.findall('.//port'):
                    port_data = {
                        'port': int(port.get('portid', 0)),
                        'protocol': port.get('protocol', 'tcp'),
                        'state': port.find('.//state').get('state', 'unknown') if port.find('.//state') is not None else 'unknown',
                        'service': '',
                        'version': ''
                    }
                    
                    service = port.find('.//service')
                    if service is not None:
                        port_data['service'] = service.get('name', '')
                        port_data['version'] = service.get('product', '')
                        if service.get('version'):
                            port_data['version'] += ' ' + service.get('version')
                    
                    host_data['ports'].append(port_data)
                
                hosts.append(host_data)
            
            return {"hosts": hosts}
            
        except Exception as e:
            self.logger.error(f"[!] XML解析失败: {e}")
            return {"hosts": [], "error": str(e)}
