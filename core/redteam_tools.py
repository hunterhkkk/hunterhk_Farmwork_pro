#!/usr/bin/env python3
"""
HunterHK - 红队工具集成管理器
集成 CrackMapExec, Hashcat, John the Ripper, Mimikatz, PowerShell Exploits,
JuicyPotato, Invoke-Obfuscation, Aircrack-ng, THC-Hydra, LuckyStrike, Netcat
"""
import os
import sys
import json
import shutil
import subprocess
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

from hunterhk.core.toolcall_logger import get_toolcall_logger

logger = logging.getLogger(__name__)


@dataclass
class ToolInfo:
    """工具信息"""
    name: str
    path: Path
    executable: str
    description: str
    category: str  # credential, exploit, post_exploit, privilege_escalation, wireless, obfuscation, utility, network
    enabled: bool = True


class RedTeamToolsManager:
    """红队工具管理器"""
    
    def __init__(self, modules_dir: Optional[Path] = None):
        if modules_dir is None:
            self.modules_dir = Path(__file__).resolve().parent.parent / "modules"
        else:
            self.modules_dir = modules_dir
        
        self.tools: Dict[str, ToolInfo] = {}
        self.toolcall_logger = get_toolcall_logger()
        self._setup_tools()
        self._add_tools_to_path()
    
    def _wrap_tool_call(self, tool_name: str, func: callable, 
                       parameters: Dict[str, Any], 
                       flow_id: Optional[str] = None,
                       step_name: Optional[str] = None,
                       timeout: int = 300) -> Dict:
        """工具调用包装器 - 自动记录 ToolCall 日志
        
        Args:
            tool_name: 工具名称
            func: 要执行的函数
            parameters: 工具参数
            flow_id: 流程ID
            step_name: 步骤名称
            timeout: 超时时间（秒）
            
        Returns:
            工具执行结果
        """
        # 记录调用开始
        call_id = self.toolcall_logger.record_call(
            tool_name=tool_name,
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
        
        try:
            # 执行工具调用
            result = func()
            
            # 记录调用结果
            status = "success" if result.get("success", False) else "failed"
            self.toolcall_logger.update_call(
                call_id=call_id,
                result=result,
                status=status,
                error=result.get("error")
            )
            
            return result
            
        except subprocess.TimeoutExpired:
            error_msg = f"命令执行超时 ({timeout}秒)"
            self.toolcall_logger.update_call(
                call_id=call_id,
                result={"error": error_msg, "success": False},
                status="timeout",
                error=error_msg
            )
            return {"error": error_msg, "success": False}
            
        except Exception as e:
            error_msg = str(e)
            self.toolcall_logger.update_call(
                call_id=call_id,
                result={"error": error_msg, "success": False},
                status="failed",
                error=error_msg
            )
            return {"error": error_msg, "success": False}
    
    def _setup_tools(self):
        """初始化工具配置"""
        self.tools = {
            "crackmapexec": ToolInfo(
                name="CrackMapExec",
                path=self.modules_dir / "CrackMapExecWin",
                executable="crackmapexec.exe",
                description="内网渗透测试工具，支持SMB/MSSQL/WINRM/LDAP等协议",
                category="credential"
            ),
            "hashcat": ToolInfo(
                name="Hashcat",
                path=self.modules_dir / "hashcat",
                executable="hashcat.exe",
                description="世界最快的密码恢复工具，支持GPU加速",
                category="credential"
            ),
            "john": ToolInfo(
                name="John the Ripper",
                path=self.modules_dir / "john-the-ripper",
                executable="run/john.exe",
                description="开源密码破解工具，支持多种哈希格式",
                category="credential"
            ),
            "hydra": ToolInfo(
                name="THC-Hydra",
                path=self.modules_dir / "thc-hydra",
                executable="hydra.exe",
                description="网络登录暴力破解工具，支持50+协议",
                category="credential"
            ),
            "mimikatz": ToolInfo(
                name="Mimikatz",
                path=self.modules_dir / "Mimikatz",
                executable="mimikatz.exe",
                description="Windows凭证提取工具，支持LSASS内存转储",
                category="post_exploit"
            ),
            "juicypotato": ToolInfo(
                name="JuicyPotato",
                path=self.modules_dir / "JuicyPotato",
                executable="JuicyPotato.exe",
                description="Windows提权工具，利用SeImpersonatePrivilege权限获取SYSTEM",
                category="privilege_escalation"
            ),
            "luckystrike": ToolInfo(
                name="LuckyStrike",
                path=self.modules_dir / "luckystrike",
                executable="",
                description="PowerShell exploitation framework，支持payload生成和执行",
                category="exploit"
            ),
            "invoke_obfuscation": ToolInfo(
                name="Invoke-Obfuscation",
                path=self.modules_dir / "Invoke-Obfuscation" / "Invoke-Obfuscation-master",
                executable="",
                description="PowerShell混淆工具，绕过AV/EDR检测",
                category="obfuscation"
            ),
            "aircrack_ng": ToolInfo(
                name="Aircrack-ng",
                path=self.modules_dir / "aircrack-ng" / "bin",
                executable="aircrack-ng.exe",
                description="WiFi安全审计工具套件，支持抓包、破解WPA/WPA2",
                category="wireless"
            ),
            "netcat": ToolInfo(
                name="Netcat",
                path=self.modules_dir / "netcat",
                executable="nc64.exe",
                description="网络工具瑞士军刀，支持端口转发、反弹shell",
                category="network"
            ),
            "powershell_suite": ToolInfo(
                name="PowerShell Suite",
                path=self.modules_dir / "powershellexploit" / "PowerShell-Suite",
                executable="",
                description="PowerShell渗透测试脚本集合",
                category="exploit"
            ),
            "redteam_powershell": ToolInfo(
                name="RedTeam PowerShell Scripts",
                path=self.modules_dir / "powershellexploit" / "RedTeamPowershellScripts",
                executable="",
                description="红队PowerShell脚本工具集",
                category="exploit"
            )
        }
        
        # 检查工具可用性
        for name, tool in self.tools.items():
            if tool.executable:
                exe_path = tool.path / tool.executable
                tool.enabled = exe_path.exists()
                if tool.enabled:
                    logger.info(f"[+] {name}: 可用 ({exe_path})")
                else:
                    logger.warning(f"[-] {name}: 未找到 {exe_path}")
            else:
                tool.enabled = tool.path.exists()
                if tool.enabled:
                    logger.info(f"[+] {name}: 可用 ({tool.path})")
    
    def _add_tools_to_path(self):
        """将工具目录添加到PATH"""
        for name, tool in self.tools.items():
            if tool.enabled and tool.path.exists():
                tool_path = str(tool.path)
                current_path = os.environ.get('PATH', '')
                if tool_path not in current_path:
                    os.environ['PATH'] = f"{tool_path};{current_path}"
                    logger.debug(f"[*] 已添加 {name} 到PATH: {tool_path}")
    
    def list_tools(self) -> Dict[str, Dict]:
        """列出所有工具"""
        result = {}
        for name, tool in self.tools.items():
            result[name] = {
                "name": tool.name,
                "path": str(tool.path),
                "executable": tool.executable,
                "description": tool.description,
                "category": tool.category,
                "enabled": tool.enabled
            }
        return result
    
    def get_tool(self, name: str) -> Optional[ToolInfo]:
        """获取工具信息"""
        return self.tools.get(name)
    
    def run_crackmapexec(self, target: str, protocol: str = "smb", 
                        username: str = "", password: str = "", 
                        hash: str = "", options: List[str] = None,
                        flow_id: Optional[str] = None,
                        step_name: Optional[str] = None) -> Dict:
        """运行CrackMapExec"""
        tool = self.tools.get("crackmapexec")
        if not tool or not tool.enabled:
            return {"error": "CrackMapExec不可用"}
        
        cmd = [str(tool.path / tool.executable), protocol, target]
        
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if hash:
            cmd.extend(["-H", hash])
        if options:
            cmd.extend(options)
        
        parameters = {
            "target": target,
            "protocol": protocol,
            "username": username,
            "hash": hash,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="crackmapexec",
            func=lambda: self._run_command("crackmapexec", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_hashcat(self, mode: int, hash_file: str, wordlist: str, 
                   options: List[str] = None,
                   flow_id: Optional[str] = None,
                   step_name: Optional[str] = None) -> Dict:
        """运行Hashcat"""
        tool = self.tools.get("hashcat")
        if not tool or not tool.enabled:
            return {"error": "Hashcat不可用"}
        
        cmd = [str(tool.path / tool.executable), "-m", str(mode), hash_file, wordlist]
        
        if options:
            cmd.extend(options)
        
        parameters = {
            "mode": mode,
            "hash_file": hash_file,
            "wordlist": wordlist,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="hashcat",
            func=lambda: self._run_command("hashcat", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_john(self, hash_file: str, wordlist: str = "", 
                format: str = "", options: List[str] = None,
                flow_id: Optional[str] = None,
                step_name: Optional[str] = None) -> Dict:
        """运行John the Ripper"""
        tool = self.tools.get("john")
        if not tool or not tool.enabled:
            return {"error": "John the Ripper不可用"}
        
        john_exe = tool.path / tool.executable
        cmd = [str(john_exe)]
        
        if wordlist:
            cmd.extend(["--wordlist=" + wordlist])
        if format:
            cmd.extend(["--format=" + format])
        
        cmd.append(hash_file)
        
        if options:
            cmd.extend(options)
        
        parameters = {
            "hash_file": hash_file,
            "wordlist": wordlist,
            "format": format,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="john",
            func=lambda: self._run_command("john", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_mimikatz(self, commands: List[str] = None, interactive: bool = False,
                    flow_id: Optional[str] = None,
                    step_name: Optional[str] = None) -> Dict:
        """运行Mimikatz凭证提取
        
        Mimikatz是Windows后渗透工具，用于从内存中提取凭证、哈希、PIN和Kerberos票据。
        
        常用命令:
        - privilege::debug - 提升Debug权限 (必需)
        - sekurlsa::logonpasswords - 从LSASS内存提取凭证
        - sekurlsa::logonpasswords full - 完整导出用户凭据
        - lsadump::sam - 从SAM提取本地用户哈希
        - sekurlsa::pth /user:Admin /domain:DOMAIN /ntlm:HASH /run:cmd.exe - Pass-the-Hash
        - kerberos::golden - Golden Ticket攻击
        - sekurlsa::tickets /export - 导出Kerberos票据
        
        模式:
        - 命令行: 直接执行指定命令
        - 交互式: 启动Mimikatz控制台
        """
        tool = self.tools.get("mimikatz")
        if not tool or not tool.enabled:
            return {"error": "Mimikatz不可用"}
        
        mimikatz_exe = str(tool.path / tool.executable)
        
        # 交互式模式
        if interactive:
            cmd = [mimikatz_exe]
            parameters = {"interactive": True}
            return self._wrap_tool_call(
                tool_name="mimikatz",
                func=lambda: self._run_command_interactive("mimikatz", cmd),
                parameters=parameters,
                flow_id=flow_id,
                step_name=step_name
            )
        
        # 命令行模式: 执行指定命令
        cmd = [mimikatz_exe]
        
        if commands:
            # Mimikatz支持将命令作为参数传递
            # 例如: mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" exit
            for command in commands:
                cmd.append(command)
        else:
            # 默认执行凭证提取
            cmd.extend([
                '"privilege::debug"',
                '"sekurlsa::logonpasswords full"',
                'exit'
            ])
        
        parameters = {
            "commands": commands,
            "interactive": interactive
        }
        
        return self._wrap_tool_call(
            tool_name="mimikatz",
            func=lambda: self._run_command("mimikatz", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_powershell_script(self, script_name: str, suite: str = "powershell_suite",
                             arguments: List[str] = None,
                             flow_id: Optional[str] = None,
                             step_name: Optional[str] = None) -> Dict:
        """运行PowerShell脚本"""
        if suite == "powershell_suite":
            tool = self.tools.get("powershell_suite")
        elif suite == "redteam_powershell":
            tool = self.tools.get("redteam_powershell")
        else:
            return {"error": f"未知脚本集: {suite}"}
        
        if not tool or not tool.enabled:
            return {"error": f"{tool.name if tool else suite}不可用"}
        
        script_path = tool.path / script_name
        if not script_path.exists():
            return {"error": f"脚本不存在: {script_path}"}
        
        cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(script_path)]
        
        if arguments:
            cmd.extend(arguments)
        
        parameters = {
            "script_name": script_name,
            "suite": suite,
            "arguments": arguments
        }
        
        return self._wrap_tool_call(
            tool_name=f"powershell:{script_name}",
            func=lambda: self._run_command(f"powershell:{script_name}", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def list_powershell_scripts(self, suite: str = "powershell_suite") -> List[str]:
        """列出可用的PowerShell脚本"""
        if suite == "powershell_suite":
            tool = self.tools.get("powershell_suite")
        elif suite == "redteam_powershell":
            tool = self.tools.get("redteam_powershell")
        else:
            return []
        
        if not tool or not tool.enabled:
            return []
        
        scripts = []
        for file in tool.path.glob("*.ps1"):
            scripts.append(file.name)
        
        return sorted(scripts)
    
    def run_hydra(self, target: str, service: str, username: str = "",
                 password: str = "", wordlist: str = "", options: List[str] = None,
                 flow_id: Optional[str] = None,
                 step_name: Optional[str] = None) -> Dict:
        """运行THC-Hydra暴力破解"""
        tool = self.tools.get("hydra")
        if not tool or not tool.enabled:
            return {"error": "THC-Hydra不可用"}
        
        cmd = [str(tool.path / tool.executable)]
        
        if username:
            cmd.extend(["-l", username])
        if password:
            cmd.extend(["-p", password])
        if wordlist:
            cmd.extend(["-P", wordlist])
        if options:
            cmd.extend(options)
        
        cmd.extend([target, service])
        
        parameters = {
            "target": target,
            "service": service,
            "username": username,
            "wordlist": wordlist,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="hydra",
            func=lambda: self._run_command("hydra", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_juicypotato(self, clsid: str = "", command: str = "",
                       createprocess_mode: str = "*", com_port: int = 6666,
                       options: List[str] = None,
                       flow_id: Optional[str] = None,
                       step_name: Optional[str] = None) -> Dict:
        """运行JuicyPotato提权
        
        参数:
            clsid: COM对象CLSID (默认BITS)
            command: 要执行的程序 (必需)
            createprocess_mode: 进程创建模式 (必需)
                - t: CreateProcessWithTokenW (需要SeImpersonate)
                - u: CreateProcessAsUser (需要SeAssignPrimaryToken)
                - *: 两种都尝试
            com_port: COM监听端口 (默认6666)
            options: 其他选项
        """
        tool = self.tools.get("juicypotato")
        if not tool or not tool.enabled:
            return {"error": "JuicyPotato不可用"}
        
        jp_exe = str(tool.path / tool.executable)
        cmd = [jp_exe]
        
        # 必需参数
        cmd.extend(["-t", createprocess_mode])
        cmd.extend(["-p", command])
        cmd.extend(["-l", str(com_port)])
        
        # 可选参数
        if clsid:
            cmd.extend(["-c", clsid])
        if options:
            cmd.extend(options)
        
        parameters = {
            "clsid": clsid,
            "command": command,
            "createprocess_mode": createprocess_mode,
            "com_port": com_port,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="juicypotato",
            func=lambda: self._run_command("juicypotato", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_juicypotato_test(self, clsid: str = "", com_port: int = 6666,
                             flow_id: Optional[str] = None,
                             step_name: Optional[str] = None) -> Dict:
        """测试JuicyPotato CLSID (仅测试模式)"""
        tool = self.tools.get("juicypotato")
        if not tool or not tool.enabled:
            return {"error": "JuicyPotato不可用"}
        
        jp_exe = str(tool.path / tool.executable)
        cmd = [jp_exe, "-t", "*", "-p", "cmd.exe", "-l", str(com_port), "-z"]
        
        if clsid:
            cmd.extend(["-c", clsid])
        
        parameters = {
            "clsid": clsid,
            "com_port": com_port
        }
        
        return self._wrap_tool_call(
            tool_name="juicypotato_test",
            func=lambda: self._run_command("juicypotato_test", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_luckystrike(self, interactive: bool = True,
                       flow_id: Optional[str] = None,
                       step_name: Optional[str] = None) -> Dict:
        """运行LuckyStrike PowerShell exploitation framework
        
        LuckyStrike是一个交互式菜单工具，用于创建恶意Excel文档。
        主要功能:
        - Payload管理: 添加shell命令/PowerShell脚本/可执行文件
        - Catalog管理: 存储和共享payload (SQLite数据库)
        - 文件生成: 感染.xls文档 (支持多种infection type)
        
        Infection Types:
        - Shell Command: 直接执行/Wscript.Shell/Metadata嵌入
        - PowerShell: CellEmbed/CellEmbedNonBase64/CellEmbed-Encrypted(RC4)
        - Executable: Certutil/SaveToDisk/ReflectivePEInjection
        
        前置要求:
        - PowerShell v5+
        - Microsoft Excel (使用Excel COM对象生成文档)
        - PSSQLite模块 (用于SQLite数据库操作)
        """
        tool = self.tools.get("luckystrike")
        if not tool or not tool.enabled:
            return {"error": "LuckyStrike不可用"}
        
        script_path = tool.path / "luckystrike.ps1"
        if not script_path.exists():
            return {"error": f"LuckyStrike脚本不存在: {script_path}"}
        
        # 检查前置依赖
        deps_check = self._check_luckystrike_dependencies()
        if not deps_check["all_ok"]:
            return {"error": f"LuckyStrike依赖不满足: {deps_check['missing']}"}
        
        # LuckyStrike是交互式菜单工具，启动PowerShell交互式会话
        cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-NoExit", 
               "-Command", f"Set-Location '{tool.path}'; & '.\\luckystrike.ps1'"]
        
        parameters = {
            "interactive": interactive
        }
        
        return self._wrap_tool_call(
            tool_name="luckystrike",
            func=lambda: self._run_command_interactive("luckystrike", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def _check_luckystrike_dependencies(self) -> Dict:
        """检查LuckyStrike依赖"""
        result = {"all_ok": True, "missing": []}
        
        # 检查PSSQLite模块
        try:
            check_ps = "Get-Module -ListAvailable PSSQLite"
            r = subprocess.run(
                ["powershell", "-Command", check_ps],
                capture_output=True, text=True, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            if "PSSQLite" not in r.stdout:
                result["all_ok"] = False
                result["missing"].append("PSSQLite模块")
        except Exception:
            result["all_ok"] = False
            result["missing"].append("PSSQLite模块检查失败")
        
        # 检查Excel COM对象
        try:
            check_excel = "try { $excel = New-Object -ComObject Excel.Application; $excel.Quit(); 'OK' } catch { 'FAIL' }"
            r = subprocess.run(
                ["powershell", "-Command", check_excel],
                capture_output=True, text=True, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            if "OK" not in r.stdout:
                result["all_ok"] = False
                result["missing"].append("Microsoft Excel")
        except Exception:
            result["all_ok"] = False
            result["missing"].append("Excel检查失败")
        
        # 检查数据库文件
        tool = self.tools.get("luckystrike")
        if tool:
            db_path = tool.path / "ls.db"
            if not db_path.exists():
                result["all_ok"] = False
                result["missing"].append("ls.db数据库")
        
        return result
    
    def run_invoke_obfuscation(self, script_path: str = "", obfuscation_type: str = "",
                              output_path: str = "", interactive: bool = True,
                              flow_id: Optional[str] = None,
                              step_name: Optional[str] = None) -> Dict:
        """运行Invoke-Obfuscation混淆PowerShell脚本
        
        Invoke-Obfuscation是一个PowerShell v2.0+兼容的命令和脚本混淆器。
        
        支持的混淆层:
        - TOKEN: 令牌级混淆 (TOKEN\ALL\1, TOKEN\COMMAND\1, TOKEN\VARIABLE\1, etc.)
        - AST: 抽象语法树混淆 (PS3.0+, AST\ALL, AST\ScriptBlockAst, etc.)
        - STRING: 字符串混淆 (STRING\1 连接, STRING\2 重排, STRING\3 反转)
        - ENCODING: 编码/加密 (ENCODING\1 ASCII, \2 Hex, \3 Octal, \4 Binary, \5 SecureString, \6 BXOR, \7 Special, \8 Whitespace)
        - COMPRESS: 压缩 (COMPRESS\1 转一行并压缩)
        - LAUNCHER: 启动技术 (LAUNCHER\PS, \CMD, \WMIC, \RUNDLL, \VAR+, \STDIN+, \CLIP+, etc.)
        
        用途:
        - 红队: 绕过AV/EDR检测
        - 蓝队: 测试混淆检测能力 (Indicators of Obfuscation)
        
        模式:
        - 交互式: 启动菜单探索混淆技术
        - 命令行: 直接指定脚本路径和混淆类型进行混淆
        """
        tool = self.tools.get("invoke_obfuscation")
        if not tool or not tool.enabled:
            return {"error": "Invoke-Obfuscation不可用"}
        
        invoke_script = tool.path / "Invoke-Obfuscation.ps1"
        if not invoke_script.exists():
            return {"error": f"Invoke-Obfuscation脚本不存在: {invoke_script}"}
        
        # 命令行模式: 直接执行混淆
        if script_path and not interactive:
            if not os.path.exists(script_path):
                return {"error": f"脚本文件不存在: {script_path}"}
            
            # 构建PowerShell命令
            ps_cmd = f"Import-Module '{invoke_script}'; "
            ps_cmd += f"Invoke-Obfuscation -ScriptPath '{script_path}'"
            
            if obfuscation_type:
                ps_cmd += f" -ObfuscationType '{obfuscation_type}'"
            if output_path:
                ps_cmd += f" -OutputPath '{output_path}'"
            
            cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd]
            
            parameters = {
                "script_path": script_path,
                "obfuscation_type": obfuscation_type,
                "output_path": output_path,
                "interactive": interactive
            }
            
            return self._wrap_tool_call(
                tool_name="invoke_obfuscation",
                func=lambda: self._run_command("invoke_obfuscation", cmd),
                parameters=parameters,
                flow_id=flow_id,
                step_name=step_name
            )
        
        # 交互式模式: 启动菜单
        cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-NoExit",
               "-Command", f"Import-Module '{invoke_script}'; Invoke-Obfuscation"]
        
        parameters = {
            "script_path": script_path,
            "obfuscation_type": obfuscation_type,
            "output_path": output_path,
            "interactive": interactive
        }
        
        return self._wrap_tool_call(
            tool_name="invoke_obfuscation",
            func=lambda: self._run_command_interactive("invoke_obfuscation", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_aircrack_ng(self, capture_file: str, wordlist: str = "",
                       options: List[str] = None,
                       flow_id: Optional[str] = None,
                       step_name: Optional[str] = None) -> Dict:
        """运行Aircrack-ng破解WiFi密码"""
        tool = self.tools.get("aircrack_ng")
        if not tool or not tool.enabled:
            return {"error": "Aircrack-ng不可用"}
        
        cmd = [str(tool.path / tool.executable)]
        
        if wordlist:
            cmd.extend(["-w", wordlist])
        if options:
            cmd.extend(options)
        
        cmd.append(capture_file)
        
        parameters = {
            "capture_file": capture_file,
            "wordlist": wordlist,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="aircrack_ng",
            func=lambda: self._run_command("aircrack-ng", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_airdump(self, interface: str, options: List[str] = None,
                   flow_id: Optional[str] = None,
                   step_name: Optional[str] = None) -> Dict:
        """运行Airodump-ng抓包"""
        tool = self.tools.get("aircrack_ng")
        if not tool or not tool.enabled:
            return {"error": "Aircrack-ng不可用"}
        
        airodump_exe = tool.path / "airodump-ng.exe"
        if not airodump_exe.exists():
            return {"error": f"airodump-ng.exe不存在: {airodump_exe}"}
        
        cmd = [str(airodump_exe), interface]
        
        if options:
            cmd.extend(options)
        
        parameters = {
            "interface": interface,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="airodump_ng",
            func=lambda: self._run_command("airodump-ng", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_netcat(self, target: str, port: int, options: List[str] = None,
                  flow_id: Optional[str] = None,
                  step_name: Optional[str] = None) -> Dict:
        """运行Netcat"""
        tool = self.tools.get("netcat")
        if not tool or not tool.enabled:
            return {"error": "Netcat不可用"}
        
        nc_exe = str(tool.path / tool.executable)
        cmd = [nc_exe]
        
        if options:
            cmd.extend(options)
        
        cmd.extend([target, str(port)])
        
        parameters = {
            "target": target,
            "port": port,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="netcat",
            func=lambda: self._run_command("netcat", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_netcat_listen(self, port: int, options: List[str] = None,
                         flow_id: Optional[str] = None,
                         step_name: Optional[str] = None) -> Dict:
        """运行Netcat监听端口"""
        tool = self.tools.get("netcat")
        if not tool or not tool.enabled:
            return {"error": "Netcat不可用"}
        
        nc_exe = str(tool.path / tool.executable)
        cmd = [nc_exe, "-l", "-v", "-p", str(port)]
        
        if options:
            cmd.extend(options)
        
        parameters = {
            "port": port,
            "options": options
        }
        
        return self._wrap_tool_call(
            tool_name="netcat_listen",
            func=lambda: self._run_command("netcat_listen", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def run_command(self, cmd_str: str, flow_id: Optional[str] = None,
                   step_name: Optional[str] = None) -> Dict:
        """运行通用命令（用于后渗透等场景）"""
        import shlex
        cmd = shlex.split(cmd_str) if os.name != 'nt' else cmd_str.split()
        
        parameters = {
            "command": cmd_str
        }
        
        return self._wrap_tool_call(
            tool_name="command",
            func=lambda: self._run_command("command", cmd),
            parameters=parameters,
            flow_id=flow_id,
            step_name=step_name
        )
    
    def _run_command(self, tool_name: str, cmd: List[str]) -> Dict:
        """执行命令并返回结果"""
        logger.info(f"[*] 执行 {tool_name}: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            )
            
            return {
                "tool": tool_name,
                "command": cmd,
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "success": result.returncode == 0
            }
            
        except subprocess.TimeoutExpired:
            return {
                "tool": tool_name,
                "command": cmd,
                "error": "命令执行超时 (300秒)",
                "success": False
            }
        except Exception as e:
            return {
                "tool": tool_name,
                "command": cmd,
                "error": str(e),
                "success": False
            }
    
    def _run_command_interactive(self, tool_name: str, cmd: List[str]) -> Dict:
        """启动交互式命令会话
        
        用于需要用户交互的工具 (如LuckyStrike菜单)
        启动新窗口让用户直接操作
        """
        logger.info(f"[*] 启动交互式 {tool_name}: {' '.join(cmd)}")
        
        try:
            # Windows下启动新窗口
            subprocess.Popen(
                cmd,
                creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == 'nt' else 0
            )
            
            return {
                "tool": tool_name,
                "command": cmd,
                "success": True,
                "message": f"已启动交互式{tool_name}会话，请在新窗口中操作"
            }
        except Exception as e:
            return {
                "tool": tool_name,
                "command": cmd,
                "error": str(e),
                "success": False
            }
    
    def get_credential_attack_workflow(self) -> Dict:
        """获取凭证攻击工作流"""
        return {
            "name": "凭证攻击工作流",
            "description": "自动化凭证获取和破解流程",
            "steps": [
                {
                    "name": "Mimikatz凭证提取",
                    "tool": "mimikatz",
                    "commands": ["privilege::debug", "sekurlsa::logonpasswords", "exit"],
                    "description": "从LSASS内存中提取明文密码和NTLM哈希"
                },
                {
                    "name": "CrackMapExec凭证验证",
                    "tool": "crackmapexec",
                    "protocol": "smb",
                    "description": "使用获取的凭证在内网横向移动"
                },
                {
                    "name": "Hashcat哈希破解",
                    "tool": "hashcat",
                    "mode": 1000,  # NTLM
                    "description": "使用GPU加速破解NTLM哈希"
                },
                {
                    "name": "John备用破解",
                    "tool": "john",
                    "description": "使用John the Ripper作为备用破解工具"
                }
            ]
        }
