"""
HunterHK Core Engine
核心引擎模块 - 协调所有渗透测试模块
"""
import json
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any
from hunterhk.config.config import ConfigManager, OUTPUT_DIR
from hunterhk.utils.logger import Logger
from hunterhk.modules.scanner.nmap_scanner import NmapScanner
from hunterhk.modules.analyzer.deepseek_analyzer import DeepSeekAnalyzer
from hunterhk.modules.exploit.impacket_exploit import ImpacketExploit
from hunterhk.modules.report.report_generator import ReportGenerator
from hunterhk.modules.ml.security_ml import SecurityMLManager
from hunterhk.core.state_manager import StateManager, FlowState, FlowStatus, StepStatus
from hunterhk.core.event_bus import EventBus, EventType, Event
from hunterhk.core.toolcall_logger import ToolCallLogger


class FlowInstance:
    """流程实例 - 管理单个渗透测试流程的生命周期"""
    
    def __init__(self, flow_id: str, flow_name: str, target: str, 
                 state_manager: StateManager, event_bus: EventBus):
        self.flow_id = flow_id
        self.flow_name = flow_name
        self.target = target
        self.state_manager = state_manager
        self.event_bus = event_bus
        
        # 创建流程状态
        self.state = state_manager.create_flow(
            flow_id=flow_id,
            flow_name=flow_name,
            target=target
        )
        
        self._paused = False
        self._stopped = False
    
    def start(self):
        """启动流程"""
        self.state.status = FlowStatus.RUNNING.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_STARTED,
            {"flow_id": self.flow_id, "flow_name": self.flow_name, "target": self.target},
            flow_id=self.flow_id
        )
    
    def pause(self):
        """暂停流程"""
        self._paused = True
        self.state.status = FlowStatus.PAUSED.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_PAUSED,
            {"flow_id": self.flow_id},
            flow_id=self.flow_id
        )
    
    def resume(self):
        """恢复流程"""
        self._paused = False
        self.state.status = FlowStatus.RUNNING.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_RESUMED,
            {"flow_id": self.flow_id},
            flow_id=self.flow_id
        )
    
    def stop(self):
        """停止流程"""
        self._stopped = True
        self.state.status = FlowStatus.STOPPED.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_STOPPED,
            {"flow_id": self.flow_id},
            flow_id=self.flow_id
        )
    
    def complete(self):
        """完成流程"""
        self.state.status = FlowStatus.COMPLETED.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_COMPLETED,
            {"flow_id": self.flow_id},
            flow_id=self.flow_id
        )
    
    def fail(self, error: str):
        """流程失败"""
        self.state.status = FlowStatus.FAILED.value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.FLOW_FAILED,
            {"flow_id": self.flow_id, "error": error},
            flow_id=self.flow_id
        )
    
    def is_paused(self) -> bool:
        """检查是否暂停"""
        return self._paused
    
    def is_stopped(self) -> bool:
        """检查是否停止"""
        return self._stopped
    
    def update_step(self, step_name: str, status: str, result: Optional[Dict] = None):
        """更新步骤状态"""
        self.state.current_step = step_name
        
        if step_name not in self.state.steps:
            from hunterhk.core.state_manager import StepState
            self.state.steps[step_name] = StepState(step_name=step_name)
        
        step = self.state.steps[step_name]
        step.status = status
        
        if status == StepStatus.RUNNING.value:
            step.start_time = time.time()
        elif status in [StepStatus.COMPLETED.value, StepStatus.FAILED.value, StepStatus.SKIPPED.value]:
            step.end_time = time.time()
        
        if result:
            step.result = result
        
        self.state_manager.save_flow(self.state)
        
        # 发布事件
        event_map = {
            StepStatus.RUNNING.value: EventType.STEP_STARTED,
            StepStatus.COMPLETED.value: EventType.STEP_COMPLETED,
            StepStatus.FAILED.value: EventType.STEP_FAILED,
            StepStatus.SKIPPED.value: EventType.STEP_SKIPPED
        }
        
        if status in event_map:
            self.event_bus.emit(
                event_map[status],
                {"flow_id": self.flow_id, "step_name": step_name, "result": result},
                flow_id=self.flow_id
            )
    
    def update_context(self, key: str, value: Any):
        """更新流程上下文"""
        self.state.context[key] = value
        self.state_manager.save_flow(self.state)
        
        self.event_bus.emit(
            EventType.CONTEXT_UPDATED,
            {"flow_id": self.flow_id, "key": key, "value": value},
            flow_id=self.flow_id
        )
    
    def get_context(self, key: str, default: Any = None) -> Any:
        """获取流程上下文"""
        return self.state.context.get(key, default)


class HunterHKEngine:
    """HunterHK 核心引擎"""
    
    def __init__(self, config_file=None):
        self.config = ConfigManager(config_file)
        self.logger = Logger.get_logger()
        self.scanner = NmapScanner(self.config)
        self.analyzer = DeepSeekAnalyzer(self.config)
        self.exploit = ImpacketExploit(self.config)
        self.reporter = ReportGenerator(self.config)
        self.ml_manager = SecurityMLManager()
        
        # 新增：流程管理组件
        self.state_manager = StateManager()
        self.event_bus = EventBus()
        self.toolcall_logger = ToolCallLogger()
        
        # 当前流程实例
        self.current_flow: Optional[FlowInstance] = None
        
        # 原有状态
        self.scan_results = {}
        self.vulnerability_list = []
        self.exploit_results = []
        self.ml_analysis = {}
        
    def run_full_pentest(self, target, scan_ports=None, run_exploits=False):
        """
        运行完整的渗透测试流程（基于流程实例）
        
        参数:
            target: 目标IP或域名
            scan_ports: 扫描端口范围 (默认使用配置)
            run_exploits: 是否运行漏洞利用 (默认False)
        """
        # 创建流程实例
        flow_id = str(uuid.uuid4())
        flow = FlowInstance(
            flow_id=flow_id,
            flow_name="完整渗透测试",
            target=target,
            state_manager=self.state_manager,
            event_bus=self.event_bus
        )
        
        self.current_flow = flow
        flow.start()
        
        self.logger.info(f"[*] 开始对目标 {target} 进行完整渗透测试 (流程ID: {flow_id})")
        start_time = time.time()
        
        try:
            # 阶段1: Nmap扫描
            flow.update_step("Nmap扫描", StepStatus.RUNNING.value)
            self.logger.info("[*] 阶段1: 执行Nmap端口扫描和服务识别")
            
            if flow.is_stopped():
                self.logger.info("[*] 流程已停止")
                return None
            
            scan_results = self.scanner.scan(target, scan_ports)
            self.scan_results = scan_results
            flow.update_context("scan_results", scan_results)
            flow.update_step("Nmap扫描", StepStatus.COMPLETED.value, {"hosts": len(scan_results.get("hosts", []))})
            
            # 阶段2: DeepSeek漏洞分析
            flow.update_step("漏洞分析", StepStatus.RUNNING.value)
            self.logger.info("[*] 阶段2: 使用DeepSeek进行漏洞分析")
            
            if flow.is_stopped():
                self.logger.info("[*] 流程已停止")
                return None
            
            vulnerabilities = self.analyzer.analyze_scan_results(scan_results)
            self.vulnerability_list = vulnerabilities
            flow.update_context("vulnerabilities", vulnerabilities)
            flow.update_step("漏洞分析", StepStatus.COMPLETED.value, {"count": len(vulnerabilities)})
            
            # 阶段3: 漏洞利用 (可选)
            if run_exploits and vulnerabilities:
                flow.update_step("漏洞利用", StepStatus.RUNNING.value)
                self.logger.info("[*] 阶段3: 执行漏洞利用验证")
                
                if flow.is_stopped():
                    self.logger.info("[*] 流程已停止")
                    return None
                
                exploit_results = self.exploit.run_exploits(target, vulnerabilities)
                self.exploit_results = exploit_results
                flow.update_context("exploit_results", exploit_results)
                flow.update_step("漏洞利用", StepStatus.COMPLETED.value, {"exploited": len([e for e in exploit_results if e.get("exploitable")])})
            else:
                self.logger.info("[*] 阶段3: 跳过漏洞利用 (未启用或无漏洞)")
                self.exploit_results = []
                flow.update_step("漏洞利用", StepStatus.SKIPPED.value)
            
            # 阶段4: ML安全分析
            flow.update_step("ML分析", StepStatus.RUNNING.value)
            self.logger.info("[*] 阶段4: 执行机器学习安全分析")
            
            if flow.is_stopped():
                self.logger.info("[*] 流程已停止")
                return None
            
            self.ml_analysis = self.ml_manager.analyze_scan_results(scan_results, vulnerabilities)
            flow.update_context("ml_analysis", self.ml_analysis)
            self.logger.info(f"[+] ML分析完成 - 风险等级: {self.ml_analysis.get('risk_assessment', {}).get('risk_level', 'Unknown')}")
            self.logger.info(f"[+] 预测攻击路径: {len(self.ml_analysis.get('attack_paths', []))} 条")
            self.logger.info(f"[+] 检测异常: {len(self.ml_analysis.get('anomalies', []))} 个")
            flow.update_step("ML分析", StepStatus.COMPLETED.value, {"risk_level": self.ml_analysis.get('risk_assessment', {}).get('risk_level')})
            
            # 阶段5: 生成报告
            flow.update_step("生成报告", StepStatus.RUNNING.value)
            self.logger.info("[*] 阶段5: 生成渗透测试报告")
            
            if flow.is_stopped():
                self.logger.info("[*] 流程已停止")
                return None
            
            report_data = {
                "target": target,
                "scan_time": datetime.now().isoformat(),
                "duration": time.time() - start_time,
                "scan_results": scan_results,
                "vulnerabilities": vulnerabilities,
                "exploit_results": self.exploit_results,
                "ml_analysis": self.ml_analysis
            }
            
            report_path = self.reporter.generate_report(report_data)
            flow.update_context("report_path", report_path)
            flow.update_step("生成报告", StepStatus.COMPLETED.value, {"report_path": report_path})
            
            self.logger.info(f"[+] 渗透测试完成! 报告已保存至: {report_path}")
            self.logger.info(f"[+] 总耗时: {time.time() - start_time:.2f} 秒")
            self.logger.info(f"[+] 发现漏洞数量: {len(vulnerabilities)}")
            
            flow.complete()
            return report_path
            
        except Exception as e:
            self.logger.error(f"[!] 渗透测试失败: {e}")
            flow.fail(str(e))
            raise
    
    def run_scan_only(self, target, scan_ports=None):
        """仅运行扫描阶段"""
        self.logger.info(f"[*] 对目标 {target} 执行端口扫描")
        return self.scanner.scan(target, scan_ports)
    
    def run_analysis_only(self, scan_results):
        """仅运行漏洞分析阶段"""
        self.logger.info("[*] 执行漏洞分析")
        return self.analyzer.analyze_scan_results(scan_results)
    
    def run_ml_analysis(self, scan_results, vulnerabilities):
        """运行ML安全分析"""
        self.logger.info("[*] 执行ML安全分析")
        self.ml_analysis = self.ml_manager.analyze_scan_results(scan_results, vulnerabilities)
        return self.ml_analysis
    
    def get_target_summary(self, target):
        """获取目标摘要信息"""
        if not self.scan_results:
            return {"error": "未执行扫描"}
        
        open_ports = []
        services = []
        
        for host in self.scan_results.get('hosts', []):
            for port in host.get('ports', []):
                if port.get('state') == 'open':
                    open_ports.append(port.get('port'))
                    services.append({
                        'port': port.get('port'),
                        'service': port.get('service', 'unknown'),
                        'version': port.get('version', 'unknown')
                    })
        
        return {
            "target": target,
            "open_ports": open_ports,
            "services": services,
            "vulnerabilities_count": len(self.vulnerability_list)
        }
