"""
Report Generator Module
生成渗透测试报告
"""
import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
import numpy as np
from hunterhk.config.config import OUTPUT_DIR
from hunterhk.utils.logger import Logger
from hunterhk.modules.ml.security_ml import (
    SecurityMLManager,
    RiskScorePredictor,
    VulnerabilityClassifier
)


class ReportGenerator:
    """报告生成器"""
    
    def __init__(self, config):
        self.config = config
        self.logger = Logger.get_logger()
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    
    def generate_report(self, report_data):
        """
        生成渗透测试报告
        
        参数:
            report_data: 包含扫描、漏洞、利用结果的数据
        
        返回:
            str: 报告文件路径
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_filename = f"hunterhk_report_{timestamp}"
        
        # 生成多种格式的报告
        output_formats = self.config.get("report.output_format", ["json"])
        
        for fmt in output_formats:
            if fmt.lower() == "json":
                self._generate_json_report(report_data, f"{base_filename}.json")
            elif fmt.lower() == "html":
                self._generate_html_report(report_data, f"{base_filename}.html")
            elif fmt.lower() == "pdf":
                self._generate_pdf_report(report_data, f"{base_filename}.pdf")
        
        # 生成图表
        if self.config.get("report.include_charts", True):
            chart_path = self._generate_charts(report_data, base_filename)
        
        # 生成风险评估
        risk_assessment = self._perform_risk_assessment(report_data)
        
        # 创建汇总报告
        summary_path = self._create_summary_report(report_data, risk_assessment, base_filename)
        
        return summary_path
    
    def _generate_json_report(self, report_data, filename):
        """生成JSON格式报告"""
        filepath = OUTPUT_DIR / filename
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)
        self.logger.info(f"[+] JSON报告已生成: {filepath}")
    
    def _generate_html_report(self, report_data, filename):
        """生成HTML格式报告"""
        filepath = OUTPUT_DIR / filename
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>HunterHK 渗透测试报告</title>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #2c3e50; }}
        h2 {{ color: #34495e; border-bottom: 2px solid #3498db; padding-bottom: 5px; }}
        table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .critical {{ color: #e74c3c; font-weight: bold; }}
        .high {{ color: #e67e22; font-weight: bold; }}
        .medium {{ color: #f39c12; font-weight: bold; }}
        .low {{ color: #3496db; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>HunterHK 渗透测试报告</h1>
    <p><strong>目标:</strong> {report_data.get('target', 'Unknown')}</p>
    <p><strong>扫描时间:</strong> {report_data.get('scan_time', 'Unknown')}</p>
    <p><strong>持续时间:</strong> {report_data.get('duration', 0):.2f} 秒</p>
    
    <h2>扫描结果</h2>
    <table>
        <tr><th>IP</th><th>主机名</th><th>状态</th></tr>
        {self._generate_hosts_table(report_data.get('scan_results', {}))}
    </table>
    
    <h2>发现漏洞</h2>
    <table>
        <tr><th>CVE</th><th>名称</th><th>严重程度</th><th>描述</th><th>修复建议</th></tr>
        {self._generate_vulns_table(report_data.get('vulnerabilities', []))}
    </table>
    
    <h2>漏洞利用结果</h2>
    <table>
        <tr><th>漏洞</th><th>目标</th><th>端口</th><th>可利用</th><th>详细信息</th></tr>
        {self._generate_exploit_table(report_data.get('exploit_results', []))}
    </table>
    
    {self._generate_ml_analysis_section(report_data.get('ml_analysis', {}))}
</body>
</html>
        """
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        self.logger.info(f"[+] HTML报告已生成: {filepath}")
    
    def _generate_hosts_table(self, scan_results):
        """生成主机表格HTML"""
        rows = ""
        for host in scan_results.get('hosts', []):
            ip = host.get('ip', 'Unknown')
            hostname = host.get('hostname', 'Unknown')
            status = host.get('status', 'Unknown')
            rows += f"<tr><td>{ip}</td><td>{hostname}</td><td>{status}</td></tr>"
        return rows
    
    def _generate_vulns_table(self, vulnerabilities):
        """生成漏洞表格HTML"""
        rows = ""
        for vuln in vulnerabilities:
            cve = vuln.get('cve', 'N/A')
            name = vuln.get('name', 'Unknown')
            severity = vuln.get('severity', 0)
            desc = vuln.get('description', '')[:100]  # 截断描述
            rec = vuln.get('recommendation', '')[:100]  # 截断建议
            
            # 设置严重程度颜色
            severity_class = self._get_severity_class(severity)
            severity_html = f'<span class="{severity_class}">{severity}</span>'
            
            rows += f"<tr><td>{cve}</td><td>{name}</td><td>{severity_html}</td><td>{desc}</td><td>{rec}</td></tr>"
        return rows
    
    def _generate_exploit_table(self, exploit_results):
        """生成漏洞利用表格HTML"""
        rows = ""
        for result in exploit_results:
            vuln = result.get('vulnerability', 'Unknown')
            target = result.get('target', 'Unknown')
            port = result.get('port', 'Unknown')
            exploitable = result.get('exploitable', 'Unknown')
            details = result.get('details', '')[:100]  # 截断详情
            
            severity_class = 'high' if exploitable else 'low'
            exploitable_html = f'<span class="{severity_class}">{exploitable}</span>'
            
            rows += f"<tr><td>{vuln}</td><td>{target}</td><td>{port}</td><td>{exploitable_html}</td><td>{details}</td></tr>"
        return rows
    
    def _get_severity_class(self, severity):
        """根据严重程度返回CSS类"""
        if severity >= 9.0:
            return "critical"
        elif severity >= 7.0:
            return "high"
        elif severity >= 4.0:
            return "medium"
        else:
            return "low"
    
    def _generate_ml_analysis_section(self, ml_analysis):
        """生成ML分析部分HTML"""
        if not ml_analysis:
            return ""
        
        html = "<h2>机器学习安全分析</h2>"
        
        # 风险评估
        risk_assessment = ml_analysis.get('risk_assessment', {})
        if risk_assessment:
            risk_score = risk_assessment.get('overall_risk_score', 0)
            risk_level = risk_assessment.get('risk_level', 'Unknown')
            factors = risk_assessment.get('factors', [])
            recommendations = risk_assessment.get('recommendations', [])
            
            html += f"""
            <h3>风险评估</h3>
            <p><strong>风险评分:</strong> {risk_score:.2f}/10</p>
            <p><strong>风险等级:</strong> <span class="{self._get_risk_class(risk_level)}">{risk_level}</span></p>
            """
            
            if factors:
                html += "<p><strong>风险因素:</strong></p><ul>"
                for factor in factors:
                    html += f"<li>{factor}</li>"
                html += "</ul>"
            
            if recommendations:
                html += "<p><strong>风险缓解建议:</strong></p><ul>"
                for rec in recommendations:
                    html += f"<li>{rec}</li>"
                html += "</ul>"
        
        # 攻击路径预测
        attack_paths = ml_analysis.get('attack_paths', [])
        if attack_paths:
            html += "<h3>预测攻击路径</h3>"
            for i, path in enumerate(attack_paths, 1):
                path_name = path.get('name', 'Unknown')
                probability = path.get('probability', 0)
                severity = path.get('severity', 'Unknown')
                steps = path.get('steps', [])
                
                html += f"""
                <h4>{i}. {path_name}</h4>
                <p><strong>成功概率:</strong> {probability:.1%}</p>
                <p><strong>严重程度:</strong> <span class="{self._get_risk_class(severity)}">{severity}</span></p>
                <p><strong>攻击步骤:</strong></p>
                <ol>
                """
                for step in steps:
                    html += f"<li>{step}</li>"
                html += "</ol>"
        
        # 异常检测
        anomalies = ml_analysis.get('anomalies', [])
        if anomalies:
            html += "<h3>检测到的异常</h3><table>"
            html += "<tr><th>类型</th><th>描述</th><th>严重程度</th><th>建议</th></tr>"
            for anomaly in anomalies:
                anomaly_type = anomaly.get('type', 'Unknown')
                description = anomaly.get('description', '')
                severity = anomaly.get('severity', 'Unknown')
                recommendation = anomaly.get('recommendation', '')
                
                html += f"""
                <tr>
                    <td>{anomaly_type}</td>
                    <td>{description}</td>
                    <td><span class="{self._get_risk_class(severity)}">{severity}</span></td>
                    <td>{recommendation}</td>
                </tr>
                """
            html += "</table>"
        
        # 漏洞分类
        vuln_classification = ml_analysis.get('vulnerability_classification', {})
        if vuln_classification:
            category_dist = vuln_classification.get('category_distribution', {})
            severity_dist = vuln_classification.get('severity_distribution', {})
            total_analyzed = vuln_classification.get('total_analyzed', 0)
            
            html += f"""
            <h3>漏洞分类分析</h3>
            <p><strong>分析漏洞总数:</strong> {total_analyzed}</p>
            """
            
            if category_dist:
                html += "<p><strong>漏洞类型分布:</strong></p><ul>"
                for category, count in category_dist.items():
                    html += f"<li>{category}: {count}个</li>"
                html += "</ul>"
            
            if severity_dist:
                html += "<p><strong>严重程度分布:</strong></p><ul>"
                for severity, count in severity_dist.items():
                    html += f"<li>{severity}: {count}个</li>"
                html += "</ul>"
        
        return html
    
    def _get_risk_class(self, risk_level):
        """根据风险等级返回CSS类"""
        risk_map = {
            'critical': 'critical',
            'Critical': 'critical',
            'high': 'high',
            'High': 'high',
            'medium': 'medium',
            'Medium': 'medium',
            'low': 'low',
            'Low': 'low'
        }
        return risk_map.get(risk_level, 'medium')
    
    def _generate_pdf_report(self, report_data, filename):
        """生成PDF格式报告 (简化版)"""
        filepath = OUTPUT_DIR / filename
        # 这里我们创建一个占位文件，实际PDF生成需要额外库
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("PDF Report Placeholder - PDF generation requires additional libraries")
        self.logger.info(f"[+] PDF报告占位文件已生成: {filepath}")
    
    def _generate_charts(self, report_data, base_filename):
        """生成可视化图表"""
        # 设置中文字体
        plt.rcParams['font.sans-serif'] = ['SimHei', 'Arial Unicode MS', 'DejaVu Sans']
        plt.rcParams['axes.unicode_minus'] = False
        
        # 准备数据
        vulnerabilities = report_data.get('vulnerabilities', [])
        
        if not vulnerabilities:
            self.logger.info("[*] 无漏洞数据，跳过图表生成")
            return None
        
        # 按严重程度统计
        severity_counts = {}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 0)
            if severity >= 9.0:
                level = 'Critical'
            elif severity >= 7.0:
                level = 'High'
            elif severity >= 4.0:
                level = 'Medium'
            else:
                level = 'Low'
            
            severity_counts[level] = severity_counts.get(level, 0) + 1
        
        # 创建图表
        fig, axes = plt.subplots(2, 2, figsize=(15, 12))
        fig.suptitle(f'HunterHK 渗透测试报告 - {report_data.get("target", "Target")}', fontsize=16)
        
        # 严重程度分布饼图
        if severity_counts:
            labels = list(severity_counts.keys())
            sizes = list(severity_counts.values())
            colors = ['#e74c3c', '#e67e22', '#f39c12', '#3496db']  # Critical, High, Medium, Low
            axes[0, 0].pie(sizes, labels=labels, colors=colors[:len(labels)], autopct='%1.1f%%', startangle=90)
            axes[0, 0].set_title('漏洞严重程度分布')
        
        # 服务类型统计柱状图
        service_counts = {}
        scan_results = report_data.get('scan_results', {})
        for host in scan_results.get('hosts', []):
            for port in host.get('ports', []):
                service = port.get('service', 'unknown')
                service_counts[service] = service_counts.get(service, 0) + 1
        
        if service_counts:
            services = list(service_counts.keys())[:10]  # 取前10个服务
            counts = [service_counts[s] for s in services]
            axes[0, 1].bar(services, counts)
            axes[0, 1].set_title('开放服务统计')
            axes[0, 1].tick_params(axis='x', rotation=45)
        
        # 漏洞类型热力图
        if vulnerabilities:
            vuln_names = [v.get('name', 'Unknown')[:20] for v in vulnerabilities[:10]]
            vuln_severities = [v.get('severity', 0) for v in vulnerabilities[:10]]
            
            if vuln_names and vuln_severities:
                df = pd.DataFrame({'vulnerability': vuln_names, 'severity': vuln_severities})
                df_melted = df.reset_index().melt(id_vars=['index'], value_vars=['severity'])
                # 简化的热力图
                axes[1, 0].plot(vuln_severities)
                axes[1, 0].set_title('漏洞严重程度趋势')
                axes[1, 0].set_xlabel('漏洞索引')
                axes[1, 0].set_ylabel('严重程度')
        
        # 时间分布
        duration = report_data.get('duration', 0)
        if duration > 0:
            phases = ['扫描', '分析', '利用', '报告']
            times = [duration * 0.4, duration * 0.3, duration * 0.2, duration * 0.1]  # 假设比例
            axes[1, 1].bar(phases, times)
            axes[1, 1].set_title('各阶段耗时分布')
            axes[1, 1].set_ylabel('时间 (秒)')
        
        plt.tight_layout()
        
        chart_path = OUTPUT_DIR / f"{base_filename}_charts.png"
        plt.savefig(chart_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        self.logger.info(f"[+] 图表已生成: {chart_path}")
        return str(chart_path)
    
    def _perform_risk_assessment(self, report_data):
        """使用机器学习进行风险评估"""
        vulnerabilities = report_data.get('vulnerabilities', [])
        
        if not vulnerabilities:
            return {"overall_risk_score": 0, "risk_level": "Low", "assessment": "未发现漏洞"}
        
        try:
            # 使用新的安全ML模块进行风险评估
            risk_predictor = RiskScorePredictor()
            
            # 尝试加载预训练模型
            risk_predictor.load_model()
            
            # 准备风险评估数据
            risk_data = {
                'vulnerabilities': vulnerabilities,
                'asset_value': report_data.get('asset_value', 5),
                'data_sensitivity': report_data.get('data_sensitivity', 5),
                'business_impact': report_data.get('business_impact', 5),
                'exposed_services': len(report_data.get('scan_results', {}).get('hosts', [])),
                'open_ports': sum(len(h.get('ports', [])) for h in report_data.get('scan_results', {}).get('hosts', [])),
                'internet_facing': 1 if report_data.get('target') not in ['127.0.0.1', 'localhost'] else 0,
                'security_controls': report_data.get('security_controls', 5),
                'patch_level': report_data.get('patch_level', 5),
                'monitoring_level': report_data.get('monitoring_level', 5),
                'active_exploits': len([v for v in vulnerabilities if v.get('has_exploit', False)]),
                'threat_actor_interest': report_data.get('threat_interest', 0)
            }
            
            # 预测风险
            assessment = risk_predictor.predict_risk(risk_data)
            
            # 添加漏洞分类分析
            vuln_classifier = VulnerabilityClassifier()
            vuln_classifier._load_models()
            
            if vuln_classifier.is_trained:
                vuln_predictions = vuln_classifier.predict_batch(vulnerabilities)
                assessment['vulnerability_categories'] = self._summarize_vuln_categories(vuln_predictions)
            
            return assessment
            
        except Exception as e:
            self.logger.error(f"[!] 风险评估失败: {e}")
            # 备用方案：简单计算
            overall_score = np.mean([v.get('severity', 0) for v in vulnerabilities]) if vulnerabilities else 0
            assessment = {
                "overall_risk_score": float(overall_score),
                "risk_level": "Unknown",
                "ml_confidence": 0.0,
                "total_vulnerabilities": len(vulnerabilities),
                "high_risk_count": len([v for v in vulnerabilities if v.get('severity', 0) >= 7.0])
            }
            return assessment
    
    def _summarize_vuln_categories(self, predictions: List[Dict]) -> Dict:
        """汇总漏洞分类结果"""
        categories = {}
        severities = {}
        
        for pred in predictions:
            cat = pred.get('predicted_category', 'unknown')
            sev = pred.get('predicted_severity', 'unknown')
            
            categories[cat] = categories.get(cat, 0) + 1
            severities[sev] = severities.get(sev, 0) + 1
        
        return {
            'category_distribution': categories,
            'severity_distribution': severities,
            'total_analyzed': len(predictions)
        }
    
    def _create_summary_report(self, report_data, risk_assessment, base_filename):
        """创建汇总报告"""
        summary = {
            "summary": {
                "target": report_data.get('target', 'Unknown'),
                "scan_time": report_data.get('scan_time', 'Unknown'),
                "duration": report_data.get('duration', 0),
                "hosts_found": len(report_data.get('scan_results', {}).get('hosts', [])),
                "vulnerabilities_found": len(report_data.get('vulnerabilities', [])),
                "exploit_attempts": len(report_data.get('exploit_results', []))
            },
            "risk_assessment": risk_assessment,
            "recommendations": self._generate_recommendations(report_data)
        }
        
        filepath = OUTPUT_DIR / f"{base_filename}_summary.json"
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=4, ensure_ascii=False)
        
        self.logger.info(f"[+] 汇总报告已生成: {filepath}")
        return str(filepath)
    
    def _generate_recommendations(self, report_data):
        """生成修复建议"""
        vulnerabilities = report_data.get('vulnerabilities', [])
        high_risk_vulns = [v for v in vulnerabilities if v.get('severity', 0) >= 7.0]
        
        recommendations = []
        
        if high_risk_vulns:
            recommendations.append({
                "priority": "Critical",
                "action": "立即处理高危漏洞",
                "details": f"发现 {len(high_risk_vulns)} 个高危漏洞，建议立即修复"
            })
        
        # 按服务类型分组建议
        service_based_rec = {}
        for vuln in vulnerabilities:
            service = vuln.get('service', 'unknown')
            if service not in service_based_rec:
                service_based_rec[service] = []
            service_based_rec[service].append(vuln)
        
        for service, vulns in service_based_rec.items():
            if service != 'unknown':
                recommendations.append({
                    "priority": "Medium",
                    "action": f"加固 {service} 服务",
                    "details": f"{service} 服务存在 {len(vulns)} 个漏洞，建议更新版本并配置安全策略"
                })
        
        recommendations.append({
            "priority": "Low",
            "action": "定期安全扫描",
            "details": "建议定期执行安全扫描，及时发现新出现的漏洞"
        })
        
        return recommendations
