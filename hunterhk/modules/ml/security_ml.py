"""
Security ML Module
安全机器学习模块 - 集成预训练模型到渗透测试流程
"""
import pickle
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Any
from hunterhk.utils.logger import Logger


class SecurityMLManager:
    """安全机器学习管理器"""
    
    def __init__(self, model_dir=None, use_gpu=False):
        self.logger = Logger.get_logger()
        self.model_dir = Path(model_dir) if model_dir else Path(__file__).parent.parent.parent / "models"
        self.use_gpu = use_gpu
        self.model_dir.mkdir(parents=True, exist_ok=True)
        
        # 加载所有模型
        self.vuln_classifier = VulnerabilityClassifier()
        self.risk_predictor = RiskScorePredictor()
        self.attack_predictor = AttackPathPredictor()
        self.anomaly_detector = AnomalyDetector()
    
    def analyze_scan_results(self, scan_results: Dict, vulnerabilities: List[Dict]) -> Dict:
        """
        使用ML分析扫描结果和漏洞
        
        参数:
            scan_results: Nmap扫描结果
            vulnerabilities: 检测到的漏洞列表
        
        返回:
            Dict: ML分析结果
        """
        self.logger.info("[*] 开始ML安全分析...")
        
        analysis = {
            "vulnerability_classification": {},
            "risk_assessment": {},
            "attack_paths": [],
            "anomalies": []
        }
        
        # 1. 漏洞分类
        if vulnerabilities:
            try:
                vuln_predictions = self.vuln_classifier.predict_batch(vulnerabilities)
                analysis["vulnerability_classification"] = self._summarize_vuln_predictions(vuln_predictions)
            except Exception as e:
                self.logger.error(f"[!] 漏洞分类失败: {e}")
        
        # 2. 风险评估
        try:
            risk_data = self._prepare_risk_data(scan_results, vulnerabilities)
            risk_assessment = self.risk_predictor.predict_risk(risk_data)
            analysis["risk_assessment"] = risk_assessment
        except Exception as e:
            self.logger.error(f"[!] 风险评估失败: {e}")
        
        # 3. 攻击路径预测
        if scan_results and vulnerabilities:
            try:
                attack_data = self._prepare_attack_data(scan_results, vulnerabilities)
                attack_paths = self.attack_predictor.predict_paths(attack_data)
                analysis["attack_paths"] = attack_paths
            except Exception as e:
                self.logger.error(f"[!] 攻击路径预测失败: {e}")
        
        # 4. 异常检测
        if scan_results:
            try:
                anomalies = self.anomaly_detector.detect(scan_results)
                analysis["anomalies"] = anomalies
            except Exception as e:
                self.logger.error(f"[!] 异常检测失败: {e}")
        
        self.logger.info("[+] ML分析完成")
        return analysis
    
    def _summarize_vuln_predictions(self, predictions: List[Dict]) -> Dict:
        """汇总漏洞预测结果"""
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
            'total_analyzed': len(predictions),
            'predictions': predictions
        }
    
    def _prepare_risk_data(self, scan_results: Dict, vulnerabilities: List[Dict]) -> Dict:
        """准备风险评估数据"""
        return {
            'vulnerabilities': vulnerabilities,
            'exposed_services': len(scan_results.get('hosts', [])),
            'open_ports': sum(len(h.get('ports', [])) for h in scan_results.get('hosts', [])),
            'high_risk_count': len([v for v in vulnerabilities if v.get('severity', 0) >= 7.0]),
            'critical_count': len([v for v in vulnerabilities if v.get('severity', 0) >= 9.0])
        }
    
    def _prepare_attack_data(self, scan_results: Dict, vulnerabilities: List[Dict]) -> Dict:
        """准备攻击路径预测数据"""
        return {
            'scan_results': scan_results,
            'vulnerabilities': vulnerabilities,
            'target_type': 'network'
        }
    
    def save_all_models(self):
        """保存所有模型"""
        self.vuln_classifier.save_models()
        self.risk_predictor.save_model()
        self.attack_predictor.save_model()
        self.anomaly_detector.save_model()
        self.logger.info("[+] 所有模型已保存")


class VulnerabilityClassifier:
    """漏洞分类器"""
    
    def __init__(self):
        self.logger = Logger.get_logger()
        self.model = None
        self.is_trained = False
        self._load_models()
    
    def _load_models(self):
        """加载预训练模型"""
        try:
            models_dir = Path(__file__).parent.parent.parent / "models"
            model_path = models_dir / "vuln_classifier.pkl"
            
            if model_path.exists():
                with open(model_path, 'rb') as f:
                    self.model = pickle.load(f)
                self.is_trained = True
                self.logger.info("[+] 漏洞分类器模型已加载")
            else:
                self.logger.warning(f"[!] 模型文件不存在: {model_path}")
        except Exception as e:
            self.logger.error(f"[!] 加载漏洞分类器失败: {e}")
    
    def predict(self, vuln_data: Dict) -> Dict:
        """
        预测单个漏洞
        
        参数:
            vuln_data: 漏洞数据
        
        返回:
            Dict: 预测结果
        """
        if not self.is_trained:
            return self._rule_based_predict(vuln_data)
        
        try:
            # 检查模型是否是字典格式（旧版本）
            if isinstance(self.model, dict):
                # 使用字典中的模型对象
                actual_model = self.model.get('model')
                if actual_model and hasattr(actual_model, 'predict'):
                    features = self._extract_features(vuln_data)
                    prediction = actual_model.predict([features])[0]
                    confidence = actual_model.predict_proba([features])[0].max()
                    return {
                        'vulnerability': vuln_data.get('name', 'Unknown'),
                        'predicted_category': prediction,
                        'confidence': float(confidence),
                        'recommendations': self._get_recommendations(prediction)
                    }
                else:
                    return self._rule_based_predict(vuln_data)
            
            # 标准sklearn模型格式
            features = self._extract_features(vuln_data)
            prediction = self.model.predict([features])[0]
            confidence = self.model.predict_proba([features])[0].max()
            
            return {
                'vulnerability': vuln_data.get('name', 'Unknown'),
                'predicted_category': prediction,
                'confidence': float(confidence),
                'recommendations': self._get_recommendations(prediction)
            }
        except Exception as e:
            self.logger.error(f"[!] 漏洞预测失败: {e}")
            return self._rule_based_predict(vuln_data)
    
    def predict_batch(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """批量预测漏洞"""
        return [self.predict(v) for v in vulnerabilities]
    
    def _extract_features(self, vuln_data: Dict) -> np.ndarray:
        """提取漏洞特征"""
        # 特征向量: [cvss_score, port, service_type, has_exploit, is_remote, ...]
        features = [
            vuln_data.get('cvss_score', vuln_data.get('severity', 5.0)),
            vuln_data.get('port', 0),
            self._encode_service(vuln_data.get('service', '')),
            1 if vuln_data.get('has_exploit', False) else 0,
            1 if vuln_data.get('is_remote', True) else 0,
            1 if vuln_data.get('requires_auth', False) else 0,
            vuln_data.get('epss_score', 0.5),
            vuln_data.get('network_complexity', 3.0),
            vuln_data.get('attack_complexity', 2.0)
        ]
        return np.array(features)
    
    def _encode_service(self, service: str) -> int:
        """服务类型编码"""
        service_map = {
            'ftp': 0, 'ssh': 1, 'telnet': 2, 'smtp': 3,
            'http': 4, 'https': 5, 'smb': 6, 'rdp': 7,
            'mysql': 8, 'mssql': 9, 'oracle': 10, 'postgres': 11
        }
        return service_map.get(service.lower(), 12)
    
    def _rule_based_predict(self, vuln_data: Dict) -> Dict:
        """基于规则的预测（备用）"""
        severity = vuln_data.get('severity', 5.0)
        service = vuln_data.get('service', '').lower()
        
        # 简单分类规则
        if severity >= 9.0:
            category = 'critical'
        elif severity >= 7.0:
            category = 'high'
        elif severity >= 4.0:
            category = 'medium'
        else:
            category = 'low'
        
        return {
            'vulnerability': vuln_data.get('name', 'Unknown'),
            'predicted_category': category,
            'confidence': 0.7,
            'recommendations': self._get_recommendations(category)
        }
    
    def _get_recommendations(self, category: str) -> List[str]:
        """获取修复建议"""
        recommendations = {
            'critical': [
                '立即修复此漏洞',
                '实施临时缓解措施',
                '加强监控和日志记录'
            ],
            'high': [
                '尽快安排修复计划',
                '评估漏洞影响范围',
                '更新相关组件到最新版本'
            ],
            'medium': [
                '在下一个维护窗口修复',
                '实施补偿性控制',
                '定期重新评估风险'
            ],
            'low': [
                '按计划修复',
                '保持系统更新',
                '持续监控'
            ]
        }
        return recommendations.get(category, ['评估并修复'])
    
    def train(self, X, y):
        """训练漏洞分类器"""
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.preprocessing import LabelEncoder
        
        self.label_encoder = LabelEncoder()
        y_encoded = self.label_encoder.fit_transform(y)
        
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.model.fit(X, y_encoded)
        self.is_trained = True
        self.logger.info("[+] 漏洞分类器训练完成")
    
    def evaluate(self, X_test, y_test):
        """评估模型"""
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        
        y_encoded = self.label_encoder.transform(y_test)
        y_pred = self.model.predict(X_test)
        
        return {
            'accuracy': accuracy_score(y_encoded, y_pred),
            'precision': precision_score(y_encoded, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_encoded, y_pred, average='weighted', zero_division=0),
            'f1_score': f1_score(y_encoded, y_pred, average='weighted', zero_division=0)
        }
    
    def save_models(self):
        """保存模型"""
        models_dir = Path(__file__).parent.parent.parent / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        model_path = models_dir / "vuln_classifier.pkl"
        
        with open(model_path, 'wb') as f:
            pickle.dump({'model': self.model, 'label_encoder': self.label_encoder}, f)
        
        self.logger.info(f"[+] 漏洞分类器已保存到: {model_path}")


class RiskScorePredictor:
    """风险评分预测器"""
    
    def __init__(self):
        self.logger = Logger.get_logger()
        self.model = None
        self.is_trained = False
        self._load_models()
    
    def _load_models(self):
        """加载预训练模型"""
        try:
            models_dir = Path(__file__).parent.parent.parent / "models"
            model_path = models_dir / "risk_score_predictor.pkl"
            
            if model_path.exists():
                with open(model_path, 'rb') as f:
                    self.model = pickle.load(f)
                self.is_trained = True
                self.logger.info("[+] 风险评分预测器已加载")
            else:
                self.logger.warning(f"[!] 模型文件不存在: {model_path}")
        except Exception as e:
            self.logger.error(f"[!] 加载风险评分预测器失败: {e}")
    
    def predict_risk(self, risk_data: Dict) -> Dict:
        """
        预测风险评分
        
        参数:
            risk_data: 风险数据
        
        返回:
            Dict: 风险评估结果
        """
        if not self.is_trained:
            return self._rule_based_predict(risk_data)
        
        try:
            features = self._extract_features(risk_data)
            risk_score = self.model.predict([features])[0]
            
            return {
                'overall_risk_score': float(risk_score),
                'risk_level': self._get_risk_level(risk_score),
                'factors': self._analyze_factors(risk_data),
                'recommendations': self._get_recommendations(risk_score)
            }
        except Exception as e:
            self.logger.error(f"[!] 风险预测失败: {e}")
            return self._rule_based_predict(risk_data)
    
    def _extract_features(self, risk_data: Dict) -> np.ndarray:
        """提取风险特征"""
        features = [
            risk_data.get('exposed_services', 0),
            risk_data.get('open_ports', 0),
            risk_data.get('high_risk_count', 0),
            risk_data.get('critical_count', 0),
            len(risk_data.get('vulnerabilities', []))
        ]
        return np.array(features)
    
    def _rule_based_predict(self, risk_data: Dict) -> Dict:
        """基于规则的风险预测"""
        vulnerabilities = risk_data.get('vulnerabilities', [])
        
        if not vulnerabilities:
            return {
                'overall_risk_score': 0.0,
                'risk_level': 'Low',
                'factors': [],
                'recommendations': ['保持当前安全状态']
            }
        
        # 计算风险分数
        severities = [v.get('severity', 0) for v in vulnerabilities]
        avg_severity = np.mean(severities) if severities else 0
        max_severity = max(severities) if severities else 0
        
        risk_score = (avg_severity * 0.6 + max_severity * 0.4)
        
        return {
            'overall_risk_score': float(risk_score),
            'risk_level': self._get_risk_level(risk_score),
            'factors': self._analyze_factors(risk_data),
            'recommendations': self._get_recommendations(risk_score)
        }
    
    def _get_risk_level(self, score: float) -> str:
        """获取风险等级"""
        if score >= 9.0:
            return 'Critical'
        elif score >= 7.0:
            return 'High'
        elif score >= 4.0:
            return 'Medium'
        else:
            return 'Low'
    
    def _analyze_factors(self, risk_data: Dict) -> List[str]:
        """分析风险因素"""
        factors = []
        
        vulns = risk_data.get('vulnerabilities', [])
        if len(vulns) > 10:
            factors.append(f'大量漏洞 ({len(vulns)}个)')
        
        high_risk = [v for v in vulns if v.get('severity', 0) >= 7.0]
        if high_risk:
            factors.append(f'{len(high_risk)}个高危漏洞')
        
        critical = [v for v in vulns if v.get('severity', 0) >= 9.0]
        if critical:
            factors.append(f'{len(critical)}个严重漏洞')
        
        open_ports = risk_data.get('open_ports', 0)
        if open_ports > 20:
            factors.append(f'大量开放端口 ({open_ports}个)')
        
        return factors
    
    def _get_recommendations(self, risk_score: float) -> List[str]:
        """获取风险缓解建议"""
        if risk_score >= 9.0:
            return [
                '立即采取紧急措施',
                '暂停相关系统访问',
                '启动应急响应流程',
                '通知安全团队和管理层'
            ]
        elif risk_score >= 7.0:
            return [
                '优先修复高危漏洞',
                '加强安全监控',
                '实施网络隔离',
                '更新安全策略'
            ]
        elif risk_score >= 4.0:
            return [
                '制定修复计划',
                '定期安全扫描',
                '加强访问控制',
                '员工安全培训'
            ]
        else:
            return [
                '保持当前安全措施',
                '定期安全审计',
                '持续安全培训'
            ]
    
    def train(self, X, y):
        """训练风险评分预测器"""
        from sklearn.ensemble import GradientBoostingRegressor
        from sklearn.preprocessing import StandardScaler
        
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        self.model = GradientBoostingRegressor(n_estimators=100, random_state=42)
        self.model.fit(X_scaled, y)
        self.is_trained = True
        self.logger.info("[+] 风险评分预测器训练完成")
    
    def save_model(self):
        """保存模型"""
        models_dir = Path(__file__).parent.parent.parent / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        model_path = models_dir / "risk_score_predictor.pkl"
        
        with open(model_path, 'wb') as f:
            pickle.dump({'model': self.model, 'scaler': self.scaler}, f)
        
        self.logger.info(f"[+] 风险评分预测器已保存到: {model_path}")


class AttackPathPredictor:
    """攻击路径预测器"""
    
    def __init__(self):
        self.logger = Logger.get_logger()
        self.model = None
        self.is_trained = False
        self._load_models()
    
    def _load_models(self):
        """加载预训练模型"""
        try:
            models_dir = Path(__file__).parent.parent.parent / "models"
            model_path = models_dir / "attack_path_predictor.pkl"
            
            if model_path.exists():
                with open(model_path, 'rb') as f:
                    self.model = pickle.load(f)
                self.is_trained = True
                self.logger.info("[+] 攻击路径预测器已加载")
            else:
                self.logger.warning(f"[!] 模型文件不存在: {model_path}")
        except Exception as e:
            self.logger.error(f"[!] 加载攻击路径预测器失败: {e}")
    
    def predict_paths(self, attack_data: Dict) -> List[Dict]:
        """
        预测可能的攻击路径
        
        参数:
            attack_data: 攻击数据
        
        返回:
            List[Dict]: 攻击路径列表
        """
        if not self.is_trained:
            return self._rule_based_predict(attack_data)
        
        try:
            # 使用模型预测
            features = self._extract_features(attack_data)
            paths = self.model.predict([features])[0]
            return paths
        except Exception as e:
            self.logger.error(f"[!] 攻击路径预测失败: {e}")
            return self._rule_based_predict(attack_data)
    
    def _extract_features(self, attack_data: Dict) -> np.ndarray:
        """提取攻击路径特征"""
        scan_results = attack_data.get('scan_results', {})
        vulnerabilities = attack_data.get('vulnerabilities', [])
        
        features = [
            len(scan_results.get('hosts', [])),
            len(vulnerabilities),
            sum(1 for v in vulnerabilities if v.get('severity', 0) >= 7.0),
            sum(1 for v in vulnerabilities if 'smb' in v.get('service', '').lower()),
            sum(1 for v in vulnerabilities if 'rdp' in v.get('service', '').lower())
        ]
        return np.array(features)
    
    def _rule_based_predict(self, attack_data: Dict) -> List[Dict]:
        """基于规则的攻击路径预测"""
        paths = []
        vulnerabilities = attack_data.get('vulnerabilities', [])
        scan_results = attack_data.get('scan_results', {})
        
        # 分析开放服务
        services = set()
        for host in scan_results.get('hosts', []):
            for port in host.get('ports', []):
                if port.get('state') == 'open':
                    services.add(port.get('service', '').lower())
        
        # 路径1: 外部入侵 -> 权限提升 -> 横向移动
        if 'smb' in services or 'rdp' in services:
            paths.append({
                'name': '外部入侵路径',
                'steps': [
                    '1. 利用外部服务漏洞获取初始访问',
                    '2. 权限提升获取更高权限',
                    '3. 凭证收集',
                    '4. 横向移动到其他系统',
                    '5. 获取敏感数据'
                ],
                'probability': 0.8,
                'severity': 'High'
            })
        
        # 路径2: Web应用攻击
        if 'http' in services or 'https' in services:
            paths.append({
                'name': 'Web应用攻击路径',
                'steps': [
                    '1. Web应用漏洞扫描',
                    '2. 利用Web漏洞获取访问',
                    '3. 获取数据库访问权限',
                    '4. 提取敏感数据'
                ],
                'probability': 0.7,
                'severity': 'High'
            })
        
        # 路径3: 凭证攻击
        high_risk_vulns = [v for v in vulnerabilities if v.get('severity', 0) >= 7.0]
        if high_risk_vulns:
            paths.append({
                'name': '凭证攻击路径',
                'steps': [
                    '1. 利用认证漏洞',
                    '2. 暴力破解弱密码',
                    '3. 凭证重用攻击',
                    '4. 权限提升'
                ],
                'probability': 0.6,
                'severity': 'Medium'
            })
        
        return paths
    
    def train(self, X, y):
        """训练攻击路径预测器"""
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.preprocessing import StandardScaler
        
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        self.path_model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.path_model.fit(X_scaled, y)
        self.is_trained = True
        self.logger.info("[+] 攻击路径预测器训练完成")
    
    def save_model(self):
        """保存模型"""
        models_dir = Path(__file__).parent.parent.parent / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        model_path = models_dir / "attack_path_predictor.pkl"
        
        with open(model_path, 'wb') as f:
            pickle.dump({'path_model': self.path_model, 'scaler': self.scaler}, f)
        
        self.logger.info(f"[+] 攻击路径预测器已保存到: {model_path}")


class AnomalyDetector:
    """异常检测器"""
    
    def __init__(self):
        self.logger = Logger.get_logger()
        self.model = None
        self.is_trained = False
        self._load_models()
    
    def _load_models(self):
        """加载预训练模型"""
        try:
            models_dir = Path(__file__).parent.parent.parent / "models"
            model_path = models_dir / "anomaly_detector.pkl"
            
            if model_path.exists():
                with open(model_path, 'rb') as f:
                    self.model = pickle.load(f)
                self.is_trained = True
                self.logger.info("[+] 异常检测器已加载")
            else:
                self.logger.warning(f"[!] 模型文件不存在: {model_path}")
        except Exception as e:
            self.logger.error(f"[!] 加载异常检测器失败: {e}")
    
    def detect(self, scan_results) -> List[Dict]:
        """
        检测异常
        
        参数:
            scan_results: 扫描结果(Dict) 或 特征数组(ndarray)
        
        返回:
            List[Dict]: 异常列表
        """
        if not self.is_trained:
            if isinstance(scan_results, dict):
                return self._rule_based_detect(scan_results)
            return []
        
        try:
            if isinstance(scan_results, np.ndarray):
                # 直接传入特征数组
                predictions = self.model.predict(scan_results)
                anomalies = []
                for i, pred in enumerate(predictions):
                    if pred == -1:  # IsolationForest: -1 = anomaly, 1 = normal
                        anomalies.append({
                            'type': 'ml_anomaly',
                            'description': f'样本 {i} 被检测为异常',
                            'severity': 'High',
                            'recommendation': '进一步调查此异常行为'
                        })
                return anomalies
            else:
                # Dict 格式
                features = self._extract_features(scan_results)
                prediction = self.model.predict([features])
                if prediction[0] == -1:
                    return [{
                        'type': 'ml_anomaly',
                        'description': '扫描结果被检测为异常',
                        'severity': 'High',
                        'recommendation': '进一步调查此异常行为'
                    }]
                return []
        except Exception as e:
            self.logger.error(f"[!] 异常检测失败: {e}")
            if isinstance(scan_results, dict):
                return self._rule_based_detect(scan_results)
            return []
    
    def _extract_features(self, scan_results: Dict) -> np.ndarray:
        """提取异常检测特征"""
        hosts = scan_results.get('hosts', [])
        
        features = [
            len(hosts),
            sum(len(h.get('ports', [])) for h in hosts),
            sum(1 for h in hosts for p in h.get('ports', []) if p.get('state') == 'open')
        ]
        return np.array(features)
    
    def _rule_based_detect(self, scan_results: Dict) -> List[Dict]:
        """基于规则的异常检测"""
        anomalies = []
        hosts = scan_results.get('hosts', [])
        
        # 检测异常开放端口数
        total_ports = sum(len(h.get('ports', [])) for h in hosts)
        if total_ports > 100:
            anomalies.append({
                'type': 'high_port_count',
                'description': f'检测到大量开放端口 ({total_ports}个)',
                'severity': 'Medium',
                'recommendation': '审查不必要的开放服务并关闭'
            })
        
        # 检测异常服务
        unusual_services = ['telnet', 'ftp', 'rsh']
        for host in hosts:
            for port in host.get('ports', []):
                service = port.get('service', '').lower()
                if service in unusual_services:
                    anomalies.append({
                        'type': 'unusual_service',
                        'description': f'检测到不安全服务: {service} on port {port.get("port")}',
                        'severity': 'High',
                        'recommendation': f'禁用 {service} 服务，使用安全替代方案'
                    })
        
        return anomalies
    
    def train(self, X_normal, contamination=0.05):
        """训练异常检测器"""
        from sklearn.ensemble import IsolationForest
        
        self.model = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100
        )
        self.model.fit(X_normal)
        self.is_trained = True
        self.logger.info(f"[+] 异常检测器训练完成 (contamination={contamination})")
    
    def save_model(self):
        """保存模型"""
        models_dir = Path(__file__).parent.parent.parent / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        model_path = models_dir / "anomaly_detector.pkl"
        
        with open(model_path, 'wb') as f:
            pickle.dump(self.model, f)
        
        self.logger.info(f"[+] 异常检测器已保存到: {model_path}")


class SecurityMLConfig:
    """安全ML配置"""
    
    # 默认模型目录
    DEFAULT_MODEL_DIR = Path(__file__).parent.parent.parent / "models"
    
    # 攻击类型
    ATTACK_TYPES = [
        "reconnaissance",
        "weaponization", 
        "delivery",
        "exploitation",
        "lateral_movement",
        "privilege_escalation",
        "data_exfiltration"
    ]
    
    # 漏洞类别
    VULNERABILITY_CATEGORIES = [
        "buffer_overflow",
        "injection",
        "authentication_bypass",
        "privilege_escalation",
        "information_disclosure",
        "denial_of_service",
        "remote_code_execution"
    ]
    
    @staticmethod
    def ensure_dirs():
        """确保目录存在"""
        SecurityMLConfig.DEFAULT_MODEL_DIR.mkdir(parents=True, exist_ok=True)


class TrainingSampleGenerator:
    """训练样本生成器"""
    
    @staticmethod
    def generate_vulnerability_samples(n_samples=2000):
        """生成漏洞分类训练样本"""
        np.random.seed(42)
        
        X = []
        y = []
        
        categories = SecurityMLConfig.VULNERABILITY_CATEGORIES
        
        for _ in range(n_samples):
            # 特征: cvss_score, port, is_remote, requires_auth, has_exploit,
            #       is_zero_day, epss_score, network_complexity, attack_complexity
            feature_vec = [
                np.random.uniform(0, 10),      # cvss_score
                np.random.choice([21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 8080, 8443]),  # port
                np.random.choice([0, 1]),       # is_remote
                np.random.choice([0, 1]),       # requires_auth
                np.random.choice([0, 1]),       # has_exploit
                np.random.choice([0, 1]),       # is_zero_day
                np.random.uniform(0, 1),        # epss_score
                np.random.uniform(1, 10),       # network_complexity
                np.random.uniform(1, 10)        # attack_complexity
            ]
            
            # 根据特征生成标签
            cvss = feature_vec[0]
            has_exploit = feature_vec[4]
            is_zero_day = feature_vec[5]
            
            if cvss >= 9.0 and has_exploit:
                label = "remote_code_execution"
            elif cvss >= 7.0:
                label = np.random.choice(["privilege_escalation", "authentication_bypass"])
            elif cvss >= 5.0:
                label = np.random.choice(["injection", "information_disclosure"])
            else:
                label = np.random.choice(["buffer_overflow", "denial_of_service"])
            
            X.append(feature_vec)
            y.append(label)
        
        return np.array(X), np.array(y)
    
    @staticmethod
    def generate_risk_samples(n_samples=1000):
        """生成风险评分训练样本"""
        np.random.seed(42)
        
        X = []
        y = []
        
        for _ in range(n_samples):
            # 特征: vuln_count, high_risk_count, critical_count, exposed_services,
            #       open_ports, asset_value, data_sensitivity, internet_facing
            feature_vec = [
                np.random.randint(0, 50),       # vuln_count
                np.random.randint(0, 20),       # high_risk_count
                np.random.randint(0, 10),       # critical_count
                np.random.randint(1, 20),       # exposed_services
                np.random.randint(5, 100),      # open_ports
                np.random.randint(1, 10),       # asset_value
                np.random.randint(1, 10),       # data_sensitivity
                np.random.choice([0, 1])        # internet_facing
            ]
            
            # 计算风险评分 (0-10)
            score = (
                feature_vec[0] * 0.1 +           # vuln_count
                feature_vec[1] * 0.3 +           # high_risk_count
                feature_vec[2] * 0.5 +           # critical_count
                feature_vec[3] * 0.05 +          # exposed_services
                feature_vec[4] * 0.02 +          # open_ports
                feature_vec[5] * 0.2 +           # asset_value
                feature_vec[6] * 0.3 +           # data_sensitivity
                feature_vec[7] * 1.0             # internet_facing
            )
            
            # 归一化到 0-10
            score = min(10.0, max(0.0, score))
            
            X.append(feature_vec)
            y.append(score)
        
        return np.array(X), np.array(y)
