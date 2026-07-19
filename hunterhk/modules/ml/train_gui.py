#!/usr/bin/env python3
"""
HunterHK ML Model Trainer GUI
安全机器学习模型训练图形界面

用于可视化训练和管理安全分析模型

⚠️ 免责声明: 本工具仅用于授权的安全测试和防御分析
"""

import sys
import os
import json
import threading
import logging
from datetime import datetime
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QComboBox,
    QTabWidget, QGroupBox, QProgressBar, QFileDialog, QMessageBox,
    QSpinBox, QFormLayout, QSplitter, QPlainTextEdit, QCheckBox,
    QTableWidget, QTableWidgetItem, QHeaderView
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QColor, QTextCursor

# 添加项目根目录到路径
project_root = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(project_root))

from modules.ml.security_ml import (
    SecurityMLManager,
    VulnerabilityClassifier,
    AttackPathPredictor,
    AnomalyDetector,
    RiskScorePredictor,
    TrainingSampleGenerator,
    SecurityMLConfig
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class LogHandler(logging.Handler):
    """自定义日志处理器，将日志发送到GUI"""
    
    def __init__(self, callback):
        super().__init__()
        self.callback = callback
    
    def emit(self, record):
        msg = self.format(record)
        self.callback(msg)


class TrainingWorker(QThread):
    """训练工作线程"""
    log_signal = pyqtSignal(str)
    progress_signal = pyqtSignal(int)
    finished_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)
    
    def __init__(self, task_type, n_samples, model_dir=None, exphub_dir=None, use_gpu=False):
        super().__init__()
        self.task_type = task_type
        self.n_samples = n_samples
        self.model_dir = model_dir
        self.exphub_dir = exphub_dir
        self.use_gpu = use_gpu
    
    def run(self):
        try:
            self.log_signal.emit(f"[*] 开始任务: {self.task_type}")
            self.log_signal.emit(f"[*] 样本数量: {self.n_samples}")
            if self.use_gpu:
                self.log_signal.emit("[*] GPU加速: 已启用")
            if self.exphub_dir:
                self.log_signal.emit(f"[*] 学习数据目录: {self.exphub_dir}")
            self.log_signal.emit("")
            
            from modules.ml.train_models import ModelTrainer
            trainer = ModelTrainer(model_dir=self.model_dir, use_gpu=self.use_gpu)
            
            # 如果指定了学习数据目录，先提取特征
            if self.exphub_dir:
                try:
                    from modules.ml.exphub_extractor import ExphubFeatureExtractor
                    self.log_signal.emit(f"[*] 从 {self.exphub_dir} 提取漏洞特征...")
                    extractor = ExphubFeatureExtractor(exphub_dir=self.exphub_dir)
                    extractor.extract_all_features()
                    X, y, severity_y = extractor.to_training_data()
                    self.log_signal.emit(f"[+] 提取了 {len(y)} 个真实漏洞特征")
                    self.log_signal.emit("")
                except Exception as e:
                    self.log_signal.emit(f"[!] 提取特征失败: {e}，将使用合成数据")
                    self.log_signal.emit("")
            
            # 添加日志处理器
            handler = LogHandler(lambda msg: self.log_signal.emit(msg))
            logger.addHandler(handler)
            
            result = {}
            
            if self.task_type == "train_all":
                result = self._train_all(trainer)
            elif self.task_type == "vuln_classifier":
                result = trainer.train_vulnerability_classifier(self.n_samples)
            elif self.task_type == "attack_path":
                result = trainer.train_attack_path_predictor(self.n_samples)
            elif self.task_type == "anomaly_detector":
                result = trainer.train_anomaly_detector(self.n_samples)
            elif self.task_type == "risk_predictor":
                result = trainer.train_risk_predictor(self.n_samples)
            elif self.task_type == "demo":
                trainer.demo_prediction()
                result = {"status": "demo_completed"}
            
            logger.removeHandler(handler)
            self.finished_signal.emit(result)
            
        except Exception as e:
            self.error_signal.emit(str(e))
    
    def _train_all(self, trainer):
        """训练所有模型"""
        results = {}
        
        self.progress_signal.emit(10)
        results['vulnerability_classifier'] = trainer.train_vulnerability_classifier(self.n_samples)
        
        self.progress_signal.emit(35)
        results['attack_path_predictor'] = trainer.train_attack_path_predictor(self.n_samples)
        
        self.progress_signal.emit(60)
        results['anomaly_detector'] = trainer.train_anomaly_detector(self.n_samples)
        
        self.progress_signal.emit(85)
        results['risk_predictor'] = trainer.train_risk_predictor(self.n_samples)
        
        self.progress_signal.emit(100)
        trainer.ml_manager.save_all_models()
        
        return results


class PredictionWorker(QThread):
    """预测工作线程"""
    log_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)
    
    def __init__(self, prediction_type, data):
        super().__init__()
        self.prediction_type = prediction_type
        self.data = data
    
    def run(self):
        try:
            ml_manager = SecurityMLManager()
            ml_manager.load_all_models()
            
            result = {}
            
            if self.prediction_type == "vuln_predict":
                result = ml_manager.vuln_classifier.predict(self.data)
            elif self.prediction_type == "risk_predict":
                result = ml_manager.risk_predictor.predict_risk(self.data)
            elif self.prediction_type == "anomaly_detect":
                import numpy as np
                X = np.array([self.data])
                result = ml_manager.anomaly_detector.detect(X)
            elif self.prediction_type == "password_check":
                from modules.ml.security_ml import CredentialPatternAnalyzer
                analyzer = CredentialPatternAnalyzer()
                result = analyzer.analyze_password(self.data)
            
            self.finished_signal.emit(result)
            
        except Exception as e:
            self.error_signal.emit(str(e))


class MLTrainerGUI(QMainWindow):
    """ML模型训练器主窗口"""
    
    def __init__(self):
        super().__init__()
        self.worker = None
        self.prediction_worker = None
        self.model_dir = str(SecurityMLConfig.DEFAULT_MODEL_DIR)
        self.exphub_dir = ""
        
        self.init_ui()
        self.load_model_info()
    
    def init_ui(self):
        """初始化UI"""
        self.setWindowTitle("HunterHK ML 模型训练器")
        self.setGeometry(100, 100, 1200, 800)
        self.setStyleSheet("""
            QMainWindow {
                background-color: #1e1e1e;
            }
            QGroupBox {
                font-weight: bold;
                border: 2px solid #3a3a3a;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 10px;
                color: #e0e0e0;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
                color: #4fc3f7;
            }
            QPushButton {
                background-color: #2196f3;
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #42a5f5;
            }
            QPushButton:pressed {
                background-color: #1976d2;
            }
            QPushButton:disabled {
                background-color: #616161;
                color: #9e9e9e;
            }
            QPushButton#danger {
                background-color: #f44336;
            }
            QPushButton#danger:hover {
                background-color: #ef5350;
            }
            QPushButton#success {
                background-color: #4caf50;
            }
            QPushButton#success:hover {
                background-color: #66bb6a;
            }
            QPushButton#warning {
                background-color: #ff9800;
            }
            QPushButton#warning:hover {
                background-color: #ffa726;
            }
            QPushButton#purple {
                background-color: #9c27b0;
            }
            QPushButton#purple:hover {
                background-color: #ab47bc;
            }
            QLabel {
                color: #e0e0e0;
            }
            QLineEdit, QSpinBox, QComboBox {
                background-color: #2d2d2d;
                color: #e0e0e0;
                border: 1px solid #3a3a3a;
                border-radius: 4px;
                padding: 5px;
            }
            QPlainTextEdit {
                background-color: #0d0d0d;
                color: #00ff00;
                font-family: 'Consolas', 'Courier New', monospace;
                font-size: 13px;
                border: 2px solid #1a5276;
                border-radius: 4px;
                padding: 8px;
            }
            QProgressBar {
                border: 2px solid #3a3a3a;
                border-radius: 4px;
                text-align: center;
                background-color: #2d2d2d;
                color: #e0e0e0;
            }
            QProgressBar::chunk {
                background-color: #4caf50;
                border-radius: 2px;
            }
            QTableWidget {
                background-color: #2d2d2d;
                color: #e0e0e0;
                gridline-color: #3a3a3a;
            }
            QTableWidget::item:selected {
                background-color: #2196f3;
            }
            QHeaderView::section {
                background-color: #3a3a3a;
                color: #e0e0e0;
                padding: 5px;
                border: 1px solid #4a4a4a;
            }
        """)
        
        # 主布局
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # 标题
        title_label = QLabel("🛡️ HunterHK 安全机器学习模型训练器")
        title_label.setFont(QFont("Arial", 18, QFont.Weight.Bold))
        title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title_label.setStyleSheet("color: #4fc3f7; padding: 15px;")
        main_layout.addWidget(title_label)
        
        # 选项卡
        self.tabs = QTabWidget()
        self.tabs.addTab(self.create_training_tab(), "模型训练")
        self.tabs.addTab(self.create_prediction_tab(), "模型预测")
        self.tabs.addTab(self.create_model_info_tab(), "模型信息")
        main_layout.addWidget(self.tabs)
        
        # 状态栏
        self.statusBar().showMessage("就绪")
    
    def create_training_tab(self):
        """创建训练选项卡"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # 训练配置
        config_group = QGroupBox("训练配置")
        config_layout = QFormLayout()
        
        # 模型选择
        self.model_combo = QComboBox()
        self.model_combo.addItems([
            "训练所有模型",
            "漏洞分类器 (VulnerabilityClassifier)",
            "攻击路径预测器 (AttackPathPredictor)",
            "异常检测器 (AnomalyDetector)",
            "风险评分预测器 (RiskScorePredictor)",
            "运行预测演示"
        ])
        config_layout.addRow("选择任务:", self.model_combo)
        
        # 样本数量
        self.samples_spin = QSpinBox()
        self.samples_spin.setRange(100, 10000)
        self.samples_spin.setValue(2000)
        self.samples_spin.setSingleStep(500)
        config_layout.addRow("训练样本数:", self.samples_spin)
        
        # 模型目录
        dir_layout = QHBoxLayout()
        self.model_dir_input = QLineEdit(self.model_dir)
        dir_layout.addWidget(self.model_dir_input)
        
        dir_btn = QPushButton("浏览...")
        dir_btn.clicked.connect(self.select_model_dir)
        dir_layout.addWidget(dir_btn)
        
        config_layout.addRow("模型目录:", dir_layout)
        
        # 学习数据目录 (exphub)
        exphub_layout = QHBoxLayout()
        self.exphub_dir_input = QLineEdit(self.exphub_dir)
        self.exphub_dir_input.setPlaceholderText("选择包含渗透测试脚本的目录 (如 exphub-master)")
        exphub_layout.addWidget(self.exphub_dir_input)
        
        exphub_btn = QPushButton("浏览...")
        exphub_btn.clicked.connect(self.select_exphub_dir)
        exphub_layout.addWidget(exphub_btn)
        
        clear_exphub_btn = QPushButton("清除")
        clear_exphub_btn.setObjectName("warning")
        clear_exphub_btn.clicked.connect(self.clear_exphub_dir)
        exphub_layout.addWidget(clear_exphub_btn)
        
        config_layout.addRow("学习数据目录:", exphub_layout)
        
        # GPU加速选项
        gpu_layout = QHBoxLayout()
        self.gpu_checkbox = QCheckBox("启用GPU加速")
        self.gpu_checkbox.setChecked(False)
        self.gpu_checkbox.clicked.connect(self.on_gpu_toggle)
        gpu_layout.addWidget(self.gpu_checkbox)
        
        self.gpu_status_label = QLabel("")
        self.gpu_status_label.setStyleSheet("color: #9e9e9e;")
        gpu_layout.addWidget(self.gpu_status_label)
        gpu_layout.addStretch()
        
        config_layout.addRow("GPU加速:", gpu_layout)
        
        config_group.setLayout(config_layout)
        layout.addWidget(config_group)
        
        # 训练控制
        control_group = QGroupBox("训练控制")
        control_layout = QVBoxLayout()
        
        # 进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        control_layout.addWidget(self.progress_bar)
        
        # 按钮
        btn_layout = QHBoxLayout()
        
        self.start_btn = QPushButton("开始训练")
        self.start_btn.setObjectName("success")
        self.start_btn.setFont(QFont("Arial", 12, QFont.Weight.Bold))
        self.start_btn.clicked.connect(self.start_training)
        btn_layout.addWidget(self.start_btn)
        
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.setFont(QFont("Arial", 12, QFont.Weight.Bold))
        self.stop_btn.clicked.connect(self.stop_training)
        self.stop_btn.setEnabled(False)
        btn_layout.addWidget(self.stop_btn)
        
        self.clear_log_btn = QPushButton("清除日志")
        self.clear_log_btn.setObjectName("warning")
        self.clear_log_btn.clicked.connect(self.clear_log)
        btn_layout.addWidget(self.clear_log_btn)
        
        control_layout.addLayout(btn_layout)
        control_group.setLayout(control_layout)
        layout.addWidget(control_group)
        
        # 日志输出
        log_group = QGroupBox("训练日志")
        log_layout = QVBoxLayout()
        
        self.log_output = QPlainTextEdit()
        self.log_output.setReadOnly(True)
        log_layout.addWidget(self.log_output)
        
        log_group.setLayout(log_layout)
        layout.addWidget(log_group)
        
        return widget
    
    def create_prediction_tab(self):
        """创建预测选项卡"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # 漏洞预测
        vuln_group = QGroupBox("漏洞分类预测")
        vuln_layout = QFormLayout()
        
        self.vuln_name = QLineEdit()
        self.vuln_name.setPlaceholderText("如: MS17-010 EternalBlue")
        vuln_layout.addRow("漏洞名称:", self.vuln_name)
        
        self.vuln_cvss = QLineEdit()
        self.vuln_cvss.setPlaceholderText("如: 9.8")
        vuln_layout.addRow("CVSS分数:", self.vuln_cvss)
        
        self.vuln_port = QLineEdit()
        self.vuln_port.setPlaceholderText("如: 445")
        vuln_layout.addRow("端口:", self.vuln_port)
        
        self.vuln_service = QComboBox()
        self.vuln_service.addItems(["smb", "rdp", "ssh", "http", "https", "ftp", "mysql", "mssql", "ldap", "kerberos"])
        vuln_layout.addRow("服务:", self.vuln_service)
        
        self.vuln_is_remote = QCheckBox("远程可利用")
        self.vuln_is_remote.setChecked(True)
        vuln_layout.addRow("", self.vuln_is_remote)
        
        self.vuln_has_exploit = QCheckBox("有公开EXP")
        self.vuln_has_exploit.setChecked(True)
        vuln_layout.addRow("", self.vuln_has_exploit)
        
        vuln_btn = QPushButton("预测漏洞类别")
        vuln_btn.setObjectName("purple")
        vuln_btn.clicked.connect(self.predict_vulnerability)
        vuln_layout.addRow("", vuln_btn)
        
        vuln_group.setLayout(vuln_layout)
        layout.addWidget(vuln_group)
        
        # 风险评估
        risk_group = QGroupBox("风险评估预测")
        risk_layout = QFormLayout()
        
        self.risk_vuln_count = QSpinBox()
        self.risk_vuln_count.setRange(0, 100)
        self.risk_vuln_count.setValue(5)
        risk_layout.addRow("漏洞数量:", self.risk_vuln_count)
        
        self.risk_avg_cvss = QLineEdit()
        self.risk_avg_cvss.setText("7.5")
        risk_layout.addRow("平均CVSS:", self.risk_avg_cvss)
        
        self.risk_asset_value = QSpinBox()
        self.risk_asset_value.setRange(1, 10)
        self.risk_asset_value.setValue(7)
        risk_layout.addRow("资产价值 (1-10):", self.risk_asset_value)
        
        self.risk_internet_facing = QCheckBox("面向互联网")
        self.risk_internet_facing.setChecked(True)
        risk_layout.addRow("", self.risk_internet_facing)
        
        risk_btn = QPushButton("预测风险等级")
        risk_btn.setObjectName("warning")
        risk_btn.clicked.connect(self.predict_risk)
        risk_layout.addRow("", risk_btn)
        
        risk_group.setLayout(risk_layout)
        layout.addWidget(risk_group)
        
        # 密码强度检查
        pwd_group = QGroupBox("密码强度分析")
        pwd_layout = QHBoxLayout()
        
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("输入要分析的密码")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        pwd_layout.addWidget(self.password_input)
        
        pwd_btn = QPushButton("分析密码")
        pwd_btn.setObjectName("danger")
        pwd_btn.clicked.connect(self.check_password)
        pwd_layout.addWidget(pwd_btn)
        
        pwd_group.setLayout(pwd_layout)
        layout.addWidget(pwd_group)
        
        # 预测输出
        pred_output_group = QGroupBox("预测结果")
        pred_output_layout = QVBoxLayout()
        
        self.pred_output = QPlainTextEdit()
        self.pred_output.setReadOnly(True)
        pred_output_layout.addWidget(self.pred_output)
        
        pred_output_group.setLayout(pred_output_layout)
        layout.addWidget(pred_output_group)
        
        return widget
    
    def create_model_info_tab(self):
        """创建模型信息选项卡"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # 模型状态表
        status_group = QGroupBox("模型状态")
        status_layout = QVBoxLayout()
        
        self.model_table = QTableWidget()
        self.model_table.setColumnCount(4)
        self.model_table.setHorizontalHeaderLabels(["模型名称", "状态", "文件路径", "最后更新"])
        self.model_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.model_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        status_layout.addWidget(self.model_table)
        
        status_group.setLayout(status_layout)
        layout.addWidget(status_group)
        
        # 模型说明
        info_group = QGroupBox("模型说明")
        info_layout = QVBoxLayout()
        
        self.info_output = QPlainTextEdit()
        self.info_output.setReadOnly(True)
        self.info_output.setPlainText(self.get_model_descriptions())
        info_layout.addWidget(self.info_output)
        
        info_group.setLayout(info_layout)
        layout.addWidget(info_group)
        
        # 刷新按钮
        refresh_btn = QPushButton("刷新模型状态")
        refresh_btn.clicked.connect(self.load_model_info)
        layout.addWidget(refresh_btn)
        
        return widget
    
    def get_model_descriptions(self):
        """获取模型说明"""
        return """
📊 漏洞分类器 (VulnerabilityClassifier)
   - 算法: VotingClassifier (RandomForest + GradientBoosting + MLP)
   - 功能: 根据漏洞特征预测漏洞类别 (rce, sqli, xss, dos等)
   - 输入: 漏洞名称、CVSS分数、端口、服务、是否有EXP等
   - 输出: 漏洞类别、置信度、修复建议

🛤️ 攻击路径预测器 (AttackPathPredictor)
   - 算法: GradientBoostingClassifier
   - 功能: 预测攻击者可能利用的攻击路径
   - 输入: 网络拓扑、漏洞列表、资产价值
   - 输出: 攻击路径列表 (按概率排序)

🔍 异常检测器 (AnomalyDetector)
   - 算法: IsolationForest
   - 功能: 检测网络流量、用户行为中的异常
   - 输入: 行为特征向量 (连接数、流量大小、请求频率等)
   - 输出: 异常样本列表、异常分数

📈 风险评分预测器 (RiskScorePredictor)
   - 算法: GradientBoostingRegressor
   - 功能: 预测目标系统的整体风险评分
   - 输入: 漏洞信息、资产价值、安全控制措施
   - 输出: 风险评分 (0-100)、风险等级、风险因素

🔑 凭证模式分析器 (CredentialPatternAnalyzer)
   - 算法: 规则引擎 + 模式匹配
   - 功能: 分析密码强度、检测弱密码、发现凭证复用
   - 输入: 用户名/密码列表
   - 输出: 强度评分、发现的问题、改进建议
"""
    
    def select_model_dir(self):
        """选择模型目录"""
        dir_path = QFileDialog.getExistingDirectory(self, "选择模型目录")
        if dir_path:
            self.model_dir = dir_path
            self.model_dir_input.setText(dir_path)
    
    def select_exphub_dir(self):
        """选择学习数据目录"""
        dir_path = QFileDialog.getExistingDirectory(self, "选择学习数据目录 (包含渗透测试脚本)")
        if dir_path:
            self.exphub_dir = dir_path
            self.exphub_dir_input.setText(dir_path)
            self.append_log(f"[*] 已设置学习数据目录: {dir_path}")
    
    def clear_exphub_dir(self):
        """清除学习数据目录"""
        self.exphub_dir = ""
        self.exphub_dir_input.clear()
        self.append_log("[*] 已清除学习数据目录，将仅使用合成数据训练")
    
    def on_gpu_toggle(self):
        """GPU开关切换"""
        if self.gpu_checkbox.isChecked():
            self.append_log("[*] 检测GPU设备...")
            try:
                from modules.ml.gpu_support import GPUDetector, get_gpu_accelerator
                gpu_info = GPUDetector.detect()
                if gpu_info.available:
                    self.gpu_status_label.setText(f"✅ {gpu_info.device_name} ({gpu_info.memory_free:.0f}/{gpu_info.memory_total:.0f} MB)")
                    self.gpu_status_label.setStyleSheet("color: #4caf50;")
                    self.append_log(f"[+] GPU可用: {gpu_info}")
                else:
                    self.gpu_status_label.setText("❌ 未检测到可用GPU")
                    self.gpu_status_label.setStyleSheet("color: #f44336;")
                    self.gpu_checkbox.setChecked(False)
                    self.append_log("[!] GPU不可用，已自动关闭GPU加速")
            except Exception as e:
                self.gpu_status_label.setText(f"❌ GPU检测失败: {e}")
                self.gpu_status_label.setStyleSheet("color: #f44336;")
                self.gpu_checkbox.setChecked(False)
                self.append_log(f"[!] GPU检测失败: {e}")
        else:
            self.gpu_status_label.setText("GPU加速已关闭")
            self.gpu_status_label.setStyleSheet("color: #9e9e9e;")
            self.append_log("[*] GPU加速已关闭")
    
    def start_training(self):
        """开始训练"""
        # 获取任务类型
        task_map = {
            "训练所有模型": "train_all",
            "漏洞分类器 (VulnerabilityClassifier)": "vuln_classifier",
            "攻击路径预测器 (AttackPathPredictor)": "attack_path",
            "异常检测器 (AnomalyDetector)": "anomaly_detector",
            "风险评分预测器 (RiskScorePredictor)": "risk_predictor",
            "运行预测演示": "demo"
        }
        
        task_type = task_map.get(self.model_combo.currentText(), "train_all")
        n_samples = self.samples_spin.value()
        
        # 禁用按钮
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress_bar.setValue(0)
        
        # 创建并启动工作线程
        use_gpu = self.gpu_checkbox.isChecked()
        self.worker = TrainingWorker(task_type, n_samples, self.model_dir, self.exphub_dir, use_gpu)
        self.worker.log_signal.connect(self.append_log)
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.finished_signal.connect(self.training_finished)
        self.worker.error_signal.connect(self.training_error)
        self.worker.start()
        
        self.statusBar().showMessage(f"训练中: {self.model_combo.currentText()}")
    
    def stop_training(self):
        """停止训练"""
        if self.worker and self.worker.isRunning():
            self.worker.terminate()
            self.worker.wait()
            self.append_log("[!] 训练已停止")
        
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.statusBar().showMessage("训练已停止")
    
    def training_finished(self, result):
        """训练完成"""
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress_bar.setValue(100)
        
        self.append_log("")
        self.append_log("=" * 60)
        self.append_log("[+] 训练完成!")
        self.append_log(f"[*] 结果: {json.dumps(result, indent=2, ensure_ascii=False)}")
        self.append_log("=" * 60)
        
        self.statusBar().showMessage("训练完成")
        
        # 刷新模型信息
        self.load_model_info()
    
    def training_error(self, error_msg):
        """训练错误"""
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        
        self.append_log(f"[!] 训练错误: {error_msg}")
        self.statusBar().showMessage(f"错误: {error_msg}")
        
        QMessageBox.critical(self, "训练错误", error_msg)
    
    def append_log(self, msg):
        """添加日志"""
        self.log_output.appendPlainText(msg)
        # 自动滚动到底部
        cursor = self.log_output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.log_output.setTextCursor(cursor)
    
    def update_progress(self, value):
        """更新进度"""
        self.progress_bar.setValue(value)
    
    def clear_log(self):
        """清除日志"""
        self.log_output.clear()
    
    def predict_vulnerability(self):
        """预测漏洞"""
        name = self.vuln_name.text().strip()
        cvss = self.vuln_cvss.text().strip()
        port = self.vuln_port.text().strip()
        service = self.vuln_service.currentText()
        
        if not name or not cvss or not port:
            QMessageBox.warning(self, "警告", "请填写漏洞名称、CVSS分数和端口!")
            return
        
        data = {
            'name': name,
            'cvss_score': float(cvss),
            'port': int(port),
            'service': service,
            'is_remote': self.vuln_is_remote.isChecked(),
            'requires_auth': False,
            'has_exploit': self.vuln_has_exploit.isChecked(),
            'is_zero_day': False,
            'epss_score': 0.8,
            'network_complexity': 3.0,
            'attack_complexity': 2.0
        }
        
        self.pred_output.appendPlainText(f"[*] 预测漏洞: {name}")
        
        self.prediction_worker = PredictionWorker("vuln_predict", data)
        self.prediction_worker.log_signal.connect(self.pred_output.appendPlainText)
        self.prediction_worker.finished_signal.connect(self.prediction_finished)
        self.prediction_worker.error_signal.connect(self.prediction_error)
        self.prediction_worker.start()
    
    def predict_risk(self):
        """预测风险"""
        vuln_count = self.risk_vuln_count.value()
        avg_cvss = float(self.risk_avg_cvss.text() or "7.5")
        asset_value = self.risk_asset_value.value()
        internet_facing = self.risk_internet_facing.isChecked()
        
        data = {
            'vulnerabilities': [
                {'cvss_score': avg_cvss, 'has_exploit': True}
                for _ in range(vuln_count)
            ],
            'asset_value': asset_value,
            'data_sensitivity': asset_value,
            'business_impact': asset_value,
            'exposed_services': vuln_count,
            'open_ports': vuln_count * 3,
            'internet_facing': 1 if internet_facing else 0,
            'security_controls': 5,
            'patch_level': 5,
            'monitoring_level': 5,
            'active_exploits': vuln_count // 2,
            'threat_actor_interest': int(avg_cvss)
        }
        
        self.pred_output.appendPlainText(f"[*] 预测风险等级")
        
        self.prediction_worker = PredictionWorker("risk_predict", data)
        self.prediction_worker.log_signal.connect(self.pred_output.appendPlainText)
        self.prediction_worker.finished_signal.connect(self.prediction_finished)
        self.prediction_worker.error_signal.connect(self.prediction_error)
        self.prediction_worker.start()
    
    def check_password(self):
        """检查密码"""
        password = self.password_input.text()
        if not password:
            QMessageBox.warning(self, "警告", "请输入密码!")
            return
        
        self.pred_output.appendPlainText(f"[*] 分析密码强度")
        
        self.prediction_worker = PredictionWorker("password_check", password)
        self.prediction_worker.log_signal.connect(self.pred_output.appendPlainText)
        self.prediction_worker.finished_signal.connect(self.prediction_finished)
        self.prediction_worker.error_signal.connect(self.prediction_error)
        self.prediction_worker.start()
    
    def prediction_finished(self, result):
        """预测完成"""
        self.pred_output.appendPlainText("")
        self.pred_output.appendPlainText("=" * 60)
        self.pred_output.appendPlainText("[+] 预测完成!")
        self.pred_output.appendPlainText(f"[*] 结果: {json.dumps(result, indent=2, ensure_ascii=False, default=str)}")
        self.pred_output.appendPlainText("=" * 60)
    
    def prediction_error(self, error_msg):
        """预测错误"""
        self.pred_output.appendPlainText(f"[!] 预测错误: {error_msg}")
        QMessageBox.critical(self, "预测错误", error_msg)
    
    def load_model_info(self):
        """加载模型信息"""
        self.model_table.setRowCount(0)
        
        models = [
            ("漏洞分类器", "vuln_classifier.pkl"),
            ("攻击路径预测器", "attack_path_predictor.pkl"),
            ("异常检测器", "anomaly_detector.pkl"),
            ("风险评分预测器", "risk_score_predictor.pkl")
        ]
        
        for i, (name, filename) in enumerate(models):
            self.model_table.insertRow(i)
            
            # 模型名称
            name_item = QTableWidgetItem(name)
            self.model_table.setItem(i, 0, name_item)
            
            # 文件路径
            file_path = Path(self.model_dir) / filename
            path_item = QTableWidgetItem(str(file_path))
            self.model_table.setItem(i, 2, path_item)
            
            if file_path.exists():
                # 状态
                status_item = QTableWidgetItem("已训练")
                status_item.setForeground(QColor("#4caf50"))
                self.model_table.setItem(i, 1, status_item)
                
                # 最后更新
                mtime = datetime.fromtimestamp(file_path.stat().st_mtime)
                time_item = QTableWidgetItem(mtime.strftime("%Y-%m-%d %H:%M:%S"))
                self.model_table.setItem(i, 3, time_item)
            else:
                # 状态
                status_item = QTableWidgetItem("未训练")
                status_item.setForeground(QColor("#f44336"))
                self.model_table.setItem(i, 1, status_item)
                
                # 最后更新
                time_item = QTableWidgetItem("-")
                self.model_table.setItem(i, 3, time_item)


def main():
    """主函数"""
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    
    # 设置全局字体
    font = QFont("Arial", 10)
    app.setFont(font)
    
    window = MLTrainerGUI()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
