"""
HunterHK ML Model Trainer
安全机器学习模型训练脚本

用于预训练和更新安全分析模型

️ 免责声明: 本脚本仅用于授权的安全测试和防御分析
"""

import sys
import json
import logging
import numpy as np
from pathlib import Path

# 添加项目根目录到路径 (virusanyale 目录，使 hunterhk 包可导入)
project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(project_root))

from hunterhk.modules.ml.security_ml import (
    SecurityMLManager,
    VulnerabilityClassifier,
    AttackPathPredictor,
    AnomalyDetector,
    RiskScorePredictor,
    TrainingSampleGenerator,
    SecurityMLConfig
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ModelTrainer:
    """模型训练器"""
    
    def __init__(self, model_dir=None, use_gpu=False):
        self.model_dir = model_dir or SecurityMLConfig.DEFAULT_MODEL_DIR
        self.use_gpu = use_gpu
        self.ml_manager = SecurityMLManager(self.model_dir, use_gpu=use_gpu)
        SecurityMLConfig.ensure_dirs()
        
        if use_gpu:
            logger.info("[*] GPU加速已启用")
    
    def train_vulnerability_classifier(self, n_samples=2000):
        """训练漏洞分类器"""
        logger.info("=" * 60)
        logger.info("训练漏洞分类器")
        logger.info("=" * 60)
        
        # 生成训练样本
        logger.info(f"[*] 生成 {n_samples} 个训练样本...")
        X, y = TrainingSampleGenerator.generate_vulnerability_samples(n_samples)
        
        # 划分训练集和测试集
        from sklearn.model_selection import train_test_split
        # 检查是否可以进行分层抽样（每个类别至少需要2个样本）
        from collections import Counter
        label_counts = Counter(y)
        min_count = min(label_counts.values())
        
        if min_count >= 2:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
        else:
            # 对于样本不足的类别，使用简单随机分割
            logger.warning(f"[!] 部分类别样本不足 (最少: {min_count})，使用简单随机分割")
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )
        
        logger.info(f"[*] 训练集: {len(X_train)} 样本, 测试集: {len(X_test)} 样本")
        
        # 训练模型
        self.ml_manager.vuln_classifier.train(X_train, y_train)
        
        # 评估模型
        logger.info("[*] 评估模型性能...")
        evaluation = self.ml_manager.vuln_classifier.evaluate(X_test, y_test)
        
        logger.info(f"[+] 准确率: {evaluation.get('accuracy', 0):.4f}")
        logger.info(f"[+] 精确率: {evaluation.get('precision', 0):.4f}")
        logger.info(f"[+] 召回率: {evaluation.get('recall', 0):.4f}")
        logger.info(f"[+] F1分数: {evaluation.get('f1_score', 0):.4f}")
        
        # 保存模型
        self.ml_manager.vuln_classifier.save_models()
        logger.info("[+] 漏洞分类器训练完成并保存")
        
        return evaluation
    
    def train_attack_path_predictor(self, n_samples=1500):
        """训练攻击路径预测器"""
        logger.info("=" * 60)
        logger.info("训练攻击路径预测器")
        logger.info("=" * 60)
        
        np.random.seed(42)
        
        # 生成训练样本
        X = []
        y = []
        
        categories = SecurityMLConfig.ATTACK_TYPES
        
        for _ in range(n_samples):
            # 特征: cvss, epss, is_remote, has_exploit, network_depth, 
            #       connected_services, privilege_level, target_value
            feature_vec = [
                np.random.uniform(0, 10),  # cvss
                np.random.uniform(0, 1),   # epss
                np.random.choice([0, 1]),  # is_remote
                np.random.choice([0, 1]),  # has_exploit
                np.random.randint(0, 5),   # network_depth
                np.random.randint(0, 20),  # connected_services
                np.random.randint(0, 5),   # privilege_level
                np.random.randint(1, 10)   # target_value
            ]
            
            # 根据特征生成标签
            if feature_vec[0] >= 9.0 and feature_vec[2] == 1:
                label = "exploitation"
            elif feature_vec[0] >= 7.0:
                label = np.random.choice(["exploitation", "lateral_movement"])
            elif feature_vec[3] == 1:
                label = "weaponization"
            else:
                label = np.random.choice(["reconnaissance", "delivery"])
            
            X.append(feature_vec)
            y.append(label)
        
        X = np.array(X)
        y = np.array(y)
        
        # 划分数据集
        from sklearn.model_selection import train_test_split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        
        logger.info(f"[*] 训练集: {len(X_train)} 样本, 测试集: {len(X_test)} 样本")
        
        # 训练模型
        self.ml_manager.attack_predictor.train(X_train, y_train)
        
        # 评估
        from sklearn.metrics import accuracy_score
        X_test_scaled = self.ml_manager.attack_predictor.scaler.transform(X_test)
        y_pred = self.ml_manager.attack_predictor.path_model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test, y_pred)
        
        logger.info(f"[+] 攻击路径预测器准确率: {accuracy:.4f}")
        
        # 保存模型
        self.ml_manager.attack_predictor.save_model()
        logger.info("[+] 攻击路径预测器训练完成并保存")
        
        return {"accuracy": accuracy}
    
    def train_anomaly_detector(self, n_normal=1000, contamination=0.05):
        """训练异常检测器"""
        logger.info("=" * 60)
        logger.info("训练异常检测器")
        logger.info("=" * 60)
        
        np.random.seed(42)
        
        # 生成正常行为样本
        X_normal = np.random.normal(
            loc=[100, 10, 50, 5, 2, 1000, 3, 300],  # 均值
            scale=[50, 5, 20, 3, 1, 500, 2, 100],    # 标准差
            size=(n_normal, 8)
        )
        
        # 确保所有值为正
        X_normal = np.abs(X_normal)
        
        logger.info(f"[*] 生成 {n_normal} 个正常行为样本")
        logger.info(f"[*] 异常比例: {contamination}")
        
        # 训练模型
        self.ml_manager.anomaly_detector.train(X_normal, contamination=contamination)
        
        # 测试异常检测
        # 生成一些异常样本
        X_anomaly = np.random.normal(
            loc=[500, 100, 200, 50, 20, 5000, 10, 1000],
            scale=[200, 50, 100, 20, 10, 2000, 5, 500],
            size=(50, 8)
        )
        X_anomaly = np.abs(X_anomaly)
        
        # 合并测试数据
        X_test = np.vstack([X_normal[:100], X_anomaly])
        
        # 检测
        result = self.ml_manager.anomaly_detector.detect(X_test)
        
        total_samples = len(X_test)
        anomalies_found = len(result)
        anomaly_rate = anomalies_found / total_samples if total_samples > 0 else 0
        
        logger.info(f"[+] 总样本: {total_samples}")
        logger.info(f"[+] 检测到异常: {anomalies_found}")
        logger.info(f"[+] 异常率: {anomaly_rate:.4f}")
        
        # 保存模型
        self.ml_manager.anomaly_detector.save_model()
        logger.info("[+] 异常检测器训练完成并保存")
        
        return {"total_samples": total_samples, "anomalies_found": anomalies_found, "anomaly_rate": anomaly_rate}
    
    def train_risk_predictor(self, n_samples=1000):
        """训练风险评分预测器"""
        logger.info("=" * 60)
        logger.info("训练风险评分预测器")
        logger.info("=" * 60)
        
        # 生成训练样本
        logger.info(f"[*] 生成 {n_samples} 个训练样本...")
        X, y = TrainingSampleGenerator.generate_risk_samples(n_samples)
        
        # 划分数据集
        from sklearn.model_selection import train_test_split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        
        logger.info(f"[*] 训练集: {len(X_train)} 样本, 测试集: {len(X_test)} 样本")
        
        # 训练模型
        self.ml_manager.risk_predictor.train(X_train, y_train)
        
        # 评估
        from sklearn.metrics import mean_squared_error, mean_absolute_error, r2_score
        X_test_scaled = self.ml_manager.risk_predictor.scaler.transform(X_test)
        y_pred = self.ml_manager.risk_predictor.model.predict(X_test_scaled)
        
        mse = mean_squared_error(y_test, y_pred)
        mae = mean_absolute_error(y_test, y_pred)
        r2 = r2_score(y_test, y_pred)
        
        logger.info(f"[+] 均方误差 (MSE): {mse:.4f}")
        logger.info(f"[+] 平均绝对误差 (MAE): {mae:.4f}")
        logger.info(f"[+] R² 分数: {r2:.4f}")
        
        # 保存模型
        self.ml_manager.risk_predictor.save_model()
        logger.info("[+] 风险评分预测器训练完成并保存")
        
        return {"mse": mse, "mae": mae, "r2": r2}
    
    def train_all_models(self):
        """训练所有模型"""
        logger.info("=" * 60)
        logger.info("开始训练所有安全ML模型")
        logger.info("=" * 60)
        
        results = {}
        
        # 训练漏洞分类器
        results['vulnerability_classifier'] = self.train_vulnerability_classifier()
        
        # 训练攻击路径预测器
        results['attack_path_predictor'] = self.train_attack_path_predictor()
        
        # 训练异常检测器
        results['anomaly_detector'] = self.train_anomaly_detector()
        
        # 训练风险评分预测器
        results['risk_predictor'] = self.train_risk_predictor()
        
        # 保存所有模型
        self.ml_manager.save_all_models()
        
        logger.info("=" * 60)
        logger.info("所有模型训练完成!")
        logger.info("=" * 60)
        
        return results
    
    def demo_prediction(self):
        """演示预测功能"""
        logger.info("=" * 60)
        logger.info("演示预测功能")
        logger.info("=" * 60)
        
        # 加载模型
        self.ml_manager.load_all_models()
        
        # 演示漏洞分类
        logger.info("\n[*] 漏洞分类演示:")
        test_vuln = {
            'name': 'MS17-010 EternalBlue',
            'cvss_score': 9.8,
            'port': 445,
            'service': 'smb',
            'is_remote': True,
            'requires_auth': False,
            'has_exploit': True,
            'is_zero_day': False,
            'epss_score': 0.95,
            'network_complexity': 2.0,
            'attack_complexity': 1.0
        }
        
        prediction = self.ml_manager.vuln_classifier.predict(test_vuln)
        logger.info(f"  漏洞: {prediction['vulnerability']}")
        logger.info(f"  预测类别: {prediction['predicted_category']}")
        logger.info(f"  置信度: {prediction['confidence']:.4f}")
        logger.info(f"  建议: {prediction['recommendations']}")
        
        # 演示风险评估
        logger.info("\n[*] 风险评估演示:")
        test_risk_data = {
            'vulnerabilities': [
                {'cvss_score': 9.8, 'has_exploit': True},
                {'cvss_score': 7.5, 'has_exploit': False},
                {'cvss_score': 5.0, 'has_exploit': False}
            ],
            'asset_value': 8,
            'data_sensitivity': 9,
            'business_impact': 8,
            'exposed_services': 5,
            'open_ports': 15,
            'internet_facing': 1,
            'security_controls': 4,
            'patch_level': 3,
            'monitoring_level': 5,
            'active_exploits': 2,
            'threat_actor_interest': 7
        }
        
        risk_result = self.ml_manager.risk_predictor.predict_risk(test_risk_data)
        logger.info(f"  风险评分: {risk_result['risk_score']:.2f}")
        logger.info(f"  风险等级: {risk_result['risk_level']}")
        logger.info(f"  风险因素: {len(risk_result['risk_factors'])} 个")
        
        # 演示异常检测
        logger.info("\n[*] 异常检测演示:")
        normal_traffic = np.array([[100, 10, 50, 5, 2, 1000, 3, 300]])
        anomaly_traffic = np.array([[500, 100, 200, 50, 20, 5000, 10, 1000]])
        
        normal_result = self.ml_manager.anomaly_detector.detect(normal_traffic)
        anomaly_result = self.ml_manager.anomaly_detector.detect(anomaly_traffic)
        
        logger.info(f"  正常流量检测: {len(normal_result['anomalies'])} 个异常")
        logger.info(f"  异常流量检测: {len(anomaly_result['anomalies'])} 个异常")
        
        # 演示凭证分析
        logger.info("\n[*] 凭证分析演示:")
        test_credentials = [
            {'username': 'admin', 'password': 'password123'},
            {'username': 'user1', 'password': 'Str0ng!P@ssw0rd'},
            {'username': 'user2', 'password': '123456'},
            {'username': 'user3', 'password': 'qwerty'},
            {'username': 'admin2', 'password': 'password123'}  # 复用
        ]
        
        cred_analysis = self.ml_manager.credential_analyzer.analyze_credential_list(test_credentials)
        reused = self.ml_manager.credential_analyzer.detect_credential_reuse(test_credentials)
        
        logger.info(f"  分析凭证数: {cred_analysis['total_analyzed']}")
        logger.info(f"  弱凭证数: {cred_analysis['weak_credentials']}")
        logger.info(f"  弱凭证率: {cred_analysis['weak_rate']:.2%}")
        logger.info(f"  复用凭证组: {len(reused)}")
        
        logger.info("\n[+] 演示完成!")


def main():
    """主函数"""
    import argparse
    
    parser = argparse.ArgumentParser(description='HunterHK ML模型训练器')
    parser.add_argument('--train-all', action='store_true', help='训练所有模型')
    parser.add_argument('--train-vuln', action='store_true', help='训练漏洞分类器')
    parser.add_argument('--train-attack', action='store_true', help='训练攻击路径预测器')
    parser.add_argument('--train-anomaly', action='store_true', help='训练异常检测器')
    parser.add_argument('--train-risk', action='store_true', help='训练风险评分预测器')
    parser.add_argument('--demo', action='store_true', help='运行演示')
    parser.add_argument('--samples', type=int, default=2000, help='训练样本数量')
    parser.add_argument('--model-dir', type=str, default=None, help='模型保存目录')
    parser.add_argument('--gpu', action='store_true', help='启用GPU加速')
    parser.add_argument('--gpu-info', action='store_true', help='显示GPU信息并退出')
    
    args = parser.parse_args()
    
    # 显示GPU信息
    if args.gpu_info:
        from modules.ml.gpu_support import GPUDetector, get_gpu_status
        gpu_info = GPUDetector.detect()
        print("=" * 60)
        print("HunterHK GPU 信息")
        print("=" * 60)
        print(gpu_info)
        print()
        status = get_gpu_status()
        print(f"详细状态: {json.dumps(status, indent=2, ensure_ascii=False)}")
        return
    
    trainer = ModelTrainer(model_dir=args.model_dir, use_gpu=args.gpu)
    
    if args.train_all:
        trainer.train_all_models()
    elif args.train_vuln:
        trainer.train_vulnerability_classifier(args.samples)
    elif args.train_attack:
        trainer.train_attack_path_predictor(args.samples)
    elif args.train_anomaly:
        trainer.train_anomaly_detector()
    elif args.train_risk:
        trainer.train_risk_predictor(args.samples)
    elif args.demo:
        trainer.demo_prediction()
    else:
        # 默认: 训练所有模型并演示
        logger.info("未指定操作，默认训练所有模型并运行演示...")
        trainer.train_all_models()
        trainer.demo_prediction()


if __name__ == "__main__":
    main()
