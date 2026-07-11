"""
HunterHK GPU Support Module
GPU加速支持模块

功能:
1. GPU硬件检测 (NVIDIA CUDA / AMD ROCm / Intel)
2. 自动选择最佳计算后端
3. GPU加速训练配置
4. 显存管理

⚠️ 免责声明: 本模块仅用于授权的安全测试和防御分析
"""

import os
import sys
import logging
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class GPUInfo:
    """GPU信息"""
    
    def __init__(self):
        self.available = False
        self.device_name = ""
        self.device_type = ""  # cuda, rocm, intel, none
        self.memory_total = 0  # MB
        self.memory_free = 0   # MB
        self.compute_capability = ""
        self.driver_version = ""
        self.error_msg = ""
    
    def __str__(self) -> str:
        if self.available:
            return (f"GPU: {self.device_name} ({self.device_type.upper()})\n"
                    f"显存: {self.memory_free}/{self.memory_total} MB\n"
                    f"计算能力: {self.compute_capability}\n"
                    f"驱动版本: {self.driver_version}")
        return "GPU: 不可用 (使用CPU)"


class GPUDetector:
    """
    GPU检测器
    
    检测系统中可用的GPU设备，并返回GPU信息
    """
    
    @staticmethod
    def detect() -> GPUInfo:
        """
        检测GPU设备
        
        返回:
            GPUInfo对象，包含GPU信息
        """
        info = GPUInfo()
        
        # 1. 尝试检测 NVIDIA CUDA
        if GPUDetector._detect_nvidia(info):
            return info
        
        # 2. 尝试检测 AMD ROCm
        if GPUDetector._detect_amd(info):
            return info
        
        # 3. 尝试检测 Intel GPU
        if GPUDetector._detect_intel(info):
            return info
        
        # 4. 无可用GPU
        info.error_msg = "未检测到可用的GPU设备"
        return info
    
    @staticmethod
    def _detect_nvidia(info: GPUInfo) -> bool:
        """检测NVIDIA GPU"""
        try:
            import subprocess
            result = subprocess.run(
                ['nvidia-smi', '--query-gpu=name,memory.total,memory.free,driver_version,compute_cap',
                 '--format=csv,noheader,nounits'],
                capture_output=True, text=True, timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                line = result.stdout.strip().split('\n')[0]
                parts = [p.strip() for p in line.split(',')]
                
                info.available = True
                info.device_type = "cuda"
                info.device_name = parts[0] if len(parts) > 0 else "Unknown"
                info.memory_total = float(parts[1]) if len(parts) > 1 else 0
                info.memory_free = float(parts[2]) if len(parts) > 2 else 0
                info.driver_version = parts[3] if len(parts) > 3 else ""
                info.compute_capability = parts[4] if len(parts) > 4 else ""
                
                logger.info(f"[+] 检测到 NVIDIA GPU: {info.device_name}")
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired, Exception) as e:
            logger.debug(f"NVIDIA GPU检测失败: {e}")
        
        # 尝试通过PyTorch检测
        try:
            import torch
            if torch.cuda.is_available():
                info.available = True
                info.device_type = "cuda"
                info.device_name = torch.cuda.get_device_name(0)
                info.memory_total = torch.cuda.get_device_properties(0).total_memory / (1024 * 1024)
                info.memory_free = info.memory_total - (torch.cuda.memory_allocated(0) / (1024 * 1024))
                info.driver_version = torch.version.cuda or ""
                info.compute_capability = f"{torch.cuda.get_device_capability(0)[0]}.{torch.cuda.get_device_capability(0)[1]}"
                
                logger.info(f"[+] 通过PyTorch检测到 NVIDIA GPU: {info.device_name}")
                return True
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"PyTorch GPU检测失败: {e}")
        
        return False
    
    @staticmethod
    def _detect_amd(info: GPUInfo) -> bool:
        """检测AMD GPU (ROCm)"""
        try:
            import torch
            if hasattr(torch, 'hip') and torch.cuda.is_available():
                info.available = True
                info.device_type = "rocm"
                info.device_name = torch.cuda.get_device_name(0)
                info.memory_total = torch.cuda.get_device_properties(0).total_memory / (1024 * 1024)
                info.memory_free = info.memory_total - (torch.cuda.memory_allocated(0) / (1024 * 1024))
                info.driver_version = torch.version.hip or ""
                info.compute_capability = f"{torch.cuda.get_device_capability(0)[0]}.{torch.cuda.get_device_capability(0)[1]}"
                
                logger.info(f"[+] 检测到 AMD ROCm GPU: {info.device_name}")
                return True
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"AMD GPU检测失败: {e}")
        
        return False
    
    @staticmethod
    def _detect_intel(info: GPUInfo) -> bool:
        """检测Intel GPU (XPU/SYCL)"""
        try:
            import torch
            if hasattr(torch, 'xpu') and torch.xpu.is_available():
                info.available = True
                info.device_type = "intel"
                info.device_name = "Intel XPU"
                info.memory_total = torch.xpu.get_device_properties(0).total_memory / (1024 * 1024)
                info.memory_free = info.memory_total
                info.driver_version = ""
                info.compute_capability = ""
                
                logger.info(f"[+] 检测到 Intel GPU: {info.device_name}")
                return True
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"Intel GPU检测失败: {e}")
        
        return False


class GPUAccelerator:
    """
    GPU加速器
    
    提供GPU加速的训练和推理功能
    """
    
    def __init__(self):
        self.gpu_info = GPUDetector.detect()
        self.backend = self._select_backend()
        self.device = self._get_device()
    
    def _select_backend(self) -> str:
        """选择最佳计算后端"""
        if not self.gpu_info.available:
            return "cpu"
        
        # 检查可用的GPU加速库
        if self._has_cuml():
            return "cuml"
        if self._has_torch():
            return "torch"
        if self._has_tensorflow():
            return "tensorflow"
        
        return "cpu"
    
    def _get_device(self) -> str:
        """获取计算设备"""
        if self.backend == "torch":
            try:
                import torch
                if self.gpu_info.device_type == "cuda":
                    return "cuda"
                elif self.gpu_info.device_type == "rocm":
                    return "cuda"  # ROCm也使用cuda接口
                elif self.gpu_info.device_type == "intel":
                    return "xpu"
            except ImportError:
                pass
        return "cpu"
    
    @staticmethod
    def _has_cuml() -> bool:
        """检查是否安装cuML"""
        try:
            import cuml
            return True
        except ImportError:
            return False
    
    @staticmethod
    def _has_torch() -> bool:
        """检查是否安装PyTorch"""
        try:
            import torch
            return True
        except ImportError:
            return False
    
    @staticmethod
    def _has_tensorflow() -> bool:
        """检查是否安装TensorFlow"""
        try:
            import tensorflow
            return True
        except ImportError:
            return False
    
    def get_accelerated_model(self, model_type: str, **kwargs):
        """
        获取GPU加速的模型
        
        参数:
            model_type: 模型类型 ('random_forest', 'gradient_boosting', 'mlp', 'svm', etc.)
            **kwargs: 模型参数
        
        返回:
            模型实例 (GPU加速版本或CPU版本)
        """
        if self.backend == "cuml":
            return self._get_cuml_model(model_type, **kwargs)
        elif self.backend == "torch":
            return self._get_torch_model(model_type, **kwargs)
        else:
            return self._get_sklearn_model(model_type, **kwargs)
    
    def _get_cuml_model(self, model_type: str, **kwargs):
        """获取cuML GPU加速模型"""
        from cuml import RandomForestClassifier as cuRF
        from cuml import RandomForestRegressor as cuRFR
        from cuml.linear_model import LogisticRegression as cuLR
        from cuml.svm import SVC as cuSVC
        from cuml.neighbors import KNeighborsClassifier as cuKNN
        
        model_map = {
            'random_forest': cuRF,
            'random_forest_regressor': cuRFR,
            'logistic_regression': cuLR,
            'svm': cuSVC,
            'knn': cuKNN,
        }
        
        model_class = model_map.get(model_type)
        if model_class:
            return model_class(**kwargs)
        return self._get_sklearn_model(model_type, **kwargs)
    
    def _get_torch_model(self, model_type: str, **kwargs):
        """获取PyTorch模型"""
        if model_type == 'mlp':
            return self._create_torch_mlp(**kwargs)
        return self._get_sklearn_model(model_type, **kwargs)
    
    def _create_torch_mlp(self, hidden_layers=(128, 64), n_features=13, n_classes=10, **kwargs):
        """创建PyTorch MLP模型"""
        import torch
        import torch.nn as nn
        
        class TorchMLP(nn.Module):
            def __init__(self, input_size, hidden_sizes, num_classes):
                super().__init__()
                layers = []
                prev_size = input_size
                for h_size in hidden_sizes:
                    layers.extend([
                        nn.Linear(prev_size, h_size),
                        nn.ReLU(),
                        nn.Dropout(0.3)
                    ])
                    prev_size = h_size
                layers.append(nn.Linear(prev_size, num_classes))
                self.network = nn.Sequential(*layers)
            
            def forward(self, x):
                return self.network(x)
        
        model = TorchMLP(n_features, hidden_layers, n_classes)
        model = model.to(self.device)
        return model
    
    def _get_sklearn_model(self, model_type: str, **kwargs):
        """获取sklearn模型 (CPU)"""
        from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, RandomForestRegressor
        from sklearn.neural_network import MLPClassifier
        from sklearn.svm import SVC
        from sklearn.neighbors import KNeighborsClassifier
        from sklearn.linear_model import LogisticRegression
        
        model_map = {
            'random_forest': RandomForestClassifier,
            'gradient_boosting': GradientBoostingClassifier,
            'random_forest_regressor': RandomForestRegressor,
            'mlp': MLPClassifier,
            'svm': SVC,
            'knn': KNeighborsClassifier,
            'logistic_regression': LogisticRegression,
        }
        
        model_class = model_map.get(model_type)
        if model_class:
            return model_class(**kwargs)
        raise ValueError(f"未知模型类型: {model_type}")
    
    def to_device(self, data):
        """将数据移动到GPU设备"""
        if self.backend == "torch":
            import torch
            if isinstance(data, torch.Tensor):
                return data.to(self.device)
            return torch.tensor(data, dtype=torch.float32).to(self.device)
        return data
    
    def get_status(self) -> Dict:
        """获取GPU状态"""
        return {
            'available': self.gpu_info.available,
            'device_name': self.gpu_info.device_name,
            'device_type': self.gpu_info.device_type,
            'backend': self.backend,
            'device': self.device,
            'memory_total_mb': self.gpu_info.memory_total,
            'memory_free_mb': self.gpu_info.memory_free,
            'compute_capability': self.gpu_info.compute_capability,
            'driver_version': self.gpu_info.driver_version,
        }
    
    def __str__(self) -> str:
        status = self.get_status()
        lines = [
            f"GPU加速状态:",
            f"  可用: {status['available']}",
            f"  设备: {status['device_name']}",
            f"  类型: {status['device_type']}",
            f"  后端: {status['backend']}",
            f"  显存: {status['memory_free_mb']:.0f}/{status['memory_total_mb']:.0f} MB",
        ]
        return '\n'.join(lines)


# 全局GPU加速器实例
_gpu_accelerator = None

def get_gpu_accelerator() -> GPUAccelerator:
    """获取全局GPU加速器实例"""
    global _gpu_accelerator
    if _gpu_accelerator is None:
        _gpu_accelerator = GPUAccelerator()
    return _gpu_accelerator


def is_gpu_available() -> bool:
    """检查GPU是否可用"""
    return get_gpu_accelerator().gpu_info.available


def get_gpu_status() -> Dict:
    """获取GPU状态"""
    return get_gpu_accelerator().get_status()


if __name__ == "__main__":
    # 测试GPU检测
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 60)
    print("HunterHK GPU 检测")
    print("=" * 60)
    
    # 检测GPU
    gpu_info = GPUDetector.detect()
    print(gpu_info)
    print()
    
    # GPU加速器状态
    accelerator = get_gpu_accelerator()
    print(accelerator)
    print()
    
    # 获取加速模型
    if accelerator.gpu_info.available:
        print("[*] 获取GPU加速模型...")
        model = accelerator.get_accelerated_model('random_forest', n_estimators=100)
        print(f"[+] 模型类型: {type(model).__name__}")
    else:
        print("[!] GPU不可用，使用CPU模式")
