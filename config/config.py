"""
HunterHK Configuration Module
配置管理模块
"""
import os
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
LOG_DIR = BASE_DIR / "logs"
OUTPUT_DIR = BASE_DIR / "output"

DEFAULT_CONFIG = {
    "deepseek": {
        "api_key": "",
        "api_url": "https://api.deepseek.com/v1/chat/completions",
        "model": "deepseek-chat",
        "max_tokens": 2000,
        "temperature": 0.7
    },
    "nmap": {
        "default_ports": "1-1000",
        "scan_type": "SYN",
        "timing_template": "T4",
        "service_detection": True,
        "os_detection": False,
        "scripts": ["vuln", "default"]
    },
    "impacket": {
        "default_timeout": 30,
        "max_retries": 3,
        "smb_port": 445,
        "wmi_port": 135
    },
    "report": {
        "output_format": ["pdf", "html", "json"],
        "include_charts": True,
        "risk_threshold": {"low": 3.0, "medium": 5.0, "high": 7.0, "critical": 9.0}
    },
    "logging": {
        "level": "INFO",
        "file": "hunterhk.log",
        "max_size_mb": 50,
        "backup_count": 5
    }
}


class ConfigManager:
    """配置管理器"""
    
    def __init__(self, config_file=None):
        self.config_file = config_file or CONFIG_DIR / "config.json"
        self.config = DEFAULT_CONFIG.copy()
        self.load_config()
    
    def load_config(self):
        """加载配置文件"""
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    user_config = json.load(f)
                self._merge_config(self.config, user_config)
            except Exception as e:
                print(f"[!] 配置文件加载失败: {e}")
    
    def save_config(self):
        """保存配置到文件"""
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_file, 'w', encoding='utf-8') as f:
            json.dump(self.config, f, indent=4, ensure_ascii=False)
    
    def get(self, key_path, default=None):
        """获取配置值，支持点号分隔的路径"""
        keys = key_path.split('.')
        value = self.config
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        return value
    
    def set(self, key_path, value):
        """设置配置值"""
        keys = key_path.split('.')
        config = self.config
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        config[keys[-1]] = value
    
    def _merge_config(self, base, override):
        """递归合并配置"""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._merge_config(base[key], value)
            else:
                base[key] = value
    
    def create_default_config(self):
        """创建默认配置文件"""
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_file, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_CONFIG, f, indent=4, ensure_ascii=False)
        print(f"[+] 默认配置文件已创建: {self.config_file}")
