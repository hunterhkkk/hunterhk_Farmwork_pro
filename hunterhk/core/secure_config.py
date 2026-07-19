#!/usr/bin/env python3
"""
HunterHK - 安全配置存储
使用 AES-256-GCM 加密敏感配置信息
"""
import os
import json
import base64
import hashlib
from pathlib import Path
from typing import Optional, Dict, Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# 尝试使用 C 扩展
try:
    from hunterhk.core import _key_verify
    USE_C_EXTENSION = True
except ImportError:
    USE_C_EXTENSION = False


class SecureConfig:
    """安全配置管理器"""
    
    def __init__(self, config_file: Optional[Path] = None, master_password: Optional[str] = None):
        """初始化安全配置
        
        Args:
            config_file: 配置文件路径
            master_password: 主密码（用于派生加密密钥）
        """
        if config_file is None:
            config_file = Path(__file__).resolve().parent.parent.parent / "data" / "secure_config.enc"
        
        self.config_file = config_file
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        
        # 使用环境变量或提供的主密码
        self.master_password = master_password or os.environ.get('HUNTERHK_MASTER_PASSWORD', '')
        
        if not self.master_password:
            # 生成一个基于机器特征的密钥
            self.master_password = self._generate_machine_key()
        
        self._config_cache: Optional[Dict[str, Any]] = None
    
    def _generate_machine_key(self) -> str:
        """基于机器特征生成密钥"""
        # 使用机器名、用户目录等生成唯一密钥
        machine_info = f"{os.environ.get('COMPUTERNAME', 'unknown')}_{os.environ.get('USERPROFILE', 'unknown')}_hunterhk_v1"
        return hashlib.sha256(machine_info.encode()).hexdigest()
    
    def _derive_key(self, salt: bytes) -> bytes:
        """从主密码派生加密密钥"""
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography 库未安装，请运行: pip install cryptography")
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,  # AES-256
            salt=salt,
            iterations=100000,
        )
        return kdf.derive(self.master_password.encode())
    
    def _encrypt(self, plaintext: str) -> bytes:
        """加密数据
        
        Args:
            plaintext: 要加密的明文
            
        Returns:
            加密后的数据（包含 salt 和 nonce）
        """
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography 库未安装")
        
        # 生成随机 salt 和 nonce
        salt = os.urandom(16)
        nonce = os.urandom(12)
        
        # 派生密钥
        key = self._derive_key(salt)
        
        # 加密
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        
        # 组合: salt (16) + nonce (12) + ciphertext
        return salt + nonce + ciphertext
    
    def _decrypt(self, encrypted_data: bytes) -> str:
        """解密数据
        
        Args:
            encrypted_data: 加密的数据
            
        Returns:
            解密后的明文
        """
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography 库未安装")
        
        # 提取 salt, nonce, ciphertext
        salt = encrypted_data[:16]
        nonce = encrypted_data[16:28]
        ciphertext = encrypted_data[28:]
        
        # 派生密钥
        key = self._derive_key(salt)
        
        # 解密
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        
        return plaintext.decode('utf-8')
    
    def save_config(self, config: Dict[str, Any]) -> bool:
        """保存加密配置
        
        Args:
            config: 要保存的配置字典
            
        Returns:
            是否保存成功
        """
        try:
            # 序列化为 JSON
            plaintext = json.dumps(config, ensure_ascii=False)
            
            # 加密
            encrypted = self._encrypt(plaintext)
            
            # 保存到文件
            with open(self.config_file, 'wb') as f:
                f.write(encrypted)
            
            # 更新缓存
            self._config_cache = config
            
            return True
            
        except Exception as e:
            print(f"[!] 保存配置失败: {e}")
            return False
    
    def load_config(self) -> Optional[Dict[str, Any]]:
        """加载加密配置
        
        Returns:
            配置字典，失败返回 None
        """
        # 使用缓存
        if self._config_cache is not None:
            return self._config_cache
        
        if not self.config_file.exists():
            return None
        
        try:
            # 读取加密数据
            with open(self.config_file, 'rb') as f:
                encrypted = f.read()
            
            # 解密
            plaintext = self._decrypt(encrypted)
            
            # 解析 JSON
            config = json.loads(plaintext)
            
            # 缓存
            self._config_cache = config
            
            return config
            
        except Exception as e:
            print(f"[!] 加载配置失败: {e}")
            return None
    
    def get(self, key: str, default: Any = None) -> Any:
        """获取配置项
        
        Args:
            key: 配置键
            default: 默认值
            
        Returns:
            配置值
        """
        config = self.load_config()
        if config is None:
            return default
        return config.get(key, default)
    
    def set(self, key: str, value: Any) -> bool:
        """设置配置项
        
        Args:
            key: 配置键
            value: 配置值
            
        Returns:
            是否设置成功
        """
        config = self.load_config() or {}
        config[key] = value
        return self.save_config(config)
    
    def delete(self, key: str) -> bool:
        """删除配置项
        
        Args:
            key: 配置键
            
        Returns:
            是否删除成功
        """
        config = self.load_config()
        if config is None:
            return False
        
        if key in config:
            del config[key]
            return self.save_config(config)
        
        return False


def save_vm_config(host: str, username: str, ssh_key_path: str,
                   password: Optional[str] = None,
                   master_password: Optional[str] = None) -> bool:
    """保存虚拟机配置（加密存储）

    Args:
        host: 虚拟机 IP
        username: SSH 用户名
        ssh_key_path: SSH 私钥路径
        password: SSH 密码（作为 SFTP 回退认证）
        master_password: 主密码（可选）

    Returns:
        是否保存成功
    """
    secure_config = SecureConfig(master_password=master_password)

    # 读取 SSH 私钥内容
    ssh_key_content = ""
    if os.path.exists(ssh_key_path):
        with open(ssh_key_path, 'r') as f:
            ssh_key_content = f.read()

    config = {
        "vm_host": host,
        "vm_username": username,
        "vm_ssh_key": ssh_key_content,
        "vm_password": password or "",
    }

    return secure_config.save_config(config)


def load_vm_config(master_password: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """加载虚拟机配置
    
    Args:
        master_password: 主密码（可选）
        
    Returns:
        虚拟机配置字典
    """
    secure_config = SecureConfig(master_password=master_password)
    return secure_config.load_config()


if __name__ == "__main__":
    # 测试
    print("=== 安全配置测试 ===\n")
    
    # 保存配置
    test_config = {
        "vm_host": "192.168.191.131",
        "vm_username": "hk",
        "vm_ssh_key": "test_key_content"
    }
    
    sc = SecureConfig()
    if sc.save_config(test_config):
        print("[+] 配置保存成功")
    
    # 加载配置
    loaded = sc.load_config()
    if loaded:
        print(f"[+] 配置加载成功: {loaded}")
    
    print("\n[OK] 测试完成")
