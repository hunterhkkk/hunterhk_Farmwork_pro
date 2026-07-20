#!/usr/bin/env python3
"""
HunterHK - 密钥管理系统（服务器验证版）
从远程服务器拉取对应用户机 IP 的密钥文件，与用户输入的密钥比对验证

验证流程:
1. 获取本机 IP
2. SSH/SFTP 连接服务器，读取 /home/hk/keycode/<本机IP>.key
3. 用户输入密钥
4. 比对哈希验证
"""
import json
import socket
import secrets
import string
import subprocess
import logging
import hashlib
import hmac
import os
import sys
from pathlib import Path
from typing import Optional
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

# 尝试导入 C 扩展
_USE_C_EXTENSION = False
try:
    from hunterhk.core import _key_verify
    _USE_C_EXTENSION = True
    logger.info("使用 C 扩展进行密钥验证")
except ImportError:
    logger.debug("C 扩展未编译，使用 Python 实现")

# 安全配置
HASH_ALGORITHM = "sha256"
HASH_ITERATIONS = 100000
MAX_USE_COUNT = 10
KEY_EXPIRY_DAYS = 30


class KeyManager:
    """密钥管理器 - 服务器验证版

    密钥存储在远程服务器 /home/hk/keycode/<IP>.key
    本机只存储密钥哈希（用于后续启动跳过验证）
    """

    def __init__(self):
        self.key_file = Path(__file__).parent.parent.parent / "data" / "current_key.json"
        self.key_file.parent.mkdir(parents=True, exist_ok=True)

        if os.name != 'nt':
            try:
                os.chmod(self.key_file.parent, 0o700)
            except Exception:
                pass

    # ==================== 网络工具 ====================

    @staticmethod
    def get_local_ip() -> str:
        """获取本机局域网 IP 地址"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0)
            s.connect(('10.254.254.254', 1))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            pass

        # 回退方案：遍历网卡
        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            if ip and not ip.startswith('127.'):
                return ip
        except Exception:
            pass

        return '127.0.0.1'

    @staticmethod
    def get_all_local_ips() -> list:
        """获取本机所有可能的 IP 地址（用于匹配服务器上的密钥文件）"""
        ips = []

        # 方法1: UDP 探测
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0)
            s.connect(('10.254.254.254', 1))
            ip = s.getsockname()[0]
            s.close()
            if ip:
                ips.append(ip)
        except Exception:
            pass

        # 方法2: hostname
        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            if ip and ip not in ips:
                ips.append(ip)
        except Exception:
            pass

        # 方法3: 枚举所有接口
        try:
            import platform
            if platform.system() == 'Windows':
                output = subprocess.check_output(
                    'ipconfig | findstr /i "IPv4"', shell=True, text=True
                )
                for line in output.split('\n'):
                    if ':' in line:
                        ip = line.split(':')[-1].strip()
                        if ip and ip not in ips and not ip.startswith('127.'):
                            ips.append(ip)
        except Exception:
            pass

        return ips

    # ==================== 哈希 / 验证 ====================

    def _hash_key(self, key: str, salt: Optional[str] = None) -> tuple:
        """PBKDF2 哈希密钥"""
        if salt is None:
            salt = secrets.token_hex(16)

        if _USE_C_EXTENSION:
            return _key_verify.hash_key(key, salt)

        key_hash = hashlib.pbkdf2_hmac(
            HASH_ALGORITHM,
            key.encode('utf-8'),
            salt.encode('utf-8'),
            HASH_ITERATIONS
        )
        return key_hash.hex(), salt

    def _check_key_valid(self, data: dict) -> bool:
        """检查密钥是否过期 / 超次数"""
        expires_at = data.get("expires_at")
        if expires_at:
            try:
                if datetime.now() > datetime.fromisoformat(expires_at):
                    logger.warning("密钥已过期")
                    return False
            except ValueError:
                pass

        use_count = data.get("use_count", 0)
        max_uses = data.get("max_uses", MAX_USE_COUNT)
        if use_count >= max_uses:
            logger.warning("密钥使用次数已达上限")
            return False

        return True

    def save_key_hash(self, key: str) -> bool:
        """保存密钥哈希到本地"""
        try:
            key_hash, salt = self._hash_key(key.strip().upper())

            data = {
                "key_hash": key_hash,
                "salt": salt,
                "algorithm": HASH_ALGORITHM,
                "iterations": HASH_ITERATIONS,
                "created_at": datetime.now().isoformat(),
                "expires_at": (datetime.now() + timedelta(days=KEY_EXPIRY_DAYS)).isoformat(),
                "use_count": 0,
                "max_uses": MAX_USE_COUNT,
                "used": False
            }

            with open(self.key_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            if os.name != 'nt':
                try:
                    os.chmod(self.key_file, 0o600)
                except Exception:
                    pass

            return True

        except Exception as e:
            logger.error(f"保存密钥失败: {e}")
            return False

    def load_key_data(self) -> Optional[dict]:
        """读取本地密钥哈希"""
        try:
            if not self.key_file.exists():
                return None
            with open(self.key_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"加载密钥数据失败: {e}")
            return None

    def is_activated(self) -> bool:
        """检查本机是否已激活（本地有有效密钥哈希）"""
        data = self.load_key_data()
        if not data:
            return False
        return self._check_key_valid(data)

    def mark_as_used(self) -> bool:
        """增加使用计数"""
        try:
            if not self.key_file.exists():
                return False

            with open(self.key_file, 'r', encoding='utf-8') as f:
                data = json.load(f)

            data["use_count"] = data.get("use_count", 0) + 1
            data["last_used_at"] = datetime.now().isoformat()

            if data["use_count"] >= data.get("max_uses", MAX_USE_COUNT):
                data["used"] = True

            with open(self.key_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            return True
        except Exception as e:
            logger.error(f"标记密钥失败: {e}")
            return False

    def compare_key(self, input_key: str, stored_hash: str, salt: str) -> bool:
        """比较用户输入的密钥与服务器提供的哈希"""
        input_hash, _ = self._hash_key(input_key.strip().upper(), salt)
        return hmac.compare_digest(input_hash, stored_hash)

    # ==================== SSH 连接 ====================

    def _ssh_connect(self, host: str, username: str, password: str = "",
                     key_filename: str = ""):
        """建立 SSH 连接（密钥优先，密码回退）"""
        import paramiko

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs = {
            "hostname": host,
            "username": username,
            "timeout": 15,
            "look_for_keys": False,
            "allow_agent": False,
        }

        # 策略1: 私钥认证
        if key_filename and os.path.exists(key_filename):
            key_types = [
                ("Ed25519Key", "ed25519"),
                ("RSAKey", "rsa"),
                ("ECDSAKey", "ecdsa"),
            ]
            for class_name, _ in key_types:
                key_class = getattr(paramiko, class_name, None)
                if key_class is None:
                    continue
                try:
                    pkey = key_class.from_private_key_file(key_filename)
                    connect_kwargs["pkey"] = pkey
                    ssh.connect(**connect_kwargs)
                    logger.info(f"私钥认证成功 ({class_name})")
                    return ssh
                except Exception:
                    connect_kwargs.pop("pkey", None)

        # 策略2: 密码认证
        if password:
            try:
                connect_kwargs["password"] = password
                ssh.connect(**connect_kwargs)
                logger.info("密码认证成功")
                return ssh
            except Exception as e:
                raise Exception(f"所有认证方式均失败: {e}")

        raise Exception("没有可用的认证方式")

    # ==================== 核心：从服务器拉取密钥 ====================

    def fetch_key_from_server(self, host: str, username: str,
                               password: str = "", key_filename: str = "",
                               remote_dir: str = "/home/hk/keycode") -> Optional[dict]:
        """从远程服务器拉取对应本机 IP 的密钥文件

        Args:
            host: 服务器 IP
            username: SSH 用户名
            password: SSH 密码
            key_filename: SSH 私钥路径
            remote_dir: 服务器上密钥文件目录

        Returns:
            {"key_hash": ..., "salt": ..., "ip": ...} 或 None
        """
        import paramiko

        ips = self.get_all_local_ips()
        logger.info(f"本机 IP 列表: {ips}")

        ssh = None
        try:
            ssh = self._ssh_connect(host, username, password, key_filename)
            sftp = ssh.open_sftp()

            # 列出远程目录中的所有密钥文件
            try:
                files = sftp.listdir(remote_dir)
            except FileNotFoundError:
                logger.error(f"远程目录不存在: {remote_dir}")
                return None

            key_files = [f for f in files if f.endswith('.key')]
            logger.info(f"远程密钥文件: {key_files}")

            # 按本机 IP 匹配密钥文件
            for ip in ips:
                target_file = f"{ip}.key"
                if target_file in key_files:
                    remote_path = f"{remote_dir}/{target_file}"
                    logger.info(f"找到匹配的密钥文件: {remote_path}")

                    try:
                        with sftp.open(remote_path, 'r') as f:
                            content = f.read().decode('utf-8')

                        data = json.loads(content)
                        data['matched_ip'] = ip
                        sftp.close()
                        ssh.close()
                        return data
                    except Exception as e:
                        logger.error(f"读取远程密钥失败: {e}")
                        sftp.close()
                        ssh.close()
                        return None

            logger.warning(f"未找到匹配本机 IP 的密钥文件，尝试匹配: {ips}")

            # 没有匹配的 IP 密钥文件
            # 列出可用的 IP 方便调试
            available = [f.replace('.key', '') for f in key_files]
            logger.info(f"服务器上可用的 IP 密钥: {available}")

            sftp.close()
            ssh.close()
            return None

        except Exception as e:
            logger.error(f"从服务器获取密钥失败: {e}")
            if ssh:
                try:
                    ssh.close()
                except Exception:
                    pass
            return None


def fetch_activation_key(host: str, username: str, password: str = "",
                          key_filename: str = "",
                          remote_dir: str = "/home/hk/keycode") -> Optional[dict]:
    """便捷函数：从服务器拉取激活密钥"""
    manager = KeyManager()
    return manager.fetch_key_from_server(
        host=host,
        username=username,
        password=password,
        key_filename=key_filename,
        remote_dir=remote_dir,
    )
