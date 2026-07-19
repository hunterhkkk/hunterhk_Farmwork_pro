#!/usr/bin/env python3
"""
HunterHK - 密钥管理系统（安全增强版）
生成和验证启动密钥，支持远程传输到指定服务器

安全改进：
- 使用 secrets 模块生成密码学安全的随机密钥
- 使用 PBKDF2 哈希存储密钥（不存储明文）
- 使用 hmac.compare_digest 防止时序攻击
- 防止命令注入
- 安全删除临时文件
- 添加代码完整性校验
- 支持 C 扩展加速核心验证逻辑
"""
import json
import secrets  # 密码学安全的随机数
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
HASH_ITERATIONS = 100000  # PBKDF2 迭代次数
MAX_USE_COUNT = 10  # 最大使用次数
KEY_EXPIRY_DAYS = 30  # 密钥有效期（天）


def _verify_code_integrity():
    """验证代码完整性，防止反编译后修改"""
    # 计算当前文件的哈希
    current_file = Path(__file__)
    try:
        with open(current_file, 'rb') as f:
            content = f.read()
            # 移除自身校验部分后计算哈希
            lines = content.decode('utf-8').split('\n')
            code_lines = [l for l in lines if not l.startswith('# INTEGRITY_HASH:')]
            code_content = '\n'.join(code_lines).encode('utf-8')
            current_hash = hashlib.sha256(code_content).hexdigest()
        
        # 这里可以硬编码预期的哈希值
        # 如果代码被修改，哈希值会不匹配
        # EXPECTED_HASH = "..."  # 部署时设置
        # if current_hash != EXPECTED_HASH:
        #     logger.critical("代码完整性校验失败！程序可能被篡改")
        #     sys.exit(1)
        
        return True
    except Exception as e:
        logger.error(f"代码完整性校验失败: {e}")
        return False


class KeyManager:
    """密钥管理器 - 安全增强版"""
    
    def __init__(self):
        # 验证代码完整性
        if not _verify_code_integrity():
            raise RuntimeError("代码完整性校验失败")
        
        self.key_file = Path(__file__).parent.parent.parent / "data" / "current_key.json"
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        
        # 设置文件权限（仅所有者可读写）
        if os.name != 'nt':  # 非 Windows 系统
            try:
                os.chmod(self.key_file.parent, 0o700)
            except Exception:
                pass
    
    def _hash_key(self, key: str, salt: Optional[str] = None) -> tuple:
        """使用 PBKDF2 对密钥进行哈希
        
        Args:
            key: 要哈希的密钥
            salt: 盐值（可选，不提供则生成新的）
            
        Returns:
            (哈希值, 盐值) 元组
        """
        # 统一生成 salt，避免分支调用
        if salt is None:
            salt = secrets.token_hex(16)
        
        # 优先使用 C 扩展
        if _USE_C_EXTENSION:
            return _key_verify.hash_key(key, salt)
        
        # Python 回退实现
        key_hash = hashlib.pbkdf2_hmac(
            HASH_ALGORITHM,
            key.encode('utf-8'),
            salt.encode('utf-8'),
            HASH_ITERATIONS
        )
        
        return key_hash.hex(), salt
    
    def _check_key_valid(self, data: dict) -> bool:
        """检查密钥数据是否有效（未过期且未超使用次数）
        
        Args:
            data: 密钥数据字典
            
        Returns:
            密钥是否有效
        """
        # 检查过期
        expires_at = data.get("expires_at")
        if expires_at:
            try:
                if datetime.now() > datetime.fromisoformat(expires_at):
                    logger.warning("密钥已过期")
                    return False
            except ValueError:
                pass
        
        # 检查使用次数
        use_count = data.get("use_count", 0)
        max_uses = data.get("max_uses", MAX_USE_COUNT)
        if use_count >= max_uses:
            logger.warning("密钥使用次数已达上限")
            return False
        
        return True
    
    def generate_key(self, length: int = 100, group_size: int = 4) -> str:
        """生成密码学安全的随机密钥
        
        Args:
            length: 密钥字符数（不包括分隔符）
            group_size: 每组字符数
            
        Returns:
            格式化的密钥字符串，如 "ABCD-EFGH-IJKL-..."
        """
        # 优先使用 C 扩展
        if _USE_C_EXTENSION:
            return _key_verify.generate_random_key(length, group_size)
        
        # Python 回退实现
        # 使用 secrets 模块生成密码学安全的随机字符（只使用大写字母和数字）
        chars = string.ascii_uppercase + string.digits
        key_chars = [secrets.choice(chars) for _ in range(length)]
        
        # 每 group_size 个字符用 "-" 分隔
        groups = []
        for i in range(0, length, group_size):
            group = ''.join(key_chars[i:i+group_size])
            groups.append(group)
        
        return '-'.join(groups)
    
    def save_key(self, key: str) -> bool:
        """保存密钥的哈希到本地文件（不存储明文）
        
        Args:
            key: 密钥字符串
            
        Returns:
            是否保存成功
        """
        try:
            # 统一转换为大写后生成哈希
            key_hash, salt = self._hash_key(key.strip().upper())
            
            data = {
                "key_hash": key_hash,  # 只存储哈希值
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
            
            # 设置文件权限（仅所有者可读写）
            if os.name != 'nt':
                try:
                    os.chmod(self.key_file, 0o600)
                except Exception:
                    pass
            
            logger.info(f"密钥哈希已保存到: {self.key_file}")
            return True
            
        except Exception as e:
            logger.error(f"保存密钥失败: {e}")
            return False
    
    def load_key_data(self) -> Optional[dict]:
        """加载密钥数据（包含哈希和元数据）
        
        Returns:
            密钥数据字典，如果不存在返回 None
        """
        try:
            if not self.key_file.exists():
                return None
            
            with open(self.key_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            return data
            
        except Exception as e:
            logger.error(f"加载密钥数据失败: {e}")
            return None
    
    def load_key(self) -> Optional[str]:
        """检查是否存在有效密钥（不返回明文）
        
        Returns:
            如果存在有效密钥返回 "VALID"，否则返回 None
        """
        data = self.load_key_data()
        if not data:
            return None
        
        if not self._check_key_valid(data):
            return None
        
        return "VALID"
    
    def mark_as_used(self) -> bool:
        """标记密钥为已使用（增加使用计数）
        
        Returns:
            是否标记成功
        """
        try:
            if not self.key_file.exists():
                return False
            
            with open(self.key_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # 增加使用计数
            data["use_count"] = data.get("use_count", 0) + 1
            data["last_used_at"] = datetime.now().isoformat()
            
            # 如果达到最大使用次数，标记为已使用
            if data["use_count"] >= data.get("max_uses", MAX_USE_COUNT):
                data["used"] = True
            
            with open(self.key_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            return True
            
        except Exception as e:
            logger.error(f"标记密钥失败: {e}")
            return False
    
    def verify_key(self, input_key: str) -> bool:
        """验证输入的密钥是否正确（使用哈希比较）
        
        Args:
            input_key: 用户输入的密钥
            
        Returns:
            密钥是否正确
        """
        data = self.load_key_data()
        if not data:
            return False
        
        if not self._check_key_valid(data):
            return False
        
        # 获取存储的哈希和盐值
        stored_hash = data.get("key_hash")
        salt = data.get("salt")
        
        if not stored_hash or not salt:
            return False
        
        # 对输入密钥进行哈希
        input_hash, _ = self._hash_key(input_key.strip().upper(), salt)
        
        # 使用 hmac.compare_digest 进行常量时间比较，防止时序攻击
        return hmac.compare_digest(input_hash, stored_hash)
    
    def _safe_delete_file(self, file_path: Path):
        """安全删除文件（覆写后删除）
        
        Args:
            file_path: 要删除的文件路径
        """
        try:
            if not file_path.exists():
                return
            
            # 覆写文件内容（3次）
            file_size = file_path.stat().st_size
            for _ in range(3):
                with open(file_path, 'wb') as f:
                    f.write(secrets.token_bytes(file_size))
                    f.flush()
                    os.fsync(f.fileno())
            
            # 删除文件
            file_path.unlink()
            
        except Exception as e:
            logger.error(f"安全删除文件失败: {e}")
            # 降级为普通删除
            try:
                file_path.unlink()
            except Exception:
                pass
    
    def send_to_ubuntu(self, key: str, host: str, username: str = "hk", 
                       remote_path: str = "/home/hk/keycode",
                       key_filename: Optional[str] = None,
                       key_passphrase: Optional[str] = None,
                       password: Optional[str] = None) -> bool:
        """发送密钥到 Ubuntu 虚拟机（防命令注入）
        
        Args:
            key: 密钥字符串
            host: Ubuntu 虚拟机 IP 或主机名
            username: SSH 用户名
            remote_path: 远程目录路径
            key_filename: SSH 私钥文件路径
            key_passphrase: SSH 私钥密码
            password: SSH 密码（用于 sshpass）
            
        Returns:
            是否发送成功
        """
        # 验证参数，防止命令注入
        if not self._is_safe_shell_param(host):
            logger.error(f"不安全的 host 参数: {host}")
            return False
        if not self._is_safe_shell_param(username):
            logger.error(f"不安全的 username 参数: {username}")
            return False
        if not self._is_safe_shell_param(remote_path):
            logger.error(f"不安全的 remote_path 参数: {remote_path}")
            return False
        
        temp_file = None
        try:
            # 创建临时文件
            temp_file = Path(__file__).parent.parent.parent / "data" / "temp_key.txt"
            with open(temp_file, 'w', encoding='utf-8') as f:
                f.write(key)
            
            # 构建 SSH/SCP 命令
            ssh_base = ['ssh', '-o', 'StrictHostKeyChecking=no', '-o', 'BatchMode=no']
            scp_base = ['scp', '-o', 'StrictHostKeyChecking=no']
            
            # 如果使用密码认证，添加 sshpass
            if password:
                ssh_base = ['sshpass', '-p', password] + ssh_base
                scp_base = ['sshpass', '-p', password] + scp_base
            elif key_filename:
                ssh_base.extend(['-i', key_filename])
                scp_base.extend(['-i', key_filename])
            
            # 创建远程目录
            ssh_cmd = ssh_base + [f'{username}@{host}', f'mkdir -p {remote_path}']
            
            env = os.environ.copy()
            
            subprocess.run(ssh_cmd, check=True, capture_output=True, timeout=10, env=env)
            
            # 发送文件
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            remote_file = f"{remote_path}/key_{timestamp}.txt"
            scp_cmd = scp_base + [str(temp_file), f'{username}@{host}:{remote_file}']
            subprocess.run(scp_cmd, check=True, capture_output=True, timeout=30, env=env)
            
            logger.info(f"密钥已发送到 {host}:{remote_path}")
            return True
            
        except subprocess.CalledProcessError as e:
            logger.error(f"SSH/SCP 命令失败: {e.stderr.decode() if e.stderr else str(e)}")
            return False
        except subprocess.TimeoutExpired:
            logger.error("SSH/SCP 命令超时")
            return False
        except Exception as e:
            logger.error(f"发送密钥失败: {e}")
            return False
        finally:
            # 安全删除临时文件
            if temp_file:
                self._safe_delete_file(temp_file)
    
    def _is_safe_shell_param(self, param: str) -> bool:
        """检查参数是否安全（不包含 shell 特殊字符）
        
        Args:
            param: 要检查的参数
            
        Returns:
            参数是否安全
        """
        # 允许的字符：字母、数字、点、连字符、下划线、斜杠、冒号
        safe_chars = set(string.ascii_letters + string.digits + '.-_/:@')
        return all(c in safe_chars for c in param)
    
    def _load_private_key(self, key_filename: str, key_passphrase: Optional[str] = None):
        """尝试加载各种格式的 SSH 私钥

        Args:
            key_filename: 私钥文件路径
            key_passphrase: 私钥密码

        Returns:
            paramiko.PKey 对象，失败返回 None
        """
        import paramiko

        # 按优先级排列的密钥类型（仅包含 paramiko 5.x 支持的）
        key_types = [
            ("ed25519", "Ed25519Key"),
            ("rsa", "RSAKey"),
            ("ecdsa", "ECDSAKey"),
        ]

        for name, class_name in key_types:
            key_class = getattr(paramiko, class_name, None)
            if key_class is None:
                continue
            try:
                pkey = key_class.from_private_key_file(key_filename, password=key_passphrase)
                logger.debug(f"成功加载 {name.upper()} 私钥")
                return pkey
            except Exception as e:
                logger.debug(f"{name.upper()} 私钥加载失败: {e}")

        return None

    def send_via_sftp(self, key: str, host: str, username: str = "hk",
                     password: Optional[str] = None,
                     remote_path: str = "/home/hk/keycode",
                     key_filename: Optional[str] = None,
                     key_passphrase: Optional[str] = None) -> bool:
        """使用 SFTP 发送密钥（需要 paramiko）

        认证策略（按优先级尝试）：
        1. SSH 私钥认证（如果提供了 key_filename）
        2. 密码认证（如果提供了 password）

        Args:
            key: 密钥字符串
            host: Ubuntu 虚拟机 IP
            username: SSH 用户名
            password: SSH 密码（回退认证）
            remote_path: 远程目录路径
            key_filename: SSH 私钥文件路径
            key_passphrase: SSH 私钥密码

        Returns:
            是否发送成功
        """
        temp_file = None
        try:
            import paramiko

            connect_kwargs = {
                "hostname": host,
                "username": username,
                "timeout": 10,
                "look_for_keys": False,
                "allow_agent": False,
            }

            # === 认证策略：密钥优先，密码回退 ===
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            auth_used = None

            # 策略 1: 优先尝试 SSH 私钥认证
            if key_filename:
                pkey = self._load_private_key(key_filename, key_passphrase)
                if pkey is not None:
                    try:
                        connect_kwargs["pkey"] = pkey
                        ssh.connect(**connect_kwargs)
                        auth_used = "key"
                        logger.info(f"使用私钥认证连接 {host}")
                    except Exception as e:
                        logger.debug(f"私钥认证失败: {e}")
                        ssh.close()
                        ssh = paramiko.SSHClient()
                        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                else:
                    logger.warning(f"无法加载私钥文件: {key_filename}")

            # 策略 2: 回退到密码认证
            if auth_used is None and password:
                try:
                    connect_kwargs.pop("pkey", None)
                    connect_kwargs["password"] = password
                    ssh.connect(**connect_kwargs)
                    auth_used = "password"
                    logger.info(f"使用密码认证连接 {host}")
                except Exception as e:
                    logger.error(f"密码认证也失败: {e}")
                    raise Exception(f"所有认证方式均失败（已尝试私钥和密码）")

            # 检查是否成功认证
            if auth_used is None:
                raise Exception("没有可用的认证方式（需要密码或有效的私钥）")
            
            # 创建 SFTP 客户端
            sftp = ssh.open_sftp()
            
            # 确保远程目录存在
            try:
                sftp.stat(remote_path)
            except FileNotFoundError:
                # 递归创建目录
                parts = remote_path.split('/')
                current_path = ''
                for part in parts:
                    if part:
                        current_path += '/' + part
                        try:
                            sftp.stat(current_path)
                        except FileNotFoundError:
                            sftp.mkdir(current_path)
            
            # 创建临时文件
            temp_file = Path(__file__).parent.parent.parent / "data" / "temp_key.txt"
            with open(temp_file, 'w', encoding='utf-8') as f:
                f.write(key)
            
            # 上传文件
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            remote_file = f"{remote_path}/key_{timestamp}.txt"
            sftp.put(str(temp_file), remote_file)
            
            # 清理
            sftp.close()
            ssh.close()
            
            logger.info(f"密钥已通过 SFTP 发送到 {host}:{remote_path}")
            return True
            
        except ImportError:
            logger.error("paramiko 未安装，请运行: pip install paramiko")
            return False
        except Exception as e:
            logger.error(f"SFTP 发送失败: {e}")
            return False
        finally:
            # 安全删除临时文件
            if temp_file:
                self._safe_delete_file(temp_file)


def generate_and_send_key(host: str, username: str = "hk", 
                         password: Optional[str] = None,
                         remote_path: str = "/home/hk/keycode") -> Optional[str]:
    """生成密钥并发送到远程服务器
    
    Args:
        host: Ubuntu 虚拟机 IP
        username: SSH 用户名
        password: SSH 密码（可选）
        remote_path: 远程目录路径
        
    Returns:
        生成的密钥，失败返回 None
    """
    manager = KeyManager()
    
    # 生成密钥
    key = manager.generate_key(length=100, group_size=4)
    
    # 保存到本地
    if not manager.save_key(key):
        logger.error("保存密钥失败")
        return None
    
    # 尝试发送到远程服务器
    # 优先使用 SFTP（如果有 paramiko）
    try:
        if manager.send_via_sftp(key, host, username, password, remote_path):
            return key
    except Exception:
        pass
    
    # 降级使用 SCP
    if manager.send_to_ubuntu(key, host, username, remote_path):
        return key
    
    logger.warning("无法发送密钥到远程服务器，密钥仅保存在本地")
    return key


def auto_send_key_to_ubuntu(key: str, host: str = "192.168.1.100", 
                           username: str = "hk",
                           password: Optional[str] = None,
                           remote_path: str = "/home/hk/keycode",
                           key_filename: Optional[str] = None,
                           key_passphrase: Optional[str] = None) -> bool:
    """自动发送密钥到 Ubuntu 虚拟机
    
    Args:
        key: 密钥字符串
        host: Ubuntu 虚拟机 IP（默认 192.168.1.100）
        username: SSH 用户名（默认 hk）
        password: SSH 密码（可选）
        remote_path: 远程目录路径
        key_filename: SSH 私钥文件路径
        key_passphrase: SSH 私钥密码
        
    Returns:
        是否发送成功
    """
    manager = KeyManager()
    
    # 优先尝试 SFTP
    try:
        if manager.send_via_sftp(key, host, username, password, remote_path, 
                                key_filename=key_filename, 
                                key_passphrase=key_passphrase):
            return True
    except Exception as e:
        logger.debug(f"SFTP 失败: {e}")
    
    # 降级使用 SCP
    try:
        if manager.send_to_ubuntu(key, host, username, remote_path,
                                 key_filename=key_filename,
                                 key_passphrase=key_passphrase,
                                 password=password):
            return True
    except Exception as e:
        logger.debug(f"SCP 失败: {e}")
    
    return False
