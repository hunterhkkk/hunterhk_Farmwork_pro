#!/usr/bin/env python3
"""
HunterHK 激活服务器配置工具 (通用版)
- 配置激活服务器连接信息（SSH 密钥 + 加密存储）
- 测试从服务器拉取密钥文件是否正常

用法:
  python setup_ssh.py <服务器IP> <用户名> <密码> [远程目录]

示例:
  python setup_ssh.py 47.108.116.85 hk Lm327712
  python setup_ssh.py 192.168.1.100 admin mypassword /home/admin/keys
"""
import os
import sys
import getpass
from pathlib import Path

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).resolve().parent))

import paramiko


def get_ssh_key_paths():
    """获取 SSH 密钥路径"""
    key_dir = Path.home() / ".ssh"
    key_dir.mkdir(mode=0o700, exist_ok=True)

    private_key = key_dir / "hunterhk_ed25519"
    public_key = key_dir / "hunterhk_ed25519.pub"
    return private_key, public_key


def generate_ssh_key(private_key, public_key):
    """生成 Ed25519 SSH 密钥对（如不存在）"""
    if private_key.exists() and public_key.exists():
        print(f"[*] SSH 密钥已存在: {private_key}")
        return True

    import subprocess
    print("[*] 正在生成 SSH 密钥对 (ed25519)...")
    result = subprocess.run([
        "ssh-keygen", "-t", "ed25519",
        "-f", str(private_key),
        "-N", "",
        "-C", "hunterhk@farmwork"
    ], capture_output=True, text=True)

    if result.returncode == 0:
        print(f"[+] 密钥已生成: {private_key}")
        return True
    else:
        print(f"[!] 密钥生成失败: {result.stderr}")
        return False


def deploy_public_key(host, username, password, pub_key_path, remote_keycode_dir):
    """将公钥部署到远程服务器"""
    pub_key = pub_key_path.read_text().strip()
    print(f"[*] 公钥: {pub_key[:60]}...")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        print(f"[*] 正在连接 {username}@{host} (密码认证)...")
        ssh.connect(
            hostname=host,
            username=username,
            password=password,
            timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )
        print("[+] SSH 连接成功")

        commands = [
            "mkdir -p ~/.ssh",
            "chmod 700 ~/.ssh",
            f"grep -qxF '{pub_key}' ~/.ssh/authorized_keys 2>/dev/null || echo '{pub_key}' >> ~/.ssh/authorized_keys",
            "chmod 600 ~/.ssh/authorized_keys",
            f"mkdir -p {remote_keycode_dir}",
        ]

        print("[*] 配置远程服务器...")
        for cmd in commands:
            stdin, stdout, stderr = ssh.exec_command(cmd)
            exit_code = stdout.channel.recv_exit_status()
            err = stderr.read().decode().strip()
            if exit_code != 0 and err and "cannot" not in err.lower():
                print(f"  [WARN] {err}")

        print("[+] SSH 公钥已部署到远程服务器")

        # 测试密钥认证
        print("[*] 测试密钥认证...")
        ssh.close()
        test_ssh = paramiko.SSHClient()
        test_ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            test_ssh.connect(
                hostname=host,
                username=username,
                key_filename=str(pub_key_path.parent / "hunterhk_ed25519"),
                timeout=10,
                look_for_keys=False,
                allow_agent=False,
            )
            print("[+] SSH 密钥认证成功！")
            test_ssh.close()
        except Exception as e:
            print(f"[*] 密钥认证暂不可用 (将使用密码回退): {e}")

        return True

    except Exception as e:
        print(f"[!] SSH 操作失败: {e}")
        return False


def save_config(host, username, private_key_path, password):
    """保存加密的服务器配置"""
    from hunterhk.core.secure_config import save_vm_config

    print("\n[*] 保存加密的服务器配置...")

    if save_vm_config(
        host=host,
        username=username,
        ssh_key_path=str(private_key_path),
        password=password,
    ):
        from hunterhk.core.secure_config import load_vm_config
        loaded = load_vm_config()
        if loaded:
            print("[+] 服务器配置已加密保存")
            print(f"    激活服务器: {loaded.get('vm_host')}")
            print(f"    用户名:     {loaded.get('vm_username')}")
            print(f"    私钥长度:   {len(loaded.get('vm_ssh_key', ''))} 字符")
            print(f"    密码回退:   {'已配置' if loaded.get('vm_password') else '未配置'}")
            return True

    print("[!] 配置保存失败")
    return False


def test_activation(host, username, password, remote_dir, private_key_path):
    """测试激活流程 — 从服务器拉取密钥"""
    from hunterhk.core.key_manager import KeyManager

    print("\n[*] 测试激活流程 (从服务器拉取密钥)...")

    manager = KeyManager()
    local_ips = manager.get_all_local_ips()
    print(f"  本机 IP: {local_ips}")

    key_filename = str(private_key_path) if private_key_path.exists() else ""

    result = manager.fetch_key_from_server(
        host=host,
        username=username,
        password=password,
        key_filename=key_filename,
        remote_dir=remote_dir,
    )

    if result:
        matched_ip = result.get('matched_ip', '?')
        print(f"[+] 激活测试成功！匹配到 IP: {matched_ip}")
        return True
    else:
        print("[!] 未找到匹配本机 IP 的密钥文件")
        print(f"    请确保服务器 {remote_dir}/ 目录下有 <本机IP>.key 文件")
        return False


def main():
    # 解析命令行参数
    if len(sys.argv) < 4:
        print(__doc__)
        print("\n交互式模式:")
        host = input("服务器 IP: ").strip()
        username = input("SSH 用户名: ").strip()
        password = getpass.getpass("SSH 密码: ").strip()
        remote_dir = input("远程密钥目录 [/home/hk/keycode]: ").strip()
    else:
        host = sys.argv[1]
        username = sys.argv[2]
        password = sys.argv[3]
        remote_dir = sys.argv[4] if len(sys.argv) > 4 else "/home/hk/keycode"

    if not host or not username or not password:
        print("[!] 主机、用户名和密码不能为空")
        sys.exit(1)

    if not remote_dir:
        remote_dir = "/home/hk/keycode"

    private_key, public_key = get_ssh_key_paths()

    print("=" * 60)
    print("  HunterHK 激活服务器配置工具")
    print("=" * 60)
    print(f"  激活服务器:  {host}")
    print(f"  用户名:      {username}")
    print(f"  远程目录:    {remote_dir}")
    print(f"  SSH 私钥:   {private_key}")
    print("=" * 60)
    print()

    # 步骤 1: 生成 SSH 密钥
    if not generate_ssh_key(private_key, public_key):
        print("\n[!] 密钥生成失败，终止")
        sys.exit(1)

    # 步骤 2: 部署公钥
    if not deploy_public_key(host, username, password, public_key, remote_dir):
        print("\n[!] 公钥部署失败，终止")
        sys.exit(1)

    # 步骤 3: 保存配置（含密码用于回退认证）
    if not save_config(host, username, private_key, password):
        print("\n[!] 配置保存失败")
        sys.exit(1)

    # 步骤 4: 测试激活流程
    test_activation(host, username, password, remote_dir, private_key)

    print("\n" + "=" * 60)
    print("  [OK] 配置完成！")
    print("=" * 60)
    print(f"""
  配置摘要:
    - SSH 公钥已部署到 {username}@{host}
    - 私钥位置: {private_key}
    - 公钥位置: {public_key}
    - 远程密钥目录: {remote_dir}
    - 加密配置: 已保存

  现在可以启动 main.py 进行激活:
    python main.py

  其他用户配置:
    python setup_ssh.py <服务器IP> <用户名> <密码> [远程目录]
""")


if __name__ == "__main__":
    main()
