"""
HunterHK C 扩展构建脚本
用于编译密钥验证 C 扩展模块
"""
from setuptools import setup, Extension
import sys
import os

# 检测操作系统
is_windows = sys.platform == 'win32'

# OpenSSL 配置
if is_windows:
    # Windows 下需要指定 OpenSSL 路径
    openssl_include = os.environ.get('OPENSSL_INCLUDE', r'C:\Program Files\OpenSSL-Win64\include')
    openssl_lib = os.environ.get('OPENSSL_LIB', r'C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD')
    
    include_dirs = [openssl_include]
    library_dirs = [openssl_lib]
    libraries = ['libcrypto', 'libssl']
    extra_compile_args = ['/O2']
else:
    # Linux/macOS
    include_dirs = ['/usr/include/openssl', '/usr/local/include']
    library_dirs = ['/usr/lib', '/usr/local/lib']
    libraries = ['crypto', 'ssl']
    extra_compile_args = ['-O3', '-Wall']

# C 扩展模块定义
key_verify_ext = Extension(
    'hunterhk.core._key_verify',
    sources=['hunterhk/core/_key_verify.c'],
    include_dirs=include_dirs,
    library_dirs=library_dirs,
    libraries=libraries,
    extra_compile_args=extra_compile_args,
)

setup(
    name='hunterhk-key-verify',
    version='1.0.0',
    description='HunterHK Key Verification C Extension',
    ext_modules=[key_verify_ext],
    python_requires='>=3.7',
)
