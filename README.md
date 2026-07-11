# HunterHK - 红队自动渗透工具框架 v2.0

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-orange.svg)

## ⚠️ 免责声明

**本工具仅供授权的安全测试使用。未经授权使用此工具进行渗透测试是违法行为。使用者应确保拥有目标系统的合法测试权限。**

## 概述

HunterHK 是一个基于 Python 的多功能红队自动渗透测试框架，集成了网络扫描、AI 漏洞分析、机器学习安全评估、自动化工作流、GUI 图形界面以及多种红队工具。

### 核心特性

- **自动化渗透测试** - 5 种预定义工作流模板，一键执行完整渗透流程
- **AI 智能分析** - DeepSeek API 驱动的漏洞识别与风险评估
- **ML 机器学习** - 4 个预训练模型：漏洞分类、风险评分、攻击路径预测、异常检测
- **GUI 图形界面** - 基于 PyQt6 的现代化操作界面
- **CLI 交互式终端** - 命令行模式，适合脚本化操作
- **红队工具集成** - CrackMapExec、Mimikatz、Hashcat、Hydra 等 10+ 工具

## 项目结构

```
hunterhk/
├── main.py                      # 统一入口 (cli / gui)
├── hunterhk_gui.py              # GUI 图形界面
├── hunterhk_cli.py              # CLI 交互式终端
├── requirements.txt             # Python 依赖
├── config/
│   ├── config.py                # 配置管理
│   ── config.json              # 配置文件 (含API密钥)
├── core/
│   ├── engine.py                # 核心渗透引擎
│   ├── auto_pentest.py          # 自动化工作流引擎
│   └── redteam_tools.py         # 红队工具管理器
├── modules/
│   ├── scanner/
│   │   └── nmap_scanner.py      # Nmap 扫描模块
│   ├── analyzer/
│   │   └── deepseek_analyzer.py # DeepSeek AI 分析模块
│   ├── exploit/
│   │   └── impacket_exploit.py  # Impacket 漏洞利用模块
│   ├── report/
│   │   └── report_generator.py  # 报告生成模块 (JSON/HTML/PDF)
│   └── ml/
│       ├── security_ml.py       # ML 安全分析 (4个模型)
│       ├── train_models.py      # 模型训练脚本
│       ├── train_gui.py         # 训练GUI界面
│       └── gpu_support.py       # GPU加速支持
── utils/
│   └── logger.py                # 日志管理
└── models/                      # 预训练ML模型 (需自行训练)
```

## 安装

### 1. 克隆项目

```bash
git clone https://github.com/hunterhkkk/Redteam_Atuo_pentest_tools_formal.git
cd Redteam_Atuo_pentest_tools_formal/hunterhk
```

### 2. 安装依赖

```bash
pip install -r requirements.txt
```

### 3. 安装 Nmap

Windows 用户需要安装 Nmap:
- 下载: https://nmap.org/download.html
- 安装后确保 `nmap.exe` 在系统 PATH 中

### 4. 下载红队工具 (可选)

红队工具需要单独下载并放置到 `modules/` 对应目录。以下为各工具的下载来源和放置路径：

#### 凭证攻击类

| 工具 | 目录结构 | 下载地址 |
|------|----------|----------|
| **CrackMapExec** | `modules/CrackMapExecWin/crackmapexec.exe` | https://github.com/Porchetta-Industries/CrackMapExec/releases |
| **Hashcat** | `modules/hashcat/hashcat.exe` | https://hashcat.net/hashcat/ |
| **John the Ripper** | `modules/john-the-ripper/run/john.exe` | https://github.com/openwall/john (需从源码编译或使用第三方构建) |
| **THC-Hydra** | `modules/thc-hydra/hydra.exe` | https://github.com/vanhauser-thc/thc-hydra (需从源码编译) |

#### 后渗透 & 提权类

| 工具 | 目录结构 | 下载地址 |
|------|----------|----------|
| **Mimikatz** | `modules/Mimikatz/mimikatz.exe` | https://github.com/gentilkiwi/mimikatz/releases |
| **JuicyPotato** | `modules/JuicyPotato/JuicyPotato.exe` | https://github.com/ohpe/juicy-potato/releases |

#### 免杀 & 混淆类

| 工具 | 目录结构 | 下载地址 |
|------|----------|----------|
| **Invoke-Obfuscation** | `modules/Invoke-Obfuscation/Invoke-Obfuscation-master/Invoke-Obfuscation.ps1` | https://github.com/danielbohannon/Invoke-Obfuscation/archive/refs/heads/master.zip |
| **LuckyStrike** | `modules/luckystrike/luckystrike.ps1` | https://github.com/curi0usJack/luckystrike/archive/refs/heads/master.zip |

#### PowerShell 脚本集

| 工具 | 目录结构 | 下载地址 |
|------|----------|----------|
| **PowerShell Suite** | `modules/powershellexploit/PowerShell-Suite/` | https://github.com/PowerShellMafia/PowerSploit/archive/refs/heads/master.zip |
| **RedTeam PowerShell** | `modules/powershellexploit/RedTeamPowershellScripts/` | https://github.com/PowerShellEmpire/PowerTools/archive/refs/heads/master.zip |

#### 网络 & 无线类

| 工具 | 目录结构 | 下载地址 |
|------|----------|----------|
| **Netcat** | `modules/netcat/nc64.exe` | https://eternallybored.org/misc/netcat/ |
| **Aircrack-ng** | `modules/aircrack-ng/bin/aircrack-ng.exe` | https://www.aircrack-ng.org/downloads.html |

> **注意**: 工具未下载不影响框架运行，未找到的工具在 GUI 中会显示为不可用状态。

### 5. 配置 DeepSeek API

编辑 `config/config.json`，填入你的 DeepSeek API Key:

```json
{
    "deepseek": {
        "api_key": "YOUR_DEEPSEEK_API_KEY_HERE"
    }
}
```

获取 API Key: https://platform.deepseek.com/

## 使用方法

### GUI 模式 (推荐)

```bash
python main.py gui
```

GUI 包含以下功能模块：

| 选项卡 | 功能 |
|--------|------|
| 扫描配置 | 目标设置、端口范围、扫描模式选择 |
| 扫描结果 | 实时展示扫描发现的主机和开放端口 |
| 漏洞列表 | 漏洞详情、严重程度、修复建议 |
| 红队工具 | 10+ 红队工具一键调用 |
| 自动化工作流 | 5 种预定义渗透测试流程 |
| 凭证管理 | 获取的凭证集中管理 |
| 后渗透工具 | JuicyPotato、混淆、Netcat 等 |
| 报告查看 | 扫描报告实时预览 |
| ML智能分析 | 机器学习安全分析结果展示 |
| 设置 | API 配置、模型选择 |

### CLI 模式

```bash
python main.py cli
```

CLI 支持交互式命令：

```
hunterhk> set target 192.168.1.100
hunterhk> set ports 1-1000
hunterhk> scan                    # 端口扫描
hunterhk> analyze                 # 漏洞分析
hunterhk> exploit                 # 漏洞利用验证
hunterhk> workflows               # 查看工作流模板
hunterhk> campaign full_pentest 192.168.1.100   # 创建活动
hunterhk> run                     # 执行工作流
hunterhk> risk                    # 风险评估
hunterhk> tools                   # 查看红队工具
hunterhk> report                  # 生成报告
hunterhk> cme smb 192.168.1.100 -u admin -p password
hunterhk> hashcat 1000 hashes.txt rockyou.txt
```

### 工作流模板

| 模板 | 描述 | 步骤数 |
|------|------|--------|
| `quick_scan` | 快速端口扫描和基础漏洞检测 | 2 |
| `full_pentest` | 完整渗透测试 (扫描→分析→利用→凭证→横向移动→后渗透) | 12 |
| `web_app_test` | Web 应用安全测试 | 8 |
| `internal_network` | 内网渗透测试 | 10 |
| `redteam_full` | 红队完整流程 (含AI分析、票据获取、后门部署、痕迹清除) | 10 |

### ML 智能分析

扫描完成后自动执行 4 个 ML 模型分析：

| 模型 | 功能 | 输出 |
|------|------|------|
| **漏洞分类器** | 自动分类漏洞类型和严重程度 | 分类分布、修复建议 |
| **风险评分预测器** | 综合评估整体风险等级 | 风险评分 (0-10)、风险因素 |
| **攻击路径预测器** | 预测可能的攻击路径 | 攻击路径、成功概率、步骤 |
| **异常检测器** | 检测扫描结果中的异常 | 异常类型、描述、建议 |

## 集成红队工具

| 工具 | 类别 | 功能 |
|------|------|------|
| CrackMapExec | 凭证攻击 | SMB/WinRM/MSSQL 协议爆破和枚举 |
| Mimikatz | 凭证获取 | 提取内存中的明文密码和哈希 |
| Hashcat | 哈希破解 | GPU 加速的密码破解 |
| Hydra | 暴力破解 | SSH/FTP/RDP/SMB 等多协议爆破 |
| JuicyPotato | 权限提升 | Windows 本地提权 |
| Invoke-Obfuscation | 免杀 | PowerShell 脚本混淆 |
| Netcat | 后渗透 | 反向 Shell 和端口转发 |
| LuckyStrike | 后渗透 | 恶意 Payload 生成 |
| PowerShell Suite | 后渗透 | PowerShell 攻击脚本集 |
| Aircrack-ng | 无线攻击 | WiFi 密码破解 |

## 配置说明

### config.json 配置项

```json
{
    "deepseek": {
        "api_key": "API密钥",
        "api_url": "API地址",
        "model": "deepseek-chat",
        "max_tokens": 2000,
        "temperature": 0.7
    },
    "nmap": {
        "default_ports": "1-1000",
        "scan_type": "SYN",
        "timing_template": "T4",
        "service_detection": true,
        "os_detection": false,
        "scripts": ["vuln", "default"]
    },
    "impacket": {
        "default_timeout": 30,
        "max_retries": 3,
        "smb_port": 445,
        "wmi_port": 135
    },
    "report": {
        "output_format": ["json", "html"],
        "include_charts": true,
        "risk_threshold": {
            "low": 3.0,
            "medium": 5.0,
            "high": 7.0,
            "critical": 9.0
        }
    }
}
```

## 输出报告

报告支持 JSON 和 HTML 格式，包含：

- 扫描结果（主机、端口、服务）
- 漏洞详情（CVE、严重程度、描述、修复建议）
- 漏洞利用结果
- **ML 安全分析**（风险评估、攻击路径、异常检测、漏洞分类）
- 可视化图表

## 安全建议

1. **授权测试**: 确保拥有目标系统的合法测试权限
2. **隔离环境**: 建议在隔离的测试环境中使用
3. **日志记录**: 保留所有测试日志以备审计
4. **定期更新**: 保持工具和依赖包的最新版本
5. **结果保密**: 妥善保管测试报告，防止泄露

## 常见问题

### Q: Nmap 扫描失败？
A: 确保 Nmap 已正确安装并添加到系统 PATH 中。

### Q: DeepSeek API 调用失败？
A: 检查 API Key 是否正确，网络连接是否正常。

### Q: ML 模型未加载？
A: 模型文件位于 `models/` 目录，需自行训练。未加载时自动使用规则引擎。

### Q: GUI 界面文字不清晰？
A: 已内置高对比度样式，如仍有问题请调整系统 DPI 设置。

### Q: 红队工具不可用？
A: 二进制工具需单独下载并放置到 `modules/` 对应目录。

## 开发计划

- [ ] 支持更多漏洞类型和 CVE 数据库
- [ ] 添加 Web 应用深度扫描
- [ ] 支持分布式扫描
- [ ] 改进 ML 模型精度
- [ ] 添加更多红队工具集成
- [ ] 支持 Linux/macOS 平台

## 许可证

MIT License

## 贡献

欢迎提交 Issue 和 Pull Request！

## 联系方式

如有问题或建议，请提交 Issue。

---

**记住：安全测试是一项严肃的工作，请始终遵守法律法规和道德准则。**
