# HunterHK_Farmwork_professional -  Automated Penetration Testing Framework professional vision

<div align="center">

**professional_vision** - Automated pentest Platform tools professional vision

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows-lightgrey.svg)]()

</div>

---

## Overview

HunterHK is a powerful red team automated penetration testing framework that integrates multiple security testing tools, providing intelligent attack path planning, real-time status monitoring, and knowledge base accumulation capabilities.

## Notice
Please download other integration tool in https://wwbcg.lanzoup.com/i5WYm3vshzqb
password:68nD

## Core Features

### 1. ToolCall Observability System
- Real-time recording of all tool call inputs, outputs, and status
- Log export and analysis support
- Complete execution chain tracing

### 2. Knowledge Base System
- Cross-process knowledge accumulation
- Full-text search (FTS5)
- Tag classification and semantic retrieval
- Supports vulnerability info, attack paths, credential patterns, etc.

### 3. File Management System
- User resource library management
- Process workspace isolation
- File metadata and hash tracking
- Thread-local connection pool and LRU cache optimization

### 4. State Manager
- Process state persistence
- Interruption recovery support
- Real-time state synchronization

### 5. Event Bus System
- Publish/subscribe pattern
- Asynchronous event processing
- Fine-grained lock optimization to reduce contention

### 6. Workflow Engine
- Conditional branch execution
- Parallel task processing
- Sub-process support
- Dynamic workflow definition

### 7. Red Team Tools Manager
- Integration with Nmap, Mimikatz, Hashcat, John the Ripper, and more
- Unified tool invocation interface
- Automated tool chain orchestration

### 8. Security Features
- **Key Verification System**: C extension implementation, anti-decompilation
- **Secure Configuration Storage**: AES-256-GCM encryption
- **Code Integrity Verification**: Tamper detection
- **PBKDF2 Key Derivation**: 100,000 iterations

## System Architecture

```
hunterhk/
├── core/                    # Core Modules
│   ├── auto_pentest.py      # Workflow Engine
│   ├── engine.py            # Core Engine
│   ├── event_bus.py         # Event Bus
│   ├── file_manager.py      # File Management
│   ├── key_manager.py       # Key Management
│   ├── knowledge_base.py    # Knowledge Base
│   ├── redteam_tools.py     # Red Team Tools
│   ├── secure_config.py     # Secure Configuration
│   ├── state_manager.py     # State Management
│   ├── toolcall_logger.py   # ToolCall Logging
│   └── _key_verify.c        # C Extension (Key Verification)
├── config/                  # Configuration Module
├── modules/                 # Integrated Tools
│   ├── Nmap/               # Port Scanning
│   ├── Mimikatz/           # Credential Extraction
│   ├── Hashcat/            # Password Cracking
│   ├── john-the-ripper/    # Password Cracking
│   ├── CrackMapExecWin/    # Lateral Movement
│   └── ...                 # More Tools
├── data/                    # Data Directory
└── main.py                  # CLI Entry Point
```

## Installation

### System Requirements
- Windows 10/11 or Windows Server 2016+
- Python 3.8+
- Visual C++ Build Tools (for C extension compilation)
- OpenSSL (full version)

### Installation Steps

1. **Install Dependencies**
```bash
pip install -r requirements.txt
```

2. **Compile C Extension**
```bash
cd hunterhk/core
python setup.py build_ext --inplace
```

3. **Configure Virtual Machine** (Optional)
```python
from hunterhk.core.secure_config import save_vm_config
save_vm_config('192.168.1.100', 'username', 'path/to/ssh_key')
```

## Quick Start

### Launch CLI
```bash
python main.py
```

On first launch, a key will be automatically generated and sent to the configured virtual machine.

### Basic Commands

```bash
# Set target
set target 192.168.1.100
set ports 1-1000

# Execute scan
scan

# View workflows
workflows

# Execute automated penetration
campaign full_pentest 192.168.1.100

# Use red team tools
tools

# View help
help
```

## Performance Optimization

### Implemented Optimizations
- **Database Connection Pool**: Thread-local connections, reduced connection overhead
- **LRU Cache**: Frequently accessed data caching (100 entries)
- **Event Bus Optimization**: Independent lock per event type, reduced contention
- **C Extension**: 5x performance improvement for key generation and verification

### Performance Comparison
| Operation | Python Implementation | C Extension | Improvement |
|-----------|----------------------|-------------|-------------|
| Key Generation | Baseline | 5x | 500% |
| Hash Computation | Baseline | 2.7x | 270% |
| Key Verification | Baseline | 2.7x | 270% |

## Security Notes

### Key Management
- Cryptographically secure random key generation using OpenSSL `RAND_bytes()`
- PBKDF2 hash storage (100,000 iterations)
- Constant-time comparison to prevent timing attacks

### Configuration Encryption
- AES-256-GCM encryption for sensitive configurations
- Machine-characteristic-based encryption key generation
- Encrypted storage of VM IP and SSH keys

### Code Protection
- Core verification logic implemented in C extension
- Prevention of Python bytecode decompilation
- Code integrity verification

## Development Guide

### Adding New Tools
1. Add tool files in the `modules/` directory
2. Register the tool in `redteam_tools.py`
3. Implement `ToolCall` logging

### Extending the Knowledge Base
```python
from hunterhk.core.knowledge_base import KnowledgeBase, KnowledgeEntry

kb = KnowledgeBase()
entry = KnowledgeEntry(
    id="vuln_001",
    type="vulnerability",
    title="SQL Injection",
    content="...",
    tags=["web", "injection"],
    severity=8.5
)
kb.add_entry(entry)
```

### Custom Workflows
```python
from hunterhk.core.auto_pentest import WorkflowStep

step = WorkflowStep(
    name="custom_scan",
    tool="nmap",
    options={"ports": "1-1000"},
    condition="len(results) > 0"
)
```

## Project Structure

```
hunterhk/
├── core/                    # Core Functionality Modules
├── config/                  # Configuration Management
├── modules/                 # Integrated Tools
│   ├── scanner/            # Scanning Tools
│   ├── exploit/            # Exploitation Tools
│   ├── analyzer/           # Analysis Tools
│   └── report/             # Report Generation
├── utils/                   # Utility Functions
├── data/                    # Data Directory
└── main.py                  # CLI Entry Point
```

## Technology Stack

- **Python 3.8+**: Primary development language
- **C Extension**: Performance-critical modules
- **OpenSSL**: Cryptographic operations
- **SQLite**: Data storage
- **FTS5**: Full-text search
- **Paramiko**: SSH/SFTP
- **Rich**: CLI interface enhancement

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Create a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

This tool is intended for authorized security testing and penetration testing only. Users must have legitimate authorization for the target systems. The authors are not responsible for any damage caused by the use of this tool.

**Use for illegal or unauthorized purposes is strictly prohibited.**

## Contact

- GitHub: [@hunterhkkk](https://github.com/hunterhkkk)
- Issue Reports: [Issues](https://github.com/hunterhkkk/hunterhk_Farmwork_pro/issues)

---

<div align="center">

**HunterHK** - Professional, Intelligent, and Secure Red Team Automation Platform

Made with ❤️ by HunterHK Team

</div>
