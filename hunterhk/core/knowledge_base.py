#!/usr/bin/env python3
"""
HunterHK - 知识库系统
跨流程知识积累和检索，支持语义搜索和标签分类
"""
import json
import sqlite3
import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from enum import Enum

logger = logging.getLogger(__name__)


class KnowledgeType(Enum):
    """知识类型"""
    VULNERABILITY = "vulnerability"  # 漏洞信息
    ATTACK_PATH = "attack_path"  # 攻击路径
    CREDENTIAL_PATTERN = "credential_pattern"  # 凭证模式
    TECHNIQUE = "technique"  # 技术技巧
    CONFIGURATION = "configuration"  # 配置信息
    NOTE = "note"  # 笔记


@dataclass
class KnowledgeEntry:
    """知识条目"""
    id: str
    type: str
    title: str
    content: str
    tags: List[str] = field(default_factory=list)
    source_target: Optional[str] = None  # 来源目标
    source_flow_id: Optional[str] = None  # 来源流程ID
    source_flow_type: Optional[str] = None  # 来源流程类型
    severity: Optional[float] = None  # 严重程度（漏洞相关）
    metadata: Dict[str, Any] = field(default_factory=dict)  # 额外元数据
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    access_count: int = 0  # 访问次数
    last_accessed: Optional[str] = None  # 最后访问时间


class KnowledgeBase:
    """知识库管理器"""
    
    def __init__(self, db_path: Optional[Path] = None):
        """初始化知识库
        
        Args:
            db_path: 数据库文件路径，默认使用 data/knowledge.db
        """
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent.parent / "data" / "knowledge.db"
        
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        # 线程本地存储，用于连接池
        self._local = threading.local()
        
        # 缓存：最近访问的条目
        self._cache = {}
        self._cache_lock = threading.Lock()
        self._cache_max_size = 100
        
        self._init_database()
    
    def _get_connection(self):
        """获取线程本地数据库连接"""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path)
        return self._local.conn
    
    def _close_connection(self):
        """关闭当前线程的数据库连接"""
        if hasattr(self._local, 'conn') and self._local.conn is not None:
            self._local.conn.close()
            self._local.conn = None
    
    def _cache_get(self, entry_id: str) -> Optional[KnowledgeEntry]:
        """从缓存获取条目"""
        with self._cache_lock:
            return self._cache.get(entry_id)
    
    def _cache_set(self, entry: KnowledgeEntry):
        """将条目添加到缓存"""
        with self._cache_lock:
            if len(self._cache) >= self._cache_max_size:
                # 简单LRU：移除最早添加的
                oldest_key = next(iter(self._cache))
                del self._cache[oldest_key]
            self._cache[entry.id] = entry
    
    def _cache_invalidate(self, entry_id: str):
        """使缓存条目失效"""
        with self._cache_lock:
            self._cache.pop(entry_id, None)
    
    def _init_database(self):
        """初始化数据库表"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # 创建知识条目表
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS knowledge_entries (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                tags TEXT,  -- JSON array
                source_target TEXT,
                source_flow_id TEXT,
                source_flow_type TEXT,
                severity REAL,
                metadata TEXT,  -- JSON object
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                access_count INTEGER DEFAULT 0,
                last_accessed TEXT
            )
        """)
        
        # 创建全文搜索虚拟表（FTS5）
        cursor.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
                title,
                content,
                tags,
                content=knowledge_entries,
                content_rowid=id
            )
        """)
        
        # 创建触发器保持 FTS 表同步
        cursor.execute("""
            CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge_entries BEGIN
                INSERT INTO knowledge_fts(rowid, title, content, tags)
                VALUES (new.rowid, new.title, new.content, new.tags);
            END
        """)
        
        cursor.execute("""
            CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge_entries BEGIN
                INSERT INTO knowledge_fts(knowledge_fts, rowid, title, content, tags)
                VALUES ('delete', old.rowid, old.title, old.content, old.tags);
            END
        """)
        
        cursor.execute("""
            CREATE TRIGGER IF NOT EXISTS knowledge_au AFTER UPDATE ON knowledge_entries BEGIN
                INSERT INTO knowledge_fts(knowledge_fts, rowid, title, content, tags)
                VALUES ('delete', old.rowid, old.title, old.content, old.tags);
                INSERT INTO knowledge_fts(rowid, title, content, tags)
                VALUES (new.rowid, new.title, new.content, new.tags);
            END
        """)
        
        conn.commit()
        conn.close()
        
        logger.info(f"知识库初始化完成: {self.db_path}")
    
    def add_entry(self, entry: KnowledgeEntry) -> str:
        """添加知识条目
        
        Args:
            entry: 知识条目对象
            
        Returns:
            条目ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO knowledge_entries (
                    id, type, title, content, tags, source_target,
                    source_flow_id, source_flow_type, severity, metadata,
                    created_at, updated_at, access_count, last_accessed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                entry.id,
                entry.type,
                entry.title,
                entry.content,
                json.dumps(entry.tags, ensure_ascii=False),
                entry.source_target,
                entry.source_flow_id,
                entry.source_flow_type,
                entry.severity,
                json.dumps(entry.metadata, ensure_ascii=False),
                entry.created_at,
                entry.updated_at,
                entry.access_count,
                entry.last_accessed
            ))
            
            conn.commit()
            logger.info(f"添加知识条目: {entry.title} ({entry.id})")
            return entry.id
            
        except Exception as e:
            logger.error(f"添加知识条目失败: {e}")
            conn.rollback()
            raise
    
    def get_entry(self, entry_id: str) -> Optional[KnowledgeEntry]:
        """获取知识条目
        
        Args:
            entry_id: 条目ID
            
        Returns:
            知识条目对象，不存在则返回 None
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                SELECT id, type, title, content, tags, source_target,
                       source_flow_id, source_flow_type, severity, metadata,
                       created_at, updated_at, access_count, last_accessed
                FROM knowledge_entries
                WHERE id = ?
            """, (entry_id,))
            
            row = cursor.fetchone()
            if not row:
                return None
            
            # 更新访问计数
            cursor.execute("""
                UPDATE knowledge_entries
                SET access_count = access_count + 1,
                    last_accessed = ?
                WHERE id = ?
            """, (datetime.now().isoformat(), entry_id))
            
            conn.commit()
            
            return self._row_to_entry(row)
            
        except Exception as e:
            logger.error(f"获取知识条目失败: {e}")
            return None
        finally:
            conn.close()
    
    def update_entry(self, entry: KnowledgeEntry) -> bool:
        """更新知识条目
        
        Args:
            entry: 知识条目对象
            
        Returns:
            是否更新成功
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            entry.updated_at = datetime.now().isoformat()
            
            cursor.execute("""
                UPDATE knowledge_entries
                SET type = ?, title = ?, content = ?, tags = ?,
                    source_target = ?, source_flow_id = ?, source_flow_type = ?,
                    severity = ?, metadata = ?, updated_at = ?
                WHERE id = ?
            """, (
                entry.type,
                entry.title,
                entry.content,
                json.dumps(entry.tags, ensure_ascii=False),
                entry.source_target,
                entry.source_flow_id,
                entry.source_flow_type,
                entry.severity,
                json.dumps(entry.metadata, ensure_ascii=False),
                entry.updated_at,
                entry.id
            ))
            
            conn.commit()
            logger.info(f"更新知识条目: {entry.title} ({entry.id})")
            return True
            
        except Exception as e:
            logger.error(f"更新知识条目失败: {e}")
            return False
        finally:
            conn.close()
    
    def delete_entry(self, entry_id: str) -> bool:
        """删除知识条目
        
        Args:
            entry_id: 条目ID
            
        Returns:
            是否删除成功
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("DELETE FROM knowledge_entries WHERE id = ?", (entry_id,))
            conn.commit()
            
            if cursor.rowcount > 0:
                logger.info(f"删除知识条目: {entry_id}")
                return True
            return False
            
        except Exception as e:
            logger.error(f"删除知识条目失败: {e}")
            return False
        finally:
            conn.close()
    
    def search(self, query: str, limit: int = 50) -> List[KnowledgeEntry]:
        """全文搜索知识条目
        
        Args:
            query: 搜索查询
            limit: 返回结果数量限制
            
        Returns:
            匹配的知识条目列表
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # 使用 FTS5 进行全文搜索
            cursor.execute("""
                SELECT knowledge_entries.id, knowledge_entries.type, knowledge_entries.title,
                       knowledge_entries.content, knowledge_entries.tags,
                       knowledge_entries.source_target, knowledge_entries.source_flow_id,
                       knowledge_entries.source_flow_type, knowledge_entries.severity,
                       knowledge_entries.metadata, knowledge_entries.created_at,
                       knowledge_entries.updated_at, knowledge_entries.access_count,
                       knowledge_entries.last_accessed,
                       rank
                FROM knowledge_fts
                JOIN knowledge_entries ON knowledge_entries.rowid = knowledge_fts.rowid
                WHERE knowledge_fts MATCH ?
                ORDER BY rank
                LIMIT ?
            """, (query, limit))
            
            rows = cursor.fetchall()
            return [self._row_to_entry(row[:14]) for row in rows]
            
        except Exception as e:
            logger.error(f"搜索知识条目失败: {e}")
            return []
        finally:
            conn.close()
    
    def query(self, type: Optional[str] = None, tags: Optional[List[str]] = None,
              source_target: Optional[str] = None, min_severity: Optional[float] = None,
              limit: int = 100) -> List[KnowledgeEntry]:
        """查询知识条目
        
        Args:
            type: 知识类型过滤
            tags: 标签过滤（包含任一标签）
            source_target: 来源目标过滤
            min_severity: 最小严重程度
            limit: 返回结果数量限制
            
        Returns:
            匹配的知识条目列表
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            query = "SELECT * FROM knowledge_entries WHERE 1=1"
            params = []
            
            if type:
                query += " AND type = ?"
                params.append(type)
            
            if source_target:
                query += " AND source_target = ?"
                params.append(source_target)
            
            if min_severity is not None:
                query += " AND severity >= ?"
                params.append(min_severity)
            
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            entries = [self._row_to_entry(row) for row in rows]
            
            # 过滤标签
            if tags:
                entries = [e for e in entries if any(t in e.tags for t in tags)]
            
            return entries
            
        except Exception as e:
            logger.error(f"查询知识条目失败: {e}")
            return []
        finally:
            conn.close()
    
    def extract_from_flow_results(self, flow_id: str, flow_type: str,
                                  target: str, results: Dict[str, Any]) -> List[str]:
        """从流程结果中提取知识
        
        Args:
            flow_id: 流程ID
            flow_type: 流程类型
            target: 目标
            results: 流程结果
            
        Returns:
            提取的知识条目ID列表
        """
        extracted_ids = []
        
        try:
            # 提取漏洞信息
            vulnerabilities = results.get("vulnerabilities", [])
            for vuln in vulnerabilities:
                entry_id = self._extract_vulnerability(flow_id, flow_type, target, vuln)
                if entry_id:
                    extracted_ids.append(entry_id)
            
            # 提取攻击路径
            exploit_results = results.get("exploit_results", [])
            successful_exploits = [r for r in exploit_results if r.get("exploitable")]
            if successful_exploits:
                entry_id = self._extract_attack_path(flow_id, flow_type, target, successful_exploits)
                if entry_id:
                    extracted_ids.append(entry_id)
            
            # 提取凭证模式
            credentials = results.get("mimikatz_credentials", [])
            if credentials:
                entry_id = self._extract_credential_patterns(flow_id, flow_type, target, credentials)
                if entry_id:
                    extracted_ids.append(entry_id)
            
            logger.info(f"从流程 {flow_id} 提取了 {len(extracted_ids)} 条知识")
            
        except Exception as e:
            logger.error(f"提取知识失败: {e}")
        
        return extracted_ids
    
    def _extract_vulnerability(self, flow_id: str, flow_type: str,
                               target: str, vuln: Dict) -> Optional[str]:
        """提取漏洞知识"""
        import uuid
        
        entry = KnowledgeEntry(
            id=str(uuid.uuid4()),
            type=KnowledgeType.VULNERABILITY.value,
            title=vuln.get("name", "未知漏洞"),
            content=vuln.get("description", ""),
            tags=[vuln.get("category", "unknown")] + vuln.get("tags", []),
            source_target=target,
            source_flow_id=flow_id,
            source_flow_type=flow_type,
            severity=vuln.get("severity"),
            metadata={
                "cve": vuln.get("cve"),
                "cvss": vuln.get("cvss"),
                "exploitable": vuln.get("exploitable"),
                "remediation": vuln.get("remediation")
            }
        )
        
        return self.add_entry(entry)
    
    def _extract_attack_path(self, flow_id: str, flow_type: str,
                             target: str, exploits: List[Dict]) -> Optional[str]:
        """提取攻击路径知识"""
        import uuid
        
        path_description = "成功的攻击路径:\n"
        for i, exploit in enumerate(exploits, 1):
            path_description += f"{i}. {exploit.get('name', '未知')} - {exploit.get('description', '')}\n"
        
        entry = KnowledgeEntry(
            id=str(uuid.uuid4()),
            type=KnowledgeType.ATTACK_PATH.value,
            title=f"攻击路径 - {target}",
            content=path_description,
            tags=["attack_path", "successful"],
            source_target=target,
            source_flow_id=flow_id,
            source_flow_type=flow_type,
            metadata={
                "exploit_count": len(exploits),
                "exploits": [e.get("name") for e in exploits]
            }
        )
        
        return self.add_entry(entry)
    
    def _extract_credential_patterns(self, flow_id: str, flow_type: str,
                                     target: str, credentials: List[Dict]) -> Optional[str]:
        """提取凭证模式知识"""
        import uuid
        
        # 分析凭证模式
        patterns = []
        weak_passwords = [c for c in credentials if c.get("password") and len(c.get("password", "")) < 8]
        default_creds = [c for c in credentials if c.get("username") in ["admin", "root", "administrator"]]
        
        if weak_passwords:
            patterns.append(f"发现 {len(weak_passwords)} 个弱密码")
        if default_creds:
            patterns.append(f"发现 {len(default_creds)} 个默认凭证")
        
        content = "凭证模式分析:\n" + "\n".join(patterns) if patterns else "未发现明显凭证模式"
        
        entry = KnowledgeEntry(
            id=str(uuid.uuid4()),
            type=KnowledgeType.CREDENTIAL_PATTERN.value,
            title=f"凭证模式 - {target}",
            content=content,
            tags=["credentials", "patterns"],
            source_target=target,
            source_flow_id=flow_id,
            source_flow_type=flow_type,
            metadata={
                "total_credentials": len(credentials),
                "weak_passwords": len(weak_passwords),
                "default_credentials": len(default_creds)
            }
        )
        
        return self.add_entry(entry)
    
    def export_to_json(self, file_path: Path) -> bool:
        """导出知识库到 JSON 文件
        
        Args:
            file_path: 导出文件路径
            
        Returns:
            是否导出成功
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("SELECT * FROM knowledge_entries ORDER BY created_at")
            rows = cursor.fetchall()
            
            entries = [self._row_to_entry(row) for row in rows]
            data = [asdict(e) for e in entries]
            
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            
            logger.info(f"知识库导出到: {file_path} ({len(entries)} 条)")
            return True
            
        except Exception as e:
            logger.error(f"导出知识库失败: {e}")
            return False
        finally:
            conn.close()
    
    def import_from_json(self, file_path: Path) -> int:
        """从 JSON 文件导入知识库
        
        Args:
            file_path: 导入文件路径
            
        Returns:
            导入的条目数量
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            count = 0
            for item in data:
                entry = KnowledgeEntry(**item)
                if not self.get_entry(entry.id):  # 避免重复
                    self.add_entry(entry)
                    count += 1
            
            logger.info(f"从 {file_path} 导入了 {count} 条知识")
            return count
            
        except Exception as e:
            logger.error(f"导入知识库失败: {e}")
            return 0
    
    def _row_to_entry(self, row) -> KnowledgeEntry:
        """将数据库行转换为知识条目对象"""
        return KnowledgeEntry(
            id=row[0],
            type=row[1],
            title=row[2],
            content=row[3],
            tags=json.loads(row[4]) if row[4] else [],
            source_target=row[5],
            source_flow_id=row[6],
            source_flow_type=row[7],
            severity=row[8],
            metadata=json.loads(row[9]) if row[9] else {},
            created_at=row[10],
            updated_at=row[11],
            access_count=row[12],
            last_accessed=row[13]
        )
    
    def get_statistics(self) -> Dict[str, Any]:
        """获取知识库统计信息
        
        Returns:
            统计信息字典
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # 总数
            cursor.execute("SELECT COUNT(*) FROM knowledge_entries")
            total = cursor.fetchone()[0]
            
            # 按类型统计
            cursor.execute("""
                SELECT type, COUNT(*) as count
                FROM knowledge_entries
                GROUP BY type
                ORDER BY count DESC
            """)
            by_type = {row[0]: row[1] for row in cursor.fetchall()}
            
            # 按目标统计
            cursor.execute("""
                SELECT source_target, COUNT(*) as count
                FROM knowledge_entries
                WHERE source_target IS NOT NULL
                GROUP BY source_target
                ORDER BY count DESC
                LIMIT 10
            """)
            by_target = {row[0]: row[1] for row in cursor.fetchall()}
            
            # 最近添加
            cursor.execute("""
                SELECT id, title, type, created_at
                FROM knowledge_entries
                ORDER BY created_at DESC
                LIMIT 5
            """)
            recent = [{"id": row[0], "title": row[1], "type": row[2], "created_at": row[3]}
                      for row in cursor.fetchall()]
            
            return {
                "total_entries": total,
                "by_type": by_type,
                "top_targets": by_target,
                "recent_entries": recent
            }
            
        except Exception as e:
            logger.error(f"获取统计信息失败: {e}")
            return {}
        finally:
            conn.close()


# 全局知识库实例
_knowledge_base_instance: Optional[KnowledgeBase] = None


def get_knowledge_base() -> KnowledgeBase:
    """获取全局知识库实例"""
    global _knowledge_base_instance
    if _knowledge_base_instance is None:
        _knowledge_base_instance = KnowledgeBase()
    return _knowledge_base_instance
