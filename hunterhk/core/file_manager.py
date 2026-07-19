#!/usr/bin/env python3
"""
HunterHK - 文件管理系统
管理用户资源库和流程工作区文件
"""
import json
import shutil
import sqlite3
import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class FileCategory(Enum):
    """文件分类"""
    WORDLIST = "wordlist"  # 字典文件
    SCRIPT = "script"  # 脚本文件
    CONFIG = "config"  # 配置文件
    REPORT = "report"  # 报告文件
    LOG = "log"  # 日志文件
    RESULT = "result"  # 结果文件
    OTHER = "other"  # 其他


@dataclass
class FileMetadata:
    """文件元数据"""
    id: str
    filename: str
    original_path: str  # 原始文件路径
    stored_path: str  # 存储路径
    category: str
    size: int  # 文件大小（字节）
    tags: List[str] = field(default_factory=list)
    description: str = ""
    mime_type: str = ""
    md5: str = ""
    sha256: str = ""
    flow_id: Optional[str] = None  # 关联的流程ID（工作区文件）
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    access_count: int = 0


class FileManager:
    """文件管理器"""
    
    def __init__(self, base_dir: Optional[Path] = None):
        """初始化文件管理器
        
        Args:
            base_dir: 基础目录，默认使用 data/files
        """
        if base_dir is None:
            base_dir = Path(__file__).resolve().parent.parent.parent / "data" / "files"
        
        self.base_dir = base_dir
        self.resources_dir = base_dir / "resources"  # 用户资源库
        self.workspaces_dir = base_dir / "workspaces"  # 流程工作区
        
        # 创建目录
        self.resources_dir.mkdir(parents=True, exist_ok=True)
        self.workspaces_dir.mkdir(parents=True, exist_ok=True)
        
        # 初始化数据库
        self.db_path = base_dir / "files.db"
        
        # 线程本地存储，用于连接池
        self._local = threading.local()
        
        # 缓存：最近访问的文件元数据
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
    
    def _cache_get(self, file_id: str) -> Optional[FileMetadata]:
        """从缓存获取文件元数据"""
        with self._cache_lock:
            return self._cache.get(file_id)
    
    def _cache_set(self, metadata: FileMetadata):
        """将文件元数据添加到缓存"""
        with self._cache_lock:
            if len(self._cache) >= self._cache_max_size:
                # 简单LRU：移除最早添加的
                oldest_key = next(iter(self._cache))
                del self._cache[oldest_key]
            self._cache[metadata.id] = metadata
    
    def _cache_invalidate(self, file_id: str):
        """使缓存条目失效"""
        with self._cache_lock:
            self._cache.pop(file_id, None)
    
    def _init_database(self):
        """初始化数据库表"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                original_path TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                category TEXT NOT NULL,
                size INTEGER NOT NULL,
                tags TEXT,
                description TEXT,
                mime_type TEXT,
                md5 TEXT,
                sha256 TEXT,
                flow_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                access_count INTEGER DEFAULT 0
            )
        """)
        
        # 创建索引
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_category ON files(category)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_flow_id ON files(flow_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_tags ON files(tags)")
        
        conn.commit()
        conn.close()
        
        logger.info(f"文件管理器初始化完成: {self.base_dir}")
    
    def upload_resource(self, file_path: Path, category: str = "other",
                       tags: Optional[List[str]] = None,
                       description: str = "") -> Optional[str]:
        """上传文件到用户资源库
        
        Args:
            file_path: 源文件路径
            category: 文件分类
            tags: 标签列表
            description: 文件描述
            
        Returns:
            文件ID，失败返回 None
        """
        if not file_path.exists():
            logger.error(f"文件不存在: {file_path}")
            return None
        
        import uuid
        import hashlib
        
        file_id = str(uuid.uuid4())
        
        try:
            # 计算文件哈希
            md5_hash = hashlib.md5()
            sha256_hash = hashlib.sha256()
            
            with open(file_path, 'rb') as f:
                while chunk := f.read(8192):
                    md5_hash.update(chunk)
                    sha256_hash.update(chunk)
            
            # 确定存储路径
            category_dir = self.resources_dir / category
            category_dir.mkdir(exist_ok=True)
            
            stored_path = category_dir / f"{file_id}_{file_path.name}"
            
            # 复制文件
            shutil.copy2(file_path, stored_path)
            
            # 获取 MIME 类型
            mime_type = self._guess_mime_type(file_path)
            
            # 创建元数据
            metadata = FileMetadata(
                id=file_id,
                filename=file_path.name,
                original_path=str(file_path),
                stored_path=str(stored_path),
                category=category,
                size=file_path.stat().st_size,
                tags=tags or [],
                description=description,
                mime_type=mime_type,
                md5=md5_hash.hexdigest(),
                sha256=sha256_hash.hexdigest()
            )
            
            # 保存到数据库
            self._save_metadata(metadata)
            
            logger.info(f"上传资源文件: {file_path.name} -> {stored_path}")
            return file_id
            
        except Exception as e:
            logger.error(f"上传资源文件失败: {e}")
            return None
    
    def create_workspace(self, flow_id: str) -> Path:
        """为流程创建工作区目录
        
        Args:
            flow_id: 流程ID
            
        Returns:
            工作区目录路径
        """
        workspace_dir = self.workspaces_dir / flow_id
        workspace_dir.mkdir(parents=True, exist_ok=True)
        
        # 创建子目录
        (workspace_dir / "reports").mkdir(exist_ok=True)
        (workspace_dir / "logs").mkdir(exist_ok=True)
        (workspace_dir / "results").mkdir(exist_ok=True)
        (workspace_dir / "uploads").mkdir(exist_ok=True)
        
        logger.info(f"创建工作区: {workspace_dir}")
        return workspace_dir
    
    def save_to_workspace(self, flow_id: str, file_path: Path,
                         category: str = "result") -> Optional[str]:
        """保存文件到流程工作区
        
        Args:
            flow_id: 流程ID
            file_path: 源文件路径
            category: 文件分类
            
        Returns:
            文件ID，失败返回 None
        """
        if not file_path.exists():
            logger.error(f"文件不存在: {file_path}")
            return None
        
        import uuid
        import hashlib
        
        file_id = str(uuid.uuid4())
        
        try:
            # 确保工作区存在
            workspace_dir = self.workspaces_dir / flow_id
            if not workspace_dir.exists():
                workspace_dir = self.create_workspace(flow_id)
            
            # 确定存储路径
            category_dir = workspace_dir / {
                "report": "reports",
                "log": "logs",
                "result": "results",
                "other": "uploads"
            }.get(category, "uploads")
            
            category_dir.mkdir(parents=True, exist_ok=True)
            stored_path = category_dir / f"{file_id}_{file_path.name}"
            
            # 复制文件
            shutil.copy2(file_path, stored_path)
            
            # 计算哈希
            md5_hash = hashlib.md5()
            sha256_hash = hashlib.sha256()
            
            with open(file_path, 'rb') as f:
                while chunk := f.read(8192):
                    md5_hash.update(chunk)
                    sha256_hash.update(chunk)
            
            # 创建元数据
            metadata = FileMetadata(
                id=file_id,
                filename=file_path.name,
                original_path=str(file_path),
                stored_path=str(stored_path),
                category=category,
                size=file_path.stat().st_size,
                mime_type=self._guess_mime_type(file_path),
                md5=md5_hash.hexdigest(),
                sha256=sha256_hash.hexdigest(),
                flow_id=flow_id
            )
            
            # 保存到数据库
            self._save_metadata(metadata)
            
            logger.info(f"保存文件到工作区: {file_path.name} -> {stored_path}")
            return file_id
            
        except Exception as e:
            logger.error(f"保存文件到工作区失败: {e}")
            return None
    
    def get_file(self, file_id: str) -> Optional[FileMetadata]:
        """获取文件元数据
        
        Args:
            file_id: 文件ID
            
        Returns:
            文件元数据，不存在返回 None
        """
        # 先检查缓存
        cached = self._cache_get(file_id)
        if cached:
            return cached
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("SELECT * FROM files WHERE id = ?", (file_id,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            # 更新访问计数
            cursor.execute("""
                UPDATE files SET access_count = access_count + 1
                WHERE id = ?
            """, (file_id,))
            
            conn.commit()
            
            metadata = self._row_to_metadata(row)
            
            # 添加到缓存
            self._cache_set(metadata)
            
            return metadata
            
        except Exception as e:
            logger.error(f"获取文件元数据失败: {e}")
            return None
    
    def get_file_path(self, file_id: str) -> Optional[Path]:
        """获取文件存储路径
        
        Args:
            file_id: 文件ID
            
        Returns:
            文件路径，不存在返回 None
        """
        metadata = self.get_file(file_id)
        if not metadata:
            return None
        
        stored_path = Path(metadata.stored_path)
        if not stored_path.exists():
            logger.warning(f"文件不存在: {stored_path}")
            return None
        
        return stored_path
    
    def list_resources(self, category: Optional[str] = None,
                      tags: Optional[List[str]] = None,
                      limit: int = 100) -> List[FileMetadata]:
        """列出用户资源库文件
        
        Args:
            category: 分类过滤
            tags: 标签过滤
            limit: 数量限制
            
        Returns:
            文件元数据列表
        """
        return self._list_files(category=category, tags=tags, flow_id=None, limit=limit)
    
    def list_workspace_files(self, flow_id: str,
                            category: Optional[str] = None,
                            limit: int = 100) -> List[FileMetadata]:
        """列出流程工作区文件
        
        Args:
            flow_id: 流程ID
            category: 分类过滤
            limit: 数量限制
            
        Returns:
            文件元数据列表
        """
        return self._list_files(category=category, flow_id=flow_id, limit=limit)
    
    def _list_files(self, category: Optional[str] = None,
                   tags: Optional[List[str]] = None,
                   flow_id: Optional[str] = None,
                   limit: int = 100) -> List[FileMetadata]:
        """列出文件（内部方法）"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            query = "SELECT * FROM files WHERE 1=1"
            params = []
            
            if category:
                query += " AND category = ?"
                params.append(category)
            
            if flow_id is not None:
                query += " AND flow_id = ?"
                params.append(flow_id)
            elif flow_id is None and "flow_id" not in query:
                # 资源库文件（flow_id 为 NULL）
                query += " AND flow_id IS NULL"
            
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            files = [self._row_to_metadata(row) for row in rows]
            
            # 过滤标签
            if tags:
                files = [f for f in files if any(t in f.tags for t in tags)]
            
            return files
            
        except Exception as e:
            logger.error(f"列出文件失败: {e}")
            return []
    
    def delete_file(self, file_id: str) -> bool:
        """删除文件
        
        Args:
            file_id: 文件ID
            
        Returns:
            是否删除成功
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            # 获取文件元数据
            cursor.execute("SELECT stored_path FROM files WHERE id = ?", (file_id,))
            row = cursor.fetchone()
            
            if not row:
                return False
            
            stored_path = Path(row[0])
            
            # 删除物理文件
            if stored_path.exists():
                stored_path.unlink()
            
            # 删除数据库记录
            cursor.execute("DELETE FROM files WHERE id = ?", (file_id,))
            conn.commit()
            
            # 使缓存失效
            self._cache_invalidate(file_id)
            
            logger.info(f"删除文件: {file_id}")
            return True
            
        except Exception as e:
            logger.error(f"删除文件失败: {e}")
            return False
    
    def search_files(self, query: str, limit: int = 50) -> List[FileMetadata]:
        """搜索文件
        
        Args:
            query: 搜索查询（文件名、描述、标签）
            limit: 数量限制
            
        Returns:
            匹配的文件列表
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            # 简单的 LIKE 搜索
            search_pattern = f"%{query}%"
            
            cursor.execute("""
                SELECT * FROM files
                WHERE filename LIKE ?
                   OR description LIKE ?
                   OR tags LIKE ?
                ORDER BY created_at DESC
                LIMIT ?
            """, (search_pattern, search_pattern, search_pattern, limit))
            
            rows = cursor.fetchall()
            return [self._row_to_metadata(row) for row in rows]
            
        except Exception as e:
            logger.error(f"搜索文件失败: {e}")
            return []
    
    def archive_workspace(self, flow_id: str, archive_path: Path) -> bool:
        """归档流程工作区
        
        Args:
            flow_id: 流程ID
            archive_path: 归档文件路径（.zip）
            
        Returns:
            是否归档成功
        """
        workspace_dir = self.workspaces_dir / flow_id
        
        if not workspace_dir.exists():
            logger.error(f"工作区不存在: {workspace_dir}")
            return False
        
        try:
            # 创建 ZIP 归档
            shutil.make_archive(
                str(archive_path.with_suffix('')),
                'zip',
                workspace_dir
            )
            
            logger.info(f"归档工作区: {workspace_dir} -> {archive_path}")
            return True
            
        except Exception as e:
            logger.error(f"归档工作区失败: {e}")
            return False
    
    def get_workspace_stats(self, flow_id: str) -> Dict[str, Any]:
        """获取工作区统计信息
        
        Args:
            flow_id: 流程ID
            
        Returns:
            统计信息字典
        """
        workspace_dir = self.workspaces_dir / flow_id
        
        if not workspace_dir.exists():
            return {"error": "工作区不存在"}
        
        stats = {
            "total_files": 0,
            "total_size": 0,
            "by_category": {}
        }
        
        try:
            for file_path in workspace_dir.rglob('*'):
                if file_path.is_file():
                    stats["total_files"] += 1
                    stats["total_size"] += file_path.stat().st_size
                    
                    # 按目录分类
                    category = file_path.parent.name
                    stats["by_category"][category] = stats["by_category"].get(category, 0) + 1
            
            return stats
            
        except Exception as e:
            logger.error(f"获取工作区统计失败: {e}")
            return {"error": str(e)}
    
    def _save_metadata(self, metadata: FileMetadata):
        """保存文件元数据到数据库"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO files (
                    id, filename, original_path, stored_path, category, size,
                    tags, description, mime_type, md5, sha256, flow_id,
                    created_at, updated_at, access_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                metadata.id,
                metadata.filename,
                metadata.original_path,
                metadata.stored_path,
                metadata.category,
                metadata.size,
                json.dumps(metadata.tags, ensure_ascii=False),
                metadata.description,
                metadata.mime_type,
                metadata.md5,
                metadata.sha256,
                metadata.flow_id,
                metadata.created_at,
                metadata.updated_at,
                metadata.access_count
            ))
            
            conn.commit()
            
            # 添加到缓存
            self._cache_set(metadata)
            
        except Exception as e:
            logger.error(f"保存文件元数据失败: {e}")
            raise
    
    def _row_to_metadata(self, row) -> FileMetadata:
        """将数据库行转换为文件元数据对象"""
        return FileMetadata(
            id=row[0],
            filename=row[1],
            original_path=row[2],
            stored_path=row[3],
            category=row[4],
            size=row[5],
            tags=json.loads(row[6]) if row[6] else [],
            description=row[7] or "",
            mime_type=row[8] or "",
            md5=row[9] or "",
            sha256=row[10] or "",
            flow_id=row[11],
            created_at=row[12],
            updated_at=row[13],
            access_count=row[14]
        )
    
    def _guess_mime_type(self, file_path: Path) -> str:
        """猜测文件 MIME 类型"""
        import mimetypes
        
        mime_type, _ = mimetypes.guess_type(str(file_path))
        return mime_type or "application/octet-stream"
    
    def get_statistics(self) -> Dict[str, Any]:
        """获取文件管理统计信息
        
        Returns:
            统计信息字典
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # 总数和总大小
            cursor.execute("SELECT COUNT(*), SUM(size) FROM files")
            total_count, total_size = cursor.fetchone()
            
            # 按分类统计
            cursor.execute("""
                SELECT category, COUNT(*), SUM(size)
                FROM files
                GROUP BY category
                ORDER BY COUNT(*) DESC
            """)
            by_category = {
                row[0]: {"count": row[1], "size": row[2] or 0}
                for row in cursor.fetchall()
            }
            
            # 资源库 vs 工作区
            cursor.execute("""
                SELECT
                    SUM(CASE WHEN flow_id IS NULL THEN 1 ELSE 0 END) as resources,
                    SUM(CASE WHEN flow_id IS NOT NULL THEN 1 ELSE 0 END) as workspace
                FROM files
            """)
            resources_count, workspace_count = cursor.fetchone()
            
            return {
                "total_files": total_count or 0,
                "total_size": total_size or 0,
                "by_category": by_category,
                "resources_count": resources_count or 0,
                "workspace_count": workspace_count or 0
            }
            
        except Exception as e:
            logger.error(f"获取统计信息失败: {e}")
            return {}
        finally:
            conn.close()


# 全局文件管理器实例
_file_manager_instance: Optional[FileManager] = None


def get_file_manager() -> FileManager:
    """获取全局文件管理器实例"""
    global _file_manager_instance
    if _file_manager_instance is None:
        _file_manager_instance = FileManager()
    return _file_manager_instance
