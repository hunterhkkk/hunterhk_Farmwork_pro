#!/usr/bin/env python3
"""
ToolCall 日志系统 - 记录所有工具调用的详细信息
"""
import json
import sqlite3
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from contextlib import contextmanager
import threading

import logging
logger = logging.getLogger(__name__)


@dataclass
class ToolCall:
    """工具调用数据模型"""
    id: str
    tool_name: str
    parameters: Dict[str, Any]
    start_time: float
    end_time: Optional[float] = None
    result: Optional[Any] = None
    status: str = "running"  # running, success, failed, timeout
    error: Optional[str] = None
    flow_id: Optional[str] = None
    step_name: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ToolCall':
        return cls(**data)


class ToolCallLogger:
    """ToolCall 日志系统"""
    
    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent.parent / "data" / "toolcall.db"
        
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self._local = threading.local()
        self._init_db()
    
    def _get_connection(self) -> sqlite3.Connection:
        """获取线程安全的数据库连接"""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(str(self.db_path))
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn
    
    @contextmanager
    def _get_cursor(self):
        """获取数据库游标的上下文管理器"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            cursor.close()
    
    def _init_db(self):
        """初始化数据库表"""
        with self._get_cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tool_calls (
                    id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    parameters TEXT,
                    start_time REAL NOT NULL,
                    end_time REAL,
                    result TEXT,
                    status TEXT NOT NULL,
                    error TEXT,
                    flow_id TEXT,
                    step_name TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # 创建索引
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_name ON tool_calls(tool_name)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_status ON tool_calls(status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_flow_id ON tool_calls(flow_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_start_time ON tool_calls(start_time)")
    
    def record_call(self, tool_name: str, parameters: Dict[str, Any], 
                   flow_id: Optional[str] = None, step_name: Optional[str] = None) -> str:
        """记录工具调用开始，返回调用ID"""
        call_id = str(uuid.uuid4())
        start_time = time.time()
        
        with self._get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO tool_calls (id, tool_name, parameters, start_time, status, flow_id, step_name)
                VALUES (?, ?, ?, ?, 'running', ?, ?)
            """, (call_id, tool_name, json.dumps(parameters, ensure_ascii=False), 
                  start_time, flow_id, step_name))
        
        logger.debug(f"ToolCall 开始: {tool_name} (ID: {call_id})")
        return call_id
    
    def update_call(self, call_id: str, result: Any = None, status: str = "success",
                   error: Optional[str] = None):
        """更新工具调用结果"""
        end_time = time.time()
        
        with self._get_cursor() as cursor:
            cursor.execute("""
                UPDATE tool_calls 
                SET end_time = ?, result = ?, status = ?, error = ?
                WHERE id = ?
            """, (end_time, json.dumps(result, ensure_ascii=False, default=str) if result else None,
                  status, error, call_id))
        
        logger.debug(f"ToolCall 完成: {call_id} - 状态: {status}")
    
    def get_call(self, call_id: str) -> Optional[Dict]:
        """获取单个工具调用详情"""
        with self._get_cursor() as cursor:
            cursor.execute("SELECT * FROM tool_calls WHERE id = ?", (call_id,))
            row = cursor.fetchone()
            
            if row:
                return self._row_to_dict(row)
            return None
    
    def get_calls(self, tool_name: Optional[str] = None, status: Optional[str] = None,
                 flow_id: Optional[str] = None, start_time: Optional[float] = None,
                 end_time: Optional[float] = None, limit: int = 100) -> List[Dict]:
        """查询工具调用列表"""
        query = "SELECT * FROM tool_calls WHERE 1=1"
        params = []
        
        if tool_name:
            query += " AND tool_name = ?"
            params.append(tool_name)
        
        if status:
            query += " AND status = ?"
            params.append(status)
        
        if flow_id:
            query += " AND flow_id = ?"
            params.append(flow_id)
        
        if start_time:
            query += " AND start_time >= ?"
            params.append(start_time)
        
        if end_time:
            query += " AND start_time <= ?"
            params.append(end_time)
        
        query += " ORDER BY start_time DESC LIMIT ?"
        params.append(limit)
        
        with self._get_cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [self._row_to_dict(row) for row in rows]
    
    def get_timeline(self, flow_id: Optional[str] = None, limit: int = 50) -> List[Dict]:
        """获取时间线视图"""
        query = "SELECT * FROM tool_calls"
        params = []
        
        if flow_id:
            query += " WHERE flow_id = ?"
            params.append(flow_id)
        
        query += " ORDER BY start_time DESC LIMIT ?"
        params.append(limit)
        
        with self._get_cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [self._row_to_dict(row) for row in rows]
    
    def export_json(self, output_path: Path, flow_id: Optional[str] = None):
        """导出为 JSON 格式"""
        calls = self.get_calls(flow_id=flow_id, limit=10000)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(calls, f, ensure_ascii=False, indent=2)
        
        logger.info(f"ToolCall 日志已导出到: {output_path}")
    
    def export_csv(self, output_path: Path, flow_id: Optional[str] = None):
        """导出为 CSV 格式"""
        import csv
        
        calls = self.get_calls(flow_id=flow_id, limit=10000)
        
        if not calls:
            logger.warning("没有数据可导出")
            return
        
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=calls[0].keys())
            writer.writeheader()
            writer.writerows(calls)
        
        logger.info(f"ToolCall 日志已导出到: {output_path}")
    
    def get_stats(self, flow_id: Optional[str] = None) -> Dict:
        """获取统计信息"""
        with self._get_cursor() as cursor:
            if flow_id:
                cursor.execute("""
                    SELECT 
                        COUNT(*) as total,
                        SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) as success,
                        SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                        AVG(end_time - start_time) as avg_duration
                    FROM tool_calls
                    WHERE flow_id = ?
                """, (flow_id,))
            else:
                cursor.execute("""
                    SELECT 
                        COUNT(*) as total,
                        SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) as success,
                        SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                        AVG(end_time - start_time) as avg_duration
                    FROM tool_calls
                """)
            
            row = cursor.fetchone()
            return {
                "total_calls": row[0],
                "success_calls": row[1],
                "failed_calls": row[2],
                "avg_duration": row[3] or 0
            }
    
    def _row_to_dict(self, row: sqlite3.Row) -> Dict:
        """将数据库行转换为字典"""
        data = dict(row)
        
        # 解析 JSON 字段
        if data.get('parameters'):
            data['parameters'] = json.loads(data['parameters'])
        if data.get('result'):
            data['result'] = json.loads(data['result'])
        
        return data
    
    def close(self):
        """关闭数据库连接"""
        if hasattr(self._local, 'conn') and self._local.conn:
            self._local.conn.close()
            self._local.conn = None


# 全局日志器实例
_logger_instance: Optional[ToolCallLogger] = None


def get_toolcall_logger() -> ToolCallLogger:
    """获取全局 ToolCall 日志器实例"""
    global _logger_instance
    if _logger_instance is None:
        _logger_instance = ToolCallLogger()
    return _logger_instance
