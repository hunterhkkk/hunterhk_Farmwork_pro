#!/usr/bin/env python3
"""
状态管理器 - 管理渗透测试流程的状态持久化和恢复
"""
import json
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from contextlib import contextmanager
from enum import Enum
import threading

import logging
logger = logging.getLogger(__name__)


class FlowStatus(Enum):
    """流程状态枚举"""
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"


class StepStatus(Enum):
    """步骤状态枚举"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class StepState:
    """步骤状态数据模型"""
    step_name: str
    status: str = StepStatus.PENDING.value
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    retry_count: int = 0
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'StepState':
        return cls(**data)


@dataclass
class FlowState:
    """流程状态数据模型"""
    flow_id: str
    flow_name: str
    target: str
    status: str = FlowStatus.PENDING.value
    current_step: Optional[str] = None
    steps: Dict[str, StepState] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    
    def to_dict(self) -> Dict:
        data = asdict(self)
        data['steps'] = {k: v.to_dict() if isinstance(v, StepState) else v 
                        for k, v in self.steps.items()}
        return data
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'FlowState':
        steps_data = data.pop('steps', {})
        flow = cls(**data)
        flow.steps = {k: StepState.from_dict(v) if isinstance(v, dict) else v 
                     for k, v in steps_data.items()}
        return flow


class StateManager:
    """状态管理器"""
    
    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent.parent / "data" / "state.db"
        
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
                CREATE TABLE IF NOT EXISTS flows (
                    flow_id TEXT PRIMARY KEY,
                    flow_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_step TEXT,
                    context TEXT,
                    created_at TEXT,
                    updated_at TEXT,
                    started_at TEXT,
                    completed_at TEXT
                )
            """)
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS steps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flow_id TEXT NOT NULL,
                    step_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    start_time REAL,
                    end_time REAL,
                    result TEXT,
                    error TEXT,
                    retry_count INTEGER DEFAULT 0,
                    FOREIGN KEY (flow_id) REFERENCES flows(flow_id)
                )
            """)
            
            # 创建索引
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_flow_status ON flows(status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_step_flow ON steps(flow_id)")
    
    def create_flow(self, flow_id: str, flow_name: str, target: str, 
                   context: Optional[Dict[str, Any]] = None) -> FlowState:
        """创建新的流程状态"""
        flow = FlowState(
            flow_id=flow_id,
            flow_name=flow_name,
            target=target,
            context=context or {}
        )
        
        self.save_flow(flow)
        logger.info(f"创建流程状态: {flow_name} (ID: {flow_id})")
        return flow
    
    def save_flow(self, flow: FlowState):
        """保存流程状态"""
        flow.updated_at = datetime.now().isoformat()
        
        with self._get_cursor() as cursor:
            cursor.execute("""
                INSERT OR REPLACE INTO flows 
                (flow_id, flow_name, target, status, current_step, context, 
                 created_at, updated_at, started_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                flow.flow_id, flow.flow_name, flow.target, flow.status,
                flow.current_step, json.dumps(flow.context, ensure_ascii=False),
                flow.created_at, flow.updated_at, flow.started_at, flow.completed_at
            ))
            
            # 保存步骤状态
            for step_name, step_state in flow.steps.items():
                cursor.execute("""
                    INSERT OR REPLACE INTO steps
                    (flow_id, step_name, status, start_time, end_time, result, error, retry_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    flow.flow_id, step_name, step_state.status,
                    step_state.start_time, step_state.end_time,
                    json.dumps(step_state.result, ensure_ascii=False) if step_state.result else None,
                    step_state.error, step_state.retry_count
                ))
    
    def load_flow(self, flow_id: str) -> Optional[FlowState]:
        """加载流程状态"""
        with self._get_cursor() as cursor:
            cursor.execute("SELECT * FROM flows WHERE flow_id = ?", (flow_id,))
            flow_row = cursor.fetchone()
            
            if not flow_row:
                return None
            
            # 加载步骤
            cursor.execute("SELECT * FROM steps WHERE flow_id = ?", (flow_id,))
            step_rows = cursor.fetchall()
            
            flow_data = dict(flow_row)
            if flow_data.get('context'):
                flow_data['context'] = json.loads(flow_data['context'])
            
            flow = FlowState.from_dict(flow_data)
            
            for step_row in step_rows:
                step_data = dict(step_row)
                if step_data.get('result'):
                    step_data['result'] = json.loads(step_data['result'])
                
                step = StepState(
                    step_name=step_data['step_name'],
                    status=step_data['status'],
                    start_time=step_data['start_time'],
                    end_time=step_data['end_time'],
                    result=step_data['result'],
                    error=step_data['error'],
                    retry_count=step_data['retry_count']
                )
                flow.steps[step.step_name] = step
            
            return flow
    
    def update_flow_status(self, flow_id: str, status: str, 
                          current_step: Optional[str] = None):
        """更新流程状态"""
        now = datetime.now().isoformat()
        
        updates = ["status = ?", "updated_at = ?"]
        params = [status, now]
        
        if current_step is not None:
            updates.append("current_step = ?")
            params.append(current_step)
        
        if status == FlowStatus.RUNNING.value:
            updates.append("started_at = ?")
            params.append(now)
        elif status in [FlowStatus.COMPLETED.value, FlowStatus.FAILED.value, FlowStatus.STOPPED.value]:
            updates.append("completed_at = ?")
            params.append(now)
        
        params.append(flow_id)
        
        with self._get_cursor() as cursor:
            cursor.execute(f"""
                UPDATE flows SET {', '.join(updates)} WHERE flow_id = ?
            """, params)
    
    def update_step_status(self, flow_id: str, step_name: str, status: str,
                          result: Optional[Dict[str, Any]] = None,
                          error: Optional[str] = None):
        """更新步骤状态"""
        now = time.time()
        
        with self._get_cursor() as cursor:
            # 检查步骤是否存在
            cursor.execute("""
                SELECT id FROM steps WHERE flow_id = ? AND step_name = ?
            """, (flow_id, step_name))
            
            existing = cursor.fetchone()
            
            if existing:
                updates = ["status = ?"]
                params = [status]
                
                if status == StepStatus.RUNNING.value:
                    updates.append("start_time = ?")
                    params.append(now)
                elif status in [StepStatus.COMPLETED.value, StepStatus.FAILED.value, StepStatus.SKIPPED.value]:
                    updates.append("end_time = ?")
                    params.append(now)
                
                if result is not None:
                    updates.append("result = ?")
                    params.append(json.dumps(result, ensure_ascii=False))
                
                if error is not None:
                    updates.append("error = ?")
                    params.append(error)
                
                params.extend([flow_id, step_name])
                
                cursor.execute(f"""
                    UPDATE steps SET {', '.join(updates)} 
                    WHERE flow_id = ? AND step_name = ?
                """, params)
            else:
                cursor.execute("""
                    INSERT INTO steps (flow_id, step_name, status, start_time, result, error)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    flow_id, step_name, status, now if status == StepStatus.RUNNING.value else None,
                    json.dumps(result, ensure_ascii=False) if result else None, error
                ))
    
    def increment_step_retry(self, flow_id: str, step_name: str):
        """增加步骤重试次数"""
        with self._get_cursor() as cursor:
            cursor.execute("""
                UPDATE steps SET retry_count = retry_count + 1
                WHERE flow_id = ? AND step_name = ?
            """, (flow_id, step_name))
    
    def get_all_flows(self, status: Optional[str] = None, limit: int = 100) -> List[Dict]:
        """获取所有流程"""
        query = "SELECT * FROM flows"
        params = []
        
        if status:
            query += " WHERE status = ?"
            params.append(status)
        
        query += " ORDER BY updated_at DESC LIMIT ?"
        params.append(limit)
        
        with self._get_cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            flows = []
            for row in rows:
                flow_data = dict(row)
                if flow_data.get('context'):
                    flow_data['context'] = json.loads(flow_data['context'])
                flows.append(flow_data)
            
            return flows
    
    def delete_flow(self, flow_id: str):
        """删除流程状态"""
        with self._get_cursor() as cursor:
            cursor.execute("DELETE FROM steps WHERE flow_id = ?", (flow_id,))
            cursor.execute("DELETE FROM flows WHERE flow_id = ?", (flow_id,))
        
        logger.info(f"删除流程状态: {flow_id}")
    
    def close(self):
        """关闭数据库连接"""
        if hasattr(self._local, 'conn') and self._local.conn:
            self._local.conn.close()
            self._local.conn = None


# 全局状态管理器实例
_state_manager_instance: Optional[StateManager] = None


def get_state_manager() -> StateManager:
    """获取全局状态管理器实例"""
    global _state_manager_instance
    if _state_manager_instance is None:
        _state_manager_instance = StateManager()
    return _state_manager_instance
