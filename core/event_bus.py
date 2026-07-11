#!/usr/bin/env python3
"""
事件系统 - 提供流程事件的发布/订阅机制
"""
import threading
from collections import defaultdict
from enum import Enum
from typing import Dict, List, Callable, Any, Optional
from dataclasses import dataclass
from datetime import datetime
import queue

import logging
logger = logging.getLogger(__name__)


class EventType(Enum):
    """事件类型枚举"""
    # 流程事件
    FLOW_CREATED = "flow_created"
    FLOW_STARTED = "flow_started"
    FLOW_PAUSED = "flow_paused"
    FLOW_RESUMED = "flow_resumed"
    FLOW_STOPPED = "flow_stopped"
    FLOW_COMPLETED = "flow_completed"
    FLOW_FAILED = "flow_failed"
    
    # 步骤事件
    STEP_STARTED = "step_started"
    STEP_COMPLETED = "step_completed"
    STEP_FAILED = "step_failed"
    STEP_SKIPPED = "step_skipped"
    STEP_RETRYING = "step_retrying"
    
    # 工具调用事件
    TOOL_CALL_STARTED = "tool_call_started"
    TOOL_CALL_COMPLETED = "tool_call_completed"
    TOOL_CALL_FAILED = "tool_call_failed"
    
    # 状态变更事件
    STATE_CHANGED = "state_changed"
    CONTEXT_UPDATED = "context_updated"
    
    # 知识库事件
    KNOWLEDGE_ADDED = "knowledge_added"
    KNOWLEDGE_UPDATED = "knowledge_updated"
    KNOWLEDGE_DELETED = "knowledge_deleted"
    
    # 文件管理事件
    FILE_UPLOADED = "file_uploaded"
    FILE_DOWNLOADED = "file_downloaded"
    FILE_DELETED = "file_deleted"


@dataclass
class Event:
    """事件数据模型"""
    event_type: EventType
    data: Dict[str, Any]
    timestamp: str = None
    flow_id: Optional[str] = None
    source: Optional[str] = None
    
    def __init__(self, event_type: EventType, data: Dict[str, Any], 
                 flow_id: Optional[str] = None, source: Optional[str] = None):
        self.event_type = event_type
        self.data = data
        self.flow_id = flow_id
        self.source = source
        self.timestamp = datetime.now().isoformat()
    
    def to_dict(self) -> Dict:
        return {
            "event_type": self.event_type.value,
            "data": self.data,
            "timestamp": self.timestamp,
            "flow_id": self.flow_id,
            "source": self.source
        }


class EventBus:
    """事件总线 - 支持发布/订阅模式的事件系统（优化版：减少锁竞争）"""
    
    def __init__(self):
        self._subscribers: Dict[EventType, List[Callable[[Event], None]]] = defaultdict(list)
        # 为每个事件类型使用独立的锁，减少锁竞争
        self._locks: Dict[EventType, threading.RLock] = defaultdict(threading.RLock)
        # 全局锁仅用于管理 _locks 字典本身
        self._global_lock = threading.RLock()
        self._event_queue: queue.Queue = queue.Queue()
        self._running = True
        self._worker_thread: Optional[threading.Thread] = None
        
        # 启动事件处理工作线程
        self._start_worker()
    
    def _get_lock(self, event_type: EventType) -> threading.RLock:
        """获取事件类型的锁（懒加载）"""
        with self._global_lock:
            return self._locks[event_type]
    
    def _start_worker(self):
        """启动事件处理工作线程"""
        self._worker_thread = threading.Thread(target=self._process_events, daemon=True)
        self._worker_thread.start()
        logger.debug("事件总线工作线程已启动")
    
    def _process_events(self):
        """处理事件队列中的事件"""
        while self._running:
            try:
                # 从队列获取事件，超时1秒
                event = self._event_queue.get(timeout=1)
                
                # 获取该事件类型的锁
                lock = self._get_lock(event.event_type)
                
                # 在锁内复制订阅者列表，减少锁持有时间
                with lock:
                    subscribers = self._subscribers.get(event.event_type, []).copy()
                
                # 在锁外调用回调，避免长时间持有锁
                for subscriber in subscribers:
                    try:
                        subscriber(event)
                    except Exception as e:
                        logger.error(f"事件处理错误: {e}", exc_info=True)
                
                self._event_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"事件处理线程错误: {e}", exc_info=True)
    
    def subscribe(self, event_type: EventType, callback: Callable[[Event], None]):
        """订阅事件
        
        Args:
            event_type: 事件类型
            callback: 回调函数，接收 Event 对象
        """
        lock = self._get_lock(event_type)
        with lock:
            if callback not in self._subscribers[event_type]:
                self._subscribers[event_type].append(callback)
                logger.debug(f"订阅事件: {event_type.value}")
    
    def unsubscribe(self, event_type: EventType, callback: Callable[[Event], None]):
        """取消订阅事件
        
        Args:
            event_type: 事件类型
            callback: 要取消的回调函数
        """
        lock = self._get_lock(event_type)
        with lock:
            if event_type in self._subscribers:
                if callback in self._subscribers[event_type]:
                    self._subscribers[event_type].remove(callback)
                    logger.debug(f"取消订阅事件: {event_type.value}")
    
    def publish(self, event: Event, async_mode: bool = True):
        """发布事件
        
        Args:
            event: 要发布的事件
            async_mode: 是否异步发布（默认True）
        """
        if async_mode:
            # 异步模式：放入队列
            self._event_queue.put(event)
        else:
            # 同步模式：直接处理，使用独立锁
            lock = self._get_lock(event.event_type)
            with lock:
                subscribers = self._subscribers.get(event.event_type, []).copy()
            
            # 在锁外调用回调，减少锁持有时间
            for subscriber in subscribers:
                try:
                    subscriber(event)
                except Exception as e:
                    logger.error(f"事件处理错误: {e}", exc_info=True)
    
    def publish_now(self, event_type: EventType, data: Dict[str, Any],
                   flow_id: Optional[str] = None, source: Optional[str] = None):
        """立即发布事件（同步模式）
        
        Args:
            event_type: 事件类型
            data: 事件数据
            flow_id: 流程ID
            source: 事件来源
        """
        event = Event(event_type, data, flow_id, source)
        self.publish(event, async_mode=False)
    
    def emit(self, event_type: EventType, data: Dict[str, Any],
             flow_id: Optional[str] = None, source: Optional[str] = None):
        """发送事件（异步模式，publish 的别名）
        
        Args:
            event_type: 事件类型
            data: 事件数据
            flow_id: 流程ID
            source: 事件来源
        """
        event = Event(event_type, data, flow_id, source)
        self.publish(event, async_mode=True)
    
    def clear(self, event_type: Optional[EventType] = None):
        """清除订阅者
        
        Args:
            event_type: 要清除的事件类型，如果为None则清除所有
        """
        if event_type:
            # 清除特定事件类型的订阅者
            lock = self._get_lock(event_type)
            with lock:
                self._subscribers[event_type].clear()
                logger.debug(f"清除事件订阅: {event_type.value}")
        else:
            # 清除所有订阅者，需要全局锁
            with self._global_lock:
                self._subscribers.clear()
                logger.debug("清除所有事件订阅")
    
    def get_subscriber_count(self, event_type: Optional[EventType] = None) -> int:
        """获取订阅者数量
        
        Args:
            event_type: 事件类型，如果为None则返回所有订阅者总数
            
        Returns:
            订阅者数量
        """
        if event_type:
            lock = self._get_lock(event_type)
            with lock:
                return len(self._subscribers.get(event_type, []))
        else:
            with self._global_lock:
                return sum(len(subs) for subs in self._subscribers.values())
    
    def shutdown(self):
        """关闭事件总线"""
        self._running = False
        
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2)
        
        logger.info("事件总线已关闭")


# 全局事件总线实例
_event_bus_instance: Optional[EventBus] = None


def get_event_bus() -> EventBus:
    """获取全局事件总线实例"""
    global _event_bus_instance
    if _event_bus_instance is None:
        _event_bus_instance = EventBus()
    return _event_bus_instance
