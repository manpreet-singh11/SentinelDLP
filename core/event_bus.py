"""
Thread-Safe Asynchronous Event Bus for SentinelDLP.
Decouples filesystem observation from heavy processing (hashing, scanning, DB writes, alerting).
Ensures monitor threads never block.
"""
import queue
import threading
import logging
from typing import Callable, List, Dict, Any

logger = logging.getLogger("SentinelDLP.Core.EventBus")

class EventBus:
    """Asynchronous Queue and Event Dispatcher."""
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(EventBus, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return
        self._queue: queue.Queue = queue.Queue(maxsize=10000)
        self._subscribers: Dict[str, List[Callable[[Any], None]]] = {}
        self._workers: List[threading.Thread] = []
        self._running = False
        self._sub_lock = threading.Lock()
        self._initialized = True

    def subscribe(self, topic: str, handler: Callable[[Any], None]) -> None:
        """Register a handler callback for a topic."""
        with self._sub_lock:
            if topic not in self._subscribers:
                self._subscribers[topic] = []
            if handler not in self._subscribers[topic]:
                self._subscribers[topic].append(handler)
        logger.debug(f"Subscribed handler {handler.__name__ if hasattr(handler, '__name__') else str(handler)} to topic {topic}")

    def unsubscribe(self, topic: str, handler: Callable[[Any], None]) -> None:
        """Remove a handler callback for a topic."""
        with self._sub_lock:
            if topic in self._subscribers and handler in self._subscribers[topic]:
                self._subscribers[topic].remove(handler)

    def publish(self, topic: str, payload: Any) -> None:
        """Enqueue an event topic and payload for asynchronous worker processing."""
        try:
            self._queue.put_nowait((topic, payload))
        except queue.Full:
            logger.warning(f"Event bus queue full! Dropping event on topic {topic}")

    def publish_sync(self, topic: str, payload: Any) -> None:
        """Immediately dispatch event to subscribers synchronously."""
        self._dispatch(topic, payload)

    def _dispatch(self, topic: str, payload: Any) -> None:
        """Call all registered handlers for topic and wildcard '*' topic."""
        handlers = []
        with self._sub_lock:
            handlers.extend(self._subscribers.get(topic, []))
            handlers.extend(self._subscribers.get("*", []))

        for handler in handlers:
            try:
                handler(payload)
            except Exception as e:
                logger.error(f"Error in event handler for {topic}: {e}", exc_info=True)

    def _worker_loop(self) -> None:
        """Worker thread loop consuming queue."""
        while self._running:
            try:
                topic, payload = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue

            try:
                self._dispatch(topic, payload)
            except Exception as e:
                logger.error(f"Unexpected error processing item from queue: {e}", exc_info=True)
            finally:
                self._queue.task_done()

    def start(self, num_workers: int = 2) -> None:
        """Start worker threads."""
        if self._running:
            return
        self._running = True
        for i in range(num_workers):
            t = threading.Thread(target=self._worker_loop, name=f"EventBusWorker-{i+1}", daemon=True)
            t.start()
            self._workers.append(t)
        logger.info(f"EventBus started with {num_workers} worker threads.")

    def stop(self) -> None:
        """Stop worker threads and drain queue."""
        if not self._running:
            return
        self._running = False
        for t in self._workers:
            t.join(timeout=1.0)
        self._workers.clear()
        logger.info("EventBus stopped.")
