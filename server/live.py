"""Passes new alerts to every open dashboard."""

import asyncio
import threading
from typing import Any

MAX_WAITING = 1000


class Subscriber:
    """One dashboard's queue. `lagging` is set if it cannot keep up."""

    def __init__(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(MAX_WAITING)
        self.lagging = False

    def put(self, message: dict[str, Any]) -> None:
        try:
            self.queue.put_nowait(message)
        except asyncio.QueueFull:
            self.lagging = True


class Broadcaster:
    def __init__(self) -> None:
        self._subscribers: set[Subscriber] = set()
        self._lock = threading.Lock()

    def subscribe(self) -> Subscriber:
        subscriber = Subscriber()
        with self._lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: Subscriber) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    def publish(self, message: dict[str, Any]) -> None:
        """Send to everyone. Called from the threads that store events."""
        with self._lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber.loop.call_soon_threadsafe(subscriber.put, message)
            except RuntimeError:  # the server is shutting down
                self.unsubscribe(subscriber)
