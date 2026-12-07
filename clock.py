"""One place to ask 'what time is it?', so tests can move the clock forward
(the pytest version of Jest fake timers)."""
import time


def now() -> float:
    """Seconds since the epoch."""
    return time.time()
