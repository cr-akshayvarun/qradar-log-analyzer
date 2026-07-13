class LogCache:
    def __init__(self):
        self._logs = []

    def store(self, logs: list[dict]):
        self._logs = logs

    def get_all(self) -> list[dict]:
        return self._logs

    def count(self) -> int:
        return len(self._logs)


log_cache = LogCache()
