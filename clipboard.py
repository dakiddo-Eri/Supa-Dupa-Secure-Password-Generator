import threading
import time
import pyperclip


class SecureClipboard:
    _timer: threading.Timer | None = None
    _lock = threading.Lock()

    @classmethod
    def copy_with_auto_wipe(cls, secret: str, timeout_seconds: int = 20) -> bool:
        try:
            pyperclip.copy(secret)
        except pyperclip.PyperclipException:
            return False

        with cls._lock:
            if cls._timer is not None:
                cls._timer.cancel()

            cls._timer = threading.Timer(
                timeout_seconds, cls._wipe_if_unchanged, args = (secret,)
            )
            cls._timer.daemon = True
            cls._timer.start()
        return True

    @staticmethod
    def _wipe_if_unchanged(expected_secret: str):
        try:
            current = pyperclip.paste()
            if current == expected_secret:
                pyperclip.copy("")
        except pyperclip.PyperclipException:
            pass