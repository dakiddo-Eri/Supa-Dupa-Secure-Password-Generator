import hashlib
import math
import re
import string
from dataclasses import dataclass
import requests

@dataclass
class AuditReport:
    length: int
    pool_size: int
    entropy_bits: float
    strength_label: str
    crack_time_estimate: str
    warnings: list[str]
    breach_count: int | None

class PasswordAuditor:
    KEYBOARD_WALKS = [
        "qwerty", "asdfgh", "zxcvbn", "123456", "098765", "qazwsx", "poiuyt", "lkjhgf"
    ]
    HIBP_API_URL = "https://api.pwnedpasswords.com/range/"

    @classmethod
    def audit(cls, password: str, check_breaches: bool = True) -> AuditReport:
        length = len(password)
        pool_size = cls._calculate_pool_size(password)
        entropy = round(length * math.log2(pool_size), 2) if pool_size > 0 else 0.0
        warnings = cls._detect_patterns(password)
        effective_entropy = max(0.0, entropy - (len(warnings) * 15.0))
        strength_label = cls._classify_strength(effective_entropy)
        crack_time = cls._estimate_crack_time(effective_entropy)
        breach_count = None
        if check_breaches:
            breach_count = cls.check_hibp(password)
            if breach_count and breach_count > 0:
                warnings.insert(0, f"CRITICAL: Found in {breach_count:,} known data breaches!")
                strength_label = "COMPROMISED"

        return AuditReport(
            length=length,
            pool_size = pool_size,
            entropy_bits = entropy,
            strength_label = strength_label,
            crack_time_estimate = crack_time,
            warnings = warnings, 
            breach_count = breach_count,
        )

    @staticmethod
    def _calculate_pool_size(password: str) -> int:
        pool = 0
        if any(c in string.ascii_lowercase for c in password):
            pool += 26
        if any(c in string.ascii_uppercase for c in password):
            pool += 26
        if any(c in string.digits for c in password):
            pool += 10
        if any(c in string.punctuation for c in password):
            pool += 32
        if any(c.isspace() for c in password):
            pool += 1
        return pool

    @staticmethod
    def _caculate_pool_size(password: str) -> int:
        return PasswordAuditor._calculate_pool_size(password)

    @classmethod
    def _detect_patterns(cls, password: str) -> list[str]:
        warnings = []
        lower_pw = password.lower()

        if re.search(r"(.)\1{2,}", password):
            warnings.append("Contains 3 or more identical consecutive characters.")

        #checks sequential numbers & letters, eg. 123, abc
        for i in range(len(lower_pw) - 2):
            c1, c2, c3 = ord(lower_pw[i]), ord(lower_pw[i + 1]), ord(lower_pw[i + 2])
            if (c2 == c1 +1 and c3 == c2 + 1) or (c2 == c1 -1 and c3 == c2 - 1):
                warnings.append("Contains sequential characters (eg., 'abc' or '123').")
                break

        for walk in cls.KEYBOARD_WALKS:
            if walk in lower_pw or walk[::-1] in lower_pw:
                warnings.append(f"Contains common keyboard pattern ('{walk}').")
                break
        return warnings

    @staticmethod
    def _classify_strength(entropy: float) -> str:
        if entropy < 40:
            return "VERY WEAK"
        if entropy < 60:
            return "WEAK"
        if entropy < 80:
            return "MODERATE"
        if entropy < 100:
            return "STRONG"
        if entropy < 128:
            return "VERY STRONG"
        return "VERY STRONG"

    @staticmethod
    def _estimate_crack_time(entropy: float) -> str:
        guesses_per_sec = 1e11
        if entropy >= 1024:
            return "Million+ years (heat death of the universe)"
        combinations = 2 ** entropy
        seconds = combinations / guesses_per_sec

        if seconds < 1:
            return "Instant"
        if seconds < 60:
            return f"{int(seconds)} seconds"
        if seconds < 3600:
            return f"{int(seconds // 60)} minutes"
        if seconds < 86400:
            return f"{int(seconds // 3600)} hours"
        if seconds < 31536000:
            return f"{int(seconds // 86400)} days"
        years = seconds / 31536000
        if years < 1_000_000:
            return f"{int(years):,} years"
        return "Million+ years (heat death of the universe and de-thrown of the Red Amogus)"

    @classmethod
    def check_hibp(cls, password: str) -> int | None:
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]

        try:
            response = requests.get(
                f"{cls.HIBP_API_URL}{prefix}",
                timeout=5,
                headers={"User-Agent": "VaultGuard-Password-Generator"},
            )
            response.raise_for_status()
            for line in response.text.splitlines():
                if ":" not in line:
                    continue
                hash_suffix, count = line.split(":", 1)
                if hash_suffix == suffix:
                    return int(count)
            return 0
        except (requests.RequestException, ValueError):
            return None