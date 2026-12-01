import base64
import os
import secrets
import string
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

#cool word list
DICEWARE_WORDS = [
    "abacus", "abdomen", "abdominal", "abide", "abiding", "ability", "ablaze", "able",
    "abnormal", "abrasion", "abrasive", "abreast", "abridge", "abroad", "abruptly", "absence",
    "absentee", "absently", "absinthe", "absolute", "absolve", "abstain", "abstract", "absurd",
    "accent", "acclaim", "acclimate", "accompany", "account", "accuracy", "accurate", "accustom",
    "acetone", "achiness", "aching", "acid", "acorn", "acquaint", "acquire", "acre",
    "acrobat", "acronym", "acting", "action", "activate", "activator", "active", "activism",
    "activist", "activity", "actress", "acts", "acutely", "acuteness", "aeration", "aerobics",
    "aerosol", "aerospace", "afar", "affair", "affected", "affecting", "affection", "affidavit",
    "affiliate", "affirm", "affix", "afflicted", "affluent", "afford", "affront", "aflame",
    "afloat", "afoot", "afraid", "afterglow", "afterlife", "aftermath", "aftermost", "afternoon",
    "aged", "ageless", "agency", "agenda", "agent", "aggregate", "aghast", "agile",
    "agility", "aging", "agnostic", "agonize", "agonizing", "agony", "agreeable", "agreeably",
    "agreed", "agreeing", "agreement", "aground", "ahead", "ahoy", "aide", "aids",
    "aim", "ajar", "alabaster", "alarm", "albatross", "album", "alfalfa", "algebra",
    "algorithm", "alias", "alibi", "alienable", "alienate", "aliens", "alike", "alive",
    "alkaline", "alkalize", "almanac", "almighty", "almost", "aloe", "aloft", "aloha",
    "alone", "alongside", "aloof", "alphabet", "alpine", "already", "also", "altar",
    "altered", "altering", "alternate", "although", "altitude", "alto", "aluminum", "alumni",
    "always", "amaretto", "amaze", "amazingly", "amber", "ambiance", "ambiguity", "ambiguous",
    "ambition", "ambitious", "ambulance", "ambush", "amendable", "amendment", "amends", "amenity",
    "amiable", "amicably", "amid", "amigo", "amino", "amiss", "ammonia", "ammonium",
    "amnesty", "amniotic", "among", "amount", "amperage", "ample", "amplifier", "amplify",
    "amply", "amuck", "amulet", "amusable", "amused", "amusement", "amuser", "amusing",
    "anaconda", "anaerobic", "anagram", "anatomist", "anatomy", "anchor", "anchovy", "ancient",
    "android", "anemia", "anemic", "aneurysm", "anew", "angel", "angelic", "anger",
    "angled", "angler", "angles", "angling", "angrily", "angriness", "anguished", "angular",
    "animal", "animate", "animating", "animation", "animator", "anime", "animosity", "ankle",
    "annex", "annotate", "announcer", "annoying", "annually", "annuity", "anointer", "another",
    "answering", "antacid", "antarctic", "anteater", "antelope", "antennae", "anthem", "anthill",
    "anthology", "antibody", "antics", "antidote", "antihero", "antiquely", "antiques", "antiquity",
    "antirust", "antitoxic", "antitrust", "antiviral", "antivirus", "antler", "antonym", "antsy"
]


@dataclass
class PasswordPolicy:
    length: int = 20
    min_upper: int = 2
    min_lower: int = 2
    min_digits: int = 2
    min_symbols: int = 2
    exclude_ambiguous: bool = True
    custom_symbols: str = "!@#$%^&*()-_=+[]{}|;:,.<>?"


class PasswordGenerator:
    AMBIGUOUS_CHARS = "0O1lI"

    @classmethod
    def generate_random(cls, policy: PasswordPolicy) -> str:
        minimums = (
            policy.min_upper,
            policy.min_lower,
            policy.min_digits,
            policy.min_symbols,
        )
        if any(not isinstance(value, int) or value < 0 for value in minimums):
            raise ValueError("Minimum character counts must be non-negative integers.")
        if not isinstance(policy.length, int) or policy.length < 0:
            raise ValueError("Password length must be a non-negative integer.")

        total_min = (
            policy.min_upper
            + policy.min_lower
            + policy.min_digits
            + policy.min_symbols
        )
        if policy.length < total_min:
            raise ValueError(
                f"Password length ({policy.length}) cannot be less than sum of minimums ({total_min})."
            )

        upper = cls._filter_chars(string.ascii_uppercase, policy.exclude_ambiguous)
        lower = cls._filter_chars(string.ascii_lowercase, policy.exclude_ambiguous)
        digits = cls._filter_chars(string.digits, policy.exclude_ambiguous)
        symbols = cls._filter_chars(policy.custom_symbols, policy.exclude_ambiguous)

        if not any([upper, lower, digits, symbols]):
            raise ValueError("Character pool is empty. Adjust your policy rules.")

        required_pools = (
            (policy.min_upper, upper, "uppercase"),
            (policy.min_lower, lower, "lowercase"),
            (policy.min_digits, digits, "digits"),
            (policy.min_symbols, symbols, "symbols"),
        )
        for minimum, pool, name in required_pools:
            if minimum > 0 and not pool:
                raise ValueError(f"The {name} character pool is empty. Adjust your policy rules.")

        chars = []
        if policy.min_upper > 0:
            chars.extend(secrets.choice(upper) for _ in range(policy.min_upper))
        if policy.min_lower > 0:
            chars.extend(secrets.choice(lower) for _ in range(policy.min_lower))
        if policy.min_digits > 0:
            chars.extend(secrets.choice(digits) for _ in range(policy.min_digits))
        if policy.min_symbols > 0:
            chars.extend(secrets.choice(symbols) for _ in range(policy.min_symbols))

        pool = ""
        if policy.min_upper > 0 or total_min == 0:
            pool += upper
        if policy.min_lower > 0 or total_min == 0:
            pool += lower
        if policy.min_digits > 0 or total_min == 0:
            pool += digits
        if policy.min_symbols > 0 or total_min == 0:
            pool += symbols

        remaining = policy.length - len(chars)
        chars.extend(secrets.choice(pool) for _ in range(remaining))

        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @staticmethod
    def generate_passphrase(
        num_words: int = 5,
        separator: str = "-",
        capitalize: bool = True,
        include_number: bool = True,
    ) -> str:
        if num_words < 3:
            raise ValueError("Passphrases should contain at least 3 words for security.")

        words = [secrets.choice(DICEWARE_WORDS) for _ in range(num_words)]
        if capitalize:
            words = [w.capitalize() for w in words]

        if include_number:
            idx = secrets.randbelow(len(words))
            words[idx] = f"{words[idx]}{secrets.randbelow(100)}"

        return separator.join(words)

    @classmethod
    def _filter_chars(cls, chars: str, exclude_ambigous: bool) -> str:
        if not exclude_ambigous:
            return chars
        return "".join(c for c in chars if c not in cls.AMBIGUOUS_CHARS)

class VaultCrypto:
    ITERATIONS = 600_000

    @classmethod
    def derive_key(cls, master_password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt = salt,
            iterations=cls.ITERATIONS,
        )
        return kdf.derive(master_password.encode("utf-8"))

    @staticmethod
    def generate_salt() -> bytes:
        return os.urandom(16)

    @staticmethod
    def encrypt(plaintext: str, key: bytes) -> str:
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return base64.b64encode(nonce + ciphertext).decode("utf-8")

    @staticmethod
    def decrypt(token: str, key: bytes) -> str:
        raw = base64.b64decode(token.encode("utf-8"))
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")