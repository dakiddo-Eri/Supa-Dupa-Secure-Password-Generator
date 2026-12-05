import base64
import binascii
import sqlite3
from datetime import datetime, timezone
from cryptography.exceptions import InvalidTag
from crypto_engine import VaultCrypto

class VaultDatabase:
    CANARY_TEXT = "VAULTGUARD_VERIFIED_CANARY_V1"

    def __init__(self, db_path: str = "vault.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.key: bytes | None = None
        self._init_schema()

    def _init_schema(self):
        with self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS metadata (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt TEXT NOT NULL,
                    canary TEXT NOT NULL
                )
            """)
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS entries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                    service TEXT NOT NULL,
                    username TEXT NOT NULL,
                    encrypted_password TEXT NOT NULL,
                    notes TEXT,
                    created_at TEXT NOT NULL
                )
            """)

    def is_initialized(self) -> bool:
        cur = self.conn.execute("SELECT COUNT(*) FROM metadata")
        return cur.fetchone()[0] > 0

    def initialize_vault(self, master_password: str):
        if self.is_initialized():
            raise RuntimeError("Vault is already initialized.")

        salt = VaultCrypto.generate_salt()
        key = VaultCrypto.derive_key(master_password, salt)
        canary = VaultCrypto.encrypt(self.CANARY_TEXT, key)

        with self.conn:
            self.conn.execute(
                "INSERT INTO metadata (id, salt, canary) VALUES (1, ?, ?)",
                (base64.b64encode(salt).decode("utf-8"), canary),
            )
        self.key = key

    def unlock(self, master_password: str) -> bool:
        cur = self.conn.execute("SELECT salt, canary FROM metadata WHERE id = 1")
        row = cur.fetchone()
        if not row:
            raise RuntimeError("Vault has not been initialized yet.")

        try:
            salt = base64.b64decode(row["salt"].encode("ascii"), validate=True)
            if len(salt) != 16:
                return False
            candidate_key = VaultCrypto.derive_key(master_password, salt)
            decrypted_canary = VaultCrypto.decrypt(row["canary"], candidate_key)
            if decrypted_canary == self.CANARY_TEXT:
                self.key = candidate_key
                return True
        except (InvalidTag, binascii.Error, UnicodeEncodeError, ValueError):
            pass
        return False

    def unlock_vault(self, master_password: str) -> bool:
        return self.unlock(master_password)

    def add_entry(self, service: str, username: str, password: str, notes: str = ""):
        self._require_unlocked()
        encrypted_pw = VaultCrypto.encrypt(password, self.key)
        encrypted_notes = VaultCrypto.encrypt(notes, self.key) if notes else ""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO entries (service, username, encrypted_password, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (service.strip(), username.strip(), encrypted_pw, encrypted_notes, now),
            )

    def list_entries(self, search_query: str = "") -> list[dict]:
        self._require_unlocked()
        if search_query:
            cur = self.conn.execute(
                "SELECT * FROM entries WHERE service LIKE ? OR username LIKE ? ORDER BY service ASC",
                (f"%{search_query}%", f"%{search_query}%"),
            )
        else:
            cur = self.conn.execute("SELECT * FROM entries ORDER BY service ASC")

        results = []
        for row in cur.fetchall():
            results.append({
                "id": row["id"],
                "service": row["service"],
                "username": row["username"],
                "password": VaultCrypto.decrypt(row["encrypted_password"], self.key),
                "notes": VaultCrypto.decrypt(row["notes"], self.key) if row["notes"] else "",
                "created_at": row["created_at"],
            })
        return results

    def delete_entry(self, entry_id: int) -> bool:
        self._require_unlocked()
        with self.conn:
            cur = self.conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            return cur.rowcount > 0

    def _require_unlocked(self):
        if self.key is None:
            raise PermissionError("Vault is locked. Unlock it with your master password first. Or kawaii catboy comes out and attakes you...")

    def close(self):
        self.key = None
        self.conn.close()
