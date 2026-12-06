import os
import struct
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto_engine import VaultCrypto

class FileLocker:
    MAGIC_HEADER = b"VGLOCK01" #cool signature here to lock up stuff
    CHUNK_SIZE = 64 * 1024

    @classmethod
    def lock_file(
        cls,
        input_path: str,
        password: str,
        output_path: str | None = None,
        shred_original: bool = False,
    ) -> str:
        src = Path(input_path).expanduser().resolve()
        if not src.is_file():
            raise FileNotFoundError(f"File not found: {src}")

        if output_path:
            dst = Path(output_path).expanduser().resolve()
        else:
            dst = src.with_name(src.name + ".vglock")
        if dst == src:
            raise ValueError("Output path must differ from the original file.")

        salt = VaultCrypto.generate_salt() #16bytes
        key = VaultCrypto.derive_key(password, salt)
        aesgcm = AESGCM(key)

        orig_name_bytes = src.name.encode("utf-8")
        if len(orig_name_bytes) > 65535:
            raise ValueError("Original filename too long. ")

        with open(src, "rb") as fin, open(dst, "wb") as fout:
            fout.write(cls.MAGIC_HEADER)
            fout.write(salt)
            fout.write(struct.pack(">H", len(orig_name_bytes)))
            fout.write(orig_name_bytes)

            chunk_index = 0
            while True:
                chunk = fin.read(cls.CHUNK_SIZE)
                if not chunk:
                    break

                nonce = os.urandom(12)
                aad = struct.pack(">Q", chunk_index)
                ciphertext = aesgcm.encrypt(nonce, chunk, aad)

                fout.write(nonce)
                fout.write(struct.pack(">I", len(ciphertext)))
                fout.write(ciphertext)
                chunk_index += 1

        if shred_original:
            cls._secure_delete(src)

        return str(dst)

    @classmethod
    def unlock_file(
        cls,
        locked_path: str,
        password: str,
        output_dir: str | None = None,
        delete_locked: bool = False,
    ) -> str:
        src = Path(locked_path).expanduser().resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Locked file not found: {src}")

        with open(src, "rb") as fin:
            magic = fin.read(8)
            if magic != cls.MAGIC_HEADER:
                raise ValueError("Invalid file format: Not a VaultGuard locked file, not cewl man...")

            salt = fin.read(16)
            if len(salt) != 16:
                raise ValueError("Corrupted header: Missing salt.")
            raw_name_len = fin.read(2)
            if len(raw_name_len) != 2:
                raise ValueError("Corrupted header: Missing filename length.")
            name_len = struct.unpack(">H", raw_name_len)[0]
            raw_filename = fin.read(name_len)
            if len(raw_filename) != name_len:
                raise ValueError("Corrupted header: Truncated filename.")
            try:
                orig_filename = raw_filename.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("Corrupted header: Invalid filename encoding.") from exc
            key = VaultCrypto.derive_key(password, salt)
            aesgcm = AESGCM(key)

            target_folder = Path(output_dir).expanduser().resolve() if output_dir else src.parent
            target_folder.mkdir(parents = True, exist_ok = True)
            dst = cls._resolve_non_clobber_path(target_folder / orig_filename)

            try:
                with open(dst, "wb") as fout:
                    chunk_index = 0
                    while True:
                        nonce = fin.read(12)
                        if not nonce:
                            break
                        if len(nonce) != 12:
                            raise ValueError("Corrupted frame: Incomplete nonce.")

                        raw_ct_len = fin.read(4)
                        if len(raw_ct_len) != 4:
                            raise ValueError("Corrupted frame: Incomplete length.")
                        ct_len = struct.unpack(">I", raw_ct_len)[0]
                        if ct_len > cls.CHUNK_SIZE + 16:
                            raise ValueError("Corrupted frame: Ciphertext length is too large.")

                        ciphertext = fin.read(ct_len)
                        if len (ciphertext) != ct_len:
                            raise ValueError("Corrupted frame: Truncated ciphertext. ")

                        aad = struct.pack(">Q", chunk_index)
                        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                        fout.write(plaintext)
                        chunk_index += 1
            except InvalidTag:
                if dst.exists():
                    dst.unlink()
                raise PermissionError("Decryption failed: Wrong password or file was tampered with.")

        if delete_locked:
            src.unlink()

        return str(dst)

    @staticmethod
    def _secure_delete(file_path: Path):
        size = file_path.stat().st_size
        with open(file_path, "r+b") as f:
            remaining = size
            while remaining:
                chunk_size = min(remaining, FileLocker.CHUNK_SIZE)
                f.seek(size - remaining)
                f.write(os.urandom(chunk_size))
                remaining -= chunk_size
            f.flush()
            os.fsync(f.fileno())
        file_path.unlink()

    @staticmethod
    def _resolve_non_clobber_path(target: Path) -> Path:
        if not target.exists():
            return target
        counter = 1
        while True:
            candidate = target.with_name(f"{target.stem}_unlocked_{counter}{target.suffix}")
            if not candidate.exists():
                return candidate
            counter += 1
            
