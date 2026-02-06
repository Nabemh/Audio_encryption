"""
SPECK Encryption Module for Audio Files
SPECK is a lightweight block cipher designed by NSA
"""

from Cryptodome.Cipher import SPECK
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.Padding import pad, unpad
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import time


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from password using PBKDF2"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())


def encrypt_audio(input_file: str, output_file: str, password: str) -> dict:
    """
    Encrypt an audio file using SPECK-128-256 in CBC mode
    
    Args:
        input_file: Path to input audio file
        output_file: Path to output encrypted file
        password: Encryption password
    
    Returns:
        Dictionary with encryption stats (time, file sizes, etc.)
    """
    start_time = time.time()
    
    # Generate salt and derive key
    salt = get_random_bytes(16)
    key = derive_key(password, salt)
    
    # Read audio file
    with open(input_file, 'rb') as f:
        plaintext = f.read()
    
    # Create cipher instance (SPECK-128 uses 128-bit blocks and 256-bit keys)
    cipher = SPECK.new(key, SPECK.MODE_CBC)
    iv = cipher.iv
    
    # Pad plaintext to block size (SPECK-128 uses 16-byte blocks)
    padded_plaintext = pad(plaintext, 16)
    
    # Encrypt
    ciphertext = cipher.encrypt(padded_plaintext)
    
    # Write salt + IV + ciphertext to output file
    with open(output_file, 'wb') as f:
        f.write(salt + iv + ciphertext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'SPECK-128-256-CBC',
        'time_seconds': elapsed_time,
        'original_size': len(plaintext),
        'encrypted_size': len(salt + iv + ciphertext),
        'password': password
    }


def decrypt_audio(input_file: str, output_file: str, password: str) -> dict:
    """
    Decrypt an audio file encrypted with SPECK-128-256 in CBC mode
    
    Args:
        input_file: Path to encrypted file
        output_file: Path to output decrypted audio
        password: Decryption password
    
    Returns:
        Dictionary with decryption stats
    """
    start_time = time.time()
    
    # Read encrypted file
    with open(input_file, 'rb') as f:
        data = f.read()
    
    # Extract salt, IV, and ciphertext
    salt = data[:16]
    iv = data[16:32]
    ciphertext = data[32:]
    
    # Derive key from password and salt
    key = derive_key(password, salt)
    
    # Create cipher instance with the same IV
    cipher = SPECK.new(key, SPECK.MODE_CBC, iv=iv)
    
    # Decrypt
    padded_plaintext = cipher.decrypt(ciphertext)
    
    # Remove padding
    plaintext = unpad(padded_plaintext, 16)
    
    # Write decrypted audio
    with open(output_file, 'wb') as f:
        f.write(plaintext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'SPECK-128-256-CBC',
        'time_seconds': elapsed_time,
        'decrypted_size': len(plaintext)
    }
