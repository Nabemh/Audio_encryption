"""
AES Encryption Module for Audio Files
Uses AES-256 in CBC mode for encrypting audio files
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import os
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
    Encrypt an audio file using AES-256-CBC
    
    Args:
        input_file: Path to input audio file
        output_file: Path to output encrypted file
        password: Encryption password
    
    Returns:
        Dictionary with encryption stats (time, file sizes, etc.)
    """
    start_time = time.time()
    
    # Generate salt and derive key
    salt = os.urandom(16)
    key = derive_key(password, salt)
    iv = os.urandom(16)
    
    # Read audio file
    with open(input_file, 'rb') as f:
        plaintext = f.read()
    
    # Encrypt using AES-256-CBC
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    
    # Add PKCS7 padding
    block_size = 128 // 8
    padding_length = block_size - (len(plaintext) % block_size)
    padded_plaintext = plaintext + bytes([padding_length] * padding_length)
    
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    
    # Write salt + IV + ciphertext to output file
    with open(output_file, 'wb') as f:
        f.write(salt + iv + ciphertext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'AES-256-CBC',
        'time_seconds': elapsed_time,
        'original_size': len(plaintext),
        'encrypted_size': len(salt + iv + ciphertext),
        'password': password
    }


def decrypt_audio(input_file: str, output_file: str, password: str) -> dict:
    """
    Decrypt an audio file encrypted with AES-256-CBC
    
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
    
    # Decrypt
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove PKCS7 padding
    padding_length = padded_plaintext[-1]
    plaintext = padded_plaintext[:-padding_length]
    
    # Write decrypted audio
    with open(output_file, 'wb') as f:
        f.write(plaintext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'AES-256-CBC',
        'time_seconds': elapsed_time,
        'decrypted_size': len(plaintext)
    }
