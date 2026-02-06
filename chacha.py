"""
ChaCha20 Encryption Module for Audio Files
Uses ChaCha20-Poly1305 for AEAD encryption of audio files
"""

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import os
import time
import sys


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
    Encrypt an audio file using ChaCha20-Poly1305
    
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
    nonce = os.urandom(12)
    
    # Read audio file
    with open(input_file, 'rb') as f:
        plaintext = f.read()
    
    # Encrypt using ChaCha20-Poly1305 (AEAD cipher)
    cipher = ChaCha20Poly1305(key)
    ciphertext = cipher.encrypt(nonce, plaintext, None)
    
    # Write salt + nonce + ciphertext (ciphertext includes authentication tag)
    with open(output_file, 'wb') as f:
        f.write(salt + nonce + ciphertext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'ChaCha20-Poly1305',
        'time_seconds': elapsed_time,
        'original_size': len(plaintext),
        'encrypted_size': len(salt + nonce + ciphertext),
        'password': password
    }


def decrypt_audio(input_file: str, output_file: str, password: str) -> dict:
    """
    Decrypt an audio file encrypted with ChaCha20-Poly1305
    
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
    
    # Extract salt, nonce, and ciphertext
    salt = data[:16]
    nonce = data[16:28]
    ciphertext = data[28:]
    
    # Derive key from password and salt
    key = derive_key(password, salt)
    
    # Decrypt
    cipher = ChaCha20Poly1305(key)
    plaintext = cipher.decrypt(nonce, ciphertext, None)
    
    # Write decrypted audio
    with open(output_file, 'wb') as f:
        f.write(plaintext)
    
    elapsed_time = time.time() - start_time
    
    return {
        'algorithm': 'ChaCha20-Poly1305',
        'time_seconds': elapsed_time,
        'decrypted_size': len(plaintext)
    }


def main():
    """Main function to handle command-line usage"""
    if len(sys.argv) < 4:
        print("Usage:")
        print("  Encrypt: python chacha.py encrypt <input_file> <output_file> <password>")
        print("  Decrypt: python chacha.py decrypt <input_file> <output_file> <password>")
        print("\nExample:")
        print("  python chacha.py encrypt audio.mp3 encrypted.bin mypassword")
        print("  python chacha.py decrypt encrypted.bin decrypted.mp3 mypassword")
        sys.exit(1)
    
    mode = sys.argv[1].lower()
    input_file = sys.argv[2]
    output_file = sys.argv[3]
    password = sys.argv[4] if len(sys.argv) > 4 else "default_password"
    
    if not os.path.exists(input_file):
        print(f"Error: Input file '{input_file}' not found")
        sys.exit(1)
    
    if mode == 'encrypt':
        print(f"\n🔒 Encrypting '{input_file}'...")
        result = encrypt_audio(input_file, output_file, password)
        print(f"✓ Encryption complete!")
        print(f"  Algorithm: {result['algorithm']}")
        print(f"  Time: {result['time_seconds']:.4f} seconds")
        print(f"  Original size: {result['original_size']} bytes")
        print(f"  Encrypted size: {result['encrypted_size']} bytes")
        print(f"  Output: {output_file}\n")
        
    elif mode == 'decrypt':
        print(f"\n🔓 Decrypting '{input_file}'...")
        try:
            result = decrypt_audio(input_file, output_file, password)
            print(f"✓ Decryption complete!")
            print(f"  Algorithm: {result['algorithm']}")
            print(f"  Time: {result['time_seconds']:.4f} seconds")
            print(f"  Decrypted size: {result['decrypted_size']} bytes")
            print(f"  Output: {output_file}\n")
        except Exception as e:
            print(f"✗ Decryption failed: {e}")
            print("  (Wrong password or corrupted file)\n")
            sys.exit(1)
    else:
        print(f"Error: Unknown mode '{mode}'. Use 'encrypt' or 'decrypt'")
        sys.exit(1)


if __name__ == "__main__":
    main()