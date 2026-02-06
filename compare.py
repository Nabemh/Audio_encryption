"""
Audio Encryption Comparison Tool
Compares AES, ChaCha20, and SPECK encryption algorithms
"""

import aes
import chacha20
import speck
import os
import sys


def compare_encryption(audio_file: str, password: str = "test_password"):
    """
    Encrypt the same audio file with all three algorithms and compare results
    
    Args:
        audio_file: Path to audio file to encrypt
        password: Password for encryption (default: "test_password")
    """
    
    if not os.path.exists(audio_file):
        print(f"Error: Audio file '{audio_file}' not found")
        return
    
    print("\n" + "="*70)
    print("AUDIO ENCRYPTION COMPARISON TOOL")
    print("="*70)
    print(f"\nInput File: {audio_file}")
    print(f"Original Size: {os.path.getsize(audio_file)} bytes")
    print(f"Password: {password}")
    print("\n" + "-"*70)
    
    results = {}
    
    # Test AES-256-CBC
    print("\n[1] Testing AES-256-CBC...")
    aes_encrypted = "encrypted_aes.bin"
    aes_decrypted = "decrypted_aes.bin"
    try:
        aes_result = aes.encrypt_audio(audio_file, aes_encrypted, password)
        results['AES'] = aes_result
        print(f"    ✓ Encryption Time: {aes_result['time_seconds']:.4f} seconds")
        print(f"    ✓ Encrypted Size: {aes_result['encrypted_size']} bytes")
        print(f"    ✓ Size Overhead: {aes_result['encrypted_size'] - aes_result['original_size']} bytes")
        
        # Decrypt to verify
        aes.decrypt_audio(aes_encrypted, aes_decrypted, password)
        if os.path.getsize(aes_decrypted) == os.path.getsize(audio_file):
            print(f"    ✓ Decryption successful - size matches original")
        else:
            print(f"    ✗ Decryption failed - size mismatch")
    except Exception as e:
        print(f"    ✗ Error: {e}")
    
    # Test ChaCha20-Poly1305
    print("\n[2] Testing ChaCha20-Poly1305...")
    chacha_encrypted = "encrypted_chacha.bin"
    chacha_decrypted = "decrypted_chacha.bin"
    try:
        chacha_result = chacha20.encrypt_audio(audio_file, chacha_encrypted, password)
        results['ChaCha20'] = chacha_result
        print(f"    ✓ Encryption Time: {chacha_result['time_seconds']:.4f} seconds")
        print(f"    ✓ Encrypted Size: {chacha_result['encrypted_size']} bytes")
        print(f"    ✓ Size Overhead: {chacha_result['encrypted_size'] - chacha_result['original_size']} bytes")
        
        # Decrypt to verify
        chacha20.decrypt_audio(chacha_encrypted, chacha_decrypted, password)
        if os.path.getsize(chacha_decrypted) == os.path.getsize(audio_file):
            print(f"    ✓ Decryption successful - size matches original")
        else:
            print(f"    ✗ Decryption failed - size mismatch")
    except Exception as e:
        print(f"    ✗ Error: {e}")
    
    # Test SPECK-128-256-CBC
    print("\n[3] Testing SPECK-128-256-CBC...")
    speck_encrypted = "encrypted_speck.bin"
    speck_decrypted = "decrypted_speck.bin"
    try:
        speck_result = speck.encrypt_audio(audio_file, speck_encrypted, password)
        results['SPECK'] = speck_result
        print(f"    ✓ Encryption Time: {speck_result['time_seconds']:.4f} seconds")
        print(f"    ✓ Encrypted Size: {speck_result['encrypted_size']} bytes")
        print(f"    ✓ Size Overhead: {speck_result['encrypted_size'] - speck_result['original_size']} bytes")
        
        # Decrypt to verify
        speck.decrypt_audio(speck_encrypted, speck_decrypted, password)
        if os.path.getsize(speck_decrypted) == os.path.getsize(audio_file):
            print(f"    ✓ Decryption successful - size matches original")
        else:
            print(f"    ✗ Decryption failed - size mismatch")
    except Exception as e:
        print(f"    ✗ Error: {e}")
    
    # Summary and comparison
    print("\n" + "-"*70)
    print("COMPARISON SUMMARY")
    print("-"*70)
    
    if results:
        print(f"\n{'Algorithm':<20} {'Time (s)':<15} {'Enc Size':<15} {'Overhead':<15}")
        print("-" * 65)
        
        for algo, result in results.items():
            overhead = result['encrypted_size'] - result['original_size']
            print(f"{result['algorithm']:<20} {result['time_seconds']:<15.4f} {result['encrypted_size']:<15} {overhead:<15}")
        
        # Find fastest
        fastest_algo = min(results.keys(), key=lambda x: results[x]['time_seconds'])
        fastest_time = results[fastest_algo]['time_seconds']
        print(f"\nFastest Algorithm: {results[fastest_algo]['algorithm']} ({fastest_time:.4f} seconds)")
        
        # Find smallest encrypted size
        smallest_algo = min(results.keys(), key=lambda x: results[x]['encrypted_size'])
        smallest_size = results[smallest_algo]['encrypted_size']
        print(f"Smallest Encrypted Size: {results[smallest_algo]['algorithm']} ({smallest_size} bytes)")
    
    print("\n" + "="*70)
    print("✓ Comparison complete!")
    print("="*70 + "\n")
    
    # Cleanup encrypted files
    for f in [aes_encrypted, chacha_encrypted, speck_encrypted, aes_decrypted, chacha_decrypted, speck_decrypted]:
        if os.path.exists(f):
            os.remove(f)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python compare.py <audio_file> [password]")
        print("Example: python compare.py audio.mp3")
        sys.exit(1)
    
    audio_file = sys.argv[1]
    password = sys.argv[2] if len(sys.argv) > 2 else "test_password"
    
    compare_encryption(audio_file, password)
