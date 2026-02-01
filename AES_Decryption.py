__author__ = 'Alon Gisser'

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from tcp_by_size import send_with_size


def ensure_bytes(data):
    """Ensures input is bytes, whether it is a string or a bytearray."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode()
    return bytes(data)


def validate_key(key):
    """Validates that the key is of a valid AES length (16, 24, or 32 bytes)."""
    key = key[:16]
    key = ensure_bytes(key)
    if len(key) not in [16, 24, 32]:
        raise ValueError("Invalid AES key length. Must be 16, 24, or 32 bytes.")
    return key


def validate_iv(iv):
    """Ensures IV is exactly 16 bytes."""
    iv = iv[:16]
    iv = ensure_bytes(iv)
    if len(iv) != 16:
        raise ValueError("Invalid IV length. Must be exactly 16 bytes.")
    return iv


def get_user_and_request_code(bdata: bytes):
    """Extracts the user, request code, IV, and encrypted data from the byte stream."""
    finish = bdata.find(b'~') + 1
    second = bdata.find(b'~', finish) + 1
    third = bdata.find(b'~', second) + 1

    code = bdata[:finish - 1]
    user = bdata[finish:second - 1]
    iv = bdata[second:third - 1]
    encrypted_bdata = bdata[third:]

    print(f'------------------\n[DEBUG] GET DATA\nBdata: {bdata}\nCode: {code}\nUser:{user}\nIV: {iv}\nEncrypted Data: {encrypted_bdata}\n------------------------')

    return code, user, iv, encrypted_bdata


def Encrypt_AES(bdata: str | bytes, key: str | bytes, iv: str | bytes) -> bytes:
    """Encrypts data using AES in CBC mode."""
    key = validate_key(key)
    iv = validate_iv(iv)
    bdata = ensure_bytes(bdata)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted_data = cipher.encrypt(pad(bdata, AES.block_size))

    print(f'------------------\nENCRYPTAES\nbdata: {bdata}\nKey: {key}\nIV: {iv}\nEncrypted: {encrypted_data}\n---------------------')
    return encrypted_data


def Decrypt_AES(key, iv, bdata):
    try:
        """Decrypts AES-CBC encrypted data."""
        key = validate_key(key)
        iv = validate_iv(iv)        
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted_data = unpad(cipher.decrypt(bdata), AES.block_size)
        print(f'---------\nDECRYPTAES\nKey: {key}\nIV: {iv}\nDecrypted: {decrypted_data}\n-----------')
        return decrypted_data
    except Exception as e:
        print(f'---------\nDECRYPTAES\nKey: {key}\nIV: {iv}\nDecrypted: {bdata}\n-----------')
        print(f"Decryption error: {e}")
        return b""

