import hashlib
from Crypto.Cipher import AES, DES3
from cryptography.hazmat.primitives.asymmetric import rsa

def legacy_token(user):
    return hashlib.md5(user.encode()).hexdigest()

def encrypt_card(key, pan):
    return AES.new(key, AES.MODE_ECB).encrypt(pan)

def gen_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def password_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)
