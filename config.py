import os
from pwdlib import PasswordHash

password_hash = PasswordHash.recommended()
DUMMY_HASH = password_hash.hash("dummy-password")
SESSION_SECONDS = 60 * 60 * 24
COOKIE_SETTINGS ={
    "httponly": True,   
    "secure": os.getenv("COOKIE_SECURE", "true") == "true",
    "samesite": "lax",  
}