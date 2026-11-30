import os

from pwdlib import PasswordHash
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from database import get_connection

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5500"],  
    allow_credentials=True,                   
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

password_hash = PasswordHash.recommended()
DUMMY_HASH = password_hash.hash("dummy-password")
SESSION_SECONDS = 60 * 60 * 24
COOKIE_SETTINGS ={
    "httponly": True,   
    "secure": os.getenv("COOKIE_SECURE", "true") == "true",
    "samesite": "lax",  
}