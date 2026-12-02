import os
import hashlib

from pwdlib import PasswordHash
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from mysql.connector import MySQLConnection, IntegrityError
from datetime import date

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

class RegisteringStaffCredentials(BaseModel):
    id: str = Field(min_length=5, max_length=5)
    department_id: str = Field(min_length=8, max_length=8)
    first_name: str = Field(min_length=2, max_length=100)
    middle_name: str = Field(max_length=50)
    last_name: str = Field(max_length=50)
    role: str = Field(max_length=50)
    contact_number: str = Field(max_length=20)
    email: str = Field(min_length=5, max_length=100)
    birthday: date = Field()
    password: str = Field(min_length=8, max_length=128)

class LoginCredentials(BaseModel):
    email:    str = Field(min_length=5, max_length=100)
    password: str = Field(min_length=8, max_length= 128)
    
def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

@app.post("/register", status_code=201)
def register(data: RegisteringStaffCredentials, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    try:
        cursor.execute(
            """INSERT INTO staffs (
                id, 
                department_id, 
                first_name, 
                middle_name, 
                last_name, 
                role, 
                contact_number,
                email,
                birthday,
                password_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                data.id,
                data.department_id,
                data.first_name,
                data.middle_name,
                data.last_name,
                data.role,
                data.contact_number,
                data.email,
                data.birthday,
                password_hash.hash(data.password)
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "One of the fields already exists!")
    return {"message": "Registered"}

@app.post("/debug-login", status_code=200)
def verify_account(data: LoginCredentials, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    cursor.execute(
        "SELECT id, password_hash FROM staffs WHERE email= %s", (data.email,),
    )
    row = cursor.fetchone()
    
    valid = password_hash.verify(data.password, row[1] if row else DUMMY_HASH)
    
    if not row or not valid:
        raise HTTPException(401, "Invalid email or password!")
    else: return {"message": "Account exists!"}

@app.get("/debug-list", status_code=200)
def list_accounts(db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT * FROM staffs")
    return cursor.fetchall()