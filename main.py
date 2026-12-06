from ast import List
import os
import hashlib
import secrets

from pwdlib import PasswordHash
from fastapi import FastAPI, Depends, HTTPException, Cookie, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from mysql.connector import MySQLConnection, IntegrityError
from datetime import date, datetime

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
    
class PatientCredentials(BaseModel):
    id:             str = Field(min_length=8, max_length=8)
    first_name:     str = Field(min_length=2, max_length=100)
    middle_name:    str = Field(max_length=50)
    last_name:      str = Field(max_length=50)
    birthday:       date = Field()
    contact_number: str = Field(max_length=20)
    email:          str = Field(min_length=5, max_length=100)

class ServiceCredentials(BaseModel):
    id: str = Field(min_length=8, max_length=8)
    name: str = Field(min_length=2, max_length=50)
    description: str = Field(max_length=255)

class ServiceCredentials(BaseModel):
    id: str = Field(min_length=8, max_length=8)
    name: str = Field(min_length=2, max_length=50)
    description: str = Field(max_length=255)

class AppointmentCredentials(BaseModel):
    id: str = Field(min_length=11, max_length=11)
    patient_id: str = Field(min_length=8, max_length=8)
    staffs_assigned_id: str = Field(min_length=7, max_length=7)
    scheduled_date_time: datetime = Field()
    reason: str = Field(max_length=255)
    status: str = Field(min_length=15, max_length=15)
    staff_id_list: List[str] = Field(max_length=255)

def current_user(session: str | None = Cookie(default=None), db=Depends(get_connection)):
    if session is None:
        raise HTTPException(401, "Not logged in")
    cursor = db.cursor()
    cursor.execute(
        "SELECT st.id, st.email FROM sessions se "
        "JOIN staffs st ON st.id = se.user_id "
        "WHERE se.token_hash = %s AND se.expires_at > UTC_TIMESTAMP()",
        (hash_token(session),),
    )
    row = cursor.fetchone()
    if not row:
        raise HTTPException(401, "Session invalid or expired")
    return {"id": row[0], "username": row[1]}
    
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

@app.post("/login", status_code=200)
def login_account(data: LoginCredentials, response: Response, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    cursor.execute(
        "SELECT id, password_hash FROM staffs WHERE email= %s", (data.email,),
    )
    row = cursor.fetchone()
    
    valid = password_hash.verify(data.password, row[1] if row else DUMMY_HASH)
    
    if not row or not valid:
        raise HTTPException(401, "Invalid email or password!")
    
    token = secrets.token_urlsafe(32)
    
    cursor.execute(
        "INSERT INTO sessions (token_hash, staff_id, expires_at)"
        "VALUES (%s, %s, UTC_TIMESTAMP() + INTERVAL %s SECOND)",
        (hash_token(token), row[0], SESSION_SECONDS),
    )
    db.commit()
    
    response.set_cookie("session", token, max_age=SESSION_SECONDS, **COOKIE_SETTINGS)
    return {"message": "Logged in!"}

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

@app.post("/register-patient", status_code=201)
def register_patient(data: PatientCredentials, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    try:
        cursor.execute(
            """INSERT INTO patients (
                id, 
                first_name, 
                middle_name, 
                last_name, 
                birthday, 
                contact_number, 
                email) 
                VALUES (%s, %s, %s, %s, %s, %s, %s)""", 
            (
                data.id,
                data.first_name,
                data.middle_name,
                data.last_name,
                data.birthday,
                data.contact_number,
                data.email
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "One of the fields already exists!")
    return {"message": "Registered"}

@app.post("/add-service", status_code=201)
def add_service(data: ServiceCredentials, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    try:
        cursor.execute(
            """INSERT INTO services (
                id, 
                name, 
                description) 
                VALUES (%s, %s, %s)""", 
            (
                data.id,
                data.name,
                data.description
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "One of the fields already exists!")
    return {"message": "Service added"}

@app.post("/add-appointment", status_code=201)
def add_appointment(data: AppointmentCredentials, db: MySQLConnection = Depends(get_connection)):
    cursor = db.cursor()
    try:
        for staff_id in data.staff_id_list:
            cursor.execute("""
                INSERT INTO staffs_assigned (id, staff_id) VALUES
                (%s, %s)""",
                (
                    data.staffs_assigned_id, staff_id
                )
            )
            
        cursor.execute("""
            INSERT INTO appointments (id, 
                                      patient_id, 
                                      staffs_assigned_id, 
                                      scheduled_date_time,
                                      reason,
                                      status) 
            VALUES (%s, %s, %s, %s, %s, %s)""",
            (
                data.id, 
                data.patient_id, 
                data.staffs_assigned_id, 
                data.scheduled_date_time,
                data.reason,
                data.status
            )
        )
        
        cursor.execute()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "One of the fields already exists!")
    return {"message": "Appointment added"}

# DEPRECIATED, USE /add-appointment

# @app.post("/service-credential", status_code=201)
# def add_appointment(data: ServiceCredentials, db: MySQLConnection = Depends(get_connection)):  
#     cursor = db.cursor()
#     try:
#         cursor.execute(
#             """INSERT INTO service-credential
#             (
#                 id, 
#                 name, 
#                 description,
#             )
#                 VALUES (%s, %s, %s,)""", 
#             (
#                 data.id,
#                 data.name,
#                 data.description
#             )
#         )
#         db.commit()
#     except IntegrityError:
#         db.rollback()
#         raise HTTPException(409, "One of the fields already exists!")
#     return {"message": "Appointment added"}

# @app.post("/appointment-credential", status_code=201)
# def add_appointment(data: AppointmentCredentials, db: MySQLConnection = Depends(get_connection)):  
#     cursor = db.cursor()
#     try:
#         cursor.execute(
#             """INSERT INTO appointment-credential
#             (
#                 patient_id, 
#                 staffs_assigned_id, 
#                 date,
#                 reason,
#                 status,
#                 staff_id_list
#             )
#                 VALUES (%s, %s, %s, %s, %s, %s)""", 
#             (
#                 data.patient_id,
#                 data.staffs_assigned_id,
#                 data.date,
#                 data.reason,
#                 data.status,
#                 ','.join(data.staff_id_list)
#             )
#         )
#         db.commit()
#     except IntegrityError:
#         db.rollback()
#         raise HTTPException(409, "One of the fields already exists!")
#     return {"message": "Appointment added"}