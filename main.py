import secrets

from fastapi import FastAPI, Depends, HTTPException, Cookie, Response
from fastapi.middleware.cors import CORSMiddleware

from credentials import RegisteringStaffCredentials, LoginCredentials, PatientCredentials, ServiceCredentials, AppointmentCredentials
from mysql.connector import MySQLConnection, IntegrityError
from database import get_connection
from utilities import current_user, hash_token
from config import DUMMY_HASH, SESSION_SECONDS, COOKIE_SETTINGS, password_hash

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5500"],  
    allow_credentials=True,                   
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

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
        
        db.commit()
    except IntegrityError as error:
        db.rollback()
        if error.errno == 1062:             # duplicate key
            raise HTTPException(409, "This appointment or assignment already exists")
        if error.errno == 1452:             # foreign key failed
            raise HTTPException(400, "Patient or staff does not exist")
        raise HTTPException(400, "Invalid data")
    return {"message": "Appointment added"}