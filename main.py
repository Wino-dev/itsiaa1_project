from fastapi import FastAPI
from database import get_connection

from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5500"],  
    allow_credentials=True,                   
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

@app.get("/", status_code=200)
def login(email, password):
    pass