from fastapi import FastAPI
from database import get_connection

app = FastAPI()

@app.get("/", status_code=200)
def say_hi():
    return {"message": "Hello world!"}