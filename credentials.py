from pydantic import BaseModel, Field
from datetime import date, datetime
from ast import List

class RegisteringStaffCredentials(BaseModel):
    id: str = Field(min_length=5, max_length=5)
    department_id: str = Field(min_length=8, max_length=8)
    first_name: str = Field(min_length=2, max_length=100)
    middle_name: str | None= Field(max_length=50)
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
    middle_name:    str | None = Field(max_length=50)
    last_name:      str = Field(max_length=50)
    birthday:       date = Field()
    contact_number: str | None = Field(default=None, max_length=20)
    email:          str | None = Field(default=None, min_length=5, max_length=100)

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
    staff_id_list: List[str] = Field(min_length=1)