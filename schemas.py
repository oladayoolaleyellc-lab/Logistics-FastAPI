from pydantic import BaseModel
from typing import Optional

class UserLogin(BaseModel):
    email: str
    password: str

class UserResponse(BaseModel):
    id: int
    email: str
    role: str
    name: str
    phone: str
    username: str
    created_on: str

    class Config:
        from_attributes = True


class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    name: str
    phone: str
    role: str = "user" # Default to user, but admin can specify

class CustomerCreate(BaseModel):
    firstName: str
    lastName: str
    phone: str
    email: str
    address: str
    country: str
    countryCode: str
    state: str

class UserUpdate(BaseModel):
    name: Optional[str] = None
    username: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role: Optional[str] = None # 'admin' or 'user'

class CustomerUpdate(BaseModel):
    firstName: str
    lastName: str
    phone: str
    email: str
    address: str
    country: str
    countryCode: str
    state: str

class UpdatePassword(BaseModel):
    currentPassword: str
    newPassword: str
    confNewPassword: str


class ShipmentCreate(BaseModel):
    originName: str
    originPhone: str
    originEmail: str
    originAddress: str
    originState: str
    originCountry: str
    originCountryCode: str
    destinationName: str
    destinationPhone: str
    destinationEmail: str
    destinationAddress: str
    destinationState: str
    destinationCountry: str
    destinationCountryCode: str
    itemDescription: str
    itemCategory: str
    itemWeight: int
    amount: float
    estimateDeliveryDate: str
    creationDate: str
    transportMode: str
    status: str
    specialNote: str

class MilestoneCreate(BaseModel):
    statusUpdate: str
    shipmentStatus: str
    shipmentId: int

class ShipmentResponse(BaseModel):
    id: int
    tracking_number: str 
    sender: str
    origin_country: str
    origin_country_code: str
    receiver: str
    destination_country: str 
    destination_country_code: str
    weight: int
    delivery_date: str
    current_status: str
    created_by: str
    created_at: str

    class Config:
        from_attributes = True