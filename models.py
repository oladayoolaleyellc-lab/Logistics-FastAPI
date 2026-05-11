from sqlalchemy import Boolean, Column, Integer, String, Text, Numeric, ForeignKey, DateTime, Enum
from sqlalchemy.orm import relationship
from database import Base
import datetime

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100))
    email = Column(String(100), unique=True, index=True)
    phone = Column(String(20))
    username = Column(String(100), unique=True, index=True)
    hashed_password = Column(String(255))
    role = Column(String(20), server_default="user") # 'admin' or 'user'
    is_active = Column(Boolean, default=True, index=True)
    created_by = Column(String(100))
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Customer(Base):
    __tablename__ = "customers"
    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String(50))
    last_name = Column(String(50))
    email = Column(String(100), unique=True, index=True)
    phone = Column(String(20), unique=True, index=True)
    address = Column(String(255))
    state = Column(String(100))
    country = Column(String(100))
    country_code = Column(String(5))
    created_by = Column(String(100))
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Shipment(Base):
    __tablename__ = "shipments"
    id = Column(Integer, primary_key=True, index=True)
    tracking_number = Column(String(100), unique=True)
    sender = Column(String(100))
    sender_phone = Column(String(100))
    sender_email = Column(String(100))
    sender_address = Column(Text)
    origin_state = Column(String(100))
    origin_country = Column(String(100))
    origin_country_code = Column(String(100))
    receiver = Column(String(100))
    receiver_phone = Column(String(100))
    receiver_email = Column(String(100))
    receiver_address = Column(Text)
    destination_state = Column(String(100))
    destination_country = Column(String(100))
    destination_country_code = Column(String(100))
    item_description = Column(Text)
    item_category = Column(String(100))
    weight = Column(Numeric)
    amount = Column(Numeric)
    transport_mode = Column(String(100))
    current_status = Column(String(50), default="Booked")
    delivery_date = Column(String(100))
    special_note = Column(Text)
    created_by = Column(String(100))
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    milestones = relationship("Milestone", back_populates="shipment", cascade="all, delete-orphan")

class Milestone(Base):
    __tablename__ = "milestones"
    id = Column(Integer, primary_key=True, index=True)
    shipment_id = Column(Integer, ForeignKey("shipments.id"))
    status = Column(String(50))
    status_info = Column(Text)
    updated_by = Column(String(100))
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    shipment = relationship("Shipment", back_populates="milestones")