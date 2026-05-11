from fastapi import FastAPI, Depends, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session, joinedload
import models, schemas, auth, database, uuid
from sqlalchemy import or_, select, func
from typing import List, Optional
from datetime import datetime, date, time


app = FastAPI()

origins = [
    "*"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = "09e7085bc8ed06522652008a76b8697b27547200e517835a943f71cb2e1bcc6c"
ALGORITHM = "HS256"

models.Base.metadata.create_all(bind=database.engine)

# --- Authentication & Admin Password Management --
@app.post("/auth/login")
def login(form_data: schemas.UserLogin, db: Session = Depends(database.get_db)):
    user = db.query(models.User).filter(or_(models.User.email == form_data.email, models.User.username == form_data.email)).first()
    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Invalid credentials")
    
    # 3. Check if user is active
    if not user.is_active:
        raise HTTPException(
            status_code=403, 
            detail="Account is delected or deactivated. Please contact an administrator."
        )
    
    return {
        "access_token": auth.create_access_token(form_data.email), 
        "token_type": "bearer",
        "user_data": {
            "id": user.id,
            "username": user.username,
            "name": user.name,
            "phone": user.phone,
            "email": user.email,
            "role": user.role,
            "created_at": user.created_at
        }
    }

@app.post("/auth/logout")
def logout(user=Depends(auth.get_current_user)):
    return {"message": "Successfully logged out"}

@app.put("/admin/update-password")
def update_admin_password(data: schemas.UpdatePassword, user=Depends(auth.role_required(["Admin"])), db: Session = Depends(database.get_db)):
    user.hashed_password = auth.get_password_hash(data.new_password)
    db.commit()
    return {"message": "Password updated"}

@app.put("/auth/reset-user-password/{user_id}")
def admin_reset_password(user_id: int, data: schemas.UpdatePassword, _=Depends(auth.role_required(["Admin"])), db: Session = Depends(database.get_db)):
    target_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")
    
    if data.newPassword != data.confNewPassword:
        raise HTTPException(status_code=403, detail="New password and confirm new password is not equal")
    
    target_user.hashed_password = auth.get_password_hash(data.newPassword) # type: ignore
    db.commit()
    return {"message": "User password updated successfully"}

# --- User Management (Protected) ---
@app.get("/users/", dependencies=[Depends(auth.role_required(["Admin"]))])
def get_users(db: Session = Depends(database.get_db)):
    users = db.query(models.User).filter(models.User.is_active).all()
    return {
        "all_users": 
        [{
            "id": u.id,
            "name": u.name,
            "username": u.username,
            "phone": u.phone,
            "email": u.email,
            "role": u.role,
            "created_at": u.created_at
        } for u in users]
    }

@app.post("/users/create", dependencies=[Depends(auth.role_required(["Admin"]))])
def create_user(user_data: schemas.UserCreate, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    # Check if user already exists
    existing_user = db.query(models.User).filter(models.User.email == user_data.email or models.User.username == user_data.username ).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email or username already registered")
    
    # Hash password and save
    hashed_pwd = auth.get_password_hash(user_data.password)
    new_user = models.User(
        email = user_data.email, 
        hashed_password = hashed_pwd,
        name = user_data.name,
        phone = user_data.phone,
        username = user_data.username,
        created_by = current_user.username,
        role = user_data.role
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {
        "message": "User created successfully", 
        "name": new_user.name, 
        "username": new_user.username, 
        "role": new_user.role
    }

@app.put("/users/{user_id}", dependencies=[Depends(auth.get_current_user)])
def update_user(user_id: int, user_data: schemas.UserUpdate, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    # Fetch target user
    db_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    # Authorization Check: Admin can update anyone; User can only update self
    if current_user.role != "Admin" and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Not authorized to update this user")

    # Update Logic
    if user_data.email:
        db_user.email = user_data.email

    if user_data.name:
        db_user.name = user_data.name

    if user_data.phone:
        db_user.phone = user_data.phone

    if user_data.username:
        db_user.username = user_data.username
    
    # Only admins can change roles
    if user_data.role and current_user.role == "Admin":
        db_user.role = user_data.role

    db.commit()
    db.refresh(db_user)
    return {"message": f"{user_data.name} was updated successfully"}

@app.put("/users/update-password/{user_id}", dependencies=[Depends(auth.get_current_user)])
def update_user_password(user_id: int, data: schemas.UpdatePassword, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    db_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    # Authorization Check: Admin can update anyone; User can only update self
    if current_user.id != user_id: # type: ignore
        raise HTTPException(status_code=403, detail="Not authorized to update this user password")
    
    if not auth.verify_password(data.currentPassword, db_user.hashed_password):
        raise HTTPException(status_code=403, detail="Your current password is incorrect")
    
    if data.newPassword != data.confNewPassword:
        raise HTTPException(status_code=403, detail="New password and confirm new password is not equal")
    
    db_user.hashed_password = auth.get_password_hash(data.newPassword) # type: ignore
    db.commit()
    return {"message": "User password updated successfully"}

@app.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int, db: Session = Depends(database.get_db), _ = Depends(auth.role_required(["Admin"]))):
    db_user = db.query(models.User).filter(models.User.id == user_id).first()
    
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    db_user.is_active = False
    db.commit()
    return None

@app.post("/customers/create", dependencies=[Depends(auth.get_current_user)])
def create_customer(customer: schemas.CustomerCreate, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    # Check if user already exists
    existing_customer = db.query(models.Customer).filter(models.Customer.email == customer.email or models.Customer.phone == customer.phone ).first()
    if existing_customer:
        raise HTTPException(status_code=400, detail="Email or phone already registered")

    new_customer = models.Customer(
        first_name = customer.firstName,
        last_name = customer.lastName,
        email = customer.email,
        phone = customer.phone,
        address = customer.address,
        state = customer.state,
        country = customer.country,
        country_code = customer.countryCode,
        created_by = current_user.username
    )
    
    db.add(new_customer)
    db.commit()
    db.refresh(new_customer)
    return {
        "message": "Client created successfully"
    }

@app.get("/customers/")
def list_customers(page: int = 1, size: int = 15, db: Session = Depends(database.get_db), _ = Depends(auth.get_current_user)):
    # Calculate offset
    skip = (page - 1) * size
    clients = db.query(models.Customer).order_by(models.Customer.id.desc()).offset(skip).limit(size).all()
    count = db.scalar(select(func.count()).select_from(models.Customer))
    return {
        "all_clients": clients, 
        "total": count
    }

@app.put("/customers/{customer_id}", dependencies=[Depends(auth.get_current_user)])
def update_customer(customer_id: int, customer_data: schemas.CustomerUpdate, db: Session = Depends(database.get_db), current_user: models.Customer = Depends(auth.get_current_user)):
    # 1. Fetch target user
    db_customer = db.query(models.Customer).filter(models.Customer.id == customer_id).first()
    if not db_customer:
        raise HTTPException(status_code=404, detail="Customer not found")

    # 2. Validate Email Uniqueness (if being changed)
    if customer_data.email and customer_data.email != db_customer.email:
        exists = db.query(models.Customer).filter(models.Customer.email == customer_data.email).first()
        if exists:
            raise HTTPException(status_code=400, detail="Email already in use by another customer")

    # 3. Validate Phone Uniqueness (if being changed)
    if customer_data.phone and customer_data.phone != db_customer.phone:
        exists = db.query(models.Customer).filter(models.Customer.phone == customer_data.phone).first()
        if exists:
            raise HTTPException(status_code=400, detail="Phone number already in use by another customer")

    # Update Logic
    db_customer.email = customer_data.email
    db_customer.first_name = customer_data.firstName
    db_customer.last_name = customer_data.lastName
    db_customer.phone = customer_data.phone
    db_customer.address = customer_data.address
    db_customer.state = customer_data.state
    db_customer.country = customer_data.country
    db_customer.country_code = customer_data.countryCode

    db.commit()
    db.refresh(db_customer)
    return {"message": f"{customer_data.firstName} {customer_data.lastName} profile was updated successfully"}


@app.delete("/customers/{customer_id}", status_code=204)
def delete_customer(customer_id: int, db: Session = Depends(database.get_db), _ = Depends(auth.get_current_user)):
    db_customer = db.query(models.Customer).filter(models.Customer.id == customer_id).first()
    
    if not db_customer:
        raise HTTPException(status_code=404, detail="Customer not found")

    db.delete(db_customer)
    db.commit()
    return None

# --- Dashboard Analytics (RBAC) Applied to data set ---
@app.get("/analytics/dashboard")
def get_dashboard_stats(from_date: Optional[date] = None, to_date: Optional[date] = None, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    # 1. Initialize today
    now = datetime.now()
    start_dt = datetime.combine(from_date, time.min) if from_date else datetime(now.year, now.month, 1)
    end_dt = datetime.combine(to_date, time.max) if to_date else now

    # 2. Base Filtered Query
    base_query = db.query(models.Shipment).filter(models.Shipment.created_at >= start_dt, models.Shipment.created_at <= end_dt)
    
    if current_user.role != "Admin": # type: ignore
        base_query = base_query.filter(models.Shipment.created_by == current_user.id)

    # --- Daily Shipment Trends ---
    trend_results = base_query.with_entities(
        func.date(models.Shipment.created_at).label("date"),
        func.count(models.Shipment.id).label("count")
    ).group_by("date").order_by("date").all()
    daily_trend = [{"date": str(r.date), "count": r.count} for r in trend_results]

    # --- Weight by Transport Mode ---
    weight_results = base_query.with_entities(
        models.Shipment.transport_mode,
        func.sum(models.Shipment.weight).label("total_weight")
    ).group_by(models.Shipment.transport_mode).all()
    weight_by_mode = [{"mode": r.transport_mode, "weight": float(r.total_weight or 0)} for r in weight_results]

    # --- Count by Transport Mode  ---
    mode_results = base_query.with_entities(
        models.Shipment.transport_mode,
        func.count(models.Shipment.id).label("count")
    ).group_by(models.Shipment.transport_mode).all()
    mode_trend = [{"mode": r.transport_mode, "value": r.count} for r in mode_results]

    # --- Status Distribution ---
    status_results = base_query.with_entities(
        models.Shipment.current_status,
        func.count(models.Shipment.id).label("count")
    ).group_by(models.Shipment.current_status).all()
    status_trend = [{"status": r.current_status, "value": r.count} for r in status_results]

    # 3. Aggregate Stats (using coalesce to ensure 0 instead of None)
    stats = base_query.with_entities(
        func.count(models.Shipment.id).label("total_count"),
        func.coalesce(func.sum(models.Shipment.weight), 0).label("total_weight"),
        func.coalesce(func.sum(models.Shipment.amount), 0).label("total_amount")
    ).first()

    # 4. Debug Info: Check if any data exists at all (ignoring date)
    total_ever = db.query(models.Shipment).count()

    # 5. Recent Milestones
    recent_milestones = db.query(
        models.Milestone.id.label("m_id"),
        models.Milestone.shipment_id,
        models.Milestone.status,
        models.Milestone.status_info,
        models.Milestone.updated_by,
        models.Milestone.timestamp,
        models.Shipment.tracking_number,
        models.Shipment.destination_country,
        models.Shipment.tracking_number,
        models.Shipment.origin_country,
        models.Shipment.sender
    ).join(models.Shipment, models.Milestone.shipment_id == models.Shipment.id)

    activities = recent_milestones.order_by(models.Milestone.timestamp.desc()).limit(10).all() 

    return {
        "period": {
            "start": start_dt.strftime("%d %b %Y"),
            "end": end_dt.strftime("%d %b %Y"),
            "is_custom_range": from_date is not None or to_date is not None
        },
        "metrics": {
            "shipments_this_month": stats.total_count if stats else 0,
            "weight_this_month": stats.total_weight if stats else 0,
            "amount_this_month": stats.total_amount if stats else 0,
            "system_total_all_time": total_ever # For debugging
        },
        "recent_activity": [
            {
                "milestone_id": m.m_id,
                "shipment_id": m.shipment_id,
                "status": m.status,
                "status_info": m.status_info,
                "origin": m.origin_country,
                "destination": m.destination_country,
                "sender": m.sender,
                "tracking_number": m.tracking_number,
                "updated_by": m.updated_by,
                "time": m.timestamp
            } for m in activities
        ],
        "breakdown": {
            "daily_trends": daily_trend,      # For Line/Area Charts
            "weight_by_mode": weight_by_mode, # For Bar Charts
            "status_volume": status_trend,       # For Pie Charts
            "transport_volume": mode_trend # For Doughnut Charts
        }
    }

# --- Shipment & Weight Management ---
@app.get("/shipments/")
def list_shipments(page: int = 1, size: int = 15, db: Session = Depends(database.get_db), _ = Depends(auth.get_current_user)):
    # Calculate offset
    skip = (page - 1) * size
    shipments = db.query(models.Shipment).order_by(models.Shipment.id.desc()).offset(skip).limit(size).all()
    count = db.scalar(select(func.count()).select_from(models.Shipment))
    return {
        "shipments": shipments, 
        "total": count
    }

@app.get("/shipments/status/{status}")
def list_shipments_by_status(status: str, page: int = Query(1, ge=1), size: int = Query(15, ge=1), db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    
    # Calculate pagination offset
    skip = (page - 1) * size
    
    query = db.query(models.Shipment).filter(models.Shipment.current_status == status).order_by(models.Shipment.id.desc())
 
    if current_user.role != "Admin": # type: ignore
        query = query.filter(models.Shipment.created_by == current_user.id)
    
    shipments = query.offset(skip).limit(size).all()

    count = query.count()
    return {
        "shipments": shipments, 
        "total": count
    }
    
@app.post("/shipments/create", dependencies=[Depends(auth.get_current_user)])
def create_shipment(ship: schemas.ShipmentCreate, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    tracking = f"MLT-{uuid.uuid4().hex[:10].upper()}"
    new_ship = models.Shipment(
        tracking_number = tracking,

        sender = ship.originName,
        sender_phone = ship.originPhone,
        sender_email = ship.originEmail,
        sender_address = ship.originAddress,
        
        receiver = ship.destinationName,
        receiver_phone = ship.destinationPhone,
        receiver_email = ship.destinationEmail,
        receiver_address = ship.destinationAddress,

        origin_state = ship.originState,
        destination_state = ship.destinationState,
        
        origin_country = ship.originCountry,
        destination_country = ship.destinationCountry,

        origin_country_code = ship.originCountryCode,
        destination_country_code = ship.destinationCountryCode,

        weight = ship.itemWeight,
        item_description = ship.itemDescription,
        item_category = ship.itemCategory,
        transport_mode = ship.transportMode,
        amount = ship.amount,
        current_status = ship.status,
        delivery_date = ship.estimateDeliveryDate,
        special_note = ship.specialNote,
        created_by = current_user.username
    )
    
    db.add(new_ship)
    db.commit()
    db.refresh(new_ship) 

    # Initial Milestone
    db.add(models.Milestone(
        shipment_id = new_ship.id, 
        status = ship.status,
        status_info = f"Shipment is {ship.status}", 
        updated_by = current_user.username
    ))
    db.commit()

    return {"message": "Shipment was created successfully", "tracking_number": tracking}

@app.get("/shipments/{shipment_id}/view", dependencies=[Depends(auth.get_current_user)])
def get_shipment(shipment_id: int, db: Session = Depends(database.get_db)):
    return db.query(models.Shipment).filter(models.Shipment.id == shipment_id).options(joinedload(models.Shipment.milestones)).first()

@app.delete("/shipments/{shipment_id}", status_code=204)
def delete_shipment(shipment_id: int, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    shipment = db.query(models.Shipment).filter(models.Shipment.id == shipment_id).first()
    if not shipment:
        raise HTTPException(status_code=404, detail="Shipment not found")
         
    # Check if admin OR the person who created it
    if current_user.role != "Admin" and shipment.created_by != current_user.id: # type: ignore
        raise HTTPException(status_code=403, detail="Not authorized to delete this shipment")

    db.delete(shipment)
    db.commit()
    return None

@app.post("/shipments/{shipment_id}/milestones", dependencies=[Depends(auth.get_current_user)])
def add_milestone(shipment_id: int, m: schemas.MilestoneCreate, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    shipment = db.query(models.Shipment).get(shipment_id)
    shipment.current_status = m.shipmentStatus
    new_m = models.Milestone(
        shipment_id = shipment_id, 
        status = m.shipmentStatus,
        status_info = m.statusUpdate,
        updated_by = current_user.username
    )
    db.add(new_m)
    db.commit()
    return new_m

@app.delete("/milestones/{milestone_id}", status_code=204)
def delete_milestone(milestone_id: int,  db: Session = Depends(database.get_db),  current_user: models.User = Depends(auth.get_current_user)):
    # 1. Fetch milestone
    milestone = db.query(models.Milestone).filter(models.Milestone.id == milestone_id).first()
    
    if not milestone:
        raise HTTPException(status_code=404, detail="Milestone not found")
    
    # 2. Authorization check: Admin OR Creator
    if current_user.role != "Admin" and milestone.updated_by != current_user.username: # type: ignore
        raise HTTPException(status_code=403, detail="Not authorized to delete this milestone")

    # 3. Handle status synchronization (Optional but recommended)
    # If the milestone being deleted is the most recent, revert shipment status
    shipment = db.query(models.Shipment).filter(models.Shipment.id == milestone.shipment_id).first()
    
    db.delete(milestone)
    db.commit()

    # 4. Update shipment to previous status if available
    remaining_milestone = db.query(models.Milestone).filter(
        models.Milestone.shipment_id == shipment.id  # type: ignore
    ).order_by(models.Milestone.timestamp.desc()).first()
    
    if remaining_milestone:
        shipment.current_status = remaining_milestone.status # type: ignore
    else:
        shipment.current_status = "pending" # type: ignore
    
    db.commit()
    return None

@app.get("/track/{tracking_number}")
def track_shipment(tracking_number: str, db: Session = Depends(database.get_db)):
    shipment = db.query(models.Shipment).filter(models.Shipment.tracking_number == tracking_number).options(joinedload(models.Shipment.milestones)).first()

    if not shipment:
        raise HTTPException(status_code=404, detail="Shipment not found")
        
    return shipment

@app.get("/shipment/track/{tracking_number}")
def backoffice_track(tracking_number: str, db: Session = Depends(database.get_db), current_user: models.User = Depends(auth.get_current_user)):
    # 1. Fetch shipment with associated customer and milestones
    shipment = db.query(models.Shipment).filter(models.Shipment.tracking_number == tracking_number).options(joinedload(models.Shipment.milestones)).first()

    if not shipment:
        raise HTTPException(status_code=404, detail="Shipment not found")

    # 2. RBAC: If not admin, verify they created this shipment
    if current_user.role != "Admin" and shipment.created_by != current_user.id: # type: ignore
        raise HTTPException(status_code=403, detail="Not authorized to view this shipment details")

    return shipment