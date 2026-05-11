from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from sqlalchemy.orm import Session
import models, database
import hashlib
from datetime import datetime, timedelta
from sqlalchemy import or_

SECRET_KEY = "09e7085bc8ed06522652008a76b8697b27547200e517835a943f71cb2e1bcc6c"
ALGORITHM = "HS256"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

def create_access_token(user_email):
    expire = datetime.utcnow() + timedelta(minutes=120)
    token = jwt.encode({"sub": user_email, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)
    return token

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(database.get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id  = payload.get("sub")
        user = db.query(models.User).filter(or_(models.User.email == user_id, models.User.username == user_id)).first()
        if user is None: raise HTTPException(status_code=401)
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def role_required(allowed_roles: list):
    def decorator(user: models.User = Depends(get_current_user)):
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Permission denied")
        return user
    return decorator

def verify_password(password: str, hashed_password):
    pass_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
    return pass_hash == hashed_password

def get_password_hash(password: str):
    return hashlib.sha256(password.encode('utf-8')).hexdigest()
