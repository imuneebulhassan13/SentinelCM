from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from app.core.dependencies import get_current_user, require_admin
from app.schemas.user import TokenResponse, UserRegister, UserResponse
from app.services.auth_service import login_user, register_user

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(user: UserRegister):
    result = await register_user(user)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already exists",
        )
    return {"message": "User registered successfully"}


@router.post("/login", response_model=TokenResponse)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    token = await login_user(form_data.username, form_data.password)
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


@router.get("/me", response_model=UserResponse)
async def current_user(user=Depends(get_current_user)):
    return {
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
    }


@router.get("/admin")
async def admin_panel(admin=Depends(require_admin)):
    return {
        "message": "Welcome Admin",
        "username": admin["username"],
    }