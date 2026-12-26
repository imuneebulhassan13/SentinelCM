from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from app.core.dependencies import get_current_user, require_admin
from app.schemas.user import (
    AdminCreateUser,
    AdminUpdateUser,
    TokenResponse,
    UserRegister,
    UserResponse,
)
from app.services.audit_service import record_audit_log
from app.services.auth_service import (
    admin_create_user,
    admin_delete_user,
    admin_update_user,
    list_all_users,
    login_user,
    register_user,
)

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
            detail="Invalid username, password, or inactive account",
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
    return {"message": "Welcome Admin", "username": admin["username"]}


@router.get("/users")
async def get_users(admin=Depends(require_admin)):
    """Admin-only: list all registered SentinelCM users."""
    users = await list_all_users()
    return {"users": users, "count": len(users)}


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user_by_admin(
    payload: AdminCreateUser,
    admin=Depends(require_admin),
):
    """Admin-only: create a new admin or analyst account."""
    created = await admin_create_user(payload)
    if created is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already exists",
        )
    await record_audit_log(
        user=admin.get("username", "admin"),
        action="USER_CREATE",
        resource=created["username"],
        details=f"Created user '{created['username']}' ({created['email']}) with role={created['role']}, active={created['is_active']}",
    )
    return created


@router.patch("/users/{username}")
async def update_user_by_admin(
    username: str,
    payload: AdminUpdateUser,
    admin=Depends(require_admin),
):
    """Admin-only: change role, activate/deactivate, or reset password."""
    admin_name = admin.get("username", "admin")
    if username == admin_name and payload.is_active is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot deactivate your own admin account.",
        )
    if username == admin_name and payload.role is not None and payload.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot remove your own admin role.",
        )

    updated = await admin_update_user(username, payload)
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found")

    changes = []
    if payload.role is not None:
        changes.append(f"role={payload.role}")
    if payload.is_active is not None:
        changes.append(f"is_active={payload.is_active}")
    if payload.password:
        changes.append("password_reset=true")

    await record_audit_log(
        user=admin_name,
        action="USER_UPDATE",
        resource=username,
        details=f"Updated user '{username}': {', '.join(changes) or 'no changes'}",
    )
    return updated


@router.delete("/users/{username}")
async def delete_user_by_admin(username: str, admin=Depends(require_admin)):
    """Admin-only: delete a user account."""
    admin_name = admin.get("username", "admin")
    if username == admin_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own active admin account.",
        )
    deleted = await admin_delete_user(username)
    if not deleted:
        raise HTTPException(status_code=404, detail="User not found")

    await record_audit_log(
        user=admin_name,
        action="USER_DELETE",
        resource=username,
        details=f"Deleted user account '{username}'",
    )
    return {"message": f"User '{username}' deleted successfully"}