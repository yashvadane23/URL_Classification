import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_user, get_user_permissions
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.auth import AuthToken, LoginHistory, Role, RolePermission, User, UserSession
from app.schemas.auth import (
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    RefreshTokenRequest,
    SimplePasswordResetRequest,
    TokenResponse,
    UserLoginRequest,
    UserProfileResponse,
    UserRegisterRequest,
    VerifyEmailRequest,
)
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])
settings = get_settings()


def _serialize_user(user: User) -> UserProfileResponse:
    return UserProfileResponse(
        id=user.id,
        email=user.email,
        username=user.username,
        full_name=user.full_name,
        role=user.role.name if user.role else "analyst",
        permissions=sorted(get_user_permissions(user)),
        is_active=user.is_active,
        is_verified=user.is_verified,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@router.post("/register", response_model=dict, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing_email = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing_email:
        raise HTTPException(status_code=409, detail="Email is already registered")
    existing_username = db.query(User).filter(User.username == payload.username).first()
    if existing_username:
        raise HTTPException(status_code=409, detail="Username is already taken")

    default_role = db.query(Role).filter(Role.name == "analyst").first()
    if not default_role:
        default_role = db.query(Role).first()

    user = User(
        email=payload.email.lower(),
        username=payload.username,
        full_name=payload.full_name.strip() or payload.username,
        password_hash=hash_password(payload.password),
        role_id=default_role.id,
        is_active=True,
        is_verified=True,
    )
    db.add(user)
    db.flush()

    raw_verify = secrets.token_urlsafe(32)
    db.add(
        AuthToken(
            user_id=user.id,
            token_type="verify_email",
            token_hash=_hash_token(raw_verify),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
        )
    )

    ip = get_client_ip(request)
    ua = request.headers.get("User-Agent", "")[:500]
    role_name = default_role.name if default_role else "analyst"
    access_token, access_jti, _ = create_access_token(str(user.id), role_name)
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(str(user.id), role_name)
    db.add(
        UserSession(
            user_id=user.id,
            jti=access_jti,
            refresh_jti=refresh_jti,
            ip_address=ip,
            user_agent=ua,
            expires_at=refresh_exp,
        )
    )
    user.last_login_at = datetime.now(timezone.utc)

    record_audit_log(
        db,
        action="user.register",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=ip,
        details={"username": user.username},
    )
    db.commit()

    loaded_user = (
        db.query(User)
        .options(joinedload(User.role).joinedload(Role.role_permissions).joinedload(RolePermission.permission))
        .filter(User.id == user.id)
        .first()
    )

    return {
        "message": "Account created successfully.",
        "user_id": user.id,
        "email": user.email,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in_seconds": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": _serialize_user(loaded_user or user).model_dump(),
        "verification_token_preview": raw_verify if settings.APP_ENV == "development" else None,
    }


@router.post("/login", response_model=TokenResponse)
def login(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    ua = request.headers.get("User-Agent", "")[:500]
    user = (
        db.query(User)
        .options(joinedload(User.role).joinedload(Role.role_permissions).joinedload(RolePermission.permission))
        .filter(User.email == payload.email.lower())
        .first()
    )

    if not user or not verify_password(payload.password, user.password_hash):
        db.add(
            LoginHistory(
                user_id=user.id if user else None,
                email=payload.email.lower(),
                success=False,
                ip_address=ip,
                user_agent=ua,
                failure_reason="Invalid credentials",
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if not user.is_active:
        db.add(
            LoginHistory(
                user_id=user.id,
                email=user.email,
                success=False,
                ip_address=ip,
                user_agent=ua,
                failure_reason="Account disabled",
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    role_name = user.role.name if user.role else "analyst"
    access_token, access_jti, _ = create_access_token(str(user.id), role_name)
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(str(user.id), role_name)

    db.add(
        UserSession(
            user_id=user.id,
            jti=access_jti,
            refresh_jti=refresh_jti,
            ip_address=ip,
            user_agent=ua,
            expires_at=refresh_exp,
        )
    )
    user.last_login_at = datetime.now(timezone.utc)
    db.add(
        LoginHistory(
            user_id=user.id,
            email=user.email,
            success=True,
            ip_address=ip,
            user_agent=ua,
        )
    )
    record_audit_log(
        db,
        action="user.login",
        resource_type="session",
        resource_id=access_jti,
        user_id=user.id,
        actor_email=user.email,
        ip_address=ip,
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in_seconds=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(payload: RefreshTokenRequest, request: Request, db: Session = Depends(get_db)):
    decoded = decode_token(payload.refresh_token)
    if not decoded or decoded.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    refresh_jti = decoded.get("jti")
    session = db.query(UserSession).filter(UserSession.refresh_jti == refresh_jti).first()
    if not session or session.is_revoked:
        raise HTTPException(status_code=401, detail="Session revoked or not found")

    user = (
        db.query(User)
        .options(joinedload(User.role).joinedload(Role.role_permissions).joinedload(RolePermission.permission))
        .filter(User.id == session.user_id)
        .first()
    )
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User unavailable")

    role_name = user.role.name if user.role else "analyst"
    new_access, new_jti, _ = create_access_token(str(user.id), role_name)
    new_refresh, new_refresh_jti, new_exp = create_refresh_token(str(user.id), role_name)

    session.jti = new_jti
    session.refresh_jti = new_refresh_jti
    session.expires_at = new_exp
    session.ip_address = get_client_ip(request)
    db.commit()

    return TokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        expires_in_seconds=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_serialize_user(user),
    )


@router.post("/logout")
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        decoded = decode_token(auth_header[7:].strip())
        if decoded and decoded.get("jti"):
            session = db.query(UserSession).filter(UserSession.jti == decoded["jti"]).first()
            if session:
                session.is_revoked = True
    record_audit_log(
        db,
        action="user.logout",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"message": "Logged out successfully"}


@router.get("/me", response_model=UserProfileResponse)
def get_me(user: User = Depends(get_current_user)):
    return _serialize_user(user)


@router.post("/verify-email")
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)):
    token_hash = _hash_token(payload.token)
    record = (
        db.query(AuthToken)
        .filter(AuthToken.token_hash == token_hash, AuthToken.token_type == "verify_email", AuthToken.used_at.is_(None))
        .first()
    )
    if not record or record.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Invalid or expired verification token")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.is_verified = True
    record.used_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": "Email verified successfully"}


@router.post("/password-reset/request")
def request_password_reset(payload: PasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    preview_token = None
    if user:
        raw_reset = secrets.token_urlsafe(32)
        db.add(
            AuthToken(
                user_id=user.id,
                token_type="password_reset",
                token_hash=_hash_token(raw_reset),
                expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
            )
        )
        record_audit_log(
            db,
            action="user.password_reset_requested",
            resource_type="user",
            resource_id=str(user.id),
            user_id=user.id,
            actor_email=user.email,
            ip_address=get_client_ip(request),
        )
        db.commit()
        if settings.APP_ENV == "development":
            preview_token = raw_reset

    return {
        "message": "If an account exists for that email, a password reset token has been generated.",
        "reset_token_preview": preview_token,
    }


@router.post("/password-reset/simple")
def simple_password_reset(payload: SimplePasswordResetRequest, request: Request, db: Session = Depends(get_db)):
    user = (
        db.query(User)
        .filter(User.email == payload.email.lower(), User.username == payload.username.strip())
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="No account matched that email and username")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled")

    user.password_hash = hash_password(payload.new_password)
    db.query(UserSession).filter(UserSession.user_id == user.id).update({"is_revoked": True})
    record_audit_log(
        db,
        action="user.password_reset_simple",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"message": "Password updated successfully. You can now sign in."}


@router.post("/password-reset/confirm")
def confirm_password_reset(payload: PasswordResetConfirmRequest, request: Request, db: Session = Depends(get_db)):
    token_hash = _hash_token(payload.token)
    record = (
        db.query(AuthToken)
        .filter(AuthToken.token_hash == token_hash, AuthToken.token_type == "password_reset", AuthToken.used_at.is_(None))
        .first()
    )
    if not record or record.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token")

    user = db.query(User).filter(User.id == record.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.password_hash = hash_password(payload.new_password)
    record.used_at = datetime.now(timezone.utc)
    # Revoke active sessions
    db.query(UserSession).filter(UserSession.user_id == user.id).update({"is_revoked": True})
    record_audit_log(
        db,
        action="user.password_reset_completed",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        actor_email=user.email,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"message": "Password updated successfully. All prior sessions revoked."}


@router.get("/sessions")
def list_my_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sessions = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id)
        .order_by(UserSession.created_at.desc())
        .limit(25)
        .all()
    )
    return [
        {
            "id": s.id,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "is_revoked": s.is_revoked,
            "expires_at": s.expires_at,
            "created_at": s.created_at,
        }
        for s in sessions
    ]


@router.post("/sessions/{session_id}/revoke")
def revoke_my_session(session_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    session = db.query(UserSession).filter(UserSession.id == session_id, UserSession.user_id == user.id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    session.is_revoked = True
    db.commit()
    return {"message": "Session revoked"}


@router.get("/login-history")
def my_login_history(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(LoginHistory)
        .filter(LoginHistory.user_id == user.id)
        .order_by(LoginHistory.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": r.id,
            "email": r.email,
            "success": r.success,
            "ip_address": r.ip_address,
            "user_agent": r.user_agent,
            "failure_reason": r.failure_reason,
            "created_at": r.created_at,
        }
        for r in rows
    ]
