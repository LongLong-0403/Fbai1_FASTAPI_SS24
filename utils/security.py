import bcrypt
import jwt

from datetime import datetime, timezone, timedelta


SECRET_KEY = "XinChaoCauChu"
ALGORITHM = "HS256"


def handel_check_password(password: str, hash_password: str) -> bool:
    return bcrypt.checkpw(
        password.encode(),
        hash_password.encode()
    )


def hasdle_hash_password(password: str) -> str:
    return bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt()
    ).decode()


def handle_create_access_token(
    user_id: int,
    role_name: str,
    username: str
) -> str:

    now_time = datetime.now(timezone.utc)

    payload = {
        "sub": user_id,
        "role_name": role_name,
        "username": username,
        "iat": now_time,
        "exp": now_time + timedelta(minutes=15)
    }

    token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token