from fastapi import Depends, HTTPException, Cookie
import hashlib
from database import get_connection

def current_user(session: str | None = Cookie(default=None), db=Depends(get_connection)):
    if session is None:
        raise HTTPException(401, "Not logged in")
    cursor = db.cursor()
    cursor.execute(
        "SELECT st.id, st.email FROM sessions se "
        "JOIN staffs st ON st.id = se.user_id "

        "WHERE se.token_hash = %s AND se.expires_at > UTC_TIMESTAMP()",
        (hash_token(session),),
    )
    row = cursor.fetchone()
    if not row:
        raise HTTPException(401, "Session invalid or expired")
    return {"id": row[0], "username": row[1]}
    
def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()