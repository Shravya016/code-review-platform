def get_user(conn, user_id):
    cursor = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,),
    )
    return cursor.fetchone()
