def get_username(users, user_id):
    user = users.get(user_id)
    return user["name"].upper()
