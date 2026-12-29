import os

BASE_DIR = "/var/www/uploads"


def read_upload(filename):
    safe_name = os.path.basename(filename)
    path = os.path.join(BASE_DIR, safe_name)
    with open(path, "r") as f:
        return f.read()
