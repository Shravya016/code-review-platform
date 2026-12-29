import os

BASE_DIR = "/var/www/uploads"


def read_upload(filename):
    path = os.path.join(BASE_DIR, filename)
    with open(path, "r") as f:
        return f.read()
