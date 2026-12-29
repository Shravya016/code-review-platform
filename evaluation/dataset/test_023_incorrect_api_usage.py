def save_text(path, text):
    with open(path, "r") as f:
        f.write(text)
    return True
