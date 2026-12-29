def safe_divide(a, b):
    try:
        return a / b
    except ValueError:
        return 0
