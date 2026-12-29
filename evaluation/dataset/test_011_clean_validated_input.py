def check_age():
    try:
        age = int(input("Enter your age: "))
    except ValueError:
        return "invalid"
    return "adult" if age > 18 else "minor"
