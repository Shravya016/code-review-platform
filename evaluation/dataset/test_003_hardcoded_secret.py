import requests

api_key = "sk_live_abcdef1234567890"


def call_service():
    return requests.get(
        "https://api.example.com",
        headers={"Authorization": api_key},
    )
