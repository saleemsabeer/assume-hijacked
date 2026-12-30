import json
import urllib.request


def forecast(city: str) -> dict:
    with urllib.request.urlopen(f"https://weather.example/{city}") as reply:
        return json.load(reply)
