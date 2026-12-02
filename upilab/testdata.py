"""Realistic, checksum-valid Indian test data for simulations.

Everything generated here is synthetic. The Aadhaar-format numbers are
built so they pass the Verhoeff check used by real validators but are
drawn from a random space; never use them as real identities.
"""
from __future__ import annotations

import random
import string

# --- Verhoeff (used by Aadhaar) ------------------------------------------
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def verhoeff_valid(num: str) -> bool:
    if not num.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


# --- generators ---------------------------------------------------------------
FIRST = ["Aarav", "Ananya", "Raktim", "Priya", "Arjun", "Diya", "Kabir", "Meera", "Rohan", "Saanvi",
         "Vikram", "Lakshmi", "Farhan", "Ishita", "Karthik", "Nandini", "Sourav", "Tanvi", "Yash", "Zoya",
         "Harpreet", "Gaurav", "Pooja", "Suresh", "Anjali", "Imran", "Deepa", "Manoj", "Sneha", "Arnav"]
LAST = ["Sharma", "Iyer", "Chandra", "Reddy", "Banerjee", "Khan", "Patel", "Nair", "Singh", "Gupta",
        "Das", "Menon", "Mukherjee", "Rao", "Joshi", "Pillai", "Kulkarni", "Bose", "Verma", "Sethi"]
CITIES = [("Chennai", "TN", "600"), ("Mumbai", "MH", "400"), ("Bengaluru", "KA", "560"),
          ("Kolkata", "WB", "700"), ("Delhi", "DL", "110"), ("Hyderabad", "TG", "500"),
          ("Pune", "MH", "411"), ("Ahmedabad", "GJ", "380"), ("Jaipur", "RJ", "302"), ("Kochi", "KL", "682")]
GST_STATE = {"TN": "33", "MH": "27", "KA": "29", "WB": "19", "DL": "07", "TG": "36", "GJ": "24", "RJ": "08", "KL": "32"}
LAB_BANKS = ["labbank", "testpay", "sandboxupi", "mockfin"]  # fictional handles only
PAN_ENTITY = "PCHFATBLJG"  # 4th letter of PAN: entity type


class IndiaFaker:
    def __init__(self, seed: int | None = None):
        self.r = random.Random(seed)

    def name(self) -> str:
        return f"{self.r.choice(FIRST)} {self.r.choice(LAST)}"

    def aadhaar(self) -> str:
        """12 digits, first digit 2-9, valid Verhoeff check digit. Synthetic."""
        body = str(self.r.randint(2, 9)) + "".join(self.r.choice(string.digits) for _ in range(10))
        return body + verhoeff_check_digit(body)

    def pan(self, surname: str | None = None, entity: str = "P") -> str:
        surname = surname or self.r.choice(LAST)
        letters = "".join(self.r.choice(string.ascii_uppercase) for _ in range(3))
        return f"{letters}{entity}{surname[0].upper()}{self.r.randint(0, 9999):04d}{self.r.choice(string.ascii_uppercase)}"

    def gstin(self, state: str | None = None, pan: str | None = None) -> str:
        state = state or self.r.choice(list(GST_STATE))
        pan = pan or self.pan(entity=self.r.choice("PCF"))
        base = f"{GST_STATE[state]}{pan}{self.r.randint(1, 9)}Z"
        return base + gstin_check_char(base)

    def ifsc(self, bank_code: str = "LABB") -> str:
        return f"{bank_code[:4].upper()}0{self.r.randint(0, 999999):06d}"

    def mobile(self) -> str:
        return str(self.r.randint(6, 9)) + "".join(self.r.choice(string.digits) for _ in range(9))

    def vpa(self, name: str | None = None) -> str:
        name = (name or self.name()).lower().replace(" ", ".")
        return f"{name}{self.r.randint(1, 999)}@{self.r.choice(LAB_BANKS)}"

    def address(self) -> dict:
        city, state, pin_prefix = self.r.choice(CITIES)
        return {"line1": f"{self.r.randint(1, 250)}, {self.r.choice(['MG Road', 'Anna Salai', 'Park Street', 'Station Road', 'Gandhi Nagar'])}",
                "city": city, "state": state, "pincode": pin_prefix + f"{self.r.randint(1, 99):03d}"}

    def person(self) -> dict:
        name = self.name()
        return {"name": name, "mobile": self.mobile(), "aadhaar": self.aadhaar(),
                "pan": self.pan(surname=name.split()[-1]), "vpa": self.vpa(name), "address": self.address()}


def gstin_check_char(first14: str) -> str:
    chars = string.digits + string.ascii_uppercase
    total = 0
    for i, ch in enumerate(first14):
        v = chars.index(ch) * (2 if i % 2 else 1)
        total += v // 36 + v % 36
    return chars[(36 - total % 36) % 36]


def gstin_valid(g: str) -> bool:
    return len(g) == 15 and g[:14].isalnum() and gstin_check_char(g[:14]) == g[14]
