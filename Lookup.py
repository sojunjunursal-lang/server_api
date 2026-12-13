import requests
import uuid
import time
import hashlib
import urllib3
import zlib
import zstandard as zstd
import socket
import logging
import datetime
import random
import struct
import threading
import sys
import os
import json
from colorama import init, Fore, Style
from enum import Enum
from typing import Any, Tuple
from Crypto.Cipher import AES
from curl_cffi import requests as curl_requests

init()

# ── GLOBAL MODE FLAGS ────────────────────────────────────────────────
DEBUG_MODE   = False
VERBOSE_MODE = False

# ── DEBUG HELPERS ────────────────────────────────────────────────────
def dbg(label, data=None, color=Fore.MAGENTA):
    """Print a debug message only when DEBUG_MODE is on."""
    if not DEBUG_MODE:
        return
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    if data is None:
        print(f"{color}[DBG {ts}] {label}{Style.RESET_ALL}")
    else:
        print(f"{color}[DBG {ts}] {label}{Style.RESET_ALL}")
        if isinstance(data, (bytes, bytearray)):
            hex_str = data.hex()
            for i in range(0, len(hex_str), 64):
                print(f"  {Fore.CYAN}{hex_str[i:i+64]}{Style.RESET_ALL}")
        elif isinstance(data, dict):
            for k, v in data.items():
                print(f"  {Fore.CYAN}[{k}] => {repr(v)[:120]}{Style.RESET_ALL}")
        else:
            print(f"  {Fore.CYAN}{repr(data)[:200]}{Style.RESET_ALL}")


HERO_ID_MAP = {
    1: "Miya", 2: "Balmond", 3: "Saber", 4: "Alice", 5: "Nana", 6: "Tigreal", 7: "Alucard", 8: "Karina", 9: "Akai",
    10: "Franco", 11: "Bane", 12: "Bruno", 13: "Clint", 14: "Rafaela", 15: "Eudora", 16: "Zilong", 17: "Fanny",
    18: "Layla", 19: "Minotaur", 20: "Lolita", 21: "Hayabusa", 22: "Freya", 23: "Gord", 24: "Natalia", 25: "Kagura",
    26: "Chou", 27: "Sun", 28: "Alpha", 29: "Ruby", 30: "Yi Sun-shin", 31: "Moskov", 32: "Johnson", 33: "Cyclops",
    34: "Estes", 35: "Hilda", 36: "Aurora", 37: "Lapu-Lapu", 38: "Vexana", 39: "Roger", 40: "Karrie", 41: "Gatotkaca",
    42: "Harley", 43: "Irithel", 44: "Grock", 45: "Argus", 46: "Odette", 47: "Lancelot", 48: "Diggie", 49: "Hylos",
    50: "Zhask", 51: "Helcurt", 52: "Pharsa", 53: "Lesley", 54: "Jawhead", 55: "Angela", 56: "Gusion", 57: "Valir",
    58: "Martis", 59: "Uranus", 60: "Hanabi", 61: "Chang'e", 62: "Kaja", 63: "Selena", 64: "Aldous", 65: "Claude",
    66: "Vale", 67: "Leomord", 68: "Lunox", 69: "Hanzo", 70: "Belerick", 71: "Kimmy", 72: "Thamuz", 73: "Harith",
    74: "Minsitthar", 75: "Kadita", 76: "Faramis", 77: "Badang", 78: "Khufra", 79: "Granger", 80: "Guinevere",
    81: "Esmeralda", 82: "Terizla", 83: "X.Borg", 84: "Ling", 85: "Dyrroth", 86: "Lylia", 87: "Baxia", 88: "Masha",
    89: "Wanwan", 90: "Silvanna", 91: "Cecilion", 92: "Carmilla", 93: "Atlas", 94: "Popol and Kupa", 95: "Yu Zhong",
    96: "Luo Yi", 97: "Benedetta", 98: "Khaleed", 99: "Barats", 100: "Brody", 101: "Yve", 102: "Mathilda",
    103: "Paquito", 104: "Gloo", 105: "Beatrix", 106: "Phoveus", 107: "Natan", 108: "Aulus", 109: "Aamon",
    110: "Valentina", 111: "Edith", 112: "Floryn", 113: "Yin", 114: "Melissa", 115: "Xavier", 116: "Julian",
    117: "Fredrinn", 118: "Joy", 119: "Novaria", 120: "Arlott", 121: "Ixia", 122: "Nolan", 123: "Cici",
    124: "Chip", 125: "Zhuxin", 126: "Suyou", 127: "Lukas", 128: "Kalea", 129: "Zetian", 130: "Obsidia"
}

# ── SKIN DATABASE ────────────────────────────────────────────────────
import json as _json
_SKIN_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skin_db.json')
try:
    with open(_SKIN_DB_PATH, 'r', encoding='utf-8') as _f:
        _raw = _f.read().strip()
        if not _raw.startswith('{'):
            _raw = '{' + _raw
        SKIN_DB = _json.loads(_raw)
except Exception:
    SKIN_DB = {}

SKIN_TIER_LABELS = {
    'common':      'Common', 'exceptional': 'Exceptional', 'deluxe':      'Deluxe',
    'exquisite':   'Exquisite', 'grand':       'Grand', 'supreme':     'Supreme',
    'unknown':     'Unknown',
}

def get_skin_tier(skin_id):
    tier = SKIN_DB.get(str(skin_id))
    if not tier:
        return None
    return SKIN_TIER_LABELS.get(tier, tier.capitalize())


def get_hero_history(tag_91):
    return [HERO_ID_MAP.get(hid, f"Unknown({hid})") for hid in reversed(tag_91)]


def map_collector_point(point: int) -> str:
    if point < 1000:
        return "No Tier"
    tiers = [
        (1000, 4000, "Amateur Collector"), (4000, 10000, "Junior Collector"),
        (10000, 22000, "Seasoned Collector"), (22000, 44000, "Expert Collector"),
        (44000, 84000, "Renowned Collector"), (84000, 160000, "Exalted Collector"),
        (160000, 280000, "Mega Collector"), (280000, float('inf'), "World Collector"),
    ]
    for min_p, max_p, name in tiers:
        if min_p <= point < max_p:
            if name == "World Collector":
                return name
            per_level = (max_p - min_p) / 5
            level = int((point - min_p) // per_level)
            roman = ["V", "IV", "III", "II", "I"][level]
            return f"{name} {roman}"
    return "Unknown"


def map_rank(p):
    RANK_DEFINITIONS = [
        {"min": 0,   "max": 4,   "rank": "Warrior III"}, {"min": 5,   "max": 9,   "rank": "Warrior II"},
        {"min": 10,  "max": 14,  "rank": "Warrior I"}, {"min": 15,  "max": 19,  "rank": "Elite IV"},
        {"min": 20,  "max": 24,  "rank": "Elite III"}, {"min": 25,  "max": 29,  "rank": "Elite II"},
        {"min": 30,  "max": 34,  "rank": "Elite I"}, {"min": 35,  "max": 39,  "rank": "Master IV"},
        {"min": 40,  "max": 44,  "rank": "Master III"}, {"min": 45,  "max": 49,  "rank": "Master II"},
        {"min": 50,  "max": 54,  "rank": "Master I"}, {"min": 55,  "max": 59,  "rank": "Grandmaster IV"},
        {"min": 60,  "max": 64,  "rank": "Grandmaster III"}, {"min": 65,  "max": 69,  "rank": "Grandmaster II"},
        {"min": 70,  "max": 74,  "rank": "Grandmaster I"}, {"min": 75,  "max": 81,  "rank": "Epic IV"},
        {"min": 82,  "max": 88,  "rank": "Epic III"}, {"min": 89,  "max": 95,  "rank": "Epic II"},
        {"min": 96,  "max": 107, "rank": "Epic I"}, {"min": 108, "max": 114, "rank": "Legend IV"},
        {"min": 115, "max": 121, "rank": "Legend III"}, {"min": 122, "max": 128, "rank": "Legend II"},
        {"min": 129, "max": 135, "rank": "Legend I"},
        {"min": 136, "max": 160, "rank": lambda p: f"Mythic {p - 135}"},
        {"min": 161, "max": 195, "rank": lambda p: f"Mythical Honor {p - 135}"},
        {"min": 196, "max": 235, "rank": lambda p: f"Mythical Glory {p - 157}"},
        {"min": 236, "max": 999, "rank": lambda p: f"Mythical Immortal {p - 157}"},
    ]
    for entry in RANK_DEFINITIONS:
        if entry["min"] <= p <= entry["max"]:
            rank = entry["rank"]
            return rank(p) if callable(rank) else rank
    return "Unknown"


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class SdpDataType(Enum):
    INTEGER_POSITIVE = 0
    INTEGER_NEGATIVE = 1
    FLOAT = 2
    DOUBLE = 3
    STRING = 4
    LIST = 5
    DICT = 6
    STRUCT_BEGIN = 7
    STRUCT_END = 8


class SdpException(Exception):
    def __init__(self, message):
        self.message = message
        super().__init__(self.message)


class SdpStruct(dict):
    def __init__(self, data=None):
        super().__init__()
        self.data = b''
        self.offset = 0
        if isinstance(data, bytes):
            self.data = data
            self.offset = 0
            self._unpack_from_binary()
        elif data is not None:
            super().update(data)
            self._pack_to_binary()

    def _pack_to_binary(self):
        self.data = bytes([SdpDataType.STRUCT_BEGIN.value << 4])
        for tag, value in sorted(self.items()):
            self._pack(tag, value)
        self.data += bytes([SdpDataType.STRUCT_END.value << 4])

    def _unpack_from_binary(self):
        if not self.data:
            return
        if self.data[0] >> 4 == SdpDataType.STRUCT_BEGIN.value:
            self.offset = 1
        while self.offset < len(self.data):
            tag, value = self._unpack()
            if isinstance(value, SdpDataType) and value == SdpDataType.STRUCT_END:
                break
            self[tag] = value

    def _write_number(self, value: int) -> bytes:
        result = bytearray()
        while value >= 0x80:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)

    def _read_number(self) -> int:
        n = 1
        val = self.data[self.offset] & 0x7F
        while self.data[self.offset + n - 1] >= 0x80:
            val |= (self.data[self.offset + n] & 0x7F) << (7 * n)
            n += 1
        self.offset += n
        return val

    def _pack_header(self, tag: int, data_type: SdpDataType) -> None:
        if tag < 15:
            self.data += bytes([(data_type.value << 4) | tag])
        else:
            self.data += bytes([(data_type.value << 4) | 15])
            self.data += self._write_number(tag)

    def _pack(self, tag: int, value: Any) -> None:
        if isinstance(value, bool):
            self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
            self.data += self._write_number(1 if value else 0)
        elif isinstance(value, int):
            if value < 0:
                self._pack_header(tag, SdpDataType.INTEGER_NEGATIVE)
                self.data += self._write_number(-value)
            else:
                self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
                self.data += self._write_number(value)
        elif isinstance(value, float):
            self._pack_header(tag, SdpDataType.DOUBLE)
            packed = struct.pack("<d", value)
            self.data += self._write_number(len(packed))
            self.data += packed
        elif isinstance(value, str) or isinstance(value, bytes):
            self._pack_header(tag, SdpDataType.STRING)
            encoded = value.encode('utf-8') if isinstance(value, str) else value
            self.data += self._write_number(len(encoded))
            self.data += encoded
        elif isinstance(value, list):
            self._pack_header(tag, SdpDataType.LIST)
            self.data += self._write_number(len(value))
            for item in value:
                self._pack(0, item)
        elif isinstance(value, dict):
            if isinstance(value, SdpStruct):
                self._pack_header(tag, SdpDataType.STRUCT_BEGIN)
                for k, v in sorted(value.items()):
                    self._pack(k, v)
                self.data += bytes([SdpDataType.STRUCT_END.value << 4])
            else:
                self._pack_header(tag, SdpDataType.DICT)
                self.data += self._write_number(len(value))
                for k, v in sorted(value.items()):
                    self._pack(0, k)
                    self._pack(0, v)
        else:
            raise SdpException(f"Unsupported type: {type(value)}")

    def _unpack(self) -> Tuple[int, Any]:
        try:
            if self.offset >= len(self.data):
                return 0, None
            header = self.data[self.offset]
            tag = header & 0xF
            data_type = SdpDataType(header >> 4)
            self.offset += 1
            if tag == 15:
                tag = self._read_number()
            if data_type == SdpDataType.INTEGER_POSITIVE:
                value = self._read_number()
                return tag, value
            elif data_type == SdpDataType.INTEGER_NEGATIVE:
                value = -self._read_number()
                return tag, value
            elif data_type == SdpDataType.FLOAT:
                value = self._read_number().to_bytes(4, 'little')
                value = struct.unpack("<f", value)[0]
                return tag, value
            elif data_type == SdpDataType.DOUBLE:
                value = self._read_number().to_bytes(8, 'little')
                value = struct.unpack("<d", value)[0]
                return tag, value
            elif data_type == SdpDataType.STRING:
                length = self._read_number()
                try:
                    value = self.data[self.offset:self.offset+length].decode('utf-8')
                except UnicodeDecodeError:
                    value = self.data[self.offset:self.offset+length]
                self.offset += length
                return tag, value
            elif data_type == SdpDataType.LIST:
                length = self._read_number()
                value = []
                for _ in range(length):
                    _, item = self._unpack()
                    value.append(item)
                return tag, value
            elif data_type == SdpDataType.DICT:
                length = self._read_number()
                value = {}
                for _ in range(length):
                    _, k = self._unpack()
                    _, v = self._unpack()
                    value[k] = v
                return tag, value
            elif data_type == SdpDataType.STRUCT_BEGIN:
                struct_data = {}
                while True:
                    sub_tag, sub_value = self._unpack()
                    if isinstance(sub_value, SdpDataType) and sub_value == SdpDataType.STRUCT_END:
                        break
                    struct_data[sub_tag] = sub_value
                return tag, SdpStruct(struct_data)
            elif data_type == SdpDataType.STRUCT_END:
                return tag, SdpDataType.STRUCT_END
            else:
                raise SdpException(f"Unknown data type: F")
        except Exception as e:
            raise SdpException(f"Error unpacking data: F")

    def __repr__(self):
        return f"SdpStruct({dict(self)})"

    def copy(self):
        return SdpStruct(super().copy())

    def update(self, other):
        if isinstance(other, SdpStruct):
            super().update(other)
        else:
            super().update(other)
        self._pack_to_binary()


VERBOSE_MODE = False

DEVICE_IDS = [
    'and_cd9e459ea708a948d5c2f5a6ca8838cf648efdbc9a8c3ce703fa556d-34a4-4cde-a061-34938d08a26e',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfb0128abe9641e3b40eb5c04c-8454-4afa-9cce-6214563d4100',
    'and_cd9e459ea708a948d5c2f5a6ca8838cffe70db6eb86cdceea5a6fff7-4ae8-4b70-94ba-9d1a3b0e19fa',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf4504f1fc6e0437de4e9e5d3a-714d-4c20-9779-f5041dac458d',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf0ab2a698aa9e3fc1acec02f5-e7b1-47a8-b2b3-70a8142bf069',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfc5ce4cdbae1ec0ae9b71057b-8a99-4598-b14d-0a34328370f2',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfd678b623a6fecea12d8002d1-1852-410f-95f2-508f77082797',
    'and_cd9e459ea708a948d5c2f5a6ca8838cffaab9da29ab8b9bad1d847a8-a58b-4946-ad36-90c5efcc846d',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfaa81f43ff4c81ebbf6494ba6-9af1-4ce3-8084-ef02f7947339',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfcf4bb62efc76f42ae9c7403f-8f51-44d9-9ef6-73bc16783d47',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf1acbc0b1c386d5ab5a586f56-a5c9-4a3f-81b0-6aede6f13f51',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfb69ccb7995936faf64aa7753-5784-488c-ad35-2ff07c45d113',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfed2b8ddfcb9f264beff5e560-a618-46e0-8454-0a86107b0a44',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf4cd9ab838cabfddb54094c88-ca8b-49ff-be2b-7a60b4938c4a',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfdcf62e2f77f0a79c82ef81e1-e83a-4123-a9f1-aa5511732e30',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfab1cda31a52ef34a498095ab-0d32-4957-b367-83da104988e8',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfdefba8f6cfaa7ca122c9ac1d-44b7-4437-b043-a16ad61319c8',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfc9f5bb6cd4f41b4888c7d3f0-78ae-4f2e-bf38-e88222494a61',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfddc87dd5d04788a521045ab0-b515-417b-bfed-49031b61cce7',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf0c3dacabbda1aa88bdaad4a7-074d-445b-a11c-4558799ecb49',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf5b36f17ed2ffef8bb7840255-ee08-4c5b-ab84-f24b41659c7b',
    'and_cd9e459ea708a948d5c2f5a6ca8838cff1dd5c3c648dff0e1d90a1f2-06f1-4452-aee0-4bf1ea3cc7f1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfd17dbb7b579bed9200fc7247-bc28-40d1-b1d9-b7c1bc6cbaf7',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfaaefe10c94821f622115e2b9-2747-463c-8ba0-3056b91c02e1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfbadadd2f9f8fbbd1ac9820ad-0a63-4f58-8949-0fd627d90843',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfbd708dff09aa6eb22532efcd-7da7-4973-a4d9-573e08e30215',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf8aedcceeca4c594b0eca8f8a-fd5b-453b-a547-196d4dfb760c',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfc38bbba7b6596c6c913fdf3c-ac67-4639-a0b2-7db2ee0ce78c',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf9e1c75cdc5ef716c0770c2dd-6a39-4ff4-a3dd-c509f0c83ec4',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf1cfda4e12761ad293e3290af-edf1-4b51-9425-5a729befc45b',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf5c27dacbea2778e39470fcfe-7162-470d-ae07-f55a5966126e',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfd0dfa641d3fee74a0efa3a15-3fa2-4379-9a07-38f06f2e9665',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfda05b8e143d74dea9c36979d-1ec1-49aa-b27e-6533294698fe',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfbf3f4aaa3b6e93e1f2900963-a8f3-42f6-b879-3ed2c6ec6791',
    'and_cd9e459ea708a948d5c2f5a6ca8838cffb6b76dcdbfdc3aeace66777-27dd-4a14-9528-e79074e141d1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfb1ede1eedd714e0bdc7253c7-8f8f-4965-a54a-a288556495b1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfc426eadb1dfe5e0efd28bc96-5495-4230-9af7-e48279a1acd0',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfbcf5d57d9b5f5eb83e0758a9-e5fe-4f8e-a78c-00f0cc570e10',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf9f4f3b8ae33aff7f9bc369b5-21e4-4c49-953a-3fad484afd3b',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfafdfbb4f2beddbe2b6a19052-29a7-40c2-b283-6cab470f9464',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf5c573cfe290ed5e0102c5809-229f-4c65-8ef9-fc3141b8e366',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfc8c7ad8bd440cd943c41ea5d-d764-4810-a100-9e81ef987fe1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfa187aefddf4d8afab77f4fbc-c0a5-4997-a564-a135927ea32d',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf4a277ae6830efda232a3f4cd-aea3-439d-a011-a9ff787e2a9c',
    'and_cd9e459ea708a948d5c2f5a6ca8838cffac0ab6891fedafbc2c9afa9-b894-4f94-b6ba-eda5f48586eb',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf4653817dea00002f7a761558-acf5-4530-a655-d51afa6727e1',
    'and_cd9e459ea708a948d5c2f5a6ca8838cfeb1f0e58be93f3eafa27ab64-aa61-4deb-a4d2-342e6e286950',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf8de3cc5cba42b12f2dca3321-0334-484e-a5a5-92736044113b',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf0cba8c801fc14a4d67937b8e-98b9-4ce3-b5f8-bb3f73f710e8',
    'and_cd9e459ea708a948d5c2f5a6ca8838cf0e38cd004f712ed03ec74839-4072-4b54-aac8-bfc92510017d',
    'and_cd9e459ea708a948d5c2f5a6ca8838cffeb3383abb7cef8bda989e33-a6f6-465f-8c26-f3cacbd17149',
]

DEVICE_MODELS = [
    'Xiaomi:23049PCD8G', 'Xiaomi:2201123G', 'Xiaomi:22011211C', 'Xiaomi:2211133C', 'Xiaomi:23078PND5G', 'Xiaomi:22101316G',
    'Xiaomi:Redmi Note 12', 'Xiaomi:Redmi Note 12 Pro', 'Xiaomi:Redmi Note 11', 'Xiaomi:Redmi 12C', 'Xiaomi:Redmi 10', 'Xiaomi:Mi 11',
    'Xiaomi:Mi 11 Ultra', 'Xiaomi:23013RK75G', 'Xiaomi:2304FPN6DG', 'Xiaomi:23054RA19I', 'Xiaomi:22071219CG', 'Xiaomi:2206123SC',
]


def setup_logger():
    logger = logging.getLogger('ML')
    logger.setLevel(logging.ERROR)
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter('[ML] %(message)s'))
    logger.addHandler(handler)
    return logger


logger = setup_logger()


def load_device_ids():
    if not DEVICE_IDS:
        return ['ios_D08FE22A-7074-4DEB-BC67-78EEA4FD11B6_1714741163095700']
    return DEVICE_IDS.copy()


def load_device_models():
    if not DEVICE_MODELS:
        return ['Xiaomi:Redmi Note 12']
    return DEVICE_MODELS.copy()


def remove_failed_device_id(failed_device_id):
    global DEVICE_IDS
    if failed_device_id in DEVICE_IDS:
        DEVICE_IDS.remove(failed_device_id)
        return True
    else:
        return False


AES_KEY = bytes.fromhex('f5a193d50ade553e9835595f5cd75ddd')
AES_IV = b'\x00' * 16


class BaseConnection:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.sequence = 1
        self.socket = None
        self.queue_data = b''

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.cleanup()

    def connect(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.connect((self.host, self.port))
        self.socket.settimeout(2)

    def cleanup(self):
        if self.socket:
            self.socket.close()
            self.sequence = 1
            self.socket = None

    def send_data(self, id, sdp):
        packet = SdpStruct({0: id, 1: self.sequence, 5: sdp.data}).data
        buf = zstd.compress(packet)
        flags = (len(buf) + 4) | (16 << 24)
        buf = flags.to_bytes(4, 'big') + buf
        dbg(f"SEND  packet_id={id}  seq={self.sequence}  payload_bytes={len(sdp.data)}  compressed={len(buf)}")
        dbg(f"      SDP fields", dict(sdp))
        self.socket.send(buf)
        self.sequence += 1

    def recv_data(self):
        try:
            while len(self.queue_data) < 4:
                data = self.socket.recv(4096)
                if not data:
                    return None, None
                self.queue_data += data
            flags = int.from_bytes(self.queue_data[:4], 'big')
            size = flags & 0xFFFFFF
            compression_type = flags >> 24
            self.last_header_size = size
            while len(self.queue_data) < size:
                data = self.socket.recv(4096)
                if not data:
                    return None, None
                self.queue_data += data
            data = self.queue_data[4:size]
            self.queue_data = self.queue_data[size:]
            if compression_type == 1:
                data = zlib.decompress(data)
            elif compression_type == 16:
                data = zstd.decompress(data)
            elif compression_type == 2:
                cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=AES_IV)
                if len(data) % 16 != 0:
                    data = cipher.decrypt(data[:-1])
                else:
                    data = cipher.decrypt(data)
                data = data.rstrip(b'\x00')
            elif compression_type == 3:
                cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=AES_IV)
                if len(data) % 16 != 0:
                    data = cipher.decrypt(data[:-1])
                else:
                    data = cipher.decrypt(data)
                data = data.rstrip(b'\x00')
                data = zlib.decompress(data)
            elif compression_type == 18:
                cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=AES_IV)
                if len(data) % 16 != 0:
                    decrypted_data = cipher.decrypt(data[:-1])
                else:
                    decrypted_data = cipher.decrypt(data)
                data = zstd.decompress(decrypted_data.rstrip(b'\x00'))
            result = SdpStruct(data)
            id = result[0]
            if id is None:
                dbg("RECV  id=None — dropped")
                return None, None
            res = result.get(6, None)
            if not res or not isinstance(res, bytes):
                res = result.get(5, None)
                if not res or not isinstance(res, bytes):
                    dbg(f"RECV  id={id}  body=<empty>", color=Fore.YELLOW)
                    return id, None
            parsed_res = SdpStruct(res)
            dbg(f"RECV  id={id}  body_bytes={len(res)}  compression_type={compression_type}", color=Fore.CYAN)
            dbg(f"      SDP fields", dict(parsed_res), color=Fore.CYAN)
            return id, parsed_res
        except socket.timeout:
            return -1, None
        except Exception as e:
            return None, None


class GameConnection(BaseConnection):
    def __init__(self, device_id, device_model=None):
        super().__init__('login.ml.youngjoygame.com', 30021)
        self.device_id = device_id
        self.device_model = device_model or "Xiaomi:Redmi Note 12"
        parts = self.device_id.split('_')
        if len(parts) >= 2:
            device_info = parts[1]
            if len(parts) >= 3 and len(device_info) < 32:
                device_info = device_info + "_" + parts[2]
            if len(device_info) >= 32:
                self.imei_md5 = device_info[:32]
                if len(device_info) >= 48:
                    self.android_id = device_info[32:48]
                    if len(device_info) > 48:
                        self.advertising_id = device_info[48:]
                    else:
                        self.advertising_id = ""
                else:
                    self.android_id = ""
                    self.advertising_id = ""
            else:
                self.imei_md5 = device_info
                self.android_id = ""
                self.advertising_id = ""
        else:
            self.imei_md5 = device_id
            self.android_id = ""
            self.advertising_id = ""
        self.channel = 'and_usa'
        self.client_version = '2.2.23.1235.1'
        self.account_id = 0
        self.session_key = ''
        self.zone_id = 0
        self.game_server_host = ''
        self.game_server_port = 0
        self.creation_ts = 0

    def login_to_login_server(self):
        if self.host != 'login.ml.youngjoygame.com' or self.port != 30021:
            self.cleanup()
            self.host = 'login.ml.youngjoygame.com'
            self.port = 30021
            self.connect()
        dbg(f"LOGIN SERVER → sending packet 1  device_id={self.device_id[:30]}...")
        self.send_data(1, SdpStruct({
            0: self.device_id,
            1: f'gps_adid={self.advertising_id}&android_id={self.android_id}&device_unique_id={self.imei_md5}',
            2: self.client_version,
            3: self.channel,
            4: 'en'
        }))
        id, res = self.recv_data()
        dbg(f"LOGIN SERVER ← response id={id}")
        if id == 2 and res:
            self.account_id = res.get(0)
            self.session_key = res[1]
            self.zone_id = res[2][0]
            self.creation_ts = res.get(19, 0)
            dbg(f"LOGIN OK  account_id={self.account_id}  zone_id={self.zone_id}  session_key={str(self.session_key)[:20]}...  creation_ts={self.creation_ts}", color=Fore.GREEN)
            return True
        else:
            dbg(f"LOGIN FAILED  id={id}  res={res}", color=Fore.RED)
            return False

    def get_game_server(self):
        dbg(f"GAME SERVER → sending packet 5  account_id={self.account_id}")
        self.send_data(5, SdpStruct({
            0: self.account_id,
            1: self.session_key,
            2: self.client_version,
            5: self.zone_id,
            6: self.channel
        }))
        id, res = self.recv_data()
        dbg(f"GAME SERVER ← response id={id}")
        if id == 6 and res:
            game_server = res[1]
            self.game_server_host, self.game_server_port = game_server.split(':')
            self.game_server_port = int(self.game_server_port)
            dbg(f"GAME SERVER OK  host={self.game_server_host}  port={self.game_server_port}", color=Fore.GREEN)
            return True
        else:
            dbg(f"GAME SERVER FAILED  id={id}", color=Fore.RED)
            return False

    def connect_to_game_server(self):
        self.cleanup()
        self.host = self.game_server_host
        self.port = self.game_server_port
        self.connect()
        dbg(f"GAME CONN → sending handshake 10001 + 10101  account_id={self.account_id}  zone_id={self.zone_id}")
        self.send_data(10001, SdpStruct({
            0: self.account_id,
            1: self.session_key,
            2: self.zone_id,
            4: self.client_version,
            13: self.channel,
            15: self.device_id
        }))
        self.send_data(10101, SdpStruct({0: 0, 2: 2}))
        while True:
            id, res = self.recv_data()
            if id is None:
                dbg("GAME CONN ← id=None  aborting", color=Fore.RED)
                return False
            elif id == 10002:
                dbg("GAME CONN ← 10002  connected OK", color=Fore.GREEN)
                return True
            elif id == -1:
                dbg("GAME CONN ← timeout", color=Fore.RED)
                return False
            else:
                dbg(f"GAME CONN ← unexpected id={id}  (waiting for 10002...)", color=Fore.YELLOW)
        return False

    def lookup_player(self, search_value, search_type="id", server_filter=None):
        if search_type == "id":
            lookup_data = SdpStruct({1: int(search_value)})
        else:
            lookup_data = SdpStruct({0: str(search_value).strip()})
        dbg(f"LOOKUP → packet 11153  type={search_type}  value={search_value}  server_filter={server_filter}")
        self.send_data(11153, lookup_data)
        id_20001_count = 0
        while True:
            id, res = self.recv_data()
            if id is None:
                dbg("LOOKUP ← id=None", color=Fore.RED)
                return None
            elif id == -1:
                dbg("LOOKUP ← timeout", color=Fore.RED)
                return None
            elif id == 11154:
                dbg(f"LOOKUP ← 11154  RESULT RECEIVED", color=Fore.GREEN)
                if search_type == "nickname" and server_filter is not None:
                    filtered_result = self.filter_by_server(res, server_filter)
                    dbg(f"LOOKUP filter_by_server={server_filter}  matched={filtered_result is not None}", color=Fore.GREEN)
                    return filtered_result
                else:
                    return res
            elif id == 20001:
                id_20001_count += 1
                dbg(f"LOOKUP ← 20001  (interim/keep-alive #{id_20001_count}  header_size={self.last_header_size})", color=Fore.YELLOW)
                if self.last_header_size < 100 and id_20001_count >= 2:
                    dbg("LOOKUP ← 20001 x2 small  → player not found", color=Fore.RED)
                    return None
            else:
                dbg(f"LOOKUP ← unexpected id={id}", color=Fore.YELLOW)

    def get_role_info(self, role_id, zone_id):
        try:
            dbg(f'ROLE INFO -> packet 10128  role_id={role_id}  zone_id={zone_id}')
            self.send_data(10128, SdpStruct({1: int(role_id), 2: int(zone_id)}))
            best_res = None
            for _ in range(30):
                id, res = self.recv_data()
                if id is None:
                    dbg('ROLE INFO <- connection closed', color=Fore.RED)
                    break
                elif id == -1:
                    dbg('ROLE INFO <- socket timeout', color=Fore.YELLOW)
                    break
                elif id == 20001:
                    dbg(f'ROLE INFO <- 20001 keep-alive — skipping', color=Fore.YELLOW)
                    continue
                elif id == 10129:
                    dbg(f'ROLE INFO <- 10129  raw_fields={dict(res) if res else {}}', color=Fore.GREEN)
                    if res is None:
                        continue
                    if best_res is None:
                        best_res = res
                    if res.get(9, 0) > 0:
                        return res
                    continue
                else:
                    dbg(f'ROLE INFO <- id={id} (unexpected, skipping)', color=Fore.YELLOW)
                    continue
            if best_res is not None:
                dbg(f'ROLE INFO <- returning best response', color=Fore.GREEN)
                return best_res
            dbg('ROLE INFO <- no response received', color=Fore.RED)
            return None
        except Exception as e:
            dbg(f'ROLE INFO error: {e}', color=Fore.RED)
            return None

    def get_skin_role_info(self, role_id, zone_id, max_retries=3):
        for attempt in range(max_retries):
            try:
                dbg(f'SKIN ROLE INFO -> packet 10143  role_id={role_id}  zone_id={zone_id}')
                self.send_data(10143, SdpStruct({0: int(role_id), 1: int(zone_id)}))
                timeout_count = 0
                max_timeouts = 3
                while timeout_count < max_timeouts:
                    pid, res = self.recv_data()
                    if pid is None:
                        break
                    elif pid == -1:
                        timeout_count += 1
                    elif pid == 10144:
                        dbg(f'SKIN ROLE INFO <- 10144  tags={list(dict(res).keys())[:20] if res else []}', color=Fore.GREEN)
                        return res
                    elif pid == 20001:
                        continue
                    else:
                        continue
                if attempt < max_retries - 1:
                    pass
            except Exception as e:
                dbg(f'SKIN ROLE INFO error: {e}', color=Fore.RED)
                if attempt < max_retries - 1:
                    pass
        return None

    def get_v2l_status(self, role_id, zone_id, max_retries=2):
        for attempt in range(max_retries):
            try:
                dbg(f'V2L STATUS -> packet 10208  role_id={role_id}  zone_id={zone_id}')
                self.send_data(10208, SdpStruct({0: int(role_id), 1: int(zone_id)}))
                timeout_count = 0
                max_timeouts = 2
                while timeout_count < max_timeouts:
                    pid, res = self.recv_data()
                    if pid is None:
                        break
                    elif pid == -1:
                        timeout_count += 1
                    elif pid == 10208:
                        dbg(f'V2L STATUS <- 10208  tags={list(dict(res).keys())[:20] if res else []}', color=Fore.GREEN)
                        if res:
                            return {"_source": 10208, "_data": dict(res)}
                    elif pid == 20001:
                        continue
                    else:
                        continue
                dbg(f'V2L STATUS -> packet 10145 (fallback)  role_id={role_id}  zone_id={zone_id}')
                self.send_data(10145, SdpStruct({0: int(role_id), 1: int(zone_id)}))
                timeout_count = 0
                while timeout_count < max_timeouts:
                    pid, res = self.recv_data()
                    if pid is None:
                        break
                    elif pid == -1:
                        timeout_count += 1
                    elif pid in (10146, 10160):
                        dbg(f'V2L STATUS <- {pid}  tags={list(dict(res).keys())[:20] if res else []}', color=Fore.GREEN)
                        if res:
                            return {"_source": pid, "_data": dict(res)}
                    elif pid == 20001:
                        continue
                    else:
                        continue
            except Exception as e:
                dbg(f'V2L STATUS error: {e}', color=Fore.RED)
        return None

    def filter_by_server(self, result, target_server):
        if not result or not result.get(0):
            return None
        players_list = result[0]
        for player in players_list:
            if isinstance(player, dict):
                player_server = player.get(1)
                if player_server == target_server:
                    filtered_result = {0: [player]}
                    return filtered_result
        return None

    def __enter__(self):
        super().__enter__()
        if not self.login_to_login_server():
            raise ConnectionError("LOGIN_FAILED")
        if not self.get_game_server():
            raise ConnectionError("SERVER_SELECTION_FAILED")
        return self


def format_timestamp(timestamp):
    try:
        utc_dt = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
        pht_dt = utc_dt + datetime.timedelta(hours=8)
        pht_date_str = pht_dt.strftime("%Y-%m-%d %H:%M")
        now_pht = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=8)
        delta = pht_dt - now_pht
        total_seconds = int(delta.total_seconds())
        if total_seconds >= 0:
            days    = total_seconds // 86400
            hours   = (total_seconds % 86400) // 3600
            minutes = (total_seconds % 3600) // 60
            rel_str = f"(in {days}d {hours}h {minutes}m)"
        else:
            total_seconds = abs(total_seconds)
            days    = total_seconds // 86400
            hours   = (total_seconds % 86400) // 3600
            minutes = (total_seconds % 3600) // 60
            rel_str = f"({days}d {hours}h {minutes}m ago)"
        return f"{pht_date_str} {rel_str} PHT"
    except:
        return "Invalid timestamp"


def format_timestamp_full(timestamp):
    try:
        utc_dt = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
        pht_dt = utc_dt + datetime.timedelta(hours=8)
        return pht_dt.strftime("%Y-%m-%d %H:%M:%S")
    except:
        return "Invalid timestamp"


def parse_skin_counts(tag_118):
    if not tag_118 or not isinstance(tag_118, dict):
        return {}
    skin_data = None
    for k in (4, '4'):
        v = tag_118.get(k)
        if isinstance(v, dict) and v:
            skin_data = v
            break
    if skin_data is None:
        skin_data = tag_118
    if not isinstance(skin_data, dict):
        return {}
    skin_types = {6: "Supreme Skins", 5: "Grand Skins", 4: "Exquisite Skins",
                  3: "Deluxe Skins", 2: "Exceptional Skins", 1: "Common Skins"}
    skin_counts = {}
    for skin_id, count in skin_data.items():
        try:
            skin_id_int = int(skin_id)
        except (ValueError, TypeError):
            continue
        if skin_id_int in skin_types:
            skin_counts[skin_types[skin_id_int]] = count
    return skin_counts


def extract_player_data(result, role_info=None, creation_ts=0, v2l_data=None):
    if not result or not result[0] or len(result[0]) == 0:
        return None
    try:
        player_data = result[0][0]
        nickname = player_data.get(2, "Unknown")
        player_id = player_data.get(0, "Unknown")
        server = player_data.get(1, "Unknown")
        level = player_data.get(3, "Unknown")
        skin = player_data.get(83, "Unknown")
        hero_count  = player_data.get(4, 0)
        matches     = player_data.get(17, 0)
        rating_score   = player_data.get(9, 0)
        if role_info:
            hero_count = role_info.get(9, hero_count)
            matches    = role_info.get(22, matches)
        location = "NOT FOUND"
        location_data = player_data.get(71, None)
        if location_data and isinstance(location_data, list) and len(location_data) >= 2:
            location = ", ".join(location_data)
        last_login = player_data.get(5, 0)
        last_login_formatted = format_timestamp(last_login)
        last_login_country = player_data.get(87, "Unknown")
        create_account_country = player_data.get(97, "Unknown")
        squad_icon = player_data.get(31, "")
        squad_name = player_data.get(30, "").replace("`", "").strip()
        squad = f"{squad_icon} {squad_name}".strip() if squad_name else "—"
        squad_id = 0
        if role_info and isinstance(role_info, dict):
            squad_id = role_info.get(34, 0)
        if not squad_id:
            squad_id = player_data.get(34, player_data.get(28, 0))
        _squad_fullname = ""
        if role_info and isinstance(role_info, dict):
            _squad_fullname = role_info.get(17, "") or ""
        if not _squad_fullname:
            _squad_fullname = player_data.get(30, "").replace("`", "").strip()
        if squad_id:
            squad_id_display = f"Squad ID: {squad_id}"
        else:
            squad_id_display = "N/A"

        tag_95 = player_data.get(95)
        tag_8 = player_data.get(8)
        high_rank = map_rank(tag_95) if tag_95 is not None else "Unknown"
        current_rank = map_rank(tag_8) if tag_8 is not None else "Unknown"
        achievement_points = player_data.get(7, 0)
        tag_136 = player_data.get(136, {})
        collector_point = tag_136.get(9, 0) if isinstance(tag_136, dict) else 0
        collector_rank = tag_136.get(10, 0) if isinstance(tag_136, dict) else 0
        collector_tier = map_collector_point(collector_point)
        tag_91 = player_data.get(91, [])
        hero_history = get_hero_history(tag_91) if tag_91 else ["Private / Not Available"]

        v2l_status = "N/A"
        if v2l_data and isinstance(v2l_data, dict):
            source = v2l_data.get("_source", 0)
            data = v2l_data.get("_data", {})
            if source == 10208:
                for _tag in (10, 11):
                    _v = data.get(_tag)
                    if _v is not None:
                        try:
                            val = int(_v)
                            v2l_status = "Enabled" if val > 0 else "Disabled"
                            break
                        except (ValueError, TypeError):
                            pass
            else:
                for _tag in (0, 2, 3, 5):
                    _v = data.get(_tag)
                    if _v is not None:
                        try:
                            val = int(_v)
                            v2l_status = "Enabled" if val > 0 else "Disabled"
                            break
                        except (ValueError, TypeError):
                            pass

        followers = 0
        if role_info and isinstance(role_info, dict):
            followers = role_info.get(23, 0)
        if not followers:
            followers = player_data.get(15, 0)

        popularity = player_data.get(14, 0)
        bio = player_data.get(24, "").strip() if isinstance(player_data.get(24), str) else ""

        likes = 0
        if role_info and isinstance(role_info, dict):
            likes = role_info.get(24, 0)
        if not likes:
            likes = player_data.get(61, 0)

        credits_score = "N/A"
        _cs_val = 0
        if role_info and isinstance(role_info, dict):
            _cs_val = role_info.get(20, 0)
        if _cs_val and isinstance(_cs_val, int) and _cs_val > 0:
            credits_score = f"{_cs_val}/110"
        else:
            _cs_fb = player_data.get(80, 0)
            if _cs_fb and isinstance(_cs_fb, int) and _cs_fb > 0:
                credits_score = f"{_cs_fb}/110"

        restriction_flags = "None"
        _t117 = None
        if role_info and isinstance(role_info, dict):
            _t117 = role_info.get(117)
        if _t117 is None:
            _t117 = player_data.get(117)
        if _t117 is not None:
            if isinstance(_t117, dict):
                _raw = _t117.get(0, 0)
            else:
                try:
                    _raw = int(_t117)
                except:
                    _raw = 0
            _flag_count = int(_raw) + 1
            _total_bits = 7
            _pct = round((_flag_count / _total_bits) * 100, 1)
            if _pct < 30:
                _risk, _risk_icon = "Low Risk", "✅"
            elif _pct < 60:
                _risk, _risk_icon = "Medium Risk", "⚠️"
            else:
                _risk, _risk_icon = "High Risk", "🚨"
            restriction_flags = f"{_pct}% {_risk_icon} ({_risk})"

        _t135 = player_data.get(135, {})
        _aff_level = _t135.get(1, 0) if isinstance(_t135, dict) else 0
        _AFFINITY_MAP = {0:"None", 1:"Bronze", 2:"Silver", 3:"Gold", 4:"Platinum", 5:"Diamond"}
        _aff_tier = _AFFINITY_MAP.get(_aff_level, f"Level {_aff_level}") if _aff_level else "None"
        _aff_names = []
        if role_info and isinstance(role_info, dict):
            _tag82 = role_info.get(82, [])
            if isinstance(_tag82, list):
                for _entry in _tag82:
                    if isinstance(_entry, dict):
                        _aff_name = _entry.get(2, "")
                        if _aff_name and isinstance(_aff_name, str):
                            _aff_names.append(_aff_name)
        if _aff_names:
            affinity_label = ', '.join(_aff_names)
        else:
            affinity_label = _aff_tier

        _skin_ts = player_data.get(176, 0)
        latest_skin_date = format_timestamp(_skin_ts) if _skin_ts else "N/A"
        _latest_skin_id = player_data.get(175, 0)
        latest_skin_tier = get_skin_tier(_latest_skin_id) if _latest_skin_id else "N/A"
        if _latest_skin_id:
            _tier_label = latest_skin_tier if latest_skin_tier and latest_skin_tier != "N/A" else "Unknown Tier"
            latest_skin_id_str = f"{_latest_skin_id} ({_tier_label})"
        else:
            latest_skin_id_str = "N/A"

        import time as _time
        _SL_TAGS = [21, 47, 50]
        _sl_expiry = 0
        for _sl_t in _SL_TAGS:
            if _sl_expiry:
                break
            if role_info and isinstance(role_info, dict):
                _v = role_info.get(_sl_t, 0) or 0
                if isinstance(_v, int) and _v > 1700000000:
                    _sl_expiry = _v
        for _sl_t in _SL_TAGS:
            if _sl_expiry:
                break
            _v = player_data.get(_sl_t, 0) or 0
            if isinstance(_v, int) and _v > 1700000000:
                _sl_expiry = _v
        if _sl_expiry:
            if _sl_expiry > _time.time():
                starlight_user = "Yes ⭐"
            else:
                starlight_user = "No"
            starlight_expiry = format_timestamp(_sl_expiry)
        else:
            starlight_user = "No"
            starlight_expiry = "N/A"

        starlight_months = player_data.get(60, 0)
        tickets = 0
        if role_info and isinstance(role_info, dict):
            tickets = role_info.get(49, 0)
        if not tickets:
            tickets = player_data.get(49, 0)
        total_wins = player_data.get(18, 0)
        _MIN_VALID_TS = 1451577600
        _create_ts_fallback = player_data.get(6, 0)
        if creation_ts and creation_ts >= _MIN_VALID_TS:
            creation_date = format_timestamp_full(creation_ts)
        elif _create_ts_fallback and _create_ts_fallback >= _MIN_VALID_TS:
            creation_date = format_timestamp_full(_create_ts_fallback)
        else:
            creation_date = "N/A"

        account_age = "N/A"
        _age_ts = creation_ts if (creation_ts and creation_ts >= _MIN_VALID_TS) else \
                  (_create_ts_fallback if (_create_ts_fallback and _create_ts_fallback >= _MIN_VALID_TS) else 0)
        if _age_ts:
            _now_utc = datetime.datetime.now(datetime.timezone.utc)
            _create_dt = datetime.datetime.fromtimestamp(_age_ts, datetime.timezone.utc)
            _age_delta = _now_utc - _create_dt
            _age_years = _age_delta.days // 365
            _age_months = (_age_delta.days % 365) // 30
            _age_days_rem = _age_delta.days % 30
            if _age_years > 0:
                account_age = f"{_age_years}y {_age_months}m {_age_days_rem}d"
            elif _age_months > 0:
                account_age = f"{_age_months}m {_age_days_rem}d"
            else:
                account_age = f"{_age_delta.days}d"

        _tag45 = player_data.get(45, {})
        if isinstance(_tag45, dict) and _tag45:
            _hero_entries = []
            for _entry in _tag45.values():
                if isinstance(_entry, dict):
                    _hid = _entry.get(0, 0)
                    _hts = _entry.get(1, 0)
                    _hname = HERO_ID_MAP.get(_hid, f"Unknown({_hid})")
                    _hero_entries.append((_hts, _hname))
            _hero_entries.sort(key=lambda x: x[0], reverse=True)
            last_heroes_purchase = ", ".join(h for _, h in _hero_entries) if _hero_entries else "N/A"
        else:
            _hero_buy_ts = player_data.get(175, 0)
            last_heroes_purchase = format_timestamp(_hero_buy_ts) if _hero_buy_ts else "N/A"

        mcl_wins = 0
        if role_info and isinstance(role_info, dict):
            mcl_wins = role_info.get(46, 0)
        if not mcl_wins:
            mcl_wins = player_data.get(104, player_data.get(103, 0))

        win_count = 0
        if role_info and isinstance(role_info, dict):
            win_count = role_info.get(22, 0)
        total_battles = 0
        if role_info and isinstance(role_info, dict):
            total_battles = role_info.get(77, 0)
        if not total_battles:
            total_battles = player_data.get(17, 0)
        _wins_for_rate = win_count if win_count else total_wins
        if total_battles > 0 and _wins_for_rate > 0:
            _wr_val = (_wins_for_rate / total_battles) * 100
            if _wr_val > 100:
                win_rate = f"{min(_wr_val, 100):.1f}% (approx)"
            else:
                win_rate = f"{_wr_val:.1f}%"
        else:
            win_rate = "N/A"

        squad_motto = "N/A"
        if role_info and isinstance(role_info, dict):
            _motto = role_info.get(24, "")
            if _motto and isinstance(_motto, str):
                squad_motto = _motto

        diamonds = 0
        bp = 0
        if role_info and isinstance(role_info, dict):
            _currency_raw = role_info.get(111, None)
            if isinstance(_currency_raw, dict):
                diamonds = int(_currency_raw.get(0, 0) or 0)
                bp       = int(_currency_raw.get(1, 0) or 0)
            elif isinstance(_currency_raw, int):
                diamonds = int(_currency_raw or 0)
        if not bp:
            bp = int(player_data.get(83, 0) or 0)

        _diamond_buy_ts = player_data.get(42, 0)
        if _diamond_buy_ts and isinstance(_diamond_buy_ts, int) and _diamond_buy_ts > 1000000000:
            last_diamond_purchase = format_timestamp(_diamond_buy_ts)
        else:
            last_diamond_purchase = "N/A"

        starlight_count = 0
        if role_info and isinstance(role_info, dict):
            starlight_count = role_info.get(60, 0)

        skin_history = []
        if role_info and isinstance(role_info, dict):
            _tag92 = role_info.get(92, [])
            if isinstance(_tag92, list):
                for _entry in _tag92[:5]:
                    if isinstance(_entry, dict):
                        _sid  = _entry.get(0, 0)
                        _tier = _entry.get(2, 0)
                        _ts   = _entry.get(4, 0)
                        _tier_name = {1:"Common",2:"Exceptional",3:"Deluxe",
                                      4:"Exquisite",5:"Grand",6:"Supreme"}.get(_tier, f"T{_tier}")
                        _date = format_timestamp(_ts) if _ts else "?"
                        skin_history.append(f"SkinID:{_sid}({_tier_name})|{_date}")
        skin_history_str = ", ".join(skin_history) if skin_history else "N/A"

        _EMBLEM_MAP = {1:"Fighter",2:"Assassin",3:"Mage",4:"Marksman",
                       5:"Support",6:"Tank",7:"Common"}
        emblem_levels = "N/A"
        if role_info and isinstance(role_info, dict):
            _tag101 = role_info.get(101, {})
            if isinstance(_tag101, dict) and _tag101:
                _parts = []
                for _eid in sorted(_tag101.keys()):
                    _ename = _EMBLEM_MAP.get(_eid, f"E{_eid}")
                    _parts.append(f"{_ename}:Lv{_tag101[_eid]}")
                emblem_levels = ", ".join(_parts) if _parts else "N/A"

        skin_counts = {
            "Supreme Skins":     0, "Grand Skins":       0,
            "Exquisite Skins":   0, "Deluxe Skins":      0,
            "Exceptional Skins": 0, "Common Skins":      0,
        }
        _tag118 = None
        if role_info and isinstance(role_info, dict):
            _tag118 = role_info.get(118)
        if not _tag118:
            _tag118 = player_data.get(118)
        if _tag118:
            _parsed_skins = parse_skin_counts(_tag118)
            if _parsed_skins:
                skin_counts.update(_parsed_skins)

        return {
            'nickname': nickname, 'player_id': player_id, 'server': server, 'level': level,
            'skin_count': skin, 'hero_count': hero_count, 'matches': matches,
            'rating_score': rating_score, 'location': location,
            'last_login': last_login_formatted, 'last_login_country': last_login_country,
            'create_account_country': create_account_country,
            'high_rank': high_rank, 'current_rank': current_rank,
            'achievement_points': achievement_points,
            'collector_point': collector_point, 'collector_rank': collector_rank,
            'collector_tier': collector_tier, 'hero_history': hero_history,
            'squad': squad, 'squad_id': squad_id_display, 'skin_breakdown': skin_counts,
            'affinity': affinity_label, 'likes': likes,
            'credits_score': credits_score if credits_score and credits_score != "N/A" else None,
            'followers': followers, 'popularity': popularity,
            'bio': bio if bio else None,
            'latest_skin_date': latest_skin_date,
            'starlight_user': starlight_user, 'starlight_expiry': starlight_expiry,
            'starlight_months': starlight_months if starlight_months else None,
            'tickets': tickets if tickets else None,
            'total_wins': total_wins if total_wins else None,
            'restriction_flags': restriction_flags,
            'last_heroes_purchase': last_heroes_purchase,
            'mcl_champion_wins': mcl_wins,
            'v2l_status': v2l_status, 'creation_date': creation_date,
            'account_age': account_age, 'win_count': win_count,
            'total_battles': total_battles, 'win_rate': win_rate,
            'battle_points': bp if bp else None,
            'diamonds': diamonds if diamonds else None,
            'last_diamond_purchase': last_diamond_purchase if last_diamond_purchase != "N/A" else None,
            'squad_motto': squad_motto if squad_motto and squad_motto != "N/A" else None,
            'starlight_count': starlight_count if starlight_count else None,
            'skin_history': skin_history_str if skin_history_str and skin_history_str != "N/A" else None,
            'emblem_levels': emblem_levels if emblem_levels and emblem_levels != "N/A" else None,
            'latest_skin_id': latest_skin_id_str if latest_skin_id_str != "N/A" else None,
        }
    except Exception as e:
        return None


def lookup_player_data(player_id_or_nickname, server_id=None, guid=None, session=None, combo_v2l=None):
    try:
        try:
            player_id = int(player_id_or_nickname)
            search_type = "id"
            search_value = player_id
            server_filter = None
        except ValueError:
            search_type = "nickname"
            search_value = str(player_id_or_nickname).strip()
            if not server_id:
                return {"error": "Server ID is required when searching by nickname", "status": "error"}
            try:
                server_filter = int(server_id)
            except ValueError:
                return {"error": "Server ID must be a number", "status": "error"}

        device_ids = load_device_ids()
        device_models = load_device_models()
        if not device_ids:
            return {"error": "No device IDs available - check device_ids.txt", "status": "error"}

        retry_count = 0
        max_retries = 10
        result = None
        _creation_ts = 0
        current_device_ids = device_ids.copy()
        last_error = None
        _v2l_data = None
        role_info_data = None

        while retry_count < max_retries and result is None and current_device_ids:
            current_device_id = random.choice(current_device_ids)
            current_device_model = random.choice(device_models) if device_models else None
            try:
                with GameConnection(device_id=current_device_id, device_model=current_device_model) as conn:
                    if not conn.connect_to_game_server():
                        last_error = "Failed to connect to game server"
                        if current_device_id in current_device_ids:
                            current_device_ids.remove(current_device_id)
                        retry_count += 1
                        continue
                    result = conn.lookup_player(search_value, search_type, server_filter)
                    _creation_ts = conn.creation_ts
                    if result is None:
                        last_error = "Lookup returned None"
                        retry_count += 1
                        role_info_data = None
                    else:
                        _res_role_id = result[0][0].get(0, search_value) if (result and result[0]) else search_value
                        _res_zone_id = result[0][0].get(1, 0) if (result and result[0]) else 0
                        role_info_data = None
                        try:
                            skin_role_info = conn.get_skin_role_info(_res_role_id, _res_zone_id)
                            if skin_role_info and isinstance(skin_role_info, dict):
                                if role_info_data is None:
                                    role_info_data = {}
                                for _k, _v in skin_role_info.items():
                                    role_info_data[_k] = _v
                                dbg(f"SKIN MERGE: tag118 found and merged into role_info_data", color=Fore.GREEN)
                        except Exception as e:
                            last_error = f"Skin role info failed: {str(e)}"
                        _v2l_data = None
                        try:
                            _v2l_data = conn.get_v2l_status(_res_role_id, _res_zone_id)
                            if _v2l_data and isinstance(_v2l_data, dict):
                                _src = _v2l_data.get("_source", "?")
                                _tags = list(_v2l_data.get("_data", {}).keys())
                                dbg(f"V2L DATA: src={_src} tags={_tags}", color=Fore.GREEN)
                        except Exception as e:
                            dbg(f"V2L status fetch failed: {e}", color=Fore.RED)
            except ConnectionError as e:
                error_msg = str(e)
                last_error = f"Connection error: {error_msg}"
                if "LOGIN_FAILED" in error_msg:
                    remove_failed_device_id(current_device_id)
                    if current_device_id in current_device_ids:
                        current_device_ids.remove(current_device_id)
                else:
                    if current_device_id in current_device_ids:
                        current_device_ids.remove(current_device_id)
                retry_count += 1
                if not current_device_ids:
                    current_device_ids = load_device_ids()
                    if not current_device_ids:
                        break
            except socket.timeout as e:
                last_error = f"Socket timeout: {str(e)}"
                if current_device_id in current_device_ids:
                    current_device_ids.remove(current_device_id)
                retry_count += 1
            except Exception as e:
                last_error = f"Unexpected error: {type(e).__name__}: {str(e)}"
                if current_device_id in current_device_ids:
                    current_device_ids.remove(current_device_id)
                retry_count += 1

        if result:
            player_data = extract_player_data(result, role_info=role_info_data, creation_ts=_creation_ts, v2l_data=_v2l_data)
            if player_data:
                if player_data.get('v2l_status', 'N/A') == 'N/A' and combo_v2l:
                    player_data['v2l_status'] = combo_v2l
                response_data = {"status": "success", "player_data": player_data}
                return response_data
            else:
                return {"error": "Error extracting player data from result", "status": "error"}
        else:
            if last_error:
                return {"error": last_error, "status": "error"}
            return {"error": "Player not found after all retries", "status": "error"}
    except Exception as e:
        return {"error": f"Critical error in lookup: {type(e).__name__}: {str(e)}", "status": "error"}


def build_save_block(account_info, player_data, hit_num):
    email      = account_info.get("email", "?")
    password   = account_info.get("password", "?")
    v2l        = player_data.get("v2l_status", account_info.get("V2L", account_info.get("V2L Status", "N/A")))
    guid       = account_info.get("GUID", "N/A")
    session    = account_info.get("Session", "N/A")
    level      = account_info.get("Level", player_data.get("level", "N/A"))
    role_id    = account_info.get("Role ID", account_info.get("role_id", "N/A"))
    zone_id    = account_info.get("Zone ID", account_info.get("zone_id", "N/A"))
    uid        = account_info.get("UID", "N/A")
    region     = account_info.get("Region", "N/A")
    c_rank     = player_data.get("current_rank", account_info.get("Current Rank", "N/A"))
    h_rank     = player_data.get("high_rank", account_info.get("Highest Rank", "N/A"))
    bindings   = account_info.get("Bindings", "N/A")
    ban_status = account_info.get("Ban Status", "N/A")
    name             = player_data.get("nickname", "N/A")
    skin_count       = player_data.get("skin_count", 0)
    hero_count       = player_data.get("hero_count", 0)
    collector_point  = player_data.get("collector_point", 0)
    collector_tier   = player_data.get("collector_tier", "N/A")
    achievement_pts  = player_data.get("achievement_points", 0)
    squad            = player_data.get("squad", "—")
    last_login       = player_data.get("last_login", "N/A")
    location         = player_data.get("location", "NOT FOUND")
    hero_history_raw = player_data.get("hero_history", [])
    hero_history_str = ", ".join(hero_history_raw) if hero_history_raw else "N/A"
    create_account_country = player_data.get("create_account_country", "N/A")
    rating_score     = player_data.get("rating_score", 0)
    affinity        = player_data.get("affinity", 0)
    likes           = player_data.get("likes", 0)
    credits_score   = player_data.get("credits_score", 0)
    followers       = player_data.get("followers", 0)
    popularity      = player_data.get("popularity", 0)
    latest_skin_date = player_data.get("latest_skin_date", "N/A")
    latest_skin_id   = player_data.get("latest_skin_id", "N/A")
    latest_skin_tier = player_data.get("latest_skin_tier", "N/A")
    starlight_user  = player_data.get("starlight_user", "N/A")
    restriction_flags = player_data.get("restriction_flags", "None")
    last_heroes_purchase = player_data.get("last_heroes_purchase", "N/A")
    mcl_champion_wins = player_data.get("mcl_champion_wins", 0)
    creation_date   = player_data.get("creation_date", "N/A")
    diamonds        = player_data.get("diamonds", 0) or 0
    battle_points   = player_data.get("battle_points", 0) or 0
    tickets_bd      = player_data.get("tickets", 0) or 0
    last_diamond_purchase = player_data.get("last_diamond_purchase", "N/A") or "N/A"
    SEP = "=" * 70
    W   = 25
    lines = [
        SEP,
        f"  VALID HIT #{hit_num}",
        SEP,
        f"  {'LOGIN:':<{W}} {email}:{password}",
        f"  {'V2L Status:':<{W}} {v2l}",
        f"  {'NAME:':<{W}} {name}",
        f"  {'LEVEL:':<{W}} {level}",
        f"  {'Country:':<{W}} {create_account_country}",
        f"  {'Creation Date:':<{W}} {creation_date}",
        f"  {'Skin Count:':<{W}} {skin_count}",
        f"  {'Hero Count:':<{W}} {hero_count}",
        f"  {'Collector Point:':<{W}} {collector_point}",
        f"  {'Collector Tier:':<{W}} {collector_tier}",
        f"  {'Supreme Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Supreme Skins', 0)}",
        f"  {'Grand Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Grand Skins', 0)}",
        f"  {'Exquisite Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Exquisite Skins', 0)}",
        f"  {'Deluxe Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Deluxe Skins', 0)}",
        f"  {'Exceptional Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Exceptional Skins', 0)}",
        f"  {'Common Skins':<{W}} : {player_data.get('skin_breakdown', {}).get('Common Skins', 0)}",
        f"  {'Achievement Points:':<{W}} {achievement_pts}",
        f"  {'Squad:':<{W}} {squad}",
        f"  {'CURRENT RANK:':<{W}} {c_rank}",
        f"  {'HIGHEST RANK:':<{W}} {h_rank}",
        f"  {'BINDINGS:':<{W}} {bindings}",
        f"  {'BAN STATUS:':<{W}} {ban_status}",
        f"  {'MLBB INFO: Region:':<{W}} {region}",
        f"  {'UID:':<{W}} {uid}",
        f"  {'Role ID:':<{W}} {role_id}",
        f"  {'Zone ID:':<{W}} {zone_id}",
        f"  {'GUID:':<{W}} {guid}",
        f"  {'Session:':<{W}} {session}",
        f"  {'Last Login:':<{W}} {last_login}",
        f"  {'Location:':<{W}} {location}",
        "",
        f"  {'Rating Score:':<{W}} {rating_score}",
        f"  {'Affinity:':<{W}} {affinity}",
        f"  {'Likes:':<{W}} {likes}",
        *([ f"  {'Credits Score:':<{W}} {credits_score}"] if credits_score and credits_score != "N/A" else []),
        f"  {'Followers:':<{W}} {followers}",
        f"  {'Popularity:':<{W}} {popularity}",
        *([ f"  {'Bio:':<{W}} {player_data.get('bio', 'N/A')}"] if player_data.get('bio') else []),
        f"  {'Latest Skin Purchase Date:':<{W}} {latest_skin_date}",
        f"  {'Latest Skin ID:':<{W}} {latest_skin_id}",
        f"  {'Latest Skin Tier:':<{W}} {latest_skin_tier}",
        f"  {'Starlight User:':<{W}} {starlight_user}",
        f"  {'Restriction Flags:':<{W}} {restriction_flags}",
        f"  {'Last Heroes Purchase:':<{W}} {last_heroes_purchase}",
        f"  {'MCL Champion Wins:':<{W}} {mcl_champion_wins}",
        "",
        f"  {'Total Battles:':<{W}} {player_data.get('total_battles', 0)}",
        f"  {'Win Rate:':<{W}} {player_data.get('win_rate', 'N/A')}",
        f"  {'Diamonds:':<{W}} {diamonds}",
        f"  {'Battle Points (BP):':<{W}} {battle_points}",
        f"  {'Tickets:':<{W}} {tickets_bd}",
        *([ f"  {'Last Diamond Purchase:':<{W}} {last_diamond_purchase}"] if last_diamond_purchase != 'N/A' else []),
        "",
        f"  {'History:':<{W}} {hero_history_str}",
        SEP,
        "",
    ]
    return "\n".join(lines)


def print_full_info(player_data):
    """Print the FULL captured information to terminal (no save)."""
    if not player_data:
        print(f"{Fore.RED}No player data.{Style.RESET_ALL}")
        return

    SEP = "=" * 70

    print(f"\n{Fore.CYAN}{SEP}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  PLAYER INFORMATION{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{SEP}{Style.RESET_ALL}")

    dummy_acc = {
        "email": "N/A", "password": "N/A",
        "GUID": "N/A", "Session": "N/A",
        "Level": player_data.get("level", "N/A"),
        "Role ID": player_data.get("player_id", "N/A"),
        "Zone ID": player_data.get("server", "N/A"),
        "UID": f"{player_data.get('player_id', 'N/A')} ({player_data.get('server', 'N/A')})",
        "Region": player_data.get("create_account_country", "N/A"),
        "Bindings": "N/A",
        "Ban Status": "N/A",
    }
    block = build_save_block(dummy_acc, player_data, 1)
    block_lines = block.split("\n")
    for line in block_lines:
        if line.startswith("=" * 70):
            print(f"{Fore.CYAN}{line}{Style.RESET_ALL}")
        elif ":" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                key = parts[0]
                val = parts[1]
                print(f"  {Fore.GREEN}{key.strip():<25}{Style.RESET_ALL}: {Fore.WHITE}{val.strip()}{Style.RESET_ALL}")
            else:
                print(f"  {Fore.WHITE}{line.strip()}{Style.RESET_ALL}")
        elif line.strip() == "":
            print()
        else:
            print(f"  {Fore.WHITE}{line.strip()}{Style.RESET_ALL}")

    print(f"{Fore.CYAN}{SEP}{Style.RESET_ALL}\n")


def run_id_server_lookup():
    """Prompt: Put your Server Id example 1234474 2345 or 2938383 Id only"""
    print(f"\n{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  ID + SERVER LOOKUP{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Put your Server Id example 1234474 2345 or 2938383 Id only{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}  Format: <ID> <SERVER>   or   <ID>   (or nickname + server){Style.RESET_ALL}")
    print(f"{Fore.YELLOW}  Examples:{Style.RESET_ALL}")
    print(f"    {Fore.WHITE}1234474 2345{Style.RESET_ALL}   → ID + server")
    print(f"    {Fore.WHITE}2938383{Style.RESET_ALL}        → ID only")
    print(f"    {Fore.WHITE}SomeNickname 2345{Style.RESET_ALL} → nickname + server")
    print(f"{Fore.YELLOW}  Type 'exit' or 'q' to quit.{Style.RESET_ALL}")

    raw = input(f"\n{Fore.CYAN}Enter ID (or nickname) [server]: {Style.RESET_ALL}").strip()
    if not raw:
        print(f"{Fore.RED}No input. Cancelled.{Style.RESET_ALL}")
        return False

    if raw.lower() in ("exit", "q", "quit"):
        return None

    parts = raw.split()
    player_id_input = parts[0]
    server_input    = parts[1] if len(parts) > 1 else None

    try:
        int(player_id_input)
        is_id_lookup = True
    except ValueError:
        is_id_lookup = False

    if not is_id_lookup and not server_input:
        print(f"{Fore.RED}Nickname lookup requires server ID. Example: SomeName 2345{Style.RESET_ALL}")
        return False

    print(f"\n{Fore.CYAN}Looking up: {player_id_input}{f' (server {server_input})' if server_input else ''} ...{Style.RESET_ALL}\n")

    result = lookup_player_data(player_id_input, server_input)

    if result.get("status") == "success":
        player_data = result.get("player_data", {})
        print(f"{Fore.GREEN}✓ Lookup successful!{Style.RESET_ALL}")
        print_full_info(player_data)
    else:
        err = result.get("error", "Unknown error")
        print(f"{Fore.RED}✗ Lookup failed: {err}{Style.RESET_ALL}\n")

    return True


def main():
    print(f"{Fore.GREEN}")
    for line in [
        r"███    ███ ██           ██████ ██   ██ ███████  ██████ ██   ██ ███████ ██████  ",
        r"████  ████ ██          ██      ██   ██ ██      ██      ██  ██  ██      ██   ██ ",
        r"██ ████ ██ ██          ██      ███████ █████   ██      █████   █████   ██████  ",
        r"██  ██  ██ ██          ██      ██   ██ ██      ██      ██  ██  ██      ██   ██ ",
        r"██      ██ ███████      ██████ ██   ██ ███████  ██████ ██   ██ ███████ ██   ██ ",
    ]:
        print(line)
    print(f"{Style.RESET_ALL}")
    print(f"{Fore.GREEN} MLBB Full Info Checker{Style.RESET_ALL}")

    while True:
        try:
            cont = run_id_server_lookup()
            if cont is None:
                print(f"{Fore.GREEN}Bye!{Style.RESET_ALL}")
                sys.exit(0)
        except KeyboardInterrupt:
            print(f"\n{Fore.GREEN}Bye!{Style.RESET_ALL}")
            sys.exit(0)


if __name__ == "__main__":
    main()
