import asyncio
import importlib
import socket
import sys
import types
from pathlib import Path

import pytest


def _install_ha_stubs():
    """Install minimal offline stubs for voluptuous and homeassistant if absent."""
    if "voluptuous" not in sys.modules:
        vol = types.ModuleType("voluptuous")
        vol.Required = lambda key, default=None: key
        vol.Optional = lambda key, default=None: key
        sys.modules["voluptuous"] = vol

    if "homeassistant" not in sys.modules:
        ha = types.ModuleType("homeassistant")
        ha_components = types.ModuleType("homeassistant.components")
        ha_light = types.ModuleType("homeassistant.components.light")
        ha_const = types.ModuleType("homeassistant.const")
        ha_helpers = types.ModuleType("homeassistant.helpers")
        ha_cv = types.ModuleType("homeassistant.helpers.config_validation")

        class _ColorMode:
            COLOR_TEMP = "color_temp"
            BRIGHTNESS = "brightness"

        class _SchemaStub:
            def extend(self, extra):
                return extra

        class _LightEntity:
            pass

        ha_light.ATTR_BRIGHTNESS = "brightness"
        ha_light.ATTR_COLOR_TEMP_KELVIN = "color_temp_kelvin"
        ha_light.ColorMode = _ColorMode
        ha_light.PLATFORM_SCHEMA = _SchemaStub()
        ha_light.LightEntity = _LightEntity

        ha_const.CONF_HOST = "host"
        ha_const.CONF_NAME = "name"

        ha_cv.string = str
        ha_cv.boolean = bool
        ha_cv.positive_int = int

        ha.components = ha_components
        ha.const = ha_const
        ha.helpers = ha_helpers
        ha_components.light = ha_light
        ha_helpers.config_validation = ha_cv

        sys.modules["homeassistant"] = ha
        sys.modules["homeassistant.components"] = ha_components
        sys.modules["homeassistant.components.light"] = ha_light
        sys.modules["homeassistant.const"] = ha_const
        sys.modules["homeassistant.helpers"] = ha_helpers
        sys.modules["homeassistant.helpers.config_validation"] = ha_cv


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_install_ha_stubs()
light = importlib.import_module("custom_components.opple_local.light")


class FakeUDPSocket:
    def __init__(self, local_port=54321):
        self.local_port = local_port
        self.bound = None
        self.timeout = None
        self.sent = []
        self.recv_queue = []
        self.sendto_error = None
        self.close_error = None
        self.closed = False

    def bind(self, addr):
        self.bound = addr

    def settimeout(self, t):
        self.timeout = t

    def getsockname(self):
        return ("0.0.0.0", self.local_port)

    def sendto(self, data, addr):
        if self.sendto_error is not None:
            raise self.sendto_error
        self.sent.append((data, addr))
        return len(data)

    def recvfrom(self, _bufsize):
        if not self.recv_queue:
            raise socket.timeout("timed out")
        nxt = self.recv_queue.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    def close(self):
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


_REAL_SOCKET = socket.socket


def _make_device(monkeypatch, host="192.168.1.50", fake_sock=None, **kwargs):
    sock = fake_sock or FakeUDPSocket()

    def _socket_factory(*args, **kw):
        if args[:2] == (socket.AF_INET, socket.SOCK_DGRAM):
            return sock
        return _REAL_SOCKET(*args, **kw)

    monkeypatch.setattr(light.socket, "socket", _socket_factory)
    dev = light.OppleProtocolDevice(host, **kwargs)
    return dev, sock


def _mac_xor(mac_raw, body):
    pwd = bytes(mac_raw[i % len(mac_raw)] for i in range(20))
    return bytes(v ^ pwd[i % 20] for i, v in enumerate(body))


def _make_query_reply(power, brightness, kelvin):
    body = bytearray(12)
    body[1] = 1 if power else 0
    body[2] = brightness
    body[7:9] = kelvin.to_bytes(2, "big")
    return bytes(body)


def test_crc16xmodem_vectors():
    assert light._crc16xmodem(b"") == 0x0000
    assert light._crc16xmodem(b"123456789") == 0x31C3
    # Single bit flip changes CRC
    c1 = light._crc16xmodem(b"\x01\x02\x03\x04")
    c2 = light._crc16xmodem(b"\x01\x02\x03\x05")
    assert c1 != c2


def test_build_uninitialized_packet(monkeypatch):
    monkeypatch.setattr(light.random, "randint", lambda a, b: 42)
    dev, _sock = _make_device(monkeypatch)
    body = b"\x11\x22\x33"
    pkt = dev._build(light.MSG_SEARCH, body)

    assert len(pkt) == light.HEADER_LEN + len(body)
    assert int.from_bytes(pkt[0x10:0x14], "big") == 0x03F2
    assert int.from_bytes(pkt[0x14:0x18], "big") == 0x2775
    assert int.from_bytes(pkt[0x1C:0x20], "big") == len(body) + 0x68
    assert int.from_bytes(pkt[0x64:0x68], "big") == 42
    assert int.from_bytes(pkt[0x6C:0x70], "big") == len(body) + 0x18
    assert int.from_bytes(pkt[0x74:0x78], "big") == light.MSG_SEARCH
    # Uninitialized: DEST_PORT & DEST_ID remain zero, body stays plaintext
    assert int.from_bytes(pkt[0x0C:0x10], "big") == 0
    assert int.from_bytes(pkt[0x54:0x58], "big") == 0
    assert pkt[light.HEADER_LEN:] == body

    # Verify CRC field over pkt[0x64:] with CRC slot zeroed
    crc_embedded = int.from_bytes(pkt[0x70:0x74], "big")
    for_crc = bytearray(pkt[0x64:])
    for_crc[0x70 - 0x64:0x74 - 0x64] = b"\x00\x00\x00\x00"
    assert crc_embedded == light._crc16xmodem(bytes(for_crc))


def test_build_initialized_encrypts_body_and_sets_dest_fields(monkeypatch):
    monkeypatch.setattr(light.random, "randint", lambda a, b: 77)
    dev, _sock = _make_device(monkeypatch, fake_sock=FakeUDPSocket(local_port=60123))
    dev.initialized = True
    dev.dev_id = 0x12345678
    dev.mac_raw = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])

    # Use >20 bytes to also test 20-byte key wraparound
    body = bytes(range(1, 26))
    pkt = dev._build(light.MSG_BRIGHTNESS, body)

    assert int.from_bytes(pkt[0x0C:0x10], "big") == 60123
    assert int.from_bytes(pkt[0x54:0x58], "big") == 0x12345678

    encrypted_body = pkt[light.HEADER_LEN:]
    assert encrypted_body == _mac_xor(dev.mac_raw, body)
    assert dev._decrypt(encrypted_body) == body

    # CRC is computed before XOR encryption
    crc_embedded = int.from_bytes(pkt[0x70:0x74], "big")
    pre_enc = bytearray(pkt[0x64:light.HEADER_LEN]) + bytearray(body)
    pre_enc[0x70 - 0x64:0x74 - 0x64] = b"\x00\x00\x00\x00"
    assert crc_embedded == light._crc16xmodem(bytes(pre_enc))


def test_refresh_dynamic_plaintext_and_mac_xor_decryption(monkeypatch):
    dev, sock = _make_device(monkeypatch, host="192.168.1.50", min_kelvin=2700, max_kelvin=6500)
    dev.initialized = True
    dev.dev_id = 0x01020304
    dev.mac_raw = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
    header = bytes(light.HEADER_LEN)

    # 1. Plaintext reply (e.g., freshly booted bulb before any set command)
    plain_body = _make_query_reply(power=True, brightness=180, kelvin=4000)
    sock.recv_queue.append((header + plain_body, ("192.168.1.50", 55001)))
    dev.refresh()
    assert dev.online is True
    assert dev.replies_encrypted is False
    assert dev.power is True
    assert dev.brightness == 180
    assert dev.ct_kelvin == 4000

    # 2. Encrypted reply (after firmware switches to MAC-XOR) + Kelvin clamp check
    enc_src = _make_query_reply(power=False, brightness=64, kelvin=9000)
    enc_body = _mac_xor(dev.mac_raw, enc_src)
    sock.recv_queue.append((header + enc_body, ("192.168.1.50", 55001)))
    dev.refresh()
    assert dev.online is True
    assert dev.replies_encrypted is True
    assert dev.power is False
    assert dev.brightness == 64
    assert dev.ct_kelvin == 6500  # clamped to max_kelvin

    # 3. Power-cycled bulb reverts to plaintext while replies_encrypted was True
    plain_recovery = _make_query_reply(power=True, brightness=255, kelvin=2000)
    sock.recv_queue.append((header + plain_recovery, ("192.168.1.50", 55001)))
    dev.refresh()
    assert dev.online is True
    assert dev.replies_encrypted is False
    assert dev.power is True
    assert dev.brightness == 255
    assert dev.ct_kelvin == 2700  # clamped to min_kelvin

    # 4. Ambiguous case (mac_raw[1] == 0x01 so both raw_body[1] and dec_body[1] are in {0, 1})
    dev.mac_raw = bytes([0x10, 0x01, 0x20, 0x30, 0x40, 0x50])
    dev.replies_encrypted = True
    amb_plain = _make_query_reply(power=True, brightness=120, kelvin=3500)
    amb_enc = _mac_xor(dev.mac_raw, amb_plain)
    assert amb_enc[1] in (0, 1) and amb_plain[1] in (0, 1)
    sock.recv_queue.append((header + amb_enc, ("192.168.1.50", 55001)))
    dev.refresh()
    assert dev.online is True
    assert dev.power is True
    assert dev.brightness == 120
    assert dev.ct_kelvin == 3500


def test_refresh_and_send_set_graceful_offline_on_oserror(monkeypatch):
    dev, sock = _make_device(monkeypatch)
    dev.initialized = True
    dev.mac_raw = b"\xaa\xbb\xcc\xdd\xee\xff"
    dev.online = True

    # sendto OSError during refresh()
    sock.sendto_error = OSError("network unreachable")
    dev.refresh()
    assert dev.online is False

    # recvfrom OSError during refresh()
    sock.sendto_error = None
    dev.online = True
    sock.recv_queue.append(OSError("socket read failed"))
    dev.refresh()
    assert dev.online is False

    # Uninitialized init() OSError during refresh()
    dev.initialized = False
    dev.online = True
    sock.sendto_error = OSError("host down")
    dev.refresh()
    assert dev.online is False

    # _send_set() OSError returns False and marks offline
    dev.initialized = True
    dev.online = True
    assert dev.set_power(True) is False
    assert dev.online is False


def test_close_closes_udp_socket_and_entity_unload(monkeypatch):
    dev, sock = _make_device(monkeypatch)
    assert sock.closed is False
    dev.close()
    assert sock.closed is True

    # OSError from sock.close() is swallowed cleanly
    dev2, sock2 = _make_device(monkeypatch)
    sock2.close_error = OSError("already closed")
    dev2.close()
    assert sock2.closed is True

    # OppleLightEntity unload closes socket & exposes set supported_color_modes
    dev3, sock3 = _make_device(monkeypatch)
    entity = light.OppleLightEntity(dev3, "Bedroom", ct_enabled=False, min_kelvin=2700, max_kelvin=6500)
    assert isinstance(entity._attr_supported_color_modes, set)
    assert entity._attr_supported_color_modes == {light.ColorMode.BRIGHTNESS}

    class _FakeHass:
        async def async_add_executor_job(self, func, *args):
            return func(*args)

    entity.hass = _FakeHass()
    asyncio.run(entity.async_will_remove_from_hass())
    assert sock3.closed is True
