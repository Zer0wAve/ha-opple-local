"""Opple Wi-Fi ceiling lights — local UDP control.

Protocol reverse-engineered in jedmeng/python-oppleio (Apache-2.0), with one
critical fix: cloud-era firmware (CLASS_SKU 0x29010001/02/13) answers with a
constant 0x6a68 in the response-serial field instead of echoing the request
serial, so pyoppleio's serial check discards every reply and the stock HA
`opple` integration never initializes. This component drops that check.

Verified 2026-08-21/22 against SKUs 0x29010001, 0x29010002, 0x29010013
(firmware 0xB0B and upgraded 0xB08/0xB0F):
  - SEARCH / QUERY: work; QUERY replies are plaintext until the light has
    received its first set command, MAC-XOR encrypted afterwards.
  - POWER_ON / BRIGHTNESS: work (body MAC-XOR encrypted).
  - COLOR_TEMP: sends 2-byte big-endian Kelvin like pyoppleio; read scale not
    precisely calibrated yet, opt-in via `color_temp: true`.
"""
import logging
import random
import socket
import threading
import time

import voluptuous as vol

from homeassistant.components.light import (
    ATTR_BRIGHTNESS,
    ATTR_COLOR_TEMP_KELVIN,
    ColorMode,
    PLATFORM_SCHEMA,
    LightEntity,
)
from homeassistant.const import CONF_HOST, CONF_NAME
import homeassistant.helpers.config_validation as cv

_LOGGER = logging.getLogger(__name__)

CONF_COLOR_TEMP = "color_temp"
CONF_MIN_KELVIN = "min_kelvin"
CONF_MAX_KELVIN = "max_kelvin"

DEFAULT_MIN_KELVIN = 2700
DEFAULT_MAX_KELVIN = 6500

PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Required(CONF_HOST): cv.string,
        vol.Optional(CONF_NAME, default="opple light"): cv.string,
        vol.Optional(CONF_COLOR_TEMP, default=False): cv.boolean,
        vol.Optional(CONF_MIN_KELVIN, default=DEFAULT_MIN_KELVIN): cv.positive_int,
        vol.Optional(CONF_MAX_KELVIN, default=DEFAULT_MAX_KELVIN): cv.positive_int,
    }
)

UDP_PORT = 55001
MSG_SEARCH = 0x2010000
MSG_QUERY = 0x30F0000
MSG_POWER_ON = 0x3110000
MSG_BRIGHTNESS = 0x3130000
MSG_COLOR_TEMP = 0x31B0000
HEADER_LEN = 0x7C


def _crc16xmodem(data):
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _put(data, offset, value, length=4):
    data[offset:offset + length] = value.to_bytes(length, "big")


class OppleProtocolDevice:
    """Synchronous UDP protocol for one light."""

    def __init__(self, host, min_kelvin=DEFAULT_MIN_KELVIN, max_kelvin=DEFAULT_MAX_KELVIN):
        self.host = host
        self._lock = threading.RLock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(2)
        self.server_port = self.sock.getsockname()[1]
        self.dev_id = 0
        self.dev_port = UDP_PORT
        self.mac_raw = b""
        self.name = ""
        self.initialized = False
        self.online = False
        # firmware switches to encrypted QUERY replies after the first set
        self.replies_encrypted = False
        self.power = None
        self.brightness = None
        self.ct_kelvin = None
        self._min_kelvin = min_kelvin
        self._max_kelvin = max_kelvin

    def _build(self, msg_type, body=b""):
        data = bytearray(HEADER_LEN) + bytearray(body)
        _put(data, 0x10, 0x03F2)  # L2_TYPE
        _put(data, 0x14, 0x2775)  # L3_VERSION
        _put(data, 0x20, 0x0001)  # L3_ID
        _put(data, 0x24, 0x0002)  # OFFSET
        _put(data, 0x28, 0x0003)  # TTL
        _put(data, 0x30, 0x0005)  # L3_CHECKSUM
        _put(data, 0x50, 0x0001)  # DEST_OBJ_TYPE
        _put(data, 0x3C, 0x6A68)  # SRC_ID
        _put(data, 0x64, random.randint(1, 1000))  # REQ_SERIAL_NUM
        _put(data, 0x74, msg_type, length=4)
        _put(data, 0x1C, len(body) + 0x68)  # PKG_LENGTH
        _put(data, 0x6C, len(body) + 0x18)  # MSG_LENGTH
        if self.initialized:
            _put(data, 0x0C, self.server_port)  # DEST_PORT (reply port)
            _put(data, 0x54, self.dev_id)       # DEST_ID
        _put(data, 0x70, _crc16xmodem(bytes(data[0x64:])))
        if self.initialized and body:
            pwd = bytes(self.mac_raw[i % len(self.mac_raw)] for i in range(20))
            for i, value in enumerate(body):
                data[HEADER_LEN + i] = value ^ pwd[i % 20]
        return bytes(data)

    def close(self):
        with self._lock:
            try:
                self.sock.close()
            except OSError:
                pass

    def _recv(self):
        """Wait for one datagram from our light (serial check intentionally absent)."""
        deadline = time.monotonic() + 2
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                self.sock.settimeout(remaining)
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                return None
            if addr[0] != self.host or len(data) < HEADER_LEN:
                continue
            return data

    def init(self):
        with self._lock:
            try:
                self.sock.sendto(self._build(MSG_SEARCH), (self.host, UDP_PORT))
            except OSError:
                return False
            data = self._recv()
            if not data or len(data) < HEADER_LEN + 0x33:
                return False
            body = data[HEADER_LEN:]
            self.dev_id = int.from_bytes(body[0x13:0x17], "big")
            self.dev_port = int.from_bytes(body[0x23:0x25], "big") or UDP_PORT
            self.mac_raw = body[0x09:0x0F]
            self.name = body[0x25:0x33].split(b"\x00")[0].decode("gbk", "replace").rstrip("@")
            self.initialized = bool(self.mac_raw)
            return self.initialized

    def _decrypt(self, body):
        pwd = bytes(self.mac_raw[i % len(self.mac_raw)] for i in range(20))
        return bytes(v ^ pwd[i % 20] for i, v in enumerate(body))

    def refresh(self):
        with self._lock:
            if not self.initialized and not self.init():
                self.online = False
                return
            try:
                self.sock.sendto(self._build(MSG_QUERY), (self.host, self.dev_port))
            except OSError:
                self.online = False
                return
            data = self._recv()
            if not data or len(data) < HEADER_LEN + 9:
                self.online = False
                return
            raw_body = data[HEADER_LEN:]
            dec_body = self._decrypt(raw_body)
            # Detect plaintext vs MAC-XOR encrypted dynamically so a power-cycled
            # bulb that reverts to plaintext QUERY replies recovers cleanly.
            raw_valid = raw_body[0x1] in (0, 1)
            dec_valid = dec_body[0x1] in (0, 1)
            if raw_valid and not dec_valid:
                body = raw_body
                self.replies_encrypted = False
            elif dec_valid and not raw_valid:
                body = dec_body
                self.replies_encrypted = True
            else:
                body = dec_body if self.replies_encrypted else raw_body
            self.power = bool(body[0x1])
            self.brightness = body[0x2]
            self.ct_kelvin = int.from_bytes(body[0x7:0x9], "big")
            if self.ct_kelvin:
                self.ct_kelvin = max(self._min_kelvin, min(self._max_kelvin, self.ct_kelvin))
            self.online = True

    def _send_set(self, msg_type, body, attempts=3):
        with self._lock:
            if not self.initialized and not self.init():
                return False
            payload = self._build(msg_type, body)
            # any set command switches the firmware into encrypted replies
            self.replies_encrypted = True
            for _ in range(attempts):
                try:
                    self.sock.sendto(payload, (self.host, self.dev_port))
                except OSError:
                    self.online = False
                    return False
                self._recv()  # ack
                time.sleep(0.3)
                self.refresh()
                yield_ok = self._matches(msg_type, body)
                if yield_ok:
                    return True
            return False

    def _matches(self, msg_type, body):
        if not self.online:
            return False
        if msg_type == MSG_POWER_ON:
            return self.power == bool(body[0])
        if msg_type == MSG_BRIGHTNESS:
            return self.brightness == body[0]
        if msg_type == MSG_COLOR_TEMP:
            return self.ct_kelvin == int.from_bytes(body, "big")
        return False

    def set_power(self, on):
        return self._send_set(MSG_POWER_ON, bytes([1 if on else 0]))

    def set_brightness(self, value):
        return self._send_set(MSG_BRIGHTNESS, bytes([max(1, min(255, value))]))

    def set_color_temp(self, kelvin):
        k = max(self._min_kelvin, min(self._max_kelvin, kelvin))
        return self._send_set(MSG_COLOR_TEMP, k.to_bytes(2, "big"))


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    host = config[CONF_HOST]
    min_kelvin = config[CONF_MIN_KELVIN]
    max_kelvin = config[CONF_MAX_KELVIN]
    ct_enabled = config[CONF_COLOR_TEMP]
    name = config[CONF_NAME]
    _LOGGER.info(
        "Setting up Opple light at %s (%s): color_temp=%s, kelvin=%d-%d",
        host, name, ct_enabled, min_kelvin, max_kelvin,
    )
    device = OppleProtocolDevice(host, min_kelvin=min_kelvin, max_kelvin=max_kelvin)
    await hass.async_add_executor_job(device.refresh)
    if device.online:
        _LOGGER.info("Opple light at %s initialized: %r", host, device.name)
    else:
        _LOGGER.warning("Opple light at %s did not answer yet; will keep retrying", host)
    async_add_entities([OppleLightEntity(device, name, ct_enabled, min_kelvin, max_kelvin)])


class OppleLightEntity(LightEntity):
    def __init__(self, device, name, ct_enabled, min_kelvin, max_kelvin):
        self._device = device
        self._attr_name = name
        self._attr_unique_id = f"opple_local_{device.host}"
        self._ct_enabled = ct_enabled
        if ct_enabled:
            self._attr_color_mode = ColorMode.COLOR_TEMP
            self._attr_supported_color_modes = {ColorMode.COLOR_TEMP}
            self._attr_min_color_temp_kelvin = min_kelvin
            self._attr_max_color_temp_kelvin = max_kelvin
        else:
            self._attr_color_mode = ColorMode.BRIGHTNESS
            self._attr_supported_color_modes = {ColorMode.BRIGHTNESS}

    @property
    def available(self):
        return self._device.online

    @property
    def is_on(self):
        return self._device.power

    @property
    def brightness(self):
        return self._device.brightness

    @property
    def color_temp_kelvin(self):
        if not self._ct_enabled or not self._device.ct_kelvin:
            return None
        return self._device.ct_kelvin

    async def async_will_remove_from_hass(self):
        await self.hass.async_add_executor_job(self._device.close)

    async def async_update(self):
        await self.hass.async_add_executor_job(self._device.refresh)

    async def async_turn_on(self, **kwargs):
        def apply():
            changed = False
            if not self._device.power:
                self._device.set_power(True)
                changed = True
            if ATTR_BRIGHTNESS in kwargs:
                self._device.set_brightness(kwargs[ATTR_BRIGHTNESS])
                changed = True
            if ATTR_COLOR_TEMP_KELVIN in kwargs and self._ct_enabled:
                self._device.set_color_temp(kwargs[ATTR_COLOR_TEMP_KELVIN])
                changed = True
            if not changed:
                self._device.refresh()
        await self.hass.async_add_executor_job(apply)

    async def async_turn_off(self, **kwargs):
        await self.hass.async_add_executor_job(self._device.set_power, False)
