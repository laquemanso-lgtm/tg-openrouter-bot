"""
Telegram Bot powered by OpenRouter API + OpenClaw Skills
Supports: AI chat, email send/read, PC remote control (cmd, screenshot, sysinfo,
app launch via registry lookup), voice message transcription.
"""

import os
import re
import sys

IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    import winreg
import asyncio
import logging
import smtplib
import imaplib
import email
import tempfile
import shutil
import subprocess
from email.header import decode_header
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from pathlib import Path
from dotenv import load_dotenv
import httpx
import psutil
if IS_WINDOWS:
    from PIL import ImageGrab
from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    ContextTypes,
    filters,
)
from telegram.constants import ParseMode, ChatAction

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
DEFAULT_MODEL = os.getenv("DEFAULT_MODEL", "openai/gpt-4o-mini")
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"
SKILLS_DIR = Path(__file__).parent / "skills"

# Email config
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS", "")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD", "")
EMAIL_SMTP_HOST = os.getenv("EMAIL_SMTP_HOST", "smtp.gmail.com")
EMAIL_SMTP_PORT = int(os.getenv("EMAIL_SMTP_PORT", "587"))
EMAIL_IMAP_HOST = os.getenv("EMAIL_IMAP_HOST", "imap.gmail.com")
EMAIL_IMAP_PORT = int(os.getenv("EMAIL_IMAP_PORT", "993"))

# PC control config
_raw_allowed = os.getenv("ALLOWED_USER_IDS", "")
ALLOWED_USER_IDS: set[int] = (
    {int(x.strip()) for x in _raw_allowed.split(",") if x.strip()}
    if _raw_allowed.strip() else set()
)
PC_COMMAND_TIMEOUT = int(os.getenv("PC_COMMAND_TIMEOUT", "30"))

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

POPULAR_MODELS = [
    ("openai/gpt-4o-mini", "GPT-4o Mini — быстрый, дешёвый"),
    ("openai/gpt-4o", "GPT-4o — умный, мощный"),
    ("anthropic/claude-3.5-sonnet", "Claude 3.5 Sonnet — лучший для кода"),
    ("anthropic/claude-3.5-haiku", "Claude 3.5 Haiku — быстрый Claude"),
    ("google/gemini-2.0-flash-001", "Gemini 2.0 Flash — быстрый Google"),
    ("google/gemini-pro-1.5", "Gemini 1.5 Pro — мощный Google"),
    ("meta-llama/llama-3.3-70b-instruct", "Llama 3.3 70B — бесплатный"),
    ("deepseek/deepseek-chat", "DeepSeek Chat — мощный и дешёвый"),
    ("mistralai/mistral-large", "Mistral Large — европейский AI"),
]

# ─── Auth ────────────────────────────────────────────────────────────────────

def is_allowed(update: Update) -> bool:
    if not ALLOWED_USER_IDS:
        return True
    return update.effective_user.id in ALLOWED_USER_IDS

async def deny(update: Update) -> None:
    await update.message.reply_text("🚫 Доступ запрещён.")

# ─── App Discovery via Windows Registry ──────────────────────────────────────

_APP_CACHE: dict[str, str] = {}  # name_lower -> full_exe_path

def _scan_registry_key(hive, key_path: str, cache: dict) -> None:
    if not IS_WINDOWS:
        return
    try:
        key = winreg.OpenKey(hive, key_path)
        i = 0
        while True:
            try:
                sub_name = winreg.EnumKey(key, i)
                sub_key = winreg.OpenKey(key, sub_name)
                try:
                    display_name, _ = winreg.QueryValueEx(sub_key, "DisplayName")
                    install_loc = ""
                    try:
                        install_loc, _ = winreg.QueryValueEx(sub_key, "InstallLocation")
                    except Exception:
                        pass
                    exe_path = ""
                    try:
                        exe_path, _ = winreg.QueryValueEx(sub_key, "DisplayIcon")
                        # DisplayIcon may be "path.exe,0" — strip icon index
                        exe_path = exe_path.split(",")[0].strip().strip('"')
                    except Exception:
                        pass

                    # Use install location — skip junk executables
                    _SKIP_EXE = {"uninstall", "unins000", "unins001", "setup", "update",
                                  "_setup", "install", "installer", "crashhandler",
                                  "crashreport", "crash_handler", "bugsplat", "helper"}
                    if install_loc and os.path.isdir(install_loc):
                        safe = re.sub(r'[^\w]', '', display_name.lower().split()[0]) if display_name else ""
                        for f in Path(install_loc).iterdir():
                            if f.suffix.lower() == ".exe" and f.stem.lower() not in _SKIP_EXE:
                                cache[f.stem.lower()] = str(f)
                                if safe:
                                    cache[safe] = str(f)

                    if exe_path and exe_path.lower().endswith(".exe") and os.path.isfile(exe_path):
                        stem = Path(exe_path).stem.lower()
                        if stem not in _SKIP_EXE:  # skip uninstallers from DisplayIcon too
                            cache[stem] = exe_path
                            if display_name:
                                safe = re.sub(r'[^\w\s]', '', display_name.lower()).strip()
                                cache[safe] = exe_path
                                first_word = safe.split()[0] if safe.split() else ""
                                if first_word:
                                    cache[first_word] = exe_path

                except Exception:
                    pass
                finally:
                    winreg.CloseKey(sub_key)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except Exception:
        pass


def build_app_cache() -> dict[str, str]:
    """Scan Windows registry to build app name → exe path mapping."""
    cache: dict[str, str] = {}
    if not IS_WINDOWS:
        return cache
    keys = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, path in keys:
        _scan_registry_key(hive, path, cache)

    # Also add common built-in apps
    builtin = {
        "notepad": r"C:\Windows\System32\notepad.exe",
        "calc": r"C:\Windows\System32\calc.exe",
        "calculator": r"C:\Windows\System32\calc.exe",
        "mspaint": r"C:\Windows\System32\mspaint.exe",
        "paint": r"C:\Windows\System32\mspaint.exe",
        "explorer": r"C:\Windows\explorer.exe",
        "cmd": r"C:\Windows\System32\cmd.exe",
        "powershell": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "taskmgr": r"C:\Windows\System32\Taskmgr.exe",
        "regedit": r"C:\Windows\regedit.exe",
        "control": r"C:\Windows\System32\control.exe",
    }
    for k, v in builtin.items():
        if os.path.isfile(v):
            cache[k] = v

    # Scan Desktop shortcuts (.lnk files) — picks up Steam games, custom shortcuts, etc.
    desktop_dirs = [
        Path.home() / "Desktop",
        Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop",
    ]
    for desktop in desktop_dirs:
        if desktop.exists():
            for lnk in desktop.iterdir():
                if lnk.suffix.lower() == ".lnk" and lnk.is_file():
                    name = lnk.stem.lower()  # e.g. "dota 2" from "Dota 2.lnk"
                    cache[name] = str(lnk)
                    first_word = name.split()[0] if name.split() else name
                    if first_word not in cache:  # don't overwrite exact matches
                        cache[first_word] = str(lnk)

    # Scan Start Menu via Get-StartApps — same source as Windows Search bar
    # Returns Win32 exe paths AND UWP app IDs (appid:// style)
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-StartApps | ConvertTo-Csv -NoTypeInformation"],
            capture_output=True, timeout=15,
        )
        csv_text = result.stdout.decode("utf-8", errors="replace")
        lines = csv_text.strip().splitlines()
        # CSV: "Name","AppID"
        for line in lines[1:]:  # skip header
            line = line.strip().strip('"')
            parts = line.split('","')
            if len(parts) == 2:
                app_name = parts[0].lower().strip()
                app_id = parts[1].strip().strip('"')
                if not app_name:
                    continue
                # Win32 app: AppID is the exe path
                if app_id.lower().endswith(".exe") and os.path.isfile(app_id):
                    _SKIP_EXE_S = {"uninstall", "setup", "update", "installer"}
                    stem = Path(app_id).stem.lower()
                    if stem not in _SKIP_EXE_S:
                        cache[app_name] = app_id
                        first = app_name.split()[0]
                        if first not in cache:
                            cache[first] = app_id
                else:
                    # UWP / Store app: store as special marker "uwp:AppID"
                    uwp_val = f"uwp:{app_id}"
                    cache[app_name] = uwp_val
                    first = app_name.split()[0]
                    if first not in cache:
                        cache[first] = uwp_val
    except Exception as e:
        logger.warning(f"Get-StartApps scan failed: {e}")

    logger.info(f"App cache built: {len(cache)} entries")
    return cache


def find_app_path(query: str) -> str | None:
    """Look up an app by name/exe in the cache. Returns full path or None."""
    global _APP_CACHE
    q = query.lower().strip()
    q_no_ext = q.removesuffix(".exe")

    # 1. Exact match (fastest, most reliable)
    for key in [q, q_no_ext]:
        if key in _APP_CACHE:
            return _APP_CACHE[key]

    # 2. Key starts with query (e.g., query="steam" matches "steam launcher")
    for k, v in _APP_CACHE.items():
        if k.startswith(q_no_ext + " ") or k == q_no_ext:
            return v

    # 3. Query starts with key (e.g., query="dota 2" -> key="dota")
    for k, v in _APP_CACHE.items():
        if len(k) >= 3 and q_no_ext.startswith(k):
            return v

    # 4. Word-boundary substring: query is a whole word inside key
    # (e.g., query="steam" should NOT match "rockstarsteamhelper")
    import re as _re
    pattern = _re.compile(r'(?<![a-z0-9])' + _re.escape(q_no_ext) + r'(?![a-z0-9])')
    for k, v in _APP_CACHE.items():
        if pattern.search(k):
            return v

    # 5. Direct absolute path
    if os.path.isabs(query) and os.path.isfile(query):
        return query

    return None

# ─── PC Control ──────────────────────────────────────────────────────────────

def run_pc_command(cmd: str, timeout: int = PC_COMMAND_TIMEOUT) -> tuple[bool, str]:
    """Execute a PowerShell command. Returns (success, output)."""
    if not IS_WINDOWS:
        return False, "❌ Управление ПК доступно только при запуске бота на Windows."
    try:
        ps_cmd = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            + cmd
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, timeout=timeout,
        )

        def _decode(b: bytes) -> str:
            try:
                return b.decode("utf-8", errors="replace").strip()
            except Exception:
                return b.decode("cp1251", errors="replace").strip()

        output = _decode(result.stdout)
        stderr = _decode(result.stderr)
        if result.returncode != 0:
            return False, f"stderr: {stderr}\nstdout: {output}"
        return True, output or "(нет вывода)"
    except subprocess.TimeoutExpired:
        return False, f"⏰ Timeout: команда выполнялась дольше {timeout} сек."
    except Exception as e:
        return False, f"Ошибка запуска: {e}"


def launch_app(app_query: str) -> tuple[bool, str]:
    """Launch a GUI application by name, .lnk shortcut, UWP app, or full path."""
    if not IS_WINDOWS:
        return False, "❌ Запуск приложений доступен только при запуске бота на Windows."
    path = find_app_path(app_query)
    if not path:
        if os.path.exists(app_query):
            path = app_query
        else:
            return False, (
                f"❌ Приложение '{app_query}' не найдено. Попробуй /apps {app_query.split()[0]}"
            )
    try:
        # UWP / Store app — launched via shell:AppsFolder
        if path.startswith("uwp:"):
            app_id = path[4:]
            subprocess.Popen(
                ["explorer", f"shell:AppsFolder\\{app_id}"],
                creationflags=0x00000008,
            )
            return True, f"✅ Запущен: {app_query.title()} (UWP)"

        ext = Path(path).suffix.lower()
        if ext == ".lnk" or not os.path.isfile(path):
            subprocess.Popen(
                ["cmd", "/c", "start", "", path],
                creationflags=0x00000008,
            )
        else:
            subprocess.Popen(
                [path],
                creationflags=0x00000008 | 0x00000200,
            )
        name = Path(path).stem or path
        return True, f"✅ Запущен: {name}"
    except PermissionError:
        return False, f"❌ Нет прав для запуска '{Path(path).name}'. Нужен администратор."
    except Exception as e:
        return False, f"❌ Ошибка запуска '{app_query}': {e}"


def open_url(url: str) -> tuple[bool, str]:
    """Open a URL or file using Windows default handler (default browser, etc.)."""
    if not IS_WINDOWS:
        return False, "❌ Открытие URL доступно только при запуске бота на Windows."
    try:
        # cmd /c start is the safest way — respects default browser (Edge, Firefox, etc.)
        subprocess.Popen(
            ["cmd", "/c", "start", "", url],
            creationflags=0x00000008,  # DETACHED_PROCESS
        )
        return True, f"✅ Открываю в браузере по умолчанию: {url}"
    except Exception as e:
        return False, f"❌ Ошибка открытия: {e}"


def take_screenshot() -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "❌ Скриншот доступен только при запуске на Windows."
    try:
        img = ImageGrab.grab()
        tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
        img.save(tmp.name, "PNG")
        return True, tmp.name
    except Exception as e:
        return False, f"Ошибка скриншота: {e}"


def get_system_info() -> str:
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("C:\\")

    def fmt(b: int) -> str:
        return f"{b / (1024**3):.1f} ГБ"

    lines = [
        "🖥️ *Информация о системе*\n",
        f"🔲 CPU: `{cpu}%`",
        f"🧠 RAM: `{fmt(ram.used)} / {fmt(ram.total)}` ({ram.percent:.0f}%)",
        f"💾 Диск C: `{fmt(disk.used)} / {fmt(disk.total)}` ({disk.percent:.0f}%)",
    ]
    try:
        procs = sorted(
            psutil.process_iter(["name", "cpu_percent", "memory_percent"]),
            key=lambda p: p.info["cpu_percent"] or 0, reverse=True,
        )[:5]
        lines.append("\n📋 *Топ процессов по CPU:*")
        for p in procs:
            lines.append(
                f"  • `{p.info['name'][:25]}` — CPU: {p.info['cpu_percent']:.1f}%, "
                f"RAM: {p.info['memory_percent']:.1f}%"
            )
    except Exception:
        pass
    return "\n".join(lines)


def search_apps(query: str) -> str:
    """Search app cache by name, return formatted list."""
    global _APP_CACHE
    q = query.lower()
    matches = {k: v for k, v in _APP_CACHE.items() if q in k}
    if not matches:
        return f"🔍 Ничего не найдено по запросу `{query}`."
    lines = [f"🔍 *Найдено приложений ({len(matches)}):*\n"]
    for name, path in list(matches.items())[:20]:
        lines.append(f"• `{name}` → `{Path(path).name}`")
    return "\n".join(lines)

# ─── Voice transcription ──────────────────────────────────────────────────────

async def transcribe_voice(file_path: str, model: str = "openai/whisper-large-v3") -> str:
    """Transcribe audio file using OpenRouter's Whisper endpoint."""
    # Try OpenRouter first (may not support audio), fall back to OpenAI direct
    try:
        import base64
        with open(file_path, "rb") as f:
            audio_b64 = base64.b64encode(f.read()).decode()

        headers = {
            "Authorization": f"Bearer {OPENROUTER_API_KEY}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Transcribe this audio exactly as spoken."},
                        {"type": "input_audio", "input_audio": {"data": audio_b64, "format": "ogg"}},
                    ],
                }
            ],
        }
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(OPENROUTER_API_URL, headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
    except Exception as e:
        return f"❌ Не удалось транскрибировать: {e}"

# ─── Skill helpers ────────────────────────────────────────────────────────────

def get_installed_skills() -> list[dict]:
    skills = []
    if not SKILLS_DIR.exists():
        return skills
    for skill_md in SKILLS_DIR.glob("*/SKILL.md"):
        slug = skill_md.parent.name
        content = skill_md.read_text(encoding="utf-8", errors="ignore")
        name, description = slug, ""
        if content.startswith("---"):
            parts = content.split("---", 2)
            if len(parts) >= 3:
                for line in parts[1].splitlines():
                    if line.startswith("name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("description:"):
                        description = line.split(":", 1)[1].strip()[:120]
        skills.append({"slug": slug, "name": name, "description": description, "path": str(skill_md)})
    return skills


def send_email(to: str, subject: str, body: str) -> tuple[bool, str]:
    if not EMAIL_ADDRESS or not EMAIL_PASSWORD:
        return False, "Email не настроен."
    try:
        msg = MIMEMultipart()
        msg["From"] = EMAIL_ADDRESS
        msg["To"] = to
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain", "utf-8"))
        with smtplib.SMTP(EMAIL_SMTP_HOST, EMAIL_SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            server.sendmail(EMAIL_ADDRESS, to, msg.as_string())
        return True, f"✅ Письмо отправлено на {to}"
    except smtplib.SMTPAuthenticationError:
        return False, "❌ Ошибка аутентификации."
    except Exception as e:
        return False, f"❌ Ошибка: {e}"


def _decode_header_value(value: str) -> str:
    parts = decode_header(value)
    return "".join(
        p.decode(cs or "utf-8", errors="replace") if isinstance(p, bytes) else str(p)
        for p, cs in parts
    )


def read_emails(count: int = 5, folder: str = "INBOX", unread_only: bool = False) -> list[dict]:
    if not EMAIL_ADDRESS or not EMAIL_PASSWORD:
        return [{"error": "Email не настроен."}]
    try:
        mail = imaplib.IMAP4_SSL(EMAIL_IMAP_HOST, EMAIL_IMAP_PORT)
        mail.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        mail.select(folder)
        status, data = mail.search(None, "UNSEEN" if unread_only else "ALL")
        if status != "OK":
            return [{"error": "Не удалось получить список писем."}]
        ids = list(reversed(data[0].split()[-count:]))
        results = []
        for uid in ids:
            status, msg_data = mail.fetch(uid, "(RFC822)")
            if status != "OK" or not msg_data or not msg_data[0]:
                continue
            raw = msg_data[0][1] if isinstance(msg_data[0], tuple) else None
            if not raw:
                continue
            msg = email.message_from_bytes(raw)
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain" and not part.get("Content-Disposition"):
                        charset = part.get_content_charset() or "utf-8"
                        body = part.get_payload(decode=True).decode(charset, errors="replace")
                        break
            else:
                charset = msg.get_content_charset() or "utf-8"
                body = msg.get_payload(decode=True).decode(charset, errors="replace")
            results.append({
                "from": _decode_header_value(msg.get("From", "")),
                "subject": _decode_header_value(msg.get("Subject", "(без темы)")),
                "date": msg.get("Date", ""),
                "body": body[:500] + ("..." if len(body) > 500 else ""),
            })
        mail.logout()
        return results
    except Exception as e:
        return [{"error": str(e)}]


def format_emails_text(emails: list[dict]) -> str:
    if not emails:
        return "📭 Писем не найдено."
    if "error" in emails[0]:
        return f"❌ {emails[0]['error']}"
    return "\n\n".join(
        f"📧 *{i}. {e['subject'][:60]}*\n"
        f"   От: {e['from'][:50]}\n"
        f"   {e['date'][:30]}\n"
        f"   {e['body'][:200].strip()}"
        for i, e in enumerate(emails, 1)
    )


def build_system_prompt() -> str:
    base = (
        "You are a helpful AI assistant inside a Telegram bot. "
        "Respond in the same language the user writes in. Be concise.\n\n"
    )

    if EMAIL_ADDRESS:
        base += (
            "## Email\n"
            f"Email: {EMAIL_ADDRESS}\n"
            "Send: [[SEND_EMAIL:to@mail.com|Subject|Body]]\n"
            "Read: [[READ_EMAILS:5]] or [[READ_EMAILS:10:unread]]\n\n"
        )

    base += (
        "## PC Control\n"
        "You control the user's Windows PC. Use ONLY these tags:\n\n"
        "**Run PowerShell** (text output):\n"
        "[[RUN_CMD:Get-Process | Select-Object -First 5 Name,CPU]]\n\n"
        "**Open URL or website** (uses default browser — Edge/Firefox/etc.):\n"
        "[[OPEN_URL:https://youtube.com]]\n"
        "[[OPEN_URL:https://google.com]]\n\n"
        "**Launch an installed app** (by name — bot finds the path):\n"
        "[[LAUNCH_APP:steam]]\n"
        "[[LAUNCH_APP:notepad]]\n\n"
        "STRICT RULES — violation causes errors:\n"
        "- FORBIDDEN: using `start`, `Start-Process`, `Invoke-Item` inside [[RUN_CMD:...]]\n"
        "- FORBIDDEN: guessing exe paths or using Get-ChildItem to search\n"
        "- For any URL or website → always use [[OPEN_URL:url]]\n"
        "- For any app/program → always use [[LAUNCH_APP:name]]\n"
        "- [[RUN_CMD:...]] is ONLY for commands that produce text output\n"
        "- RUN_CMD timeout: 30 seconds — no long searches\n"
        "- To list files: [[RUN_CMD:Get-ChildItem C:\\ | Select-Object -First 10 Name]]\n"
        "- To kill process: [[RUN_CMD:Stop-Process -Name notepad -Force]]\n\n"
    )

    skills = get_installed_skills()
    if not skills:
        return base
    base += "\n\n# Installed Skills\n"
    for skill in skills:
        content = Path(skill["path"]).read_text(encoding="utf-8", errors="ignore")
        base += f"\n---\n## {skill['name']}\n{content}"
    return base

# ─── User state ──────────────────────────────────────────────────────────────

def get_user_state(context: ContextTypes.DEFAULT_TYPE) -> dict:
    if "history" not in context.user_data:
        context.user_data["history"] = []
    if "model" not in context.user_data:
        context.user_data["model"] = DEFAULT_MODEL
    return context.user_data

# ─── OpenRouter ──────────────────────────────────────────────────────────────

async def call_openrouter(messages: list, model: str) -> str:
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/VoltAgent/awesome-openclaw-skills",
        "X-Title": "TG OpenRouter Bot",
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(OPENROUTER_API_URL, headers=headers,
                                 json={"model": model, "messages": messages})
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]

# ─── Handlers ────────────────────────────────────────────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)
    skills = get_installed_skills()
    text = (
        f"👋 *AI-бот OpenRouter + PC Control*\n\n"
        f"🤖 Модель: `{state['model']}`\n"
        f"🔧 Скиллов: {len(skills)}\n"
        f"📧 Email: `{EMAIL_ADDRESS or 'не настроен'}`\n"
        f"🖥️ Приложений в индексе: {len(_APP_CACHE)}\n\n"
        f"*Команды:*\n"
        f"/cmd `<команда>` — PowerShell\n"
        f"/screenshot — скриншот\n"
        f"/sysinfo — загрузка системы\n"
        f"/apps `<запрос>` — поиск приложений\n"
        f"/email `кому | Тема | Текст`\n"
        f"/inbox `[N]` `[unread]`\n"
        f"/models, /model `<slug>`, /clear, /info\n"
        f"/skills, /skill install|remove|search `<slug>`\n\n"
        f"🎙️ Голосовые сообщения: отправь войс — бот транскрибирует и ответит AI."
    )
    await update.message.reply_text(text, parse_mode=ParseMode.MARKDOWN)


async def models_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    lines = ["*Популярные модели:*\n"]
    for slug, desc in POPULAR_MODELS:
        lines.append(f"• `{slug}`\n  _{desc}_")
    lines.append("\n`/model openai/gpt-4o` — сменить\n[openrouter.ai/models](https://openrouter.ai/models)")
    await update.message.reply_text("\n".join(lines), parse_mode=ParseMode.MARKDOWN)


async def model_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)
    if not context.args:
        await update.message.reply_text(f"🤖 Модель: `{state['model']}`", parse_mode=ParseMode.MARKDOWN)
        return
    state["model"] = context.args[0].strip()
    await update.message.reply_text(f"✅ Модель: `{state['model']}`", parse_mode=ParseMode.MARKDOWN)


async def clear_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)
    count = len(state["history"])
    state["history"] = []
    await update.message.reply_text(f"🗑️ История очищена ({count} сообщений).")


async def info_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)
    skills = get_installed_skills()
    skill_names = ", ".join(f"`{s['slug']}`" for s in skills) or "нет"
    await update.message.reply_text(
        f"ℹ️ *Сессия*\n\n"
        f"🤖 Модель: `{state['model']}`\n"
        f"💬 История: {len(state['history'])}\n"
        f"🔧 Скиллы: {skill_names}\n"
        f"📧 Email: `{EMAIL_ADDRESS or 'нет'}`\n"
        f"🖥️ Приложений: {len(_APP_CACHE)}",
        parse_mode=ParseMode.MARKDOWN,
    )

async def email_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    if not context.args:
        await update.message.reply_text(
            "📧 `/email кому@mail.com | Тема | Текст`", parse_mode=ParseMode.MARKDOWN)
        return
    parts = [p.strip() for p in " ".join(context.args).split("|")]
    if len(parts) < 3:
        await update.message.reply_text("❗ Формат: `/email кому | Тема | Текст`", parse_mode=ParseMode.MARKDOWN)
        return
    msg = await update.message.reply_text(f"📨 Отправляю на `{parts[0]}`...", parse_mode=ParseMode.MARKDOWN)
    loop = asyncio.get_event_loop()
    _, result = await loop.run_in_executor(None, send_email, parts[0], parts[1], " | ".join(parts[2:]))
    await msg.edit_text(result)


async def inbox_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    count, unread_only = 5, False
    for arg in (context.args or []):
        if arg.isdigit():
            count = min(int(arg), 20)
        elif arg.lower() in ("unread", "непрочитанные"):
            unread_only = True
    msg = await update.message.reply_text(f"📬 Загружаю {count} писем...")
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(None, read_emails, count, "INBOX", unread_only)
    text = format_emails_text(data)
    for i in range(0, len(text), 4096):
        if i == 0:
            await msg.edit_text(text[:4096], parse_mode=ParseMode.MARKDOWN)
        else:
            await update.message.reply_text(text[i:i+4096], parse_mode=ParseMode.MARKDOWN)


async def cmd_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    if not context.args:
        await update.message.reply_text(
            "💻 `/cmd Get-Process | Select-Object -First 5`\n`/cmd dir C:\\`",
            parse_mode=ParseMode.MARKDOWN)
        return
    cmd = " ".join(context.args)
    msg = await update.message.reply_text(f"⚙️ `{cmd[:100]}`...", parse_mode=ParseMode.MARKDOWN)
    loop = asyncio.get_event_loop()
    success, output = await loop.run_in_executor(None, run_pc_command, cmd)
    icon = "✅" if success else "❌"
    await msg.edit_text(f"{icon} `{cmd[:80]}`\n\n```\n{output[:3800]}\n```", parse_mode=ParseMode.MARKDOWN)


async def screenshot_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    msg = await update.message.reply_text("📸 Делаю скриншот...")
    loop = asyncio.get_event_loop()
    success, result = await loop.run_in_executor(None, take_screenshot)
    if success:
        await msg.delete()
        with open(result, "rb") as f:
            await update.message.reply_photo(photo=f, caption="🖥️ Скриншот")
        try:
            os.unlink(result)
        except Exception:
            pass
    else:
        await msg.edit_text(f"❌ {result}")


async def sysinfo_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    msg = await update.message.reply_text("📊 Собираю данные...")
    loop = asyncio.get_event_loop()
    info = await loop.run_in_executor(None, get_system_info)
    await msg.edit_text(info, parse_mode=ParseMode.MARKDOWN)


async def apps_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/apps <query> — search installed apps by name."""
    if not is_allowed(update):
        return await deny(update)
    if not context.args:
        await update.message.reply_text(
            f"🖥️ Приложений в индексе: *{len(_APP_CACHE)}*\n\n"
            f"Поиск: `/apps steam`", parse_mode=ParseMode.MARKDOWN)
        return
    query = " ".join(context.args)
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(None, search_apps, query)
    await update.message.reply_text(result, parse_mode=ParseMode.MARKDOWN)


async def skills_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    skills = get_installed_skills()
    if not skills:
        await update.message.reply_text(
            "🔧 Скиллов нет.\n`/skill install <slug>`", parse_mode=ParseMode.MARKDOWN)
        return
    lines = [f"🔧 *Скиллы ({len(skills)}):*\n"]
    for s in skills:
        lines.append(f"• *{s['name']}* (`{s['slug']}`)")
        if s["description"]:
            lines.append(f"  _{s['description'][:100]}_")
    await update.message.reply_text("\n".join(lines), parse_mode=ParseMode.MARKDOWN)


async def skill_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    if not context.args:
        await update.message.reply_text(
            "`/skill install|remove|search <slug>`", parse_mode=ParseMode.MARKDOWN)
        return
    action, rest = context.args[0].lower(), context.args[1:]

    if action == "install":
        if not rest:
            await update.message.reply_text("Укажи slug: `/skill install openrouter-analytics`", parse_mode=ParseMode.MARKDOWN)
            return
        slug = rest[0]
        msg = await update.message.reply_text(f"⏳ Устанавливаю `{slug}`...", parse_mode=ParseMode.MARKDOWN)
        loop = asyncio.get_event_loop()
        success, output = await loop.run_in_executor(None, _install_skill, slug)
        if success:
            await msg.edit_text(f"✅ Скилл `{slug}` установлен!", parse_mode=ParseMode.MARKDOWN)
        else:
            await msg.edit_text(f"❌ Ошибка:\n```\n{output[:400]}\n```", parse_mode=ParseMode.MARKDOWN)

    elif action == "remove":
        if not rest:
            await update.message.reply_text("Укажи slug.", parse_mode=ParseMode.MARKDOWN)
            return
        slug = rest[0]
        skill_path = SKILLS_DIR / slug
        if not skill_path.exists():
            await update.message.reply_text(f"❌ `{slug}` не найден.", parse_mode=ParseMode.MARKDOWN)
            return
        shutil.rmtree(skill_path)
        await update.message.reply_text(f"✅ `{slug}` удалён.", parse_mode=ParseMode.MARKDOWN)

    elif action == "search":
        if not rest:
            await update.message.reply_text("Укажи запрос.", parse_mode=ParseMode.MARKDOWN)
            return
        query = " ".join(rest)
        msg = await update.message.reply_text(f"🔍 `{query}`...", parse_mode=ParseMode.MARKDOWN)
        try:
            result = subprocess.run(
                ["npx", "clawhub@latest", "search", query, "--no-input"],
                capture_output=True, text=True, timeout=30, cwd=str(Path(__file__).parent),
            )
            output = result.stdout.strip()
            if output:
                lines = []
                for line in output.splitlines()[:15]:
                    p = line.split("  ", 2)
                    lines.append(f"• `{p[0].strip()}` — {p[1].strip() if len(p) > 1 else ''}")
                text = "🔍 *Найдено:*\n\n" + "\n".join(lines) + "\n\n_`/skill install <slug>`_"
            else:
                text = f"🤷 `{query}` — ничего не найдено."
            await msg.edit_text(text, parse_mode=ParseMode.MARKDOWN)
        except Exception as e:
            await msg.edit_text(f"❌ `{e}`", parse_mode=ParseMode.MARKDOWN)
    else:
        await update.message.reply_text(f"❓ `{action}` — используй `install`, `remove`, `search`", parse_mode=ParseMode.MARKDOWN)


def _install_skill(slug: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["npx", "clawhub@latest", "install", slug, "--no-input", "--dir", str(SKILLS_DIR)],
            capture_output=True, text=True, timeout=60, cwd=str(Path(__file__).parent),
        )
        return result.returncode == 0, result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return False, "Timeout."
    except Exception as e:
        return False, str(e)


# ─── Message Handler ─────────────────────────────────────────────────────────

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)
    user_text = update.message.text
    model = state["model"]

    await update.message.chat.send_action(ChatAction.TYPING)

    system_prompt = build_system_prompt()
    messages = [{"role": "system", "content": system_prompt}] + state["history"][-20:]
    messages.append({"role": "user", "content": user_text})
    state["history"].append({"role": "user", "content": user_text})
    if len(state["history"]) > 40:
        state["history"] = state["history"][-40:]

    try:
        reply = await call_openrouter(messages, model)
        state["history"].append({"role": "assistant", "content": reply})

        email_pattern = re.compile(r'\[\[SEND_EMAIL:([^|\]]+)\|([^|\]]+)\|([^\]]+)\]\]', re.DOTALL)
        read_pattern = re.compile(r'\[\[READ_EMAILS:(\d+)(?::(unread))?\]\]', re.IGNORECASE)
        cmd_pattern = re.compile(r'\[\[RUN_CMD:([^\]]+)\]\]', re.DOTALL)
        app_pattern = re.compile(r'\[\[LAUNCH_APP:([^\]]+)\]\]', re.DOTALL)
        url_pattern = re.compile(r'\[\[OPEN_URL:([^\]]+)\]\]', re.DOTALL)

        email_matches = email_pattern.findall(reply)
        read_matches = read_pattern.findall(reply)
        cmd_matches = cmd_pattern.findall(reply)
        app_matches = app_pattern.findall(reply)
        url_matches = url_pattern.findall(reply)

        clean = email_pattern.sub("", reply)
        clean = read_pattern.sub("", clean)
        clean = cmd_pattern.sub("", clean)
        clean = app_pattern.sub("", clean)
        clean = url_pattern.sub("", clean).strip()

        if clean:
            for i in range(0, len(clean), 4096):
                await update.message.reply_text(clean[i:i+4096])

        loop = asyncio.get_event_loop()

        for count_str, unread_flag in read_matches:
            count = min(int(count_str), 20)
            unread_only = bool(unread_flag)
            fetch_msg = await update.message.reply_text(
                f"📬 Загружаю {'непрочитанные' if unread_only else 'последние'} {count} писем...")
            data = await loop.run_in_executor(None, read_emails, count, "INBOX", unread_only)
            text = format_emails_text(data)
            for i in range(0, len(text), 4096):
                if i == 0:
                    await fetch_msg.edit_text(text[:4096], parse_mode=ParseMode.MARKDOWN)
                else:
                    await update.message.reply_text(text[i:i+4096], parse_mode=ParseMode.MARKDOWN)

        for to_addr, subject, body in email_matches:
            send_msg = await update.message.reply_text(
                f"📨 Отправляю на `{to_addr.strip()}`...", parse_mode=ParseMode.MARKDOWN)
            _, result = await loop.run_in_executor(None, send_email, to_addr.strip(), subject.strip(), body.strip())
            await send_msg.edit_text(result)

        for cmd in cmd_matches:
            cmd = cmd.strip()
            run_msg = await update.message.reply_text(f"⚙️ {cmd[:100]}...")
            success, output = await loop.run_in_executor(None, run_pc_command, cmd)
            import html as _html
            icon = "✅" if success else "❌"
            safe_cmd = _html.escape(cmd[:80])
            safe_out = _html.escape(output[:3800])
            await run_msg.edit_text(
                f"{icon} <code>{safe_cmd}</code>\n\n<pre>{safe_out}</pre>",
                parse_mode=ParseMode.HTML)

        for app_query in app_matches:
            app_query = app_query.strip()
            run_msg = await update.message.reply_text(f"🚀 Запускаю {app_query}...")
            success, result_text = await loop.run_in_executor(None, launch_app, app_query)
            await run_msg.edit_text(result_text)

        for url in url_matches:
            url = url.strip()
            run_msg = await update.message.reply_text(
                f"🌐 Открываю {url[:100]}...")
            success, result_text = await loop.run_in_executor(None, open_url, url)
            await run_msg.edit_text(result_text)

        if not any([clean, email_matches, read_matches, cmd_matches, app_matches, url_matches]):
            await update.message.reply_text("(пустой ответ от модели)")

    except httpx.HTTPStatusError as e:
        logger.error(f"OpenRouter HTTP error: {e}")
        await update.message.reply_text(
            f"❌ OpenRouter HTTP {e.response.status_code}. Попробуй `/model openai/gpt-4o-mini`",
            parse_mode=ParseMode.MARKDOWN)
        if state["history"]:
            state["history"].pop()
    except Exception as e:
        logger.error(f"Error: {e}")
        await update.message.reply_text(f"❌ {str(e)[:200]}")
        if state["history"]:
            state["history"].pop()


async def handle_voice(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle voice messages: transcribe then process as text."""
    if not is_allowed(update):
        return await deny(update)
    state = get_user_state(context)

    msg = await update.message.reply_text("🎙️ Транскрибирую голосовое сообщение...")
    voice = update.message.voice
    voice_file = await context.bot.get_file(voice.file_id)

    with tempfile.NamedTemporaryFile(suffix=".ogg", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        await voice_file.download_to_drive(tmp_path)
        text = await transcribe_voice(tmp_path)
        await msg.edit_text(f"🎙️ *Ты сказал:* {text}", parse_mode=ParseMode.MARKDOWN)

        # Now process the transcribed text as a regular message
        model = state["model"]
        system_prompt = build_system_prompt()
        messages = [{"role": "system", "content": system_prompt}] + state["history"][-20:]
        messages.append({"role": "user", "content": text})
        state["history"].append({"role": "user", "content": f"[голос] {text}"})

        await update.message.chat.send_action(ChatAction.TYPING)
        try:
            reply = await call_openrouter(messages, model)
            state["history"].append({"role": "assistant", "content": reply})
            for i in range(0, len(reply), 4096):
                await update.message.reply_text(reply[i:i+4096])
        except Exception as e:
            await update.message.reply_text(f"❌ AI ошибка: {e}")
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass


# ─── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    global _APP_CACHE

    print("🚀 Запуск Telegram бота...")
    print(f"🤖 Модель: {DEFAULT_MODEL}")

    print("🔍 Сканирую реестр для индексации приложений...")
    _APP_CACHE = build_app_cache()
    print(f"🖥️ Найдено приложений: {len(_APP_CACHE)}")

    skills = get_installed_skills()
    if skills:
        print(f"🔧 Скиллов: {len(skills)}")
    else:
        print("🔧 Скиллов не установлено")

    if ALLOWED_USER_IDS:
        print(f"🔐 Разрешённые ID: {', '.join(str(uid) for uid in ALLOWED_USER_IDS)}")
    else:
        print("⚠️  Whitelist не задан — бот открыт для всех!")

    app = Application.builder().token(TELEGRAM_BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("models", models_command))
    app.add_handler(CommandHandler("model", model_command))
    app.add_handler(CommandHandler("clear", clear_command))
    app.add_handler(CommandHandler("info", info_command))
    app.add_handler(CommandHandler("email", email_command))
    app.add_handler(CommandHandler("inbox", inbox_command))
    app.add_handler(CommandHandler("cmd", cmd_command))
    app.add_handler(CommandHandler("screenshot", screenshot_command))
    app.add_handler(CommandHandler("sysinfo", sysinfo_command))
    app.add_handler(CommandHandler("apps", apps_command))
    app.add_handler(CommandHandler("skills", skills_command))
    app.add_handler(CommandHandler("skill", skill_command))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
    app.add_handler(MessageHandler(filters.VOICE, handle_voice))

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    print("✅ Бот запущен!")
    try:
        app.run_polling(allowed_updates=Update.ALL_TYPES)
    except KeyboardInterrupt:
        print("\n🛑 Бот остановлен.")


if __name__ == "__main__":
    main()
