#!/usr/bin/env python3
"""
Telegram бот для мониторинга рыночных заявок на mangabuff.ru
Отслеживает новые заявки для одного или нескольких рангов.
(без вывода существующих заявок при старте)
Добавлена автоматическая продажа при цене >= 2 (без отдельного метода).
"""

import os
import sys
import json
import re
import time
import threading
import logging
from pathlib import Path
from urllib.parse import unquote

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("❌ Установите beautifulsoup4: pip install beautifulsoup4")
    sys.exit(1)

# ---------- curl_cffi ----------
USE_CURL_CFFI = True
try:
    from curl_cffi.requests import Session as CffiSession
except ImportError:
    USE_CURL_CFFI = False
    print("[WARN] curl_cffi не установлен, используем requests. Возможны проблемы с Cloudflare.")
    import requests

try:
    import telebot
    from telebot import types
except ImportError:
    print("❌ Установите pyTelegramBotAPI: pip install pyTelegramBotAPI")
    sys.exit(1)

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    print("❌ Установите python-dotenv: pip install python-dotenv")
    sys.exit(1)

logging.basicConfig(
    format='%(asctime)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

# ==================== КЛАСС АВТОРИЗАЦИИ ====================
class MangaBuffAuth:
    BASE_URL = "https://mangabuff.ru"

    def __init__(self, proxy: dict = None, impersonate: str = "chrome131"):
        self.impersonate = impersonate
        self.proxy = proxy
        self._setup_session(proxy)

    def _setup_session(self, proxy):
        global USE_CURL_CFFI
        if USE_CURL_CFFI:
            try:
                self.session = CffiSession(impersonate=self.impersonate)
                logger.info(f"✅ Используем curl_cffi с impersonate={self.impersonate}")
            except Exception as e:
                logger.warning(f"⚠️ Ошибка инициализации curl_cffi: {e}. Переключаемся на requests.")
                USE_CURL_CFFI = False
                self.session = requests.Session()
        else:
            self.session = requests.Session()

        if proxy:
            self.session.proxies.update(proxy)

        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.109 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
            'Accept-Language': 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
            'Accept-Encoding': 'gzip, deflate, br',
            'Sec-Ch-Ua': '"Google Chrome";v="131", "Not_A Brand";v="8"',
            'Sec-Ch-Ua-Mobile': '?0',
            'Sec-Ch-Ua-Platform': '"Windows"',
            'Upgrade-Insecure-Requests': '1',
            'Cache-Control': 'no-cache',
            'Pragma': 'no-cache',
        })

    def _get_csrf_from_cookies(self) -> str:
        xsrf = self.session.cookies.get('XSRF-TOKEN')
        if xsrf:
            return unquote(xsrf)
        for cookie in self.session.cookies:
            name = cookie.name if hasattr(cookie, 'name') else cookie
            if name.upper() == 'XSRF-TOKEN':
                value = cookie.value if hasattr(cookie, 'value') else self.session.cookies[name]
                return unquote(value)
        return ''

    def _get_csrf_from_html(self, html: str) -> str:
        soup = BeautifulSoup(html, 'html.parser')
        meta = soup.find('meta', {'name': 'csrf-token'})
        if meta and meta.get('content'):
            return meta['content']
        token_input = soup.find('input', {'name': '_token'})
        if token_input and token_input.get('value'):
            return token_input['value']
        return ''

    def login(self, email: str, password: str):
        resp = self.session.get(f'{self.BASE_URL}/login')
        if resp.status_code != 200:
            return False, f'GET login failed: HTTP {resp.status_code}'

        csrf = self._get_csrf_from_cookies()
        if not csrf:
            csrf = self._get_csrf_from_html(resp.text)
        if not csrf:
            return False, 'CSRF token not found'

        time.sleep(1)

        login_data = {'email': email, 'password': password, 'remember': 'on'}
        headers = {
            'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'X-XSRF-TOKEN': csrf,
            'X-Requested-With': 'XMLHttpRequest',
            'Referer': f'{self.BASE_URL}/login',
            'Origin': self.BASE_URL,
        }
        resp = self.session.post(f'{self.BASE_URL}/login', data=login_data, headers=headers, allow_redirects=False)

        check = self.session.get(f'{self.BASE_URL}/')
        if check.status_code != 200:
            return False, 'Auth check failed'

        html_text = check.text
        match = re.search(r'data-userid="(\d+)"', html_text)
        if not match:
            match = re.search(r'/users/(\d+)', html_text)
        if match:
            user_id = match.group(1)
            cookies = []
            for name, value in self.session.cookies.items():
                cookies.append({'name': name, 'value': value, 'domain': 'mangabuff.ru'})
            return True, {'user_id': user_id, 'cookies': cookies}
        else:
            return False, 'User ID not found after login'

    def load_cookies(self, cookies_list: list):
        for c in cookies_list:
            name = c.get('name')
            value = c.get('value')
            domain = c.get('domain', 'mangabuff.ru')
            if name and value:
                self.session.cookies.set(name, value, domain=domain)

    def is_authenticated(self) -> bool:
        try:
            resp = self.session.get(f'{self.BASE_URL}/')
            if resp.status_code != 200:
                return False
            html_text = resp.text
            if re.search(r'data-userid="\d+"', html_text):
                return True
            if 'header__user' in html_text or '/logout' in html_text:
                return True
            return False
        except:
            return False

    def get_user_id(self) -> str:
        resp = self.session.get(f'{self.BASE_URL}/')
        if resp.status_code != 200:
            return None
        match = re.search(r'data-userid="\d+"', resp.text)
        if not match:
            match = re.search(r'/users/(\d+)', resp.text)
        return match.group(1) if match else None

    def get(self, url, **kwargs):
        return self.session.get(url, **kwargs)

    def post(self, url, data=None, json=None, **kwargs):
        return self.session.post(url, data=data, json=json, **kwargs)

# ==================== ФУНКЦИИ ПАРСИНГА ЗАЯВОК ====================
def get_market_requests(auth, rank, page=1):
    """
    Парсит заявки на продажу для указанного ранга на указанной странице.
    Возвращает список словарей с полями: request_id, rank, price, card_item (DOM-элемент)
    и флаг has_next.
    """
    try:
        url = f"{auth.BASE_URL}/market/requests?my_card_unlocked=1&rank={rank.lower()}&page={page}"
        logger.info(f"🔍 Паршу заявки ранга {rank.upper()}, страница {page}...")
        response = auth.get(url, timeout=30)

        if response.status_code != 200:
            logger.error(f"❌ Ошибка получения страницы заявок: {response.status_code}")
            return [], False

        soup = BeautifulSoup(response.text, "html.parser")
        requests_list = []

        request_items = soup.find_all("div", class_="manga-cards__item-wrapper")

        for item in request_items:
            request_id = item.get("data-id")
            if not request_id:
                continue

            info_buttons = item.find_all("button", class_="market-list__cards-button")
            info_button = None

            for button in info_buttons:
                button_text = button.get_text(" ", strip=True)
                if "Продать" not in button_text:
                    info_button = button
                    break

            if not info_button:
                continue

            button_text = info_button.get_text(" ", strip=True)
            # Пример: "A 100" или "SR 2500"
            match = re.search(r"([A-Za-zА-Яа-я]+)\s*(\d+)", button_text)
            if not match:
                logger.warning(f"⚠️ Не удалось распознать кнопку: {button_text}")
                continue

            rank_from_request = match.group(1).upper()
            try:
                price = int(match.group(2))
            except ValueError:
                continue

            if rank_from_request != rank.upper():
                continue

            requests_list.append({
                "request_id": request_id,
                "rank": rank_from_request,
                "price": price,
                "card_item": item,   # сохранён для возможного дальнейшего использования
            })

            logger.info(f"📋 Найдена заявка {request_id}: {rank_from_request} {price}")

        has_next = False
        pagination = soup.find("ul", class_="pagination")
        if pagination:
            for link in pagination.find_all("a"):
                link_text = link.get_text(" ", strip=True)
                if link_text == "Вперёд":
                    has_next = True
                    break

        logger.info(f"📦 Найдено {len(requests_list)} заявок на странице {page}")
        return requests_list, has_next

    except Exception as error:
        logger.exception(f"❌ Ошибка парсинга заявок: {error}")
        return [], False

# ==================== НАСТРОЙКИ ====================
BOT_TOKEN = os.getenv("TRADE_BOT_TOKEN") or os.getenv("BOT_TOKEN")
if not BOT_TOKEN:
    print("❌ Не найден TRADE_BOT_TOKEN или BOT_TOKEN в .env файле")
    sys.exit(1)

CHECK_INTERVAL = 30
SESSIONS_FILE = Path(__file__).parent / "tg_sessions.json"
PROCESSED_REQUESTS_FILE = Path(__file__).parent / "processed_requests.json"

sessions = {}
processed_requests = set()
active_auths = {}

monitoring_active = False
monitoring_thread = None
monitoring_ranks = []
monitoring_page = 1

def load_sessions():
    global sessions
    if SESSIONS_FILE.exists():
        try:
            sessions = json.loads(SESSIONS_FILE.read_text(encoding="utf-8"))
        except:
            sessions = {}

def save_sessions():
    SESSIONS_FILE.write_text(json.dumps(sessions, ensure_ascii=False, indent=2), encoding="utf-8")

def load_processed_requests():
    global processed_requests
    if PROCESSED_REQUESTS_FILE.exists():
        try:
            data = json.loads(PROCESSED_REQUESTS_FILE.read_text(encoding="utf-8"))
            processed_requests = set(data.get("requests", []))
        except:
            processed_requests = set()
    else:
        processed_requests = set()
    logger.info(f"Загружено processed_requests: {processed_requests}")

def save_processed_requests():
    data = {"requests": list(processed_requests)}
    PROCESSED_REQUESTS_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

load_sessions()
load_processed_requests()

bot = telebot.TeleBot(BOT_TOKEN)

def get_auth_for_user(chat_id: int) -> MangaBuffAuth:
    chat_str = str(chat_id)
    if chat_str in active_auths:
        auth = active_auths[chat_str]
        if auth.is_authenticated():
            return auth
        else:
            del active_auths[chat_str]

    if chat_str in sessions:
        data = sessions[chat_str]
        cookies = data.get('cookies', [])
        auth = MangaBuffAuth()
        if cookies:
            auth.load_cookies(cookies)
        if auth.is_authenticated():
            active_auths[chat_str] = auth
            return auth
        else:
            clear_user_session(chat_id)
            return MangaBuffAuth()
    return MangaBuffAuth()

def save_user_session(chat_id: int, user_id: str, cookies: list):
    sessions[str(chat_id)] = {'user_id': user_id, 'cookies': cookies}
    save_sessions()

def clear_user_session(chat_id: int):
    chat_str = str(chat_id)
    if chat_str in sessions:
        del sessions[chat_str]
        save_sessions()
    if chat_str in active_auths:
        del active_auths[chat_str]

# ---------- ОБРАБОТКА НОВЫХ ЗАЯВОК (С АВТОПРОДАЖЕЙ) ----------
def process_new_requests(requests_list, chat_id, auth):
    new_count = 0
    for req in requests_list:
        req_id = req['request_id']
        if req_id in processed_requests:
            continue
        processed_requests.add(req_id)
        new_count += 1

        request_url = f"{auth.BASE_URL}/market/requests/{req_id}"
        message = (
            f"🆕 **Новая заявка на продажу**\n"
            f"📌 Ранг: {req['rank']}\n"
            f"💰 Цена: {req['price']}\n"
            f"🆔 ID заявки: {req_id}\n"
            f"🔗 [Ссылка на заявку]({request_url})"
        )
        try:
            bot.send_message(chat_id, message, parse_mode='Markdown', disable_web_page_preview=True)
            logger.info(f"📨 Уведомление о заявке {req_id} отправлено в чат {chat_id}")
        except Exception as e:
            logger.error(f"❌ Ошибка отправки сообщения: {e}")

        # ---------- АВТОМАТИЧЕСКАЯ ПРОДАЖА, ЕСЛИ ЦЕНА >= 2 ----------
        if req['price'] >= 2:
            logger.info(f"🔄 Попытка автоматической продажи заявки {req_id} (цена {req['price']})")
            try:
                sell_url = f"{auth.BASE_URL}/market/requests/{req_id}/fulfill"
                # Получаем CSRF-токен
                csrf = auth._get_csrf_from_cookies()
                if not csrf:
                    # Если нет в куках, пробуем получить со страницы заявки
                    resp = auth.get(f"{auth.BASE_URL}/market/requests/{req_id}")
                    if resp.status_code == 200:
                        csrf = auth._get_csrf_from_html(resp.text)
                if not csrf:
                    bot.send_message(chat_id, f"❌ Не удалось получить CSRF-токен для продажи заявки {req_id}")
                    continue

                headers = {
                    'X-XSRF-TOKEN': csrf,
                    'X-Requested-With': 'XMLHttpRequest',
                    'Referer': f'{auth.BASE_URL}/market/requests/{req_id}',
                    'Origin': auth.BASE_URL,
                }
                # Отправляем POST-запрос (тело может быть пустым)
                response = auth.post(sell_url, headers=headers)
                if response.status_code == 200:
                    bot.send_message(chat_id, f"💸 **Автоматическая продажа выполнена!**\nЗаявка {req_id} продана за {req['price']}.")
                    logger.info(f"✅ Заявка {req_id} успешно продана")
                else:
                    bot.send_message(chat_id, f"❌ **Ошибка при автоматической продаже** заявки {req_id}: HTTP {response.status_code}")
                    logger.warning(f"Ошибка продажи {req_id}: HTTP {response.status_code}")
            except Exception as e:
                bot.send_message(chat_id, f"❌ **Ошибка при автоматической продаже** заявки {req_id}: {e}")
                logger.error(f"Исключение при продаже {req_id}: {e}")

    if new_count > 0:
        save_processed_requests()
    return new_count

# ---------- МОНИТОРИНГ ----------
def monitoring_loop(chat_id, ranks, page=1):
    global monitoring_active, monitoring_ranks, monitoring_page
    logger.info(f"[MONITOR] Запуск мониторинга для рангов {ranks}, страница {page} для чата {chat_id}")
    auth = get_auth_for_user(chat_id)
    if not auth.is_authenticated():
        bot.send_message(chat_id, "❌ Вы не авторизованы. Используйте /login")
        monitoring_active = False
        return

    # Загружаем существующие заявки, чтобы запомнить их и не уведомлять о них повторно
    for rank in ranks:
        try:
            initial_requests, _ = get_market_requests(auth, rank, page)
            for req in initial_requests:
                processed_requests.add(req['request_id'])
            save_processed_requests()
        except Exception as e:
            logger.error(f"Ошибка загрузки начальных заявок для {rank}: {e}")

    ranks_str = ', '.join([r.upper() for r in ranks])
    bot.send_message(chat_id, f"🔁 Мониторинг заявок для рангов **{ranks_str}** запущен. Опрос каждые ~{CHECK_INTERVAL} сек.\n"
                              "Будут приходить уведомления о новых заявках.\n"
                              "При цене >= 2 будет выполняться автоматическая продажа.")

    last_keepalive = time.time()
    KEEPALIVE_INTERVAL = 120

    while monitoring_active:
        if time.time() - last_keepalive > KEEPALIVE_INTERVAL:
            last_keepalive = time.time()
            if not auth.is_authenticated():
                bot.send_message(
                    chat_id,
                    "⚠️ **Сессия потеряна!**\nПожалуйста, выполните повторный вход командой /login."
                )
                monitoring_active = False
                break

        for rank in ranks:
            if not monitoring_active:
                break
            try:
                requests_list, has_next = get_market_requests(auth, rank, page)
                if requests_list:
                    new_count = process_new_requests(requests_list, chat_id, auth)
                    if new_count > 0:
                        logger.info(f"📦 Для ранга {rank.upper()} обработано {new_count} новых заявок")
            except Exception as e:
                logger.error(f"[MONITOR] Ошибка опроса для ранга {rank}: {e}")

        for _ in range(int(CHECK_INTERVAL)):
            if not monitoring_active:
                break
            time.sleep(1)

    bot.send_message(chat_id, "🔕 Мониторинг заявок остановлен.")
    monitoring_ranks = []

# ==================== КОМАНДЫ БОТА ====================
def get_keyboard():
    markup = types.ReplyKeyboardMarkup(resize_keyboard=True, row_width=1)
    markup.add(
        types.KeyboardButton("📊 Статус"),
        types.KeyboardButton("⏹ Остановить мониторинг")
    )
    return markup

@bot.message_handler(commands=['start'])
def cmd_start(message):
    bot.send_message(
        message.chat.id,
        "🤖 Бот для мониторинга рыночных заявок на mangabuff.ru\n\n"
        "Команды:\n"
        "/login email password – войти в аккаунт\n"
        "/logout – выйти\n"
        "/status – проверить авторизацию\n"
        "/monitor_requests <rank1,rank2,...> [page] – запустить мониторинг заявок для одного или нескольких рангов (через запятую). Страница по умолчанию 1.\n"
        "/stop_requests – остановить мониторинг\n\n"
        "Пример: /monitor_requests common,rare,epic 2\n\n"
        "При цене >= 2 бот автоматически продаст карту.",
        reply_markup=get_keyboard()
    )

@bot.message_handler(commands=['login'])
def cmd_login(message):
    chat_id = message.chat.id
    args = message.text.split()
    if len(args) < 3:
        bot.send_message(chat_id, "❌ Использование: /login email password")
        return
    email = args[1]
    password = args[2]

    bot.send_message(chat_id, "⏳ Выполняю вход...")
    auth = MangaBuffAuth()
    success, result = auth.login(email, password)

    if success:
        user_id = result['user_id']
        save_user_session(chat_id, user_id, result['cookies'])
        active_auths[str(chat_id)] = auth
        bot.send_message(chat_id, f"✅ Успешный вход!\nВаш user_id: {user_id}\nСессия сохранена.")
    else:
        bot.send_message(chat_id, f"❌ Ошибка входа: {result}")

@bot.message_handler(commands=['logout'])
def cmd_logout(message):
    chat_id = message.chat.id
    clear_user_session(chat_id)
    global monitoring_active
    if monitoring_active:
        monitoring_active = False
    bot.send_message(chat_id, "👋 Вы вышли. Сессия очищена.")

@bot.message_handler(commands=['status'])
def cmd_status(message):
    chat_id = message.chat.id
    auth = get_auth_for_user(chat_id)
    if auth.is_authenticated():
        user_id = auth.get_user_id()
        monitor_status = f"активен (ранги: {', '.join(monitoring_ranks)})" if monitoring_active else "❌ не запущен"
        bot.send_message(
            chat_id,
            f"🟢 Вы авторизованы\nUser ID: {user_id}\n"
            f"Мониторинг заявок: {monitor_status}"
        )
    else:
        bot.send_message(chat_id, "🔴 Вы не авторизованы. Используйте /login")

@bot.message_handler(commands=['monitor_requests'])
def cmd_monitor_requests(message):
    global monitoring_active, monitoring_thread, monitoring_ranks, monitoring_page
    chat_id = message.chat.id
    args = message.text.split()
    if len(args) < 2:
        bot.send_message(chat_id, "❌ Использование: /monitor_requests <rank1,rank2,...> [page]")
        return

    ranks_str = args[1]
    ranks = [r.strip().upper() for r in ranks_str.split(',') if r.strip()]
    if not ranks:
        bot.send_message(chat_id, "❌ Не указаны ранги. Пример: /monitor_requests common,rare")
        return

    page = 1
    if len(args) >= 3:
        try:
            page = int(args[2])
        except:
            pass

    if monitoring_active:
        bot.send_message(chat_id, f"⚠️ Мониторинг уже запущен для рангов {', '.join(monitoring_ranks)}. Остановите его сначала /stop_requests.")
        return

    auth = get_auth_for_user(chat_id)
    if not auth.is_authenticated():
        bot.send_message(chat_id, "❌ Вы не авторизованы. Используйте /login")
        return

    monitoring_active = True
    monitoring_ranks = ranks
    monitoring_page = page
    monitoring_thread = threading.Thread(target=monitoring_loop, args=(chat_id, ranks, page), daemon=True)
    monitoring_thread.start()
    bot.send_message(chat_id, f"✅ Мониторинг заявок для рангов {', '.join(ranks)} запущен (страница {page}).")

@bot.message_handler(commands=['stop_requests'])
def cmd_stop_requests(message):
    global monitoring_active
    if not monitoring_active:
        bot.send_message(message.chat.id, "ℹ️ Мониторинг не запущен.")
        return
    monitoring_active = False
    bot.send_message(message.chat.id, "⏹ Мониторинг заявок остановлен.")

@bot.message_handler(func=lambda m: m.text in ["📊 Статус", "⏹ Остановить мониторинг"])
def handle_buttons(message):
    text = message.text
    chat_id = message.chat.id
    if text == "📊 Статус":
        cmd_status(message)
    elif text == "⏹ Остановить мониторинг":
        cmd_stop_requests(message)

def run_bot():
    while True:
        try:
            logger.info("✅ Бот мониторинга заявок запущен. Нажмите Ctrl+C для остановки.")
            bot.infinity_polling(timeout=60, long_polling_timeout=60)
        except Exception as e:
            logger.error(f"❌ Ошибка соединения: {e}. Переподключение через 10 секунд...")
            time.sleep(10)

if __name__ == '__main__':
    run_bot()