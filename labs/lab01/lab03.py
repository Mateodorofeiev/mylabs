import csv
import hashlib
import json
import os
import sys
from datetime import datetime

# Підключення спільного модуля даних
sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../mylabs/"))
)
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER} | Група: {GROUP_NAME}\n")

# Параметри Варіанта 5 (згідно з таблицею)
MIN_LEN = 16
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"  # Сіль "00005"

# Папка data створюється в тій же директорії, де лежить скрипт
DATA_DIRECTORY = os.path.join(os.path.dirname(__file__), "data")
CSV_PATH = os.path.join(DATA_DIRECTORY, "users.csv")
JSON_PATH = os.path.join(DATA_DIRECTORY, "log.json")

# База користувачів у пам'яті
users_db = []


# Власний виняток згідно з вимогою пункту 1
class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    """Генерує sha3_256 хеш від пароля із сіллю з попередньою валідацією."""
    if not password or not salt:
        raise ValueError("Password and salt must not be None or empty")
    if len(password) < MIN_LEN:
        raise ValidationError(f"Пароль має містити щонайменше {MIN_LEN} символів")

    combined = (password + salt).encode("utf-8")
    generated_hash = hashlib.sha3_256(combined).hexdigest()

    print(f"[HASH GENERATED]: {generated_hash}")
    return generated_hash


def log_event(func):
    """Декоратор для запису спроб входу у файл log.json.
    Пароль у лог не потрапляє (записується лише ім'я користувача)."""

    def wrapper(*args, **kwargs):
        username = kwargs.get("username")
        if not username and len(args) > 0:
            username = args[0]

        result = "failure"
        try:
            res = func(*args, **kwargs)
            if res:
                result = "success"
            return res
        except Exception:
            result = "failure"
            raise
        finally:
            os.makedirs(DATA_DIRECTORY, exist_ok=True)
            log_data = {
                "event": "login",
                "user": str(username) if username else "",
                "result": result,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            logs = []
            if os.path.exists(JSON_PATH):
                try:
                    with open(JSON_PATH, "r", encoding="utf-8") as f:
                        logs = json.load(f)
                except Exception:
                    logs = []

            logs.append(log_data)
            with open(JSON_PATH, "w", encoding="utf-8") as f:
                json.dump(logs, f, indent=4, ensure_ascii=False)

    return wrapper


def create_user(username: str, password: str):
    """Створює користувача: якщо логіна або пароля немає, повертає None
    без хешування. Хешування виконується з персональною сіллю."""
    if not username or not username.strip():
        return None
    if not password or not password.strip():
        return None
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list):
    """Створює CSV-файл users.csv та записує список облікових записів."""
    os.makedirs(DATA_DIRECTORY, exist_ok=True)
    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for user, pwd in users_list:
            if not user or len(user) < 4:
                continue
            try:
                record = create_user(user, pwd)
            except ValidationError as e:
                print(f"Пропущено {user}: {e}")
                continue
            if record is None:
                continue
            writer.writerow(record)


def read_users():
    """Зчитує облікові дані з CSV у users_db та виводить їх у вигляді таблиці."""
    global users_db
    users_db = []
    with open(CSV_PATH, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if row:
                users_db.append((row[0], row[1]))

    print(f"\n{'Користувач':<15} | {'Хеш (sha3_256)':<64}")
    print("-" * 82)
    for u, h in users_db:
        print(f"{u:<15} | {h:<64}")
    print("-" * 82 + "\n")


@log_event
def login(username: str, password: str) -> bool:
    """Автентифікує користувача шляхом порівняння обчисленого хешу з базою."""
    if not username or not password:
        raise ValueError("Логін і пароль обов'язкові")

    user_hash = generate_hash(password, PERSONAL_SALT)

    for db_user, db_hash in users_db:
        if db_user == username and db_hash == user_hash:
            return True
    return False


def main():
    # 10 облікових записів з паролями довжиною >= 16 символів
    users_to_register = (
        ("developer_alex", "DevCode#202621345"),
        ("dmytro_admin", "MasterKey9872131!"),
        ("roman_sec", "CyberGuard#443123"),
        ("audit_expert", "AuditorSafe$13131"),
        ("lead_designer", "CreativeUI8812313!"),
        ("qa_engineer", "TestRunner#091231"),
        ("net_sysadmin", "RouterCore$261234"),
        ("data_analyst", "DataVault771341!"),
        ("cloud_support", "AWSCloud#50012345"),
        ("service_bot", "AutoBotKey#121234"),
        ("", "alex"),
    )

    try:
        create_users(users_to_register)
        read_users()

        # Тестування автентифікації
        print(
            "[+] Спроба 1 (успіх):",
            login("developer_alex", "DevCode#202621345"),
        )
        print(
            "[-] Спроба 2 (невірний пароль):",
            login("dmytro_admin", "CyberGuard#443123"),
        )
        print(
            "[-] Спроба 3 (невідомий юзер):",
            login("unknown", "DataVault771341!"),
        )

    except (OSError, FileNotFoundError, PermissionError) as e:
        print(f"Помилка файлової системи: {e}")
    except (ValueError, ValidationError) as e:
        print(f"Помилка валідації даних: {e}")


if __name__ == "__main__":
    main()
