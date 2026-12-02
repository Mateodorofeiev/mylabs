# Лабораторна робота №4 — NVD API та автоматизоване тестування

**Варіант 5.** Правило: `baseScore >= 7.0` **і** `cvssData.confidentialityImpact == "HIGH"`
у тій самій вибраній оцінці CVSS v3.1 → `review`; інакше (за достатності даних) → `other`.

Метрика *Confidentiality Impact* описує вплив успішної атаки на конфіденційність даних
(NONE / LOW / HIGH). Це навчальне правило відбору для ручного огляду, а не пріоритет
усунення в реальній системі.

## Встановлення

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Потрібен Python 3.12+. Усі команди — з кореня репозиторію.
Номер варіанта задається в `shared/student.py` (`VARIANT_NUMBER = 5`).

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один ручний запит до NVD (за потреби ключ: змінна середовища `NVD_API_KEY`, передається
в заголовку `apiKey`; ключ не логується і не комітиться):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`),
`1` — помилка отримання/читання/перевірки даних, `2` — неправильні аргументи чи номер варіанта.

## Формат звіту (stdout, один JSON-об'єкт)

`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`,
`vector`, `rule {threshold, field, expected}`, `observed`, `decision`
(`not_found` | `rejected` | `insufficient_data` | `review` | `other`).
Відсутні значення — `null`. Помилки йдуть у stderr без трасування стека.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє `Session.request` і
прибирає `NVD_API_KEY` перед кожним тестом.

## Структура

- `api_client.py` — `build_headers()`, `fetch_response()` (один GET, timeout `(3.05, 10)`,
  без редиректів, TLS-перевірка ввімкнена);
- `analysis.py` — `extract_record()`, `build_report()`, правила 15 варіантів;
- `main.py` — CLI, `load_response()`, `main()`;
- `data/nvd_sample.json` — синтетична відповідь `CVE-2099-10001`;
- `tests/` — тести аналізу, клієнта та CLI.
