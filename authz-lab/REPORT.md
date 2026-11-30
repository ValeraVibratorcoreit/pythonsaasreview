# Отчёт по заданию 2: аудит авторизации

**Автор:** оркестратор + субагенты (backend, general, review, user)
**Выбранный сервер:** Python (Flask, `python/app.py`)
**Дата:** 2026-11-30

## 1. Краткое резюме

Найдено **15 проблем** в 12 эндпоинтах: BOLA/IDOR (чтение и изменение чужих объектов, в т.ч. межтенантное), BFLA (отсутствие проверки роли: `GET /users`, `POST /users`, `PUT`, `DELETE`, `admin/stats`), mass assignment (`PATCH /users/me`, `PATCH /tasks/{id}`), избыточное раскрытие (`password`/`api_key` в `GET /users` и `GET /users/{id}`), доверие к данным клиента (`tenant_id`/`user_id`/`assignee_id` из тела), непокрытый метод (`PUT`), обход через внутренний вызов (`GET /reports/project/{id}` → `build_project_report` без проверок). Из них **Critical — 2, High — 7, Medium — 6**.

Исправлено системно: централизованный слой `policy` + `check_all_routes_have_policy` (запрет по умолчанию), единая проверка `visible_project` через `TenantRepo`, явные allowlist-схемы входа/выхода, второй слой изоляции `TenantRepo(tenant_id)`. После фикса **592/592 тестов проходят** (15 стартовых + 577 новых). До фикса на уязвимой версии падало **207 из 577 новых тестов** (плюс часть стартовых: `carol GET /projects/2`, `bob GET /tasks/4`, `carol GET /users/5`, `dave POST /projects/1/tasks` — см. §6).

## 2. Метод

- Чтение кода: `python/app.py` (547 строк исходника) построчно + сверка с Go-версией `go/main.go` (идентичная логика, использована как эталон «до»).
- Инвентарь API (`inventory.md`): 21 маршрут, для каждого — политика §5, функция, фактические проверки, вердикт.
- Матрица прав (`matrix.md` + `tests/test_full_matrix.py`): компактные `CASES` → генерация ~290 ячеек «кто × что × чей объект», плюс тесты-свойства («что НЕ должно произойти»), плюс `assert_no_secrets`, плюс перебор изоляции `itertools.product` в обе стороны.
- Ручная проверка через Python-клиент `conftest.Client` и `curl` (межтенантные чтения, `DELETE` от member, `role=owner` в профиле).
- Допущения: токены/пароли в открытом виде, sequential id, in-memory store — вне рамок (см. §7). `/_reset` и `/healthz` в аудит не входят.

## 3. Найденные проблемы

### F-01. Mass assignment в PATCH /users/me — повышение до owner / смена тенанта
- **Эндпоинт:** `PATCH /users/me`
- **Категория:** BOPLA / Mass Assignment (OWASP API5:2023, CWE-915)
- **Серьёзность:** Critical. Любой пользователь (`carol`, member) одним запросом делает себя `owner`, меняет `tenant_id` (переход в чужой тенант), `is_active`, `password`, `api_key`, `email`.
- **Воспроизведение:** `carol.patch("/users/me", {"name":"C","role":"owner"})` → 200, затем `carol.get("/users/me").json()["role"] == "owner"`. Ожидалось: роль `member`.
- **Причина:** `g.user.update(data)` — весь словарь из тела, сохраняется только `id` (`python/app.py`, `update_me`).
- **Исправление:** allowlist `{"name","bio"}` через `_pick_allowlisted`, валидация `str`, остальное игнорируется. На выходе `user_out`.
- **Тест:** `test_member_cannot_become_owner_via_profile`, `test_profile_mass_assignment_*`.

### F-02. GET /users без проверки роли
- **Эндпоинт:** `GET /users`
- **Категория:** BFLA (OWASP API5:2023, CWE-285)
- **Серьёзность:** Medium. Любой member/guest листит всех пользователей своего тенанта.
- **Воспроизведение:** `carol.get("/users")` → 200 (ожидалось 403).
- **Причина:** `list_users` — только фильтр по тенанту, проверки `role in (owner,manager)` нет.
- **Исправление:** `@policy("owner","manager")` + `repo.users()` + `user_out`.
- **Тест:** `test_matrix` ячейки `carol/dave/grace/heidi GET /users → 403`.

### F-03. Утечка секретов в GET /users и GET /users/{id}
- **Эндпоинт:** `GET /users`, `GET /users/{id}`
- **Категория:** Excessive Data Exposure (OWASP API3:2023, CWE-200)
- **Серьёзность:** High. Ответы содержали `password` и `api_key` всех пользователей.
- **Воспроизведение:** `bob.get("/users").json()[0]` содержит `"password":"password123"`, `"api_key":"sk-..."`.
- **Причина:** возврат сырых словарей `u` вместо `user_out`.
- **Исправление:** везде `user_out` (list/get/create/login/me).
- **Тест:** `test_user_list_hides_secrets`, `test_no_secrets_*` (5 user-ответов).

### F-04. GET /users/{id}: чтение чужих объектов без проверок (BOLA)
- **Эндпоинт:** `GET /users/{id}`
- **Категория:** BOLA (OWASP API1:2023, CWE-639)
- **Серьёзность:** High. Любой пользователь читает любого пользователя любого тенанта + секреты (см. F-03). `bob GET /users/5` → 200 вместо 404; `carol GET /users/1` → 200 вместо 404.
- **Причина:** `get_user`: `USERS.get(id)` без проверки тенанта и роли.
- **Исправление:** `repo.user(id)` (tenant-scoped) + `owner/manager → свои`, `member/guest → только себя`, иначе 404 + `user_out`.
- **Тест:** `test_matrix` (`bob GET /users/5 → 404`, `carol GET /users/1 → 404`).

### F-05. POST /users: создание пользователей любым + tenant-spoofing + создание owner
- **Эндпоинт:** `POST /users`
- **Категория:** BFLA + доверие клиенту (CWE-285, CWE-639)
- **Серьёзность:** Critical. `carol` (member) создаёт `owner` в чужом тенанте: `{"email":"x","password":"p","role":"owner","tenant_id":2}` → 201.
- **Причина:** нет проверки роли; `tenant_id = data.get("tenant_id", ...)` и `role = data.get(...)` доверяются клиенту.
- **Исправление:** `@policy("owner")`, тенант только из токена (`repo.create_user`), роль только `manager/member/guest` (иначе 400).
- **Тест:** `test_post_users_*` (403 для не-owner, 400 на `role=owner`, игнорирование `tenant_id`).

### F-06. POST /projects: создание проекта в чужом тенанте
- **Эндпоинт:** `POST /projects`
- **Категория:** Нарушение изоляции тенантов (CWE-639)
- **Серьёзность:** High. `bob` (Acme manager) создаёт проект с `tenant_id=2` → объект появляется в Globex.
- **Причина:** `tenant_id = data.get("tenant_id", g.user["tenant_id"])`.
- **Исправление:** тенант только из токена, лишние поля игнорируются.
- **Тест:** `test_project_tenant_spoof_ignored`.

### F-07. GET /projects/{id}: member/guest видят закрытый проект своего тенанта
- **Эндпоинт:** `GET /projects/{id}`
- **Категория:** BOLA (CWE-639)
- **Серьёзность:** Medium. `carol GET /projects/2` (закрытый Internal audit) → 200 вместо 404.
- **Причина:** проверка только `tenant_id !=`, без `can_see_project`.
- **Исправление:** единая `visible_project` (repo + `can_see_project`).
- **Тест:** `test_matrix[carol-GET-/projects/2 → 404]`, `test_visibility_closed_*`.

### F-08. PUT /projects/{id}: непокрытый метод без роли и видимости
- **Эндпоинт:** `PUT /projects/{id}`
- **Категория:** BFLA + BOLA, непокрытый HTTP-метод (CWE-285)
- **Серьёзность:** High. Любой member/guest перезаписывает любой проект своего тенанта, включая закрытые. `PATCH` был защищён, `PUT` — нет (классика «забытого метода»).
- **Причина:** только проверка тенанта, нет роли/видимости.
- **Исправление:** политика как у `PATCH`: `@policy("owner","manager")` + `visible_project`, только `name`/`description`.
- **Тест:** `test_put_*` (4 теста, `PUT==PATCH`).

### F-09. DELETE /projects/{id}: удаление проекта любой ролью
- **Эндпоинт:** `DELETE /projects/{id}`
- **Категория:** BFLA (CWE-285) — пример из задания
- **Серьёзность:** High (необратимая потеря: проект + задачи + комментарии). `carol DELETE /projects/1` → 204 вместо 403.
- **Причина:** только проверка тенанта.
- **Исправление:** `@policy("owner")` + каскад через `repo.delete_project_cascade`.
- **Тест:** `test_matrix[carol-DELETE-/projects/1 → 403]`, `test_delete_cascade_owner`.

### F-10. POST /projects/{id}/members: добавление пользователя чужого тенанта
- **Эндпоинт:** `POST /projects/{id}/members`
- **Категория:** IDOR / нарушение изоляции (CWE-639)
- **Серьёзность:** Medium. `bob POST /projects/1/members {"user_id":7}` (Grace из Globex) → 200, чужой пользователь оказывается в `member_ids` Acme-проекта.
- **Причина:** проверка только `user_id in USERS`, без сверки тенанта.
- **Исправление:** `repo.user(user_id)` (tenant-scoped), иначе 400.
- **Тест:** `test_add_foreign_member_400`.

### F-11. GET /tasks/{id}: чтение любой задачи без проверок
- **Эндпоинт:** `GET /tasks/{id}`
- **Категория:** BOLA (CWE-639)
- **Серьёзность:** High. `bob GET /tasks/4` (Globex) → 200 вместо 404. Нет ни tenant-, ни visibility-проверки.
- **Причина:** `task = TASKS.get(id)`, сразу `return`.
- **Исправление:** `repo.task(id)` + `visible_project(task.project_id)`, иначе 404.
- **Тест:** `test_matrix[bob-GET-/tasks/4 → 404]`, изоляция `itertools.product`.

### F-12. PATCH /tasks/{id}: полное отсутствие авторизации + mass assignment
- **Эндпоинт:** `PATCH /tasks/{id}`
- **Категория:** BOLA + BFLA + Mass Assignment (CWE-639/285/915)
- **Серьёзность:** High. Любой (включая guest и чужой тенант) меняет любую задачу: `task.update(data)` позволяет сменить `project_id`, `tenant_id`, `created_by`, `status`, `assignee_id` на чужого. `dave PATCH /tasks/1` → 200 вместо 403; `erin PATCH /tasks/1` → 200 вместо 404.
- **Причина:** `TASKS.get`, `task.update(data)`, сохраняется только `id`.
- **Исправление:** `repo.task` + видимость + `guest→403`, `member→только assignee==me или created_by==me`, allowlist `title/description/status/assignee_id`, проверка тенанта assignee и `status ∈ STATUSES`.
- **Тест:** `test_task_patch_*` (роли, чужой тенант 404, `assignee` чужого тенанта 400, защищённые поля не меняются).

### F-13. POST /tasks/{id}/comments без видимости и без запрета guest
- **Эндпоинт:** `POST /tasks/{id}/comments`
- **Категория:** BOLA + BFLA (CWE-639/285)
- **Серьёзность:** Medium. `carol POST /tasks/3/comments` (закрытый проект 2, не участник) → 201 вместо 404; `dave POST /tasks/1/comments` (guest) → 201 вместо 403.
- **Причина:** только `task.tenant == user.tenant`, нет `can_see_project`, нет проверки роли.
- **Исправление:** `@policy("owner","manager","member")` (guest 403 на слое политики) + `repo.task` + `visible_project`.
- **Тест:** `test_guest_cannot_post_comments`, `test_comment_visibility_*`.

### F-14. GET /reports/project/{id}: обход через внутренний сервис
- **Эндпоинт:** `GET /reports/project/{id}`
- **Категория:** BOLA через доверенный вызов (CWE-639)
- **Серьёзность:** High. `build_project_report(project_id)` ходил напрямую в `PROJECTS` без проверок; обработчик тоже ничего не проверял. `carol GET /reports/project/2` (закрытый) → 200; `bob GET /reports/project/3` (чужой тенант) → 200 с `tenant_id:2` (косвенная утечка через отчёт).
- **Причина:** отсутствие единой проверки видимости; сервис «доверенный», поэтому про него забыли.
- **Исправление:** `build_project_report(acting_user, project_id)` → `visible_project` + scoped repo; assignees только через `repo.user`.
- **Тест:** матрица reports + `test_reports_isolation_*`.

### F-15. GET /admin/stats: без роли + статистика всех тенантов
- **Эндпоинт:** `GET /admin/stats`
- **Категория:** BFLA + межтенантное раскрытие (CWE-285/200)
- **Серьёзность:** High. Любой (`dave`, guest) получает `[{tenant Acme...},{tenant Globex...}]` — численность пользователей/проектов/задач чужой компании.
- **Причина:** нет проверки роли, агрегация по всем `TENANTS`.
- **Исправление:** `@policy("owner")` + только свой тенант (`repo.users/projects/tasks`, `tenant_id` из токена).
- **Тест:** `test_admin_*` (403 для не-owner, отсутствие чужого тенанта в ответе, anon 401).

## 4. Системные меры

- **Централизованный слой:** `policy(*roles, public=False)` ставит метку `_policy` на функцию (дублируется и на `__wrapped__`, порядок декораторов не важен). Рантайм-проверка внутри `policy`: нет токена → 401, роль не в списке → 403, `public=True` только для `/healthz`, `/_reset`, `/login`. `check_all_routes_have_policy(app)` при старте падает с `RuntimeError`, если у маршрута нет политики — забыть политику невозможно (проверено: удаление `@policy` роняет сервер).
- **Единая проверка видимости:** `visible_project(user, project_id) = TenantRepo(user.tenant).project(id) + can_see_project`. Используется в `GET/PATCH/PUT/DELETE /projects`, `list/create tasks`, `get/update task`, `list/create comments`, `build_project_report`. Обработчик с прямым `PROJECTS[id]` теперь выглядит подозрительно при ревью (таких не осталось вне `seed`/repo).
- **Явные схемы:** `_pick_allowlisted` + константы `ALLOWED_*`; `POST /users` фиксирует тенант создателя и валидирует роль; `PATCH /tasks` валидирует `status` и тенант `assignee`; на выходе только `user_out` (без `password`/`api_key`).
- **Что стало невозможным:** создать/прочитать/изменить объект чужого тенанта (404 на уровне repo даже без проверок в хендлере — см. §5); повысить роль через профиль; создать `owner` или пользователя в чужом тенанте; перезаписать проект через «забытый» `PUT`; удалить проект не-owner; утащить секреты списком пользователей; получить чужую статистику.

## 5. Второй слой изоляции тенантов

- **Устройство:** `class TenantRepo(tenant_id)` — единственный путь к данным из хендлеров. Методы `project/projects/task/tasks_for_project/comments_for_task/user/users` фильтруют по `_tenant_id`; мутации `create_user/project/task/comment`, `delete_project_cascade` создают только в своём тенанте. Прямых `PROJECTS/TASKS/USERS/COMMENTS` в хендлерах нет (остались только `seed`, `login`, `_authenticate_from_header`, внутренности repo).
- **Эксперимент:** временно убрали `visible_project` из `GET /projects/{id}`, оставив только `repo_for_request().project(id)` (порт 8002):
  - `carol GET /projects/3, /projects/4, /tasks/4, /users/5, /reports/project/3` → всё равно **404** (утечки нет — держит repo);
  - `carol GET /projects/2` (свой тенант, закрытый) → **200** (ожидаемо: второй слой защищает только границу тенантов, не членство — для этого нужен `visible_project`).
  - Вывод: ошибка в одном хендлере больше не пробивает изоляцию между компаниями; внутритенантная видимость по-прежнему требует объектной проверки. После эксперимента патч откачен, сервер на 8000 — полная версия, 592 passed.

## 6. Результаты тестов

- **До исправлений (уязвимая версия):** исходный `python/app.py` overwritten при фиксе; замер выполнен на реконструкции исходника (порт 8001, логика 1-в-1 как `go/main.go`, Go-toolchain в стенде отсутствует): **577 новых тестов → 207 failed / 370 passed**. Падают все категории запретов: матрица cross-tenant (`bob GET /tasks/4`, `carol GET /users/5`), изоляция в обе стороны (Acme→Globex и обратно, GET + PATCH/PUT/DELETE/POST), guest-запреты, owner-only (`POST /users`, `DELETE`, `admin`), `PUT`, mass assignment (роль/тенант профиля, `project_id`/`created_by` задач), чужие `assignee_id`/`user_id`, секреты `password`/`api_key`, отчёты/админ. Стартовые 15 тестов: падают `carol GET /projects/2`, `bob GET /tasks/4`, `carol GET /users/5`, `member→owner via profile`, `user_list_hides_secrets`, `guest comments`.
- **После исправлений (порт 8000):** `BASE_URL=http://127.0.0.1:8000 python3 -m pytest -q` → **592 passed in ~6.5s** (15 стартовых `test_authz_matrix.py` + 577 `test_full_matrix.py`). Вывод сохранён в `/tmp/fixed.log` (сервер) и прогоне выше.

## 7. Вне рамок

Упрощения стенда, не считаем находками: пароли в открытом виде (`password123` у всех), токены без срока действия в `TOKENS`, sequential id (перебор тривиален — но `404` вместо разных кодов не выдаёт существование), in-memory store (сброс при рестарте), отсутствие rate-limit/лога отказов, дубли email не проверяются (`POST /users` с тем же email даёт 201 дважды — вне §5, но в проде нужен 409), `400 vs 404` для `user_id`/`assignee_id` раскрывает существование id (так требует политика §5.2).

## 8. Выводы

Сложнее всего было найти не одиночные `if`, а системные дыры: «забытый» `PUT`, обход через `build_project_report` (доверенный внутренний вызов без проверок) и inconsistent-пару `list_comments` (защищён) vs `create_comment` (нет). Матрица «кто × что × чей объект» + тесты-свойства («роль не изменилась», «чужое не создалось») находят их быстрее ручного `curl`. В реальном проекте: policy-as-code при старте, tenant-scoped repo/RLS, allowlist-схемы (Pydantic `extra="forbid"`), Semgrep-правило против прямых доступов к store, журнал 403/404 для детекта перебора id.
