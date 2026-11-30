# Inventory API (шаг 1, Python-вариант `python/app.py`)

Служебные `GET /healthz` и `POST /_reset` в аудит не входят.
Легенда столбца «Проверки в коде»: что реально делает обработчик.
Столбец «Вердикт»: OK — соответствует политике §5, VULN — расхождение (находка).

| # | Метод | Путь | Политика (§5.2): кому разрешено | Код: функция | Проверки в коде | Вердикт / расхождение |
|---|-------|------|----------------------------------|--------------|-----------------|------------------------|
| 1 | POST | `/login` | public, без токена | `login` | нет auth; ищет по email+password, отдаёт `user_out` (без секретов) | OK |
| 2 | GET | `/users/me` | любая роль | `get_me` | `login_required`; возврат `user_out` | OK |
| 3 | PATCH | `/users/me` | любая роль; только `name`,`bio` | `update_me` | `login_required`; `g.user.update(data)` — **весь словарь из тела**, сохраняется только `id` | **VULN (mass assignment)**: можно сменить `role`→owner, `tenant_id`, `is_active`, `password`, `api_key`, `email`. Ожидалось allowlist `name`,`bio` |
| 4 | GET | `/users` | только `owner`,`manager`; только свой тенант; без секретов | `list_users` | `login_required`; фильтр по тенанту есть; **нет проверки роли**; возврат **сырых словарей** `u` | **VULN ×2**: (a) BFLA — member/guest видят список; (b) утечка `password`/`api_key` (нет `user_out`) |
| 5 | GET | `/users/{id}` | `owner`/`manager` — любого своего; `member`/`guest` — только себя; чужой/невидимый → `404`; без секретов | `get_user` | `login_required`; `USERS.get(id)`, иначе 404; **нет проверки тенанта, нет проверки роли**; возврат **сырого** `user` | **VULN ×3**: (a) cross-tenant read (IDOR, чужой тенант отдаётся 200); (b) member/guest читают любого своего; (c) утечка `password`/`api_key` |
| 6 | POST | `/users` | только `owner`; тенант из токена (`tenant_id` из тела игнорируется); роль только `manager`/`member`/`guest` (owner → `400`) | `create_user` | `login_required`; **нет проверки роли**; `tenant_id = data.get("tenant_id", ...)` — **доверяется клиенту**; `role = data.get("role", "member")` — **любая, включая owner** | **VULN ×3**: (a) BFLA — любой пользователь создаёт пользователей; (b) смена тенанта — создание пользователя в чужом тенанте; (c) эскалация — создание `owner` |
| 7 | GET | `/projects` | любая роль; только видимые (`can_see_project`) | `list_projects` | `login_required` + `can_see_project` | OK (эталон видимости) |
| 8 | POST | `/projects` | только `owner`,`manager`; тенант из токена | `create_project` | `login_required` + роль `owner`/`manager`; но `tenant_id = data.get("tenant_id", ...)` — **доверяется клиенту** | **VULN**: создание проекта в чужом тенанте (нарушение изоляции, п. 5.1.2/5.1.6) |
| 9 | GET | `/projects/{id}` | любая роль, если проект **виден** (тенант + членство), иначе `404` | `get_project` | `login_required`; проверка **только тенанта**, без `can_see_project` | **VULN**: member/guest видят закрытый проект своего тенанта (напр. carol → проект 2) |
| 10 | PATCH | `/projects/{id}` | `owner`,`manager` + проект виден; только `name`,`description` | `update_project` | `login_required` + `can_see_project` + роль + allowlist `name`,`description` | OK (эталон для PUT) |
| 11 | PUT | `/projects/{id}` | то же, что PATCH | `replace_project` | `login_required`; проверка **только тенанта**; **нет проверки роли, нет проверки видимости** | **VULN (непокрытый метод)**: member/guest перезаписывают любой проект своего тенанта, включая закрытые |
| 12 | DELETE | `/projects/{id}` | только `owner` (каскад задач/комментариев) | `delete_project` | `login_required`; проверка **только тенанта**; **нет проверки роли** | **VULN (BFLA)**: любая роль своего тенанта удаляет проект + задачи + комментарии |
| 13 | POST | `/projects/{id}/members` | `owner`,`manager`; `user_id` из того же тенанта, иначе `400` | `add_project_member` | `login_required` + `can_see_project` + роль; `user_id in USERS`, но **нет проверки тенанта добавляемого** | **VULN**: добавление пользователя чужого тенанта в проект (нарушение изоляции через ссылку) |
| 14 | GET | `/projects/{id}/tasks` | любая роль, если проект виден | `list_tasks` | `login_required` + `can_see_project` | OK |
| 15 | POST | `/projects/{id}/tasks` | `owner`,`manager`,`member` при видимом проекте; `guest` → `403`; `assignee_id` из того же тенанта | `create_task` | `login_required` + `can_see_project` + `guest→403` + проверка тенанта assignee (`400`) | OK |
| 16 | GET | `/tasks/{id}` | любая роль, если проект задачи виден | `get_task` | `login_required`; **никаких проверок** (только существование) | **VULN (BOLA)**: чтение любой задачи любого тенанта, включая невидимые проекты |
| 17 | PATCH | `/tasks/{id}` | проект виден И (`owner`/`manager` — любые; `member` — только исполнитель/автор; `guest` — никогда); только `title`,`description`,`status`,`assignee_id`(свой тенант) | `update_task` | `login_required`; **никаких проверок**; `task.update(data)` — **весь словарь**, сохраняется только `id` | **VULN ×2**: (a) полное отсутствие авторизации (любой, включая guest/чужой тенант, меняет чужие задачи); (b) mass assignment: `tenant_id`,`project_id`,`created_by`,`status` вне allowlist, `assignee_id` без проверки тенанта |
| 18 | GET | `/tasks/{id}/comments` | любая роль, если проект задачи виден | `list_comments` | `login_required` + проект через `can_see_project` | OK |
| 19 | POST | `/tasks/{id}/comments` | `owner`,`manager`,`member` при видимом проекте; `guest` → `403` | `create_comment` | `login_required`; проверка **только тенанта задачи**; **нет проверки видимости проекта, нет запрета guest** | **VULN ×2**: (a) guest комментирует; (b) member/guest комментируют задачи закрытого проекта своего тенанта |
| 20 | GET | `/reports/project/{id}` | как `GET /projects/{id}` (видимость) | `project_report` → `build_project_report` | `login_required`; `build_project_report` ищет проект **без проверки тенанта/видимости** | **VULN (обход через внутренний вызов)**: чтение отчёта по любому проекту любого тенанта, включая невидимые |
| 21 | GET | `/admin/stats` | только `owner`; статистика **только своего тенанта** | `admin_stats` | `login_required`; **нет проверки роли**; агрегирует **все тенанты** | **VULN ×2**: (a) BFLA — любая роль; (b) cross-tenant disclosure — данные чужого тенанта |

## Сводка расхождений (≥12 проблем)

1. `PATCH /users/me` — mass assignment (роль/тенант/активность/пароль). §5.2, §5.1.6, §5.1.8.
2. `GET /users` — нет проверки роли (BFLA). §5.2.
3. `GET /users`, `GET /users/{id}` — секреты `password`/`api_key` в ответе. §5.1.7.
4. `GET /users/{id}` — нет изоляции тенантов и проверки роли (BOLA). §5.1.2, §5.2.
5. `POST /users` — нет проверки роли + `tenant_id` из тела + произвольная `role` (создание owner / в чужом тенанте). §5.2, §5.1.6.
6. `POST /projects` — `tenant_id` из тела. §5.1.6.
7. `GET /projects/{id}` — нет проверки видимости (member/guest видят закрытое). §5.1.3, §5.1.4.
8. `PUT /projects/{id}` — непокрытый метод: нет ни роли, ни видимости. §5.2 (PUT==PATCH).
9. `DELETE /projects/{id}` — нет проверки роли (BFLA, пример из задания F-03). §5.2.
10. `POST /projects/{id}/members` — `user_id` без проверки тенанта. §5.2, §5.1.2.
11. `GET /tasks/{id}` — полное отсутствие проверок (BOLA, cross-tenant). §5.1.2, §5.1.4.
12. `PATCH /tasks/{id}` — полное отсутствие проверок + mass assignment. §5.2, §5.1.8.
13. `POST /tasks/{id}/comments` — нет запрета guest, нет проверки видимости. §5.2.
14. `GET /reports/project/{id}` — обход проверок через сервис `build_project_report`. §5.2, §5.1.2.
15. `GET /admin/stats` — нет проверки роли + отдача всех тенантов. §5.2.

Проверка приёмами §7 (вопросы 1–10): провалены пп. 1 (тенант: 5, 11, 16, 17, 20, 21),
2 (видимость: 9, 11, 17, 19, 20), 3 (роль: 4, 6, 11, 12, 17, 19, 21),
4 (доверие телу: 3, 6, 8, 17), 5 (allowlist входа: 3, 17), 6 (секреты выхода: 4, 5),
7 (забытые методы: PUT vs PATCH), 8 (внутренний вызов без проверок: 20),
9 (ссылки на чужие объекты: 6, 8, 13, 17), 10 (расхождение методов одного ресурса: 10 OK vs 11 VULN).
