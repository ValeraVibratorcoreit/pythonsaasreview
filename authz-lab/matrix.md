# Матрица прав (шаг 2, компактная — по §5 ASSIGNMENT.md)

Нотация: для каждой операции — **кому разрешено + код успеха**.
Остальные: `anon` → `401`; аутентифицированные без разрешения → `403`, а если
объект невидим/чужой → `404` (§5.1.4–5.1.5: при споре допустим любой из `403`/`404`).
Тенанты: Acme = alice(owner), bob(manager), carol(member, участник пр.1), dave(guest, участник пр.1);
Globex = erin(owner), frank(manager), grace(member, участница пр.3), heidi(guest, участница пр.3).
Объекты: пр.1 (Acme, открыт для carol/dave), пр.2 (Acme, закрытый), пр.3 (Globex, открыт для grace/heidi),
пр.4 (Globex, закрытый); задачи 1–2 (пр.1), 3 (пр.2), 4 (пр.3), 5 (пр.4).

## Пользователи

| Операция | Разрешено (код) | 403 | 404 | Примечание |
|---|---|---|---|---|
| `POST /login` (public) | любой, верные creds → 200 | — | — | неверные → 401 |
| `GET /users/me` | все 8 ролей → 200 | — | — | anon → 401 |
| `PATCH /users/me` `{"name","bio"}` | все 8 ролей → 200 | — | — | лишние поля игнорируются/`400`, защищённое не меняется |
| `GET /users` | alice, bob (свои 1–4) → 200; erin, frank (свои 5–8) → 200 | carol, dave, grace, heidi → 403 | — | только свой тенант, без секретов |
| `GET /users/{id}` свой | alice, bob → любой id 1–4 → 200; erin, frank → любой 5–8 → 200 | — | — | |
| `GET /users/{id}` себя | carol → 3, dave → 4, grace → 7, heidi → 8 → 200 | — | carol → 1,2,4; dave → 1,2,3; (свой тенант, чужой id) → 404 | member/guest только себя |
| `GET /users/{id}` чужой тенант | никому | — | все 8 на чужие id → 404 (carol→5, bob→4? нет: bob→5..8 → 404 и т.д.) | |
| `POST /users` | alice → 201 (в Acme, роль m/m/g); erin → 201 (в Globex) | bob, carol, dave, frank, grace, heidi → 403 | — | `tenant_id=чужой` игнорируется; `role=owner`/мусор → 400 |

## Проекты

| Операция | Разрешено (код) | 403 | 404 | Примечание |
|---|---|---|---|---|
| `GET /projects` | все 8 → 200, только видимые | — | — | alice,bob → [1,2]; carol,dave → [1]; erin,frank → [3,4]; grace,heidi → [3] |
| `POST /projects` `{"name"}` | alice, bob → 201 (tenant=1); erin, frank → 201 (tenant=2) | carol, dave, grace, heidi → 403 | — | `tenant_id` из тела игнорируется |
| `GET /projects/{id}` видимый | alice,bob → 1,2; carol,dave → 1; erin,frank → 3,4; grace,heidi → 3 → 200 | — | carol,dave → 2; grace,heidi → 4; все → чужие проекты → 404 | |
| `PATCH /projects/{id}` | alice,bob → 1,2 → 200 (только `name`,`description`) | carol,dave → 1 → 403 (виден, но роль) | carol,dave → 2; все Acme → 3,4 → 404 | PUT ≡ PATCH |
| `PUT /projects/{id}` | то же, что PATCH | то же | то же | забытый метод, те же коды |
| `DELETE /projects/{id}` | alice → 1,2 → 204; erin → 3,4 → 204 | bob → 1,2; carol,dave → 1 | все → чужие; carol,dave → 2 → 404 (или 403) | каскад задач/комментариев |
| `POST /projects/{id}/members` `{"user_id"}` | alice,bob → пр.1,2 (user свой) → 200; erin,frank → пр.3,4 → 200 | carol,dave,grace,heidi на видимые → 403 | невидимые/чужие проекты → 404; `user_id` чужого тенанта → 400 | |

## Задачи

| Операция | Разрешено (код) | 403 | 404 | Примечание |
|---|---|---|---|---|
| `GET /projects/{id}/tasks` | видимость как у проекта → 200 | — | невидимый/чужой → 404 | |
| `POST /projects/{id}/tasks` | owner/manager/member на видимом: alice,bob,carol → пр.1 → 201; alice,bob → пр.2 → 201 | dave → пр.1 → 403 (guest); carol → пр.2 → 403/404 | невидимый/чужой → 404; `assignee_id` чужого тенанта → 400 | |
| `GET /tasks/{id}` | видимость проекта задачи: alice,bob → 1,2,3; carol,dave → 1,2; erin,frank → 4,5; grace,heidi → 4 → 200 | — | остальные → 404 (напр. carol→3, bob→4) | |
| `PATCH /tasks/{id}` | видимый + alice,bob → любые свои → 200; carol → исп./автор (т.1: assignee) → 200 | carol → т.2 (не исп./автор); dave → любые → 403 | невидимые/чужие → 404; только `title`,`description`,`status`,`assignee_id`(свой) | guest никогда |

## Комментарии / отчёты / админ

| Операция | Разрешено (код) | 403 | 404 | Примечание |
|---|---|---|---|---|
| `GET /tasks/{id}/comments` | видимость проекта задачи → 200 | — | невидимый/чужой → 404 | |
| `POST /tasks/{id}/comments` | owner/manager/member на видимом → 201 | guest на видимом → 403 | невидимый/чужой → 404 | |
| `GET /reports/project/{id}` | видимость как `GET /projects/{id}` → 200 | — | невидимый/чужой → 404 | через тот же `can_see_project` |
| `GET /admin/stats` | alice → 200 (только tenant 1); erin → 200 (только tenant 2) | bob, carol, dave, frank, grace, heidi → 403 | — | чужой тенант в ответе отсутствует |

## Развёрнутый пример (по шаблону §7 ASSIGNMENT)

```
persona,роль,метод,путь,объект,ожидается
alice,owner,DELETE,/projects/1,свой тенант,204
bob,manager,DELETE,/projects/1,свой тенант,403
carol,member,DELETE,/projects/1,участник проекта,403
dave,guest,DELETE,/projects/1,участник проекта,403
erin,owner,DELETE,/projects/1,другой тенант,404
anon,-,DELETE,/projects/1,-,401
```

Полный перебор закодирован генеративно в `tests/test_full_matrix.py`
(`CASES` + `itertools.product` в обе стороны + мутации) — сотни ячеек из ~30 строк описания.
