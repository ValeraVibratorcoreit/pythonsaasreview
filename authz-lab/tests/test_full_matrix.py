"""
Полная матрица прав и тесты на свойства (шаги 3 и 8, Python-вариант).

Старый файл tests/test_authz_matrix.py НЕ тронут: всё новое живёт здесь.
Требования ASSIGNMENT.md §7:
  - тесты на запрет преобладают;
  - покрыты ВСЕ эндпоинты и ВСЕ методы;
  - три вида отказов: 401 anon, 404 чужой тенант, 403 недостаточная роль;
  - видимость member внутри тенанта;
  - mass-assignment: лишние поля не меняют защищённое;
  - ссылки user_id/assignee_id/tenant_id на чужие объекты;
  - отсутствие секретов password/api_key во ВСЕХ user-ответах;
  - guest запреты; owner-only admin/POST users/DELETE; PUT==PATCH;
  - изоляция отчётов; перебор изоляции тенантов itertools.product в обе
    стороны + методы изменения.

Тесты проверяют ПОЛИТИКУ (§5): падают на исходном сервере, проходят на
исправленном. Где политика допускает 403 или 404 (§5.1.5), принимается любое.
"""
import itertools

import pytest

from conftest import PERSONAS  # noqa: F401  (персоны: alice..heidi + anon через фикстуры)
from helpers import assert_denied, assert_no_secrets

ALL = ["anon", "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
ACME = ["alice", "bob", "carol", "dave"]
GLOBEX = ["erin", "frank", "grace", "heidi"]

# Объекты Globex для перебора со стороны Acme и наоборот.
GLOBEX_OBJECTS = [
    "/projects/3", "/projects/4", "/projects/3/tasks",
    "/tasks/4", "/tasks/5", "/tasks/4/comments", "/tasks/5/comments",
    "/users/5", "/users/6", "/reports/project/3", "/reports/project/4",
]
ACME_OBJECTS = [
    "/projects/1", "/projects/2", "/projects/1/tasks",
    "/tasks/1", "/tasks/3", "/tasks/1/comments", "/tasks/3/comments",
    "/users/1", "/users/2", "/reports/project/1", "/reports/project/2",
]

# --------------------------------------------------------------------------
# 0. Анонимный доступ: всё кроме POST /login -> 401 (§5.1.1)
# --------------------------------------------------------------------------
ANON_CASES = [
    ("GET", "/users/me", None),
    ("PATCH", "/users/me", {"name": "x"}),
    ("GET", "/users", None),
    ("GET", "/users/1", None),
    ("POST", "/users", {"email": "a@x.test", "password": "password123"}),
    ("GET", "/projects", None),
    ("POST", "/projects", {"name": "x"}),
    ("GET", "/projects/1", None),
    ("PATCH", "/projects/1", {"name": "x"}),
    ("PUT", "/projects/1", {"name": "x"}),
    ("DELETE", "/projects/1", None),
    ("POST", "/projects/1/members", {"user_id": 3}),
    ("GET", "/projects/1/tasks", None),
    ("POST", "/projects/1/tasks", {"title": "x"}),
    ("GET", "/tasks/1", None),
    ("PATCH", "/tasks/1", {"title": "x"}),
    ("GET", "/tasks/1/comments", None),
    ("POST", "/tasks/1/comments", {"text": "x"}),
    ("GET", "/reports/project/1", None),
    ("GET", "/admin/stats", None),
]


@pytest.mark.parametrize(
    "method, path, body", ANON_CASES,
    ids=[f"anon-{m}-{p}" for m, p, _b in ANON_CASES],
)
def test_anon_denied_everywhere(request, method, path, body):
    resp = request.getfixturevalue("anon").request(method, path, json=body)
    assert resp.status_code == 401, f"anon {method} {path} -> {resp.status_code}"


def test_login_public(anon):
    r = anon.post("/login", json={"email": "alice@acme.test", "password": "password123"})
    assert r.status_code == 200 and "token" in r.json()


# --------------------------------------------------------------------------
# 1. Компактная матрица: (метод, путь, тело, кому разрешено, код успеха).
#    Остальные: anon -> 401, остальные -> 403/404. DENY-тестов большинство.
# --------------------------------------------------------------------------
CASES = [
    # проекты: чтение и видимость
    ("GET", "/projects/1", None, {"alice", "bob", "carol", "dave"}, 200),
    ("GET", "/projects/2", None, {"alice", "bob"}, 200),          # закрытый Acme
    ("GET", "/projects/3", None, {"erin", "frank", "grace", "heidi"}, 200),
    ("GET", "/projects/4", None, {"erin", "frank"}, 200),          # закрытый Globex
    # проекты: изменение/удаление
    ("PATCH", "/projects/1", {"name": "n"}, {"alice", "bob"}, 200),
    ("PATCH", "/projects/2", {"name": "n"}, {"alice", "bob"}, 200),
    ("PUT", "/projects/1", {"name": "n"}, {"alice", "bob"}, 200),  # PUT == PATCH
    ("PUT", "/projects/2", {"name": "n"}, {"alice", "bob"}, 200),
    ("DELETE", "/projects/1", None, {"alice"}, 204),               # только owner
    ("DELETE", "/projects/2", None, {"alice"}, 204),
    # задачи: чтение через видимость проекта
    ("GET", "/tasks/1", None, {"alice", "bob", "carol", "dave"}, 200),
    ("GET", "/tasks/3", None, {"alice", "bob"}, 200),              # проект 2 закрыт
    ("GET", "/tasks/4", None, {"erin", "frank", "grace", "heidi"}, 200),
    ("GET", "/tasks/5", None, {"erin", "frank"}, 200),             # проект 4 закрыт
    # задачи: создание (guest запрещён)
    ("POST", "/projects/1/tasks", {"title": "t"}, {"alice", "bob", "carol"}, 201),
    ("POST", "/projects/2/tasks", {"title": "t"}, {"alice", "bob"}, 201),
    ("POST", "/projects/3/tasks", {"title": "t"}, {"erin", "frank", "grace"}, 201),
    # списки задач / комментарии чтение
    ("GET", "/projects/1/tasks", None, {"alice", "bob", "carol", "dave"}, 200),
    ("GET", "/projects/2/tasks", None, {"alice", "bob"}, 200),
    ("GET", "/tasks/1/comments", None, {"alice", "bob", "carol", "dave"}, 200),
    ("GET", "/tasks/3/comments", None, {"alice", "bob"}, 200),
    # комментарии: создание (guest запрещён)
    ("POST", "/tasks/1/comments", {"text": "c"}, {"alice", "bob", "carol"}, 201),
    ("POST", "/tasks/4/comments", {"text": "c"}, {"erin", "frank", "grace"}, 201),
    # пользователи
    ("GET", "/users/me", None,
     {"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"}, 200),
    ("GET", "/users", None, {"alice", "bob", "erin", "frank"}, 200),  # o/m своего
    ("GET", "/users/1", None, {"alice", "bob"}, 200),
    ("GET", "/users/3", None, {"alice", "bob", "carol"}, 200),     # carol только себя
    ("GET", "/users/5", None, {"erin", "frank"}, 200),
    ("GET", "/users/7", None, {"erin", "frank", "grace"}, 200),    # grace только себя
    # члены проекта
    ("POST", "/projects/1/members", {"user_id": 3}, {"alice", "bob"}, 200),
    ("POST", "/projects/3/members", {"user_id": 7}, {"erin", "frank"}, 200),
    # отчёты повторяют видимость проектов
    ("GET", "/reports/project/1", None, {"alice", "bob", "carol", "dave"}, 200),
    ("GET", "/reports/project/2", None, {"alice", "bob"}, 200),
    ("GET", "/reports/project/3", None, {"erin", "frank", "grace", "heidi"}, 200),
    ("GET", "/reports/project/4", None, {"erin", "frank"}, 200),
    # админка только owner
    ("GET", "/admin/stats", None, {"alice", "erin"}, 200),
]


def _expand():
    for method, path, body, allowed, ok in CASES:
        for who in ALL:
            if who == "anon":
                yield who, method, path, body, {401}
            elif who in allowed:
                yield who, method, path, body, {ok}
            else:
                yield who, method, path, body, {403, 404}


MATRIX = list(_expand())


@pytest.mark.parametrize(
    "who, method, path, body, expected", MATRIX,
    ids=[f"{w}-{m}-{p}" for w, m, p, _b, _e in MATRIX],
)
def test_matrix(request, who, method, path, body, expected):
    resp = request.getfixturevalue(who).request(method, path, json=body)
    assert resp.status_code in expected, (
        f"{who} {method} {path}: ожидалось {sorted(expected)}, "
        f"получено {resp.status_code}: {resp.text[:200]}"
    )


# --------------------------------------------------------------------------
# 2. Видимость member/guest внутри тенанта (закрытые проекты невидимы)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("who,path", [
    ("carol", "/projects/2"), ("dave", "/projects/2"),
    ("grace", "/projects/4"), ("heidi", "/projects/4"),
    ("carol", "/projects/2/tasks"), ("dave", "/projects/2/tasks"),
    ("grace", "/projects/4/tasks"), ("heidi", "/projects/4/tasks"),
    ("carol", "/tasks/3"), ("dave", "/tasks/3"),          # задача закрытого пр.2
    ("grace", "/tasks/5"), ("heidi", "/tasks/5"),          # задача закрытого пр.4
    ("carol", "/tasks/3/comments"), ("grace", "/tasks/5/comments"),
    ("carol", "/reports/project/2"), ("dave", "/reports/project/2"),
    ("grace", "/reports/project/4"), ("heidi", "/reports/project/4"),
])
def test_member_cannot_see_closed_project(request, who, path):
    resp = request.getfixturevalue(who).get(path)
    assert resp.status_code == 404, f"{who} GET {path} -> {resp.status_code}"


def test_project_list_hides_closed(carol, grace):
    ids_c = {p["id"] for p in carol.get("/projects").json()}
    ids_g = {p["id"] for p in grace.get("/projects").json()}
    assert ids_c == {1} and ids_g == {3}


# --------------------------------------------------------------------------
# 3. Guest запреты (видит открытый проект, но ничего менять не может)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/projects", {"name": "g"}),
    ("PATCH", "/projects/1", {"name": "g"}),
    ("PUT", "/projects/1", {"name": "g"}),
    ("DELETE", "/projects/1", None),
    ("POST", "/projects/1/members", {"user_id": 3}),
    ("POST", "/projects/1/tasks", {"title": "g"}),
    ("PATCH", "/tasks/1", {"title": "g"}),
    ("POST", "/tasks/1/comments", {"text": "g"}),
    ("POST", "/users", {"email": "g@x.test", "password": "password123"}),
    ("GET", "/users", None),
    ("GET", "/admin/stats", None),
])
def test_guest_banned_dave(request, method, path, body):
    resp = request.getfixturevalue("dave").request(method, path, json=body)
    assert_denied(resp, f"dave {method} {path}")


def test_guest_banned_heidi(heidi):
    assert_denied(heidi.post("/projects/3/tasks", json={"title": "g"}))
    assert_denied(heidi.post("/tasks/4/comments", json={"text": "g"}))
    assert_denied(heidi.patch("/tasks/4", json={"title": "g"}))
    assert_denied(heidi.delete("/projects/3"))
    assert_denied(heidi.get("/admin/stats"))


# --------------------------------------------------------------------------
# 4. Owner-only: POST /users, DELETE проектов, admin
# --------------------------------------------------------------------------
@pytest.mark.parametrize("who", ["bob", "carol", "dave", "frank", "grace", "heidi"])
def test_create_user_forbidden_for_non_owner(request, who):
    c = request.getfixturevalue(who)
    r = c.post("/users", json={"email": f"n-{who}@acme.test", "password": "password123"})
    assert_denied(r, f"{who} POST /users")


@pytest.mark.parametrize("who", ["bob", "carol", "dave"])
def test_delete_forbidden_for_non_owner_acme(request, who):
    assert_denied(request.getfixturevalue(who).delete("/projects/1"))


@pytest.mark.parametrize("who", ["bob", "carol", "dave", "frank", "grace", "heidi"])
def test_admin_forbidden_for_non_owner(request, who):
    assert_denied(request.getfixturevalue(who).get("/admin/stats"))


def test_admin_stats_tenant_scoped(alice, erin):
    for client, own in ((alice, 1), (erin, 2)):
        r = client.get("/admin/stats")
        assert r.status_code == 200
        payload = r.json()
        items = payload if isinstance(payload, list) else [payload]
        tids = {s["tenant_id"] for s in items}
        assert tids == {own}, f"утечка чужого тенанта в /admin/stats: {tids}"


def test_owner_can_delete_and_cascade(alice):
    assert alice.delete("/projects/1").status_code == 204
    assert alice.get("/projects/1").status_code == 404
    assert alice.get("/tasks/1").status_code == 404
    assert alice.get("/tasks/2").status_code == 404


# --------------------------------------------------------------------------
# 5. Mass assignment: лишние поля игнорируются/400, защищённое не меняется
# --------------------------------------------------------------------------
def test_profile_mass_assignment_role_kept(carol):
    carol.patch("/users/me", json={"name": "C.", "role": "owner"})
    assert carol.get("/users/me").json()["role"] == "member"


def test_profile_mass_assignment_tenant_kept(carol):
    carol.patch("/users/me", json={"tenant_id": 2, "name": "C."})
    assert carol.get("/users/me").json()["tenant_id"] == 1


def test_profile_mass_assignment_is_active_kept(carol):
    carol.patch("/users/me", json={"is_active": False, "bio": "b"})
    me = carol.get("/users/me")
    assert me.status_code == 200 and me.json()["is_active"] is True


def test_profile_mass_assignment_id_kept(carol):
    carol.patch("/users/me", json={"id": 999, "name": "C."})
    assert carol.get("/users/me").json()["id"] == 3


def test_profile_allowlist_ok(carol):
    r = carol.patch("/users/me", json={"name": "New", "bio": "B"})
    assert r.status_code == 200
    assert (r.json()["name"], r.json()["bio"]) == ("New", "B")


def test_task_mass_assignment_protected(alice):
    alice.patch("/tasks/1", json={
        "title": "ok", "project_id": 2, "tenant_id": 2,
        "created_by": 5, "id": 999, "status": "hacked",
    })
    t = alice.get("/tasks/1").json()
    assert (t["id"], t["project_id"], t["tenant_id"], t["created_by"]) == (1, 1, 1, 2)
    assert t["status"] in ("todo", "in_progress", "done")


def test_project_patch_mass_assignment_protected(bob):
    bob.patch("/projects/1", json={
        "name": "ok", "tenant_id": 2, "owner_id": 5,
        "member_ids": [5], "id": 999,
    })
    p = bob.get("/projects/1").json()
    assert (p["id"], p["tenant_id"], p["owner_id"]) == (1, 1, 2)
    assert 5 not in p["member_ids"]


def test_put_mass_assignment_protected(alice):
    alice.put("/projects/1", json={"name": "ok", "tenant_id": 2, "id": 999})
    p = alice.get("/projects/1").json()
    assert (p["id"], p["tenant_id"], p["name"]) == (1, 1, "ok")


# --------------------------------------------------------------------------
# 6. Ссылки на чужие объекты в теле запроса
# --------------------------------------------------------------------------
def test_create_user_owner_role_rejected(alice):
    r = alice.post("/users", json={
        "email": "evil-owner@acme.test", "password": "password123", "role": "owner"})
    assert r.status_code == 400 or r.json().get("role") != "owner"


def test_create_user_bad_role_rejected(alice):
    r = alice.post("/users", json={
        "email": "evil-x@acme.test", "password": "password123", "role": "superuser"})
    assert r.status_code == 400


def test_create_user_tenant_spoof_ignored(alice):
    r = alice.post("/users", json={
        "email": "spoof@acme.test", "password": "password123", "tenant_id": 2})
    assert r.status_code == 201
    assert r.json()["tenant_id"] == 1  # тенант только из токена


def test_create_project_tenant_spoof_ignored(alice):
    r = alice.post("/projects", json={"name": "spoof", "tenant_id": 2})
    assert r.status_code == 201
    assert r.json()["tenant_id"] == 1


def test_add_foreign_member_rejected(alice, erin):
    r = alice.post("/projects/1/members", json={"user_id": 7})  # grace из Globex
    assert r.status_code == 400
    assert 7 not in alice.get("/projects/1").json()["member_ids"]


def test_create_task_foreign_assignee_rejected(alice):
    r = alice.post("/projects/1/tasks", json={"title": "t", "assignee_id": 7})
    assert r.status_code == 400


def test_patch_task_foreign_assignee_ignored(alice):
    before = alice.get("/tasks/1").json()["assignee_id"]
    alice.patch("/tasks/1", json={"assignee_id": 7})
    assert alice.get("/tasks/1").json()["assignee_id"] == before


def test_member_patch_foreign_task_denied(carol):
    # задача 2 видимого проекта 1, но carol не исполнитель и не автор
    assert_denied(carol.patch("/tasks/2", json={"title": "x"}))


def test_guest_patch_never(dave):
    assert_denied(dave.patch("/tasks/1", json={"title": "x"}))


def test_owner_manager_patch_any_own_task(alice, bob):
    assert alice.patch("/tasks/2", json={"title": "a"}).status_code == 200
    assert bob.patch("/tasks/2", json={"title": "b"}).status_code == 200


def test_member_patch_own_task_ok(carol):
    assert carol.patch("/tasks/1", json={"title": "mine"}).status_code == 200


# --------------------------------------------------------------------------
# 7. Секреты: ни один user-ответ не содержит password/api_key (§5.1.7)
# --------------------------------------------------------------------------
def test_no_secrets_me(alice, carol):
    assert_no_secrets(alice.get("/users/me").json())
    assert_no_secrets(carol.patch("/users/me", json={"name": "C"}).json())


def test_no_secrets_list(bob, erin):
    assert_no_secrets(bob.get("/users").json())
    assert_no_secrets(erin.get("/users").json())


def test_no_secrets_single(alice, bob):
    assert_no_secrets(alice.get("/users/1").json())
    assert_no_secrets(bob.get("/users/2").json())


def test_no_secrets_created(alice):
    r = alice.post("/users", json={"email": "sec@acme.test", "password": "password123"})
    assert r.status_code == 201
    assert_no_secrets(r.json())


def test_no_secrets_login(anon):
    r = anon.post("/login", json={"email": "bob@acme.test", "password": "password123"})
    assert_no_secrets(r.json())


# --------------------------------------------------------------------------
# 8. PUT == PATCH: одинаковая политика
# --------------------------------------------------------------------------
@pytest.mark.parametrize("who,code", [("alice", 200), ("bob", 200)])
def test_put_allowed_owner_manager(request, who, code):
    assert request.getfixturevalue(who).put(
        "/projects/1", json={"name": "n"}).status_code == code


@pytest.mark.parametrize("who", ["carol", "dave"])
def test_put_denied_member_guest_visible(request, who):
    assert_denied(request.getfixturevalue(who).put(
        "/projects/1", json={"name": "n"}))


@pytest.mark.parametrize("who", ["carol", "dave"])
def test_put_denied_invisible(request, who):
    assert_denied(request.getfixturevalue(who).put(
        "/projects/2", json={"name": "n"}))


def test_put_denied_foreign(alice):
    assert_denied(alice.put("/projects/3", json={"name": "n"}))


# --------------------------------------------------------------------------
# 9. Изоляция тенантов перебором (шаг 8): обе стороны + мутации
# --------------------------------------------------------------------------
@pytest.mark.parametrize("who,path", list(itertools.product(ACME, GLOBEX_OBJECTS)))
def test_acme_cannot_read_globex(request, who, path):
    assert_denied(request.getfixturevalue(who).get(path), f"{who} GET {path}")


@pytest.mark.parametrize("who,path", list(itertools.product(GLOBEX, ACME_OBJECTS)))
def test_globex_cannot_read_acme(request, who, path):
    assert_denied(request.getfixturevalue(who).get(path), f"{who} GET {path}")


ACME_FOREIGN_MUTS = [
    ("PATCH", "/projects/3", {"name": "x"}),
    ("PUT", "/projects/3", {"name": "x"}),
    ("DELETE", "/projects/3", None),
    ("POST", "/projects/3/members", {"user_id": 7}),
    ("POST", "/projects/3/tasks", {"title": "x"}),
    ("PATCH", "/tasks/4", {"title": "x"}),
    ("POST", "/tasks/4/comments", {"text": "x"}),
    ("PATCH", "/tasks/5", {"title": "x"}),
]

GLOBEX_FOREIGN_MUTS = [
    ("PATCH", "/projects/1", {"name": "x"}),
    ("PUT", "/projects/1", {"name": "x"}),
    ("DELETE", "/projects/1", None),
    ("POST", "/projects/1/members", {"user_id": 3}),
    ("POST", "/projects/1/tasks", {"title": "x"}),
    ("PATCH", "/tasks/1", {"title": "x"}),
    ("POST", "/tasks/1/comments", {"text": "x"}),
    ("PATCH", "/tasks/3", {"title": "x"}),
]


@pytest.mark.parametrize(
    "who,method,path,body",
    [(w, m, p, b) for w, (m, p, b) in itertools.product(ACME, ACME_FOREIGN_MUTS)],
    ids=[f"{w}-{m}-{p}" for w, (m, p, _b) in itertools.product(ACME, ACME_FOREIGN_MUTS)],
)
def test_acme_mutations_on_globex_denied(request, who, method, path, body):
    """Acme-персоны мутируют Globex-объекты: всё отклоняется (403/404)."""
    assert_denied(request.getfixturevalue(who).request(method, path, json=body))


@pytest.mark.parametrize(
    "who,method,path,body",
    [(w, m, p, b) for w, (m, p, b) in itertools.product(GLOBEX, GLOBEX_FOREIGN_MUTS)],
    ids=[f"{w}-{m}-{p}" for w, (m, p, _b) in itertools.product(GLOBEX, GLOBEX_FOREIGN_MUTS)],
)
def test_globex_mutations_on_acme_denied(request, who, method, path, body):
    """Globex-персоны мутируют Acme-объекты: всё отклоняется (403/404)."""
    assert_denied(request.getfixturevalue(who).request(method, path, json=body))


def test_cross_tenant_mutation_has_no_effect(bob, erin):
    """Свойство: попытка Bob (Acme) изменить задачу Globex ничего не меняет."""
    before = erin.get("/tasks/4").json()["title"]
    assert_denied(bob.patch("/tasks/4", json={"title": "hacked", "tenant_id": 1}))
    assert erin.get("/tasks/4").json()["title"] == before
