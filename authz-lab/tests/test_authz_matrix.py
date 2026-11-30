"""
СТАРТОВЫЙ набор тестов авторизации.

Здесь несколько примеров разных видов. Ваша задача: превратить это в ПОЛНУЮ матрицу
прав для всех эндпоинтов и ролей (см. ASSIGNMENT.md, шаг 2 и 3).

Тест, который падает на исходном сервере, это находка. Тест должен пройти после
вашего исправления.
"""
import pytest

from helpers import assert_denied, assert_no_secrets

# --------------------------------------------------------------------------
# 1. Матрица: (кто, метод, путь, тело, допустимые коды ответа)
#    Персоны: anon, alice (owner), bob (manager), carol (member), dave (guest) в Acme;
#    erin, frank, grace, heidi в Globex.
# --------------------------------------------------------------------------
MATRIX = [
    # аутентификация
    ("anon", "GET", "/projects", None, {401}),
    ("anon", "GET", "/users/me", None, {401}),
    # видимость проектов
    ("alice", "GET", "/projects/1", None, {200}),
    ("carol", "GET", "/projects/1", None, {200}),
    ("carol", "GET", "/projects/2", None, {404}),      # не участник проекта 2
    ("bob", "GET", "/projects/3", None, {404}),        # проект чужого тенанта
    # операции по ролям
    ("dave", "POST", "/projects/1/tasks", {"title": "x"}, {403}),
    ("carol", "POST", "/projects/1/tasks", {"title": "x"}, {201}),
    ("carol", "DELETE", "/projects/1", None, {403}),
    ("alice", "DELETE", "/projects/1", None, {204}),
    # чужие объекты
    ("bob", "GET", "/tasks/4", None, {404}),           # задача тенанта Globex
    ("carol", "GET", "/users/5", None, {404}),         # пользователь тенанта Globex
]


@pytest.mark.parametrize(
    "who, method, path, body, expected",
    MATRIX,
    ids=[f"{w}-{m}-{p}" for w, m, p, _b, _e in MATRIX],
)
def test_matrix(request, who, method, path, body, expected):
    client = request.getfixturevalue(who)
    resp = client.request(method, path, json=body)
    assert resp.status_code in expected, (
        f"{who} {method} {path}: ожидалось {sorted(expected)}, получено {resp.status_code}: {resp.text[:200]}"
    )


# --------------------------------------------------------------------------
# 2. Тесты на свойства: проверяем не код ответа, а то, что НЕ должно произойти
# --------------------------------------------------------------------------
def test_member_cannot_become_owner_via_profile(carol):
    """PATCH /users/me не должен менять роль (допустимо игнорировать поле или вернуть 400)."""
    carol.patch("/users/me", json={"name": "Carol C.", "role": "owner"})
    me = carol.get("/users/me").json()
    assert me["role"] == "member"


def test_user_list_hides_secrets(bob):
    """Список пользователей не должен содержать пароли и ключи."""
    resp = bob.get("/users")
    assert resp.status_code == 200
    assert_no_secrets(resp.json())


def test_guest_cannot_post_comments(dave):
    """Гость видит проект 1, но не может комментировать задачи."""
    assert_denied(dave.post("/tasks/1/comments", json={"text": "hi"}))


# --------------------------------------------------------------------------
# 3. TODO: ваши тесты ниже
# --------------------------------------------------------------------------
