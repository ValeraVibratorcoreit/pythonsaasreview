"""
Учебное API: управление проектами для нескольких организаций (тенантов).

Исправленная версия: централизованная авторизация, явные схемы, TenantRepo.
Запускать только локально.

Запуск:
    pip install -r requirements.txt
    python app.py            # http://127.0.0.1:8000
"""
import functools
import os
import secrets

from flask import Flask, g, jsonify, request

app = Flask(__name__)

ROLES = ("owner", "manager", "member", "guest")
STATUSES = ("todo", "in_progress", "done")
ALLOWED_NEW_ROLES = ("manager", "member", "guest")

# --------------------------------------------------------------------------
# Хранилище в памяти
# --------------------------------------------------------------------------
TENANTS = {}
USERS = {}
PROJECTS = {}
TASKS = {}
COMMENTS = {}
TOKENS = {}  # token -> user_id
_ids = {}


def next_id(kind):
    _ids[kind] = _ids.get(kind, 0) + 1
    return _ids[kind]


def seed():
    for d in (TENANTS, USERS, PROJECTS, TASKS, COMMENTS, TOKENS, _ids):
        d.clear()

    TENANTS.update({1: {"id": 1, "name": "Acme"}, 2: {"id": 2, "name": "Globex"}})

    def add_user(tenant_id, email, name, role, bio):
        uid = next_id("user")
        USERS[uid] = {
            "id": uid,
            "tenant_id": tenant_id,
            "email": email,
            "name": name,
            "role": role,
            "bio": bio,
            "is_active": True,
            "password": "password123",
            "api_key": "sk-" + email.split("@")[0] + "-" + str(uid * 7919),
        }

    # Acme: id 1..4
    add_user(1, "alice@acme.test", "Alice", "owner", "Основательница Acme")
    add_user(1, "bob@acme.test", "Bob", "manager", "Руководитель проектов")
    add_user(1, "carol@acme.test", "Carol", "member", "Дизайнер")
    add_user(1, "dave@acme.test", "Dave", "guest", "Внешний консультант")
    # Globex: id 5..8
    add_user(2, "erin@globex.test", "Erin", "owner", "Основательница Globex")
    add_user(2, "frank@globex.test", "Frank", "manager", "Менеджер")
    add_user(2, "grace@globex.test", "Grace", "member", "Разработчица")
    add_user(2, "heidi@globex.test", "Heidi", "guest", "Аудитор")

    def add_project(tenant_id, name, description, owner_id, member_ids):
        pid = next_id("project")
        PROJECTS[pid] = {
            "id": pid,
            "tenant_id": tenant_id,
            "name": name,
            "description": description,
            "owner_id": owner_id,
            "member_ids": list(member_ids),
        }

    add_project(1, "Website redesign", "Новый сайт компании", 2, [3, 4])
    add_project(1, "Internal audit", "Закрытый внутренний аудит", 1, [])
    add_project(2, "Mobile app", "Мобильное приложение Globex", 6, [7, 8])
    add_project(2, "Secret merger", "Конфиденциальная сделка", 5, [])

    def add_task(tenant_id, project_id, title, description, assignee_id, created_by):
        tid = next_id("task")
        TASKS[tid] = {
            "id": tid,
            "tenant_id": tenant_id,
            "project_id": project_id,
            "title": title,
            "description": description,
            "status": "todo",
            "assignee_id": assignee_id,
            "created_by": created_by,
        }

    add_task(1, 1, "Design homepage", "Макет главной страницы", 3, 2)
    add_task(1, 1, "Write copy", "Тексты для сайта", None, 2)
    add_task(1, 2, "Review expenses", "Проверить расходы за квартал", 2, 1)
    add_task(2, 3, "Build login screen", "Экран входа", 7, 6)
    add_task(2, 4, "Prepare term sheet", "Условия сделки", 6, 5)

    def add_comment(tenant_id, task_id, author_id, text):
        cid = next_id("comment")
        COMMENTS[cid] = {
            "id": cid,
            "tenant_id": tenant_id,
            "task_id": task_id,
            "author_id": author_id,
            "text": text,
        }

    add_comment(1, 1, 3, "Черновик готов")
    add_comment(1, 3, 2, "Нужны чеки")
    add_comment(2, 5, 5, "Строго конфиденциально")


seed()

# --------------------------------------------------------------------------
# Централизованный слой авторизации
# --------------------------------------------------------------------------

POLICY_ATTR = "_policy"


def _authenticate_from_header():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    acting_user = USERS.get(TOKENS.get(header[7:]))
    if acting_user is None or not acting_user.get("is_active"):
        return None
    g.user = acting_user
    return acting_user


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, "user", None) is None:
            if _authenticate_from_header() is None:
                return error(401, "authentication required")
        else:
            # g.user уже установлен внешним policy-обёрткой; проверяем живость
            if g.user.get("id") not in USERS or not USERS[g.user["id"]].get("is_active"):
                return error(401, "invalid token")
        return fn(*args, **kwargs)

    return wrapper


def policy(*roles, public=False):
    """Явно задаёт политику доступа маршрута. Пустой список ролей = любая роль."""
    for role_name in roles:
        if role_name not in ROLES:
            raise ValueError(f"unknown role in policy: {role_name!r}")

    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if public:
                return fn(*args, **kwargs)
            acting_user = getattr(g, "user", None)
            if acting_user is None:
                # policy висит снаружи login_required: аутентифицируемся сами
                acting_user = _authenticate_from_header()
                if acting_user is None:
                    return error(401, "authentication required")
            if roles and acting_user.get("role") not in roles:
                return error(403, "forbidden")
            return fn(*args, **kwargs)

        setattr(wrapper, POLICY_ATTR, {"roles": tuple(roles), "public": public})
        # Дублируем метку и на исходник, чтобы порядок декораторов не влиял на аудит
        setattr(fn, POLICY_ATTR, {"roles": tuple(roles), "public": public})
        return wrapper

    return deco


def check_all_routes_have_policy(flask_app):
    missing = []
    for rule in flask_app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        fn = flask_app.view_functions[rule.endpoint]
        found = hasattr(fn, POLICY_ATTR)
        if not found:
            # Ищем метку по цепочке __wrapped__ (любой порядок декораторов)
            seen = set()
            current = getattr(fn, "__wrapped__", None)
            while current is not None and id(current) not in seen:
                seen.add(id(current))
                if hasattr(current, POLICY_ATTR):
                    found = True
                    break
                current = getattr(current, "__wrapped__", None)
        if not found:
            methods = sorted(rule.methods - {"HEAD", "OPTIONS"})
            missing.append(f"{methods} {rule.rule}")
    if missing:
        raise RuntimeError("маршруты без политики доступа: " + ", ".join(missing))


# --------------------------------------------------------------------------
# Второй слой изоляции: репозиторий, привязанный к тенанту
# --------------------------------------------------------------------------


class TenantRepo:
    """Единственный путь к данным из обработчиков. Тенант задан при создании."""

    def __init__(self, tenant_id):
        self._tenant_id = tenant_id

    # --- проекты ---
    def project(self, project_id):
        stored_project = PROJECTS.get(project_id)
        if stored_project and stored_project.get("tenant_id") == self._tenant_id:
            return stored_project
        return None

    def projects(self):
        return [p for p in PROJECTS.values() if p.get("tenant_id") == self._tenant_id]

    # --- задачи ---
    def task(self, task_id):
        stored_task = TASKS.get(task_id)
        if stored_task and stored_task.get("tenant_id") == self._tenant_id:
            return stored_task
        return None

    def tasks_for_project(self, project_id):
        scoped_project = self.project(project_id)
        if scoped_project is None:
            return []
        return [
            t
            for t in TASKS.values()
            if t.get("project_id") == project_id and t.get("tenant_id") == self._tenant_id
        ]

    def tasks(self):
        return [t for t in TASKS.values() if t.get("tenant_id") == self._tenant_id]

    # --- комментарии ---
    def comments_for_task(self, task_id):
        scoped_task = self.task(task_id)
        if scoped_task is None:
            return []
        return [
            c
            for c in COMMENTS.values()
            if c.get("task_id") == task_id and c.get("tenant_id") == self._tenant_id
        ]

    # --- пользователи ---
    def user(self, user_id):
        stored_user = USERS.get(user_id)
        if stored_user and stored_user.get("tenant_id") == self._tenant_id:
            return stored_user
        return None

    def users(self):
        return [u for u in USERS.values() if u.get("tenant_id") == self._tenant_id]

    # --- мутации (создание идёт только через репозиторий) ---
    def create_user(self, email, password, name, role, bio=""):
        uid = next_id("user")
        stored_user = {
            "id": uid,
            "tenant_id": self._tenant_id,
            "email": email,
            "name": name,
            "role": role,
            "bio": bio,
            "is_active": True,
            "password": password,
            "api_key": "sk-" + secrets.token_hex(8),
        }
        USERS[uid] = stored_user
        return stored_user

    def create_project(self, name, description, owner_id):
        pid = next_id("project")
        stored_project = {
            "id": pid,
            "tenant_id": self._tenant_id,
            "name": name,
            "description": description,
            "owner_id": owner_id,
            "member_ids": [],
        }
        PROJECTS[pid] = stored_project
        return stored_project

    def create_task(self, project_id, title, description, assignee_id, created_by):
        tid = next_id("task")
        stored_task = {
            "id": tid,
            "tenant_id": self._tenant_id,
            "project_id": project_id,
            "title": title,
            "description": description,
            "status": "todo",
            "assignee_id": assignee_id,
            "created_by": created_by,
        }
        TASKS[tid] = stored_task
        return stored_task

    def create_comment(self, task_id, author_id, text):
        cid = next_id("comment")
        stored_comment = {
            "id": cid,
            "tenant_id": self._tenant_id,
            "task_id": task_id,
            "author_id": author_id,
            "text": text,
        }
        COMMENTS[cid] = stored_comment
        return stored_comment

    def delete_project_cascade(self, project_id):
        scoped_project = self.project(project_id)
        if scoped_project is None:
            return False
        for scoped_task in [t for t in self.tasks_for_project(project_id)]:
            for scoped_comment in [c for c in self.comments_for_task(scoped_task["id"])]:
                del COMMENTS[scoped_comment["id"]]
            del TASKS[scoped_task["id"]]
        del PROJECTS[project_id]
        return True


# --------------------------------------------------------------------------
# Вспомогательные функции
# --------------------------------------------------------------------------


def error(status, message):
    return jsonify({"error": message}), status


@app.errorhandler(404)
def _not_found(_e):
    return error(404, "not found")


@app.errorhandler(405)
def _method_not_allowed(_e):
    return error(405, "method not allowed")


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def user_out(u):
    return {
        "id": u["id"],
        "tenant_id": u["tenant_id"],
        "name": u["name"],
        "email": u["email"],
        "role": u["role"],
        "bio": u["bio"],
        "is_active": u["is_active"],
    }


def can_see_project(user, project):
    if project["tenant_id"] != user["tenant_id"]:
        return False
    if user["role"] in ("owner", "manager"):
        return True
    return user["id"] in project["member_ids"]


def visible_project(user, project_id):
    """Единая проверка видимости проекта: тенант + членство. Иначе None (=404)."""
    scoped_repo = TenantRepo(user["tenant_id"])
    candidate_project = scoped_repo.project(project_id)
    if candidate_project is None:
        return None
    if not can_see_project(user, candidate_project):
        return None
    return candidate_project


def repo_for_request():
    return TenantRepo(g.user["tenant_id"])


# Явные схемы входа (allowlist)
ALLOWED_PROFILE_FIELDS = {"name", "bio"}
ALLOWED_PROJECT_WRITE_FIELDS = {"name", "description"}
ALLOWED_TASK_CREATE_FIELDS = {"title", "description", "assignee_id"}
ALLOWED_TASK_PATCH_FIELDS = {"title", "description", "status", "assignee_id"}
ALLOWED_USER_CREATE_FIELDS = {"email", "password", "name", "role", "bio"}


def _pick_allowlisted(source, allowed):
    return {k: source[k] for k in allowed if k in source}


# --------------------------------------------------------------------------
# Сервис отчётов (используется эндпоинтом /reports/...)
# --------------------------------------------------------------------------


def build_project_report(acting_user, project_id):
    scoped_project = visible_project(acting_user, project_id)
    if scoped_project is None:
        return None
    scoped_repo = TenantRepo(acting_user["tenant_id"])
    project_tasks = scoped_repo.tasks_for_project(project_id)
    by_status = {s: 0 for s in STATUSES}
    assignees = set()
    for project_task in project_tasks:
        by_status[project_task["status"]] = by_status.get(project_task["status"], 0) + 1
        assignee_user = (
            scoped_repo.user(project_task["assignee_id"])
            if project_task["assignee_id"] is not None
            else None
        )
        if assignee_user is not None:
            assignees.add(assignee_user["name"])
    return {
        "project": scoped_project["name"],
        "description": scoped_project["description"],
        "tenant_id": scoped_project["tenant_id"],
        "task_count": len(project_tasks),
        "by_status": by_status,
        "assignees": sorted(assignees),
    }


# --------------------------------------------------------------------------
# Служебное (вне рамок аудита)
# --------------------------------------------------------------------------


@app.get("/healthz")
@policy(public=True)
def healthz():
    return jsonify({"status": "ok"})


@app.post("/_reset")
@policy(public=True)
def reset():
    """Сбрасывает данные к исходным. Нужен только для автотестов."""
    if os.environ.get("LAB_RESET") == "0":
        return error(404, "not found")
    seed()
    return jsonify({"status": "reset"})


# --------------------------------------------------------------------------
# Аутентификация и пользователи
# --------------------------------------------------------------------------


@app.post("/login")
@policy(public=True)
def login():
    data = json_body()
    if data is None:
        return error(400, "json object expected")
    for user in USERS.values():
        if user["email"] == data.get("email") and user["password"] == data.get("password"):
            token = secrets.token_hex(16)
            TOKENS[token] = user["id"]
            return jsonify({"token": token, "user": user_out(user)})
    return error(401, "invalid credentials")


@app.get("/users/me")
@policy()
@login_required
def get_me():
    return jsonify(user_out(g.user))


@app.patch("/users/me")
@policy()
@login_required
def update_me():
    data = json_body()
    if data is None:
        return error(400, "json object expected")
    profile_patch = _pick_allowlisted(data, ALLOWED_PROFILE_FIELDS)
    for field_name, field_value in profile_patch.items():
        if not isinstance(field_value, str):
            return error(400, f"invalid {field_name}")
        g.user[field_name] = field_value
    return jsonify(user_out(g.user))


@app.get("/users")
@policy("owner", "manager")
@login_required
def list_users():
    tenant_users = sorted(repo_for_request().users(), key=lambda u: u["id"])
    return jsonify([user_out(u) for u in tenant_users])


@app.get("/users/<int:user_id>")
@policy()
@login_required
def get_user(user_id):
    target_user = repo_for_request().user(user_id)
    if target_user is None:
        return error(404, "not found")
    if g.user["role"] in ("owner", "manager"):
        return jsonify(user_out(target_user))
    if target_user["id"] == g.user["id"]:
        return jsonify(user_out(target_user))
    return error(404, "not found")


@app.post("/users")
@policy("owner")
@login_required
def create_user():
    data = json_body()
    if data is None:
        return error(400, "json object expected")
    # Явный allowlist: лишние поля (tenant_id, is_active, api_key, id, ...) игнорируются
    email = data.get("email")
    password = data.get("password")
    if not email or not password:
        return error(400, "email and password required")
    requested_role = data.get("role", "member")
    if requested_role not in ALLOWED_NEW_ROLES:
        return error(400, "invalid role")
    display_name = data.get("name", email)
    biography = data.get("bio", "")
    if not isinstance(display_name, str) or not isinstance(biography, str):
        return error(400, "invalid profile fields")
    if not isinstance(email, str) or not isinstance(password, str):
        return error(400, "invalid credentials fields")
    created_user = repo_for_request().create_user(
        email=email,
        password=password,
        name=display_name,
        role=requested_role,
        bio=biography,
    )
    return jsonify(user_out(created_user)), 201


# --------------------------------------------------------------------------
# Проекты
# --------------------------------------------------------------------------


@app.get("/projects")
@policy()
@login_required
def list_projects():
    visible_projects = [p for p in repo_for_request().projects() if can_see_project(g.user, p)]
    return jsonify(sorted(visible_projects, key=lambda p: p["id"]))


@app.post("/projects")
@policy("owner", "manager")
@login_required
def create_project():
    data = json_body()
    if data is None or not data.get("name"):
        return error(400, "name required")
    if not isinstance(data["name"], str):
        return error(400, "invalid name")
    description = data.get("description", "")
    if not isinstance(description, str):
        return error(400, "invalid description")
    # tenant_id / owner_id / member_ids / id из тела игнорируются: берём из токена
    created_project = repo_for_request().create_project(
        name=data["name"],
        description=description,
        owner_id=g.user["id"],
    )
    return jsonify(created_project), 201


@app.get("/projects/<int:project_id>")
@policy()
@login_required
def get_project(project_id):
    scoped_project = visible_project(g.user, project_id)
    if scoped_project is None:
        return error(404, "not found")
    return jsonify(scoped_project)


@app.patch("/projects/<int:project_id>")
@policy("owner", "manager")
@login_required
def update_project(project_id):
    scoped_project = visible_project(g.user, project_id)
    if scoped_project is None:
        return error(404, "not found")
    data = json_body()
    if data is None:
        return error(400, "json object expected")
    project_patch = _pick_allowlisted(data, ALLOWED_PROJECT_WRITE_FIELDS)
    for field_name, field_value in project_patch.items():
        if not isinstance(field_value, str):
            return error(400, f"invalid {field_name}")
        scoped_project[field_name] = field_value
    return jsonify(scoped_project)


@app.put("/projects/<int:project_id>")
@policy("owner", "manager")
@login_required
def replace_project(project_id):
    scoped_project = visible_project(g.user, project_id)
    if scoped_project is None:
        return error(404, "not found")
    data = json_body()
    if data is None or "name" not in data:
        return error(400, "name required")
    if not isinstance(data["name"], str):
        return error(400, "invalid name")
    description = data.get("description", "")
    if not isinstance(description, str):
        return error(400, "invalid description")
    scoped_project["name"] = data["name"]
    scoped_project["description"] = description
    return jsonify(scoped_project)


@app.delete("/projects/<int:project_id>")
@policy("owner")
@login_required
def delete_project(project_id):
    # Видимость следует из tenant-scoped репозитория (чужой/невидимый -> 404);
    # owner видит все проекты своего тенанта, поэтому отдельной проверки не нужно.
    deleted = repo_for_request().delete_project_cascade(project_id)
    if not deleted:
        return error(404, "not found")
    return "", 204


@app.post("/projects/<int:project_id>/members")
@policy("owner", "manager")
@login_required
def add_project_member(project_id):
    scoped_project = visible_project(g.user, project_id)
    if scoped_project is None:
        return error(404, "not found")
    data = json_body()
    if data is None or data.get("user_id") is None:
        return error(400, "valid user_id required")
    # user_id должен быть из того же тенанта, иначе 400 (не 404: это ошибка ссылки)
    member_candidate = repo_for_request().user(data["user_id"])
    if member_candidate is None:
        return error(400, "valid user_id required")
    if member_candidate["id"] not in scoped_project["member_ids"]:
        scoped_project["member_ids"].append(member_candidate["id"])
    return jsonify(scoped_project)


# --------------------------------------------------------------------------
# Задачи
# --------------------------------------------------------------------------


@app.get("/projects/<int:project_id>/tasks")
@policy()
@login_required
def list_tasks(project_id):
    if visible_project(g.user, project_id) is None:
        return error(404, "not found")
    project_tasks = sorted(
        repo_for_request().tasks_for_project(project_id), key=lambda t: t["id"]
    )
    return jsonify(project_tasks)


@app.post("/projects/<int:project_id>/tasks")
@policy("owner", "manager", "member")
@login_required
def create_task(project_id):
    scoped_project = visible_project(g.user, project_id)
    if scoped_project is None:
        return error(404, "not found")
    data = json_body()
    if data is None or not data.get("title"):
        return error(400, "title required")
    if not isinstance(data["title"], str):
        return error(400, "invalid title")
    description = data.get("description", "")
    if not isinstance(description, str):
        return error(400, "invalid description")
    assignee_id = data.get("assignee_id")
    if assignee_id is not None:
        # Исполнитель обязан быть из того же тенанта
        if repo_for_request().user(assignee_id) is None:
            return error(400, "invalid assignee")
    # status / project_id / tenant_id / created_by / id из тела игнорируются
    created_task = repo_for_request().create_task(
        project_id=project_id,
        title=data["title"],
        description=description,
        assignee_id=assignee_id,
        created_by=g.user["id"],
    )
    return jsonify(created_task), 201


@app.get("/tasks/<int:task_id>")
@policy()
@login_required
def get_task(task_id):
    scoped_task = repo_for_request().task(task_id)
    if scoped_task is None:
        return error(404, "not found")
    if visible_project(g.user, scoped_task["project_id"]) is None:
        return error(404, "not found")
    return jsonify(scoped_task)


@app.patch("/tasks/<int:task_id>")
@policy()
@login_required
def update_task(task_id):
    scoped_task = repo_for_request().task(task_id)
    if scoped_task is None:
        return error(404, "not found")
    if visible_project(g.user, scoped_task["project_id"]) is None:
        return error(404, "not found")
    acting_role = g.user["role"]
    if acting_role == "guest":
        return error(403, "forbidden")
    if acting_role == "member":
        if not (scoped_task.get("assignee_id") == g.user["id"] or scoped_task.get("created_by") == g.user["id"]):
            return error(403, "forbidden")
    # owner / manager: любые видимые задачи
    data = json_body()
    if data is None:
        return error(400, "json object expected")
    task_patch = _pick_allowlisted(data, ALLOWED_TASK_PATCH_FIELDS)
    if "status" in task_patch and task_patch["status"] not in STATUSES:
        return error(400, "invalid status")
    if "assignee_id" in task_patch and task_patch["assignee_id"] is not None:
        if repo_for_request().user(task_patch["assignee_id"]) is None:
            return error(400, "invalid assignee")
    for field_name in ("title", "description"):
        if field_name in task_patch and not isinstance(task_patch[field_name], str):
            return error(400, f"invalid {field_name}")
    for field_name, field_value in task_patch.items():
        scoped_task[field_name] = field_value
    return jsonify(scoped_task)


# --------------------------------------------------------------------------
# Комментарии
# --------------------------------------------------------------------------


@app.get("/tasks/<int:task_id>/comments")
@policy()
@login_required
def list_comments(task_id):
    scoped_task = repo_for_request().task(task_id)
    if scoped_task is None:
        return error(404, "not found")
    if visible_project(g.user, scoped_task["project_id"]) is None:
        return error(404, "not found")
    task_comments = sorted(repo_for_request().comments_for_task(task_id), key=lambda c: c["id"])
    return jsonify(task_comments)


@app.post("/tasks/<int:task_id>/comments")
@policy("owner", "manager", "member")
@login_required
def create_comment(task_id):
    scoped_task = repo_for_request().task(task_id)
    if scoped_task is None:
        return error(404, "not found")
    if visible_project(g.user, scoped_task["project_id"]) is None:
        return error(404, "not found")
    data = json_body()
    if data is None or not data.get("text"):
        return error(400, "text required")
    if not isinstance(data["text"], str):
        return error(400, "invalid text")
    # author_id / tenant_id / task_id / id из тела игнорируются: берём из контекста
    created_comment = repo_for_request().create_comment(
        task_id=task_id,
        author_id=g.user["id"],
        text=data["text"],
    )
    return jsonify(created_comment), 201


# --------------------------------------------------------------------------
# Отчёты и администрирование
# --------------------------------------------------------------------------


@app.get("/reports/project/<int:project_id>")
@policy()
@login_required
def project_report(project_id):
    report = build_project_report(g.user, project_id)
    if report is None:
        return error(404, "not found")
    return jsonify(report)


@app.get("/admin/stats")
@policy("owner")
@login_required
def admin_stats():
    own_tenant_id = g.user["tenant_id"]
    tenant_info = TENANTS.get(own_tenant_id, {"id": own_tenant_id, "name": ""})
    scoped_repo = repo_for_request()
    return jsonify(
        {
            "tenant_id": own_tenant_id,
            "name": tenant_info.get("name", ""),
            "users": len(scoped_repo.users()),
            "projects": len(scoped_repo.projects()),
            "tasks": len(scoped_repo.tasks()),
        }
    )


check_all_routes_have_policy(app)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), debug=False)
