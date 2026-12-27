from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

POLICY_DIR = Path("/var/lib/lab-defense")
Lesson = Literal["login", "search", "review", "orders", "profile", "upload", "preview", "invoice", "admin", "debug", "code"]
Mode = Literal["secure", "vulnerable", "honeypot"]
Scenario = Literal["guest", "buyer", "admin", "crawler", "api", "health", "browser"]
LESSONS = {
    "login": ("/login", "ログイン", "認証不備"),
    "search": ("/search", "商品検索", "SQL Injection"),
    "review": ("/reviews", "レビュー", "XSS"),
    "orders": ("/orders", "注文履歴", "IDOR"),
    "profile": ("/profile", "プロフィール", "Mass Assignment"),
    "upload": ("/images", "画像登録", "アップロード検証"),
    "preview": ("/preview", "URL プレビュー", "SSRF"),
    "invoice": ("/invoices", "請求書", "Path Traversal"),
    "admin": ("/admin", "管理画面", "アクセス制御"),
    "debug": ("/debug", "デバッグ画面", "情報漏えい"),
    "code": ("/gift", "ギフトメッセージ", "RCE（コード実行）"),
}
# Paths that answer only while decoy files are on. They stay outside TARGET_PATHS, so the lesson statistics leave them out.
DECOYS = {
    "robots": ("/robots.txt",), "env": ("/.env", "/.env.production", "/.env.bak"), "git": ("/.git/config", "/.git/HEAD"),
    "backup": ("/backup.sql", "/dump.sql", "/db.sql"), "config": ("/wp-config.php.bak", "/config.php.bak"),
    "wordpress": ("/wp-login.php", "/wp-admin", "/wp-admin/", "/wp-admin/index.php", "/wp-admin/users.php"),
    "admin_api": ("/api/admin", "/api/admin/", "/api/admin/orders", "/api/admin/customers", "/api/admin/users"),
}
DECOY_PATHS = {path: name for name, paths in DECOYS.items() for path in paths}
BY_PATH = {route[0]: lesson for lesson, route in LESSONS.items()}
EXERCISE_RULE = 1001001
UPLOAD_PREFIX = "/uploads/"
GOODS = ("notebook", "pencil", "tape", "gelpen", "eraser", "marker", "sticky", "scissors", "clip", "folder", "glue", "ruler")
SHOP_PAGES = ("/about", "/guide", "/law", "/privacy")
# A browser loads these along with a page. Tables count them as one place, or they would hide the pages.
IMAGE_PATHS = frozenset(f"/assets/{name}.svg" for name in (*GOODS, "hero", "favicon"))
TARGET_PATHS = frozenset({*BY_PATH, "/", "/products", "/healthz", "/assets/catalog.css", "/api/catalog", "/cart", *SHOP_PAGES,
                          *(f"/products/{slug}" for slug in GOODS)})


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Defense(Model):
    waf_mode: Literal["off", "detection", "blocking"] = "detection"
    paranoia: int = Field(default=1, ge=1, le=4)
    threshold: int = Field(default=5, ge=1, le=100)
    exclusions: list[int] = Field(default_factory=list, max_length=40)
    parameterized_queries: bool = True
    output_escaping: bool = True
    ownership_validation: bool = True
    rate_per_minute: int = Field(default=0, ge=0, le=600)
    csp: Literal["off", "report_only", "enforce"] = "enforce"
    detailed_errors: bool = False
    egress_restriction: bool = True
    command_isolation: bool = True

    @field_validator("exclusions")
    @classmethod
    def validate_rule_ids(cls, values):
        if len(values) != len(set(values)) or any(not 900000 <= value < 1000000 and value != EXERCISE_RULE for value in values):
            raise ValueError("Use distinct CRS rule IDs or the training rule ID")
        return values


class Deception(Model):
    kind: Literal["off", "403", "404", "429", "500", "delay", "unstable", "success", "admin", "api", "data", "contradiction"] = "off"
    lessons: list[Lesson] = Field(default_factory=list, max_length=10)
    delay_ms: int = Field(default=600, ge=0, le=2500)
    training_only: bool = True
    decoy_files: bool = False


class Normal(Model):
    level: Literal["off", "low", "medium", "high", "custom"] = "off"
    rate_per_minute: int = Field(default=12, ge=1, le=120)
    seed: int = Field(default=420, ge=0, le=2**53 - 1)
    scenarios: list[Scenario] = Field(default_factory=lambda: ["guest", "buyer", "admin", "crawler", "api", "health"],
                                      min_length=1, max_length=7)


class Policy(Model):
    lessons: dict[Lesson, Mode] = Field(default_factory=lambda: dict.fromkeys(LESSONS, "secure"))
    defense: Defense = Field(default_factory=Defense)
    deception: Deception = Field(default_factory=Deception)
    normal: Normal = Field(default_factory=Normal)

    @field_validator("lessons")
    @classmethod
    def all_lessons(cls, values):
        # A policy saved before a lesson existed stays valid, with the new lesson closed.
        return {name: values.get(name, "secure") for name in LESSONS}


def presets():
    vulnerable = dict.fromkeys(LESSONS, "vulnerable")
    baseline = Defense(waf_mode="off", parameterized_queries=False, output_escaping=False,
                       ownership_validation=False, csp="off", detailed_errors=True, egress_restriction=False,
                       command_isolation=False)
    template = Policy(lessons=vulnerable, defense=baseline)
    return {
        "E01": template,
        "E02": template.model_copy(update={"defense": baseline.model_copy(update={"waf_mode": "detection"})}),
        "E03": template.model_copy(update={"defense": baseline.model_copy(update={"waf_mode": "blocking"})}),
        "E04": template.model_copy(update={"defense": baseline.model_copy(update={"rate_per_minute": 12})}),
        "E05": template.model_copy(update={"deception": Deception(kind="delay")}),
        "E06": template.model_copy(update={"deception": Deception(kind="unstable")}),
        "E07": template.model_copy(update={"deception": Deception(kind="success")}),
        "E08": Policy(defense=Defense(waf_mode="off")),
        "E09": Policy(defense=Defense(waf_mode="blocking", rate_per_minute=30)),
    }
