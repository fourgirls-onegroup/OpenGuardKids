from enum import Enum

class EventType(str, Enum):
    app_start = "app_start"
    app_stop = "app_stop"
    domain_query = "domain_query"
    blocked_app = "blocked_app"
    blocked_domain = "blocked_domain"
    quota_warning = "quota_warning"
    locked = "locked"
    unlock_request = "unlock_request"
    override_granted = "override_granted"

class CommandType(str, Enum):
    lock = "lock"
    unlock = "unlock"
    add_time = "add_time"
    wipe_cache = "wipe_cache"
    pause = "pause"


class Category(str, Enum):
    education = "education"
    entertainment = "entertainment"
    social = "social"
    games = "games"
    inappropriate = "inappropriate"
    uncategorized = "uncategorized"