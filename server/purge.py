import json

from .app.db import SessionLocal
from .app.services.retention import purge_old

def main() -> None:
    with SessionLocal() as db:
        counts = purge_old(db)
    print(json.dumps(counts, ensure_ascii=False))

if __name__ == "__main__":
    main()