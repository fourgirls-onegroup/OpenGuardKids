from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from .config import settings

engine = create_engine(settings.DB_URL, connect_args={"check_same_thread": False})

@event.listens_for(engine, "connect")
def _pragma(conn, _):
    c = conn.cursor()
    c.execute("PRAGMA journal_mode=WAL")     # ghi và đọc không chặn nhau
    c.execute("PRAGMA foreign_keys=ON")      # SQLite mặc định TẮT khóa ngoại
    c.execute("PRAGMA busy_timeout=5000")    # bị khóa thì đợi 5 giây thay vì báo lỗi
    c.close()

SessionLocal = sessionmaker(engine, expire_on_commit=False)

def get_db():
    with SessionLocal() as db:
        yield db