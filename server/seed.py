"""Idempotent demo seed script for OpenGuard Kids Server."""
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import select

from server.db import SessionLocal
from server.models import Child, Policy, User, build_default_policy_content, utcnow
from server.security import hash_password

DEMO_ACCOUNTS = [
    ("usr_admin", "admin", "Admin@12345", "admin"),
    ("usr_parent1", "parent1", "Parent1@123", "parent"),
    ("usr_parent2", "parent2", "Parent2@123", "parent"),
    ("usr_child1", "child1", "Child1@123", "child-view"),
    ("usr_child2", "child2", "Child2@123", "child-view"),
]

DEMO_CHILDREN = [
    ("ch_01", "usr_parent1", "usr_child1", "Bé An", "6-11", "pol_01", "parent1"),
    ("ch_02", "usr_parent2", "usr_child2", "Bé Bình", "12-15", "pol_02", "parent2"),
]


def seed() -> None:
    db = SessionLocal()
    try:
        now = utcnow()
        for uid, username, password, role in DEMO_ACCOUNTS:
            if db.scalar(select(User).where(User.username == username)) is None:
                db.add(
                    User(
                        id=uid,
                        username=username,
                        password_hash=hash_password(password),
                        role=role,
                        created_at=now,
                    )
                )
        db.flush()

        for cid, parent_id, child_user_id, name, age_group, pol_id, updated_by in DEMO_CHILDREN:
            if db.get(Child, cid) is None:
                db.add(
                    Child(
                        id=cid,
                        parent_id=parent_id,
                        child_user_id=child_user_id,
                        name=name,
                        age_group=age_group,
                        created_at=now,
                    )
                )
            db.flush()
            if db.scalar(select(Policy).where(Policy.child_id == cid)) is None:
                db.add(
                    Policy(
                        policy_id=pol_id,
                        child_id=cid,
                        policy_version=1,
                        updated_by=updated_by,
                        updated_at=now,
                        content_json=json.dumps(build_default_policy_content(age_group), ensure_ascii=False),
                    )
                )

        db.commit()
        print("Seed demo thành công!")
        print("  admin   / Admin@12345 (admin)")
        print("  parent1 / Parent1@123 (parent -> Bé An [ch_01])")
        print("  parent2 / Parent2@123 (parent -> Bé Bình [ch_02])")
        print("  child1  / Child1@123  (child-view -> ch_01)")
        print("  child2  / Child2@123  (child-view -> ch_02)")
    finally:
        db.close()


if __name__ == "__main__":
    seed()
