# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from agentic_qa.services.common import acquire_transaction_advisory_lock
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


def test_local_lock_can_end_transaction_on_another_worker_thread() -> None:
    engine = create_engine("sqlite://")
    key = str(uuid4())
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with Session(engine) as first:
                first.begin()
                pool.submit(acquire_transaction_advisory_lock, first, "lifetime-test", key).result(timeout=2)
                pool.submit(acquire_transaction_advisory_lock, first, "lifetime-test", key).result(timeout=2)
                first.rollback()
            with Session(engine) as second:
                second.begin()
                pool.submit(acquire_transaction_advisory_lock, second, "lifetime-test", key).result(timeout=2)
                second.commit()
    finally:
        engine.dispose()
