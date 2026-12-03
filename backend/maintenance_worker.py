"""Expire AIRS IP blocks and close their response-action lifecycle records.

Run one worker alongside the Flask app: ``python backend/maintenance_worker.py``.
"""

import argparse
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import app as flask_app  # noqa: E402
from actions.ip_blocker import unblock_ip  # noqa: E402
from database import db  # noqa: E402
from models import BlockedIP, Incident, ResponseAction  # noqa: E402
from services.audit_service import record_audit  # noqa: E402


def expire_due_blocks() -> int:
    """Remove expired simulated or real AIRS IP blocks and audit the result."""
    now = datetime.now(timezone.utc)
    expired_ips = [row[0] for row in db.session.query(BlockedIP.ip_address)
                   .filter(BlockedIP.status == "active", BlockedIP.expires_at <= now)
                   .distinct().all()]
    expired_count = 0
    for ip_address in expired_ips:
        records = BlockedIP.query.filter_by(ip_address=ip_address, status="active").all()
        action_ids = {record.response_action_id for record in records if record.response_action_id}
        incident_ids = {record.incident_id for record in records if record.incident_id}
        try:
            result = unblock_ip(ip_address, actor_id=None)
        except Exception:
            db.session.rollback()
            logging.exception("Could not expire AIRS IP block for %s", ip_address)
            continue
        if not result.get("success"):
            db.session.rollback()
            logging.error("Could not expire AIRS IP block for %s: %s", ip_address, result.get("details"))
            continue

        for action_id in action_ids:
            action = db.session.get(ResponseAction, action_id)
            if action and action.status == "Successful":
                action.status = "Rolled Back"
                action.rolled_back_at = now
                action.rollback_details = f"[AUTO-EXPIRED] {result.get('details', '')}"
        for incident_id in incident_ids:
            incident = db.session.get(Incident, incident_id)
            if incident:
                incident.response_action = f"IP block expired for {ip_address}"
                active_actions = ResponseAction.query.filter_by(incident_id=incident.id, status="Successful").count()
                if active_actions == 0 and incident.status == "Responding":
                    incident.status = "Investigating"
        record_audit(
            event_type="RESPONSE_AUTO_EXPIRED",
            description=f"Expired AIRS IP block for {ip_address}: {result.get('details', '')}",
            actor_name="AIRS Maintenance Worker",
            incident_id=next(iter(incident_ids), None),
            action_status="success",
            metadata={"ip_address": ip_address, "response_action_ids": sorted(action_ids)},
        )
        db.session.commit()
        expired_count += 1
    return expired_count


def main():
    parser = argparse.ArgumentParser(description="Expire AIRS response actions when their duration ends.")
    parser.add_argument("--once", action="store_true", help="Run one cleanup pass and exit.")
    parser.add_argument("--interval", type=int, default=60, help="Seconds between cleanup passes (default: 60).")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.once:
        with flask_app.app_context():
            count = expire_due_blocks()
            logging.info("Expired %s IP block(s).", count)
        return

    logging.info("AIRS response maintenance worker started; checking every %s seconds.", max(10, args.interval))
    try:
        while True:
            with flask_app.app_context():
                try:
                    count = expire_due_blocks()
                    if count:
                        logging.info("Expired %s IP block(s).", count)
                except Exception:
                    db.session.rollback()
                    logging.exception("AIRS maintenance pass failed; retrying after the next interval.")
                finally:
                    db.session.remove()
            time.sleep(max(10, args.interval))
    except KeyboardInterrupt:
        logging.info("Stopping AIRS response maintenance worker.")


if __name__ == "__main__":
    main()
