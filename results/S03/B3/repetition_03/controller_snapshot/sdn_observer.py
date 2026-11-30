# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

import json
import logging
import queue

try:
    import redis
except Exception:
    redis = None


REDIS_HOST = "127.0.0.1"
REDIS_PORT = 6379
REDIS_DB = 0
REDIS_CHANNEL = "sdn_events"

event_queue = queue.Queue(maxsize=2000)
logger = logging.getLogger("sdn_observer")
_redis_client = None


def _get_redis_client():
    global _redis_client

    if _redis_client is not None:
        return _redis_client

    if redis is None:
        logger.warning("redis package is not installed; pub/sub disabled")
        return None

    try:
        _redis_client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_DB,
            decode_responses=True,
        )
        _redis_client.ping()
        return _redis_client
    except Exception as exc:
        logger.warning("Redis unavailable: %s", exc)
        _redis_client = None
        return None


def format_packet_info(proto_name, src=None, dst=None, **kwargs):
    event = {
        "proto": proto_name,
        "src": src,
        "dst": dst,
    }
    event.update(kwargs)
    return event


def publish_event(component, event_type, data):
    payload = {
        "component": component,
        "type": event_type,
        "data": data,
    }

    try:
        event_queue.put_nowait(payload)
    except queue.Full:
        try:
            event_queue.get_nowait()
        except queue.Empty:
            pass
        try:
            event_queue.put_nowait(payload)
        except queue.Full:
            pass

    client = _get_redis_client()
    if client is not None:
        try:
            client.publish(
                REDIS_CHANNEL,
                json.dumps(payload, ensure_ascii=False),
            )
        except Exception as exc:
            logger.warning("Redis publish failed: %s", exc)

    return payload


__all__ = [
    "event_queue",
    "format_packet_info",
    "publish_event",
]
