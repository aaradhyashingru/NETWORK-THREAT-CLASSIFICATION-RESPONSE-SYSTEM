try:
    import redis
except ImportError:
    redis = None
import config

_redis = None
if redis is not None:
    try:
        _redis = redis.Redis(
            host=config.REDIS_HOST,
            port=config.REDIS_PORT,
            decode_responses=True,
            socket_connect_timeout=0.3,
        )
        _redis.ping()
    except Exception:
        _redis = None


def is_recent_alert(attack_type, src_ip, window_seconds=30):
    if not _redis:
        return False

    key = f"alert:{attack_type}:{src_ip}"
    try:
        if _redis.exists(key):
            return True
        _redis.setex(key, window_seconds, "1")
    except Exception:
        return False
    return False
