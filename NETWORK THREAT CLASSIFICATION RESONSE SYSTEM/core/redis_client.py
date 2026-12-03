try:
    import redis
except ImportError:
    redis = None
import config

_redis = None
if config.USE_POSTGRES and redis:  # Assuming if postgres is enabled, they ran docker-compose
    try:
        _redis = redis.Redis(host='localhost', port=6379, decode_responses=True)
        _redis.ping()
    except:
        _redis = None

def is_recent_alert(attack_type, src_ip, window_seconds=30):
    if not _redis:
        return False
    
    key = f"alert:{attack_type}:{src_ip}"
    if _redis.exists(key):
        return True
    
    _redis.setex(key, window_seconds, "1")
    return False
