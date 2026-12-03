import config

if config.USE_POSTGRES:
    from core.db_postgres import *
else:
    from core.db_sqlite import *
