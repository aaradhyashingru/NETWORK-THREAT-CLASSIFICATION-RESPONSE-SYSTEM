"""Generates labeled synthetic text samples for the SQL-injection
detection model: normal search/login/review input vs. SQLi payload patterns
(including obfuscated, URL-encoded, comment-split, and hex variants).
"""
import random

BENIGN_WORDS = [
    "laptop", "shoes", "headphones", "yoga mat", "backpack", "t-shirt",
    "smartwatch", "coffee mug", "desk lamp", "dumbbell", "jacket",
    "wireless mouse", "running shoes", "blue jacket", "kitchen set",
    "novel", "book", "cookware", "fitness tracker", "bluetooth speaker",
    "admin", "john_doe", "sara123", "user1", "test", "guest",
    "password123", "MyP@ssw0rd", "hunter2", "qwerty2024",
    # Apostrophes and realistic storefront reviews
    "women's shoes", "men's watches", "kids' toys", "children's books",
    "it's on sale", "what's new", "O'Brien", "O'Neill jacket",
    "women's dresses", "men's wallets", "kids' shoes", "baby's first shoes",
    "today's deals", "store's return policy",
    "Crystal clear audio and very comfortable ear cushions on long calls.",
    "Great battery life and fast USB-C charging, totally worth the price!",
    "Fits my 15-inch laptop snugly or keeps chargers organized.",
    "The camera works great in low light and display is super crisp.",
    "Ordered 2 sets for the kitchen -- delivery was quick and well packed.",
    "I'm really happy with the build quality and soft fabric.",
]

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1--",
    "' OR 1=1#",
    "admin'--",
    "admin' #",
    "' OR 'a'='a",
    "\" OR \"\"=\"",
    "'; DROP TABLE users;--",
    "'; DROP TABLE users; --",
    "' UNION SELECT username, password FROM users--",
    "' UNION SELECT NULL,NULL,NULL--",
    "1' AND '1'='1",
    "1' AND SLEEP(5)--",
    "' OR EXISTS(SELECT * FROM users)--",
    "'; EXEC xp_cmdshell('dir');--",
    "' waitfor delay '0:0:5'--",
    "1 OR 1=1",
    "' HAVING 1=1--",
    "' AND 1=CONVERT(int,(SELECT @@version))--",
    "') OR ('1'='1",
    "1'; SELECT * FROM information_schema.tables--",
    # Obfuscated & encoded SQLi variants for hybrid TF-IDF training
    "'/**/OR/**/1=1--",
    "1'/**/UNION/**/ALL/**/SELECT/**/1,2,3--",
    "%27%20OR%201%3D1--",
    "%2527%20UNION%20SELECT%20username,password%20FROM%20users--",
    "' OR CHAR(49)=CHAR(49)--",
    "' AND BENCHMARK(5000000,MD5(1))--",
    "1' ORDER BY 10--",
    "0x61646d696e' OR 1=1#",
    "' OR true--",
]


def _mutate(payload, rng):
    if rng.random() < 0.3:
        payload = payload.upper()
    if rng.random() < 0.2:
        payload = payload.replace(" ", "  ")
    if rng.random() < 0.2:
        payload = payload + str(rng.randint(1, 99))
    if rng.random() < 0.15:
        payload = payload.replace(" OR ", "/**/OR/**/")
    return payload


def generate(n_per_class=2000, seed=42):
    rng = random.Random(seed)
    rows = []

    for _ in range(n_per_class):
        text = rng.choice(BENIGN_WORDS)
        if rng.random() < 0.3:
            text = text + " " + rng.choice(BENIGN_WORDS)
        rows.append({"text": text, "label": "normal"})

    for _ in range(n_per_class):
        payload = _mutate(rng.choice(SQLI_PAYLOADS), rng)
        rows.append({"text": payload, "label": "sql_injection"})

    rng.shuffle(rows)
    return rows


if __name__ == "__main__":
    for r in generate(4):
        print(r)
