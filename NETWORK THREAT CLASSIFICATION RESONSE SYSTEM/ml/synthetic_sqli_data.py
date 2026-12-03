"""Generates labeled synthetic text samples for the SQL-injection
detection model: normal search/login input vs. real-world SQLi payload
patterns (with light mutation for variety).
"""
import random

BENIGN_WORDS = [
    "laptop", "shoes", "headphones", "yoga mat", "backpack", "t-shirt",
    "smartwatch", "coffee mug", "desk lamp", "dumbbell", "jacket",
    "wireless mouse", "running shoes", "blue jacket", "kitchen set",
    "novel", "book", "cookware", "fitness tracker", "bluetooth speaker",
    "admin", "john_doe", "sara123", "user1", "test", "guest",
    "password123", "MyP@ssw0rd", "hunter2", "qwerty2024",
    # Apostrophes are extremely common in real search queries (possessives,
    # contractions) -- without benign examples of these, the model treats
    # any single quote as suspicious, which real users trigger constantly.
    "women's shoes", "men's watches", "kids' toys", "children's books",
    "it's on sale", "what's new", "O'Brien", "O'Neill jacket",
    "women's dresses", "men's wallets", "kids' shoes", "baby's first shoes",
    "today's deals", "store's return policy",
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
]


def _mutate(payload, rng):
    if rng.random() < 0.3:
        payload = payload.upper()
    if rng.random() < 0.2:
        payload = payload.replace(" ", "  ")
    if rng.random() < 0.2:
        payload = payload + str(rng.randint(1, 99))
    return payload


def generate(n_per_class=1500, seed=42):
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
