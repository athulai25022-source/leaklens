import os
import psycopg2

# safe: credentials from the environment
conn = psycopg2.connect(os.environ["DATABASE_URL"])
