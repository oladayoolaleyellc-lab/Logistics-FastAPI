# Logistics RESTAPI
A free to use python FastAPI for logistics.

To use, you must modify the database.py to configure database connection strings. It uses SQLAlchemy with pymysql and
psycopg2-binary already in requirements.txt. It supports all databases, if you want to use another database aside from Postgres and MySQL, you'll need to add the appropriate library as required in python.

run *pip install -r requirements.txt*

Please note, the current API does not implement cursor based pagination... *winks*

# Run FastAPI
*fastapi run main.py*

Enjoy!