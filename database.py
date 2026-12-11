import mysql.connector
import os 
def connect_database():

    try:
        connection = mysql.connector.connect(
            host="localhost",
            user="root",
            password=os.getenv('MYSQL_PASSWORD'),
            database="risk_analysis"
        )

        print("Database connected successfully!")

        return connection

    except mysql.connector.Error as error:
        print("Database connection failed:", error)
        return None


# CREATE
def add_threat(name, stage, likelihood, impact, protection):

    connection = connect_database()

    if connection is None:
        return False

    cursor = connection.cursor()

    query = """
    INSERT INTO threats
    (name, stage, likelihood, impact, protection)
    VALUES (%s, %s, %s, %s, %s)
    """

    values = (name, stage, likelihood, impact, protection)

    try:
        cursor.execute(query, values)
        connection.commit()
        return True

    except mysql.connector.Error as error:
        print(error)
        return False

    finally:
        cursor.close()
        connection.close()


# READ
def get_threats():

    connection = connect_database()

    if connection is None:
        return []

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM threats")
        return cursor.fetchall()

    except mysql.connector.Error as error:
        print(error)
        return []

    finally:
        cursor.close()
        connection.close()


# UPDATE
def update_threat(threat_id, name, stage,
                  likelihood, impact, protection):

    connection = connect_database()

    if connection is None:
        return False

    cursor = connection.cursor()

    query = """
    UPDATE threats
    SET name = %s,
        stage = %s,
        likelihood = %s,
        impact = %s,
        protection = %s
    WHERE id = %s
    """

    values = (name, stage, likelihood, impact,
              protection, threat_id)

    try:
        cursor.execute(query, values)
        connection.commit()
        return cursor.rowcount > 0

    except mysql.connector.Error as error:
        print(error)
        return False

    finally:
        cursor.close()
        connection.close()


# DELETE
def delete_threat(threat_id):

    connection = connect_database()

    if connection is None:
        return False

    cursor = connection.cursor()

    try:
        cursor.execute(
            "DELETE FROM threats WHERE id = %s",
            (threat_id,)
        )

        connection.commit()
        return cursor.rowcount > 0

    except mysql.connector.Error as error:
        print(error)
        return False

    finally:
        cursor.close()
        connection.close()