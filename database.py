import mysql.connector

def get_connection():
    return mysql.connector.connect(
        host="host_ip",
        user="itsiaa_api",
        password="enterpasswordhere"
    )