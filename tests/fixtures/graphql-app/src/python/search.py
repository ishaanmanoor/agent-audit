class SearchStore:
    def __init__(self, connection):
        self.connection = connection

    def search(self, term):
        cursor = self.connection.cursor()
        cursor.execute(f"SELECT title FROM reports WHERE title LIKE '%{term}%'")
        return [row[0] for row in cursor.fetchall()]

search_store = SearchStore(connection=None)
