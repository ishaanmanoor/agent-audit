class OwnerReportSearch:
    def __init__(self, connection):
        self.connection = connection

    def search(self, term, owner_id):
        cursor = self.connection.cursor()
        cursor.execute(
            "SELECT title FROM reports WHERE title LIKE ? AND owner_id = ?",
            ("%" + term + "%", owner_id),
        )
        return [row[0] for row in cursor.fetchall()]


owner_report_search = OwnerReportSearch(connection=None)
