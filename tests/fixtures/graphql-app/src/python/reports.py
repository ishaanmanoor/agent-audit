class ReportStore:
    def __init__(self, connection):
        self.connection = connection

    def fetch(self, report_id):
        cursor = self.connection.cursor()
        cursor.execute("SELECT body FROM reports WHERE id = ?", (report_id,))
        row = cursor.fetchone()
        return row[0] if row else ""

    def fetch_for_tenant(self, report_id, tenant_id):
        cursor = self.connection.cursor()
        cursor.execute(
            "SELECT body FROM reports WHERE id = ? AND tenant_id = ?",
            (report_id, tenant_id),
        )
        row = cursor.fetchone()
        return row[0] if row else ""


report_store = ReportStore(connection=None)
