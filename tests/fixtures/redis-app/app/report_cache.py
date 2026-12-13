import pickle


def cached_report(redis, report_id):
    raw = redis.get("report:" + report_id)
    return pickle.loads(raw)
