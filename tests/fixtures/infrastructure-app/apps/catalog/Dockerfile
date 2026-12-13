FROM python:3.12-slim
WORKDIR /srv/catalog
COPY . .
USER 10001:10001
CMD ["python", "-m", "catalog.api"]
