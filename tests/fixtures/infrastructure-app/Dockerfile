FROM python:3.12-slim
WORKDIR /srv/service
COPY service/ ./service/
USER root
CMD ["python", "-m", "service.worker"]
