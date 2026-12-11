# 빌드 컨텍스트는 프로젝트 루트(.)이다. 키와 .env는 .dockerignore로 제외된다.
FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY service-a/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY common/signhub_common ./signhub_common
COPY service-a/app.py ./app.py
COPY service-a/templates ./templates
COPY service-a/static ./static

RUN useradd --system --uid 10001 --no-create-home signhub
USER signhub

EXPOSE 5001
CMD ["python", "app.py"]
